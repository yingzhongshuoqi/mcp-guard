package daemon

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/dockersandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/observability"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/sandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

const (
	tokenByteLen            = 32
	tokenFileName           = "control.token"
	defaultShutdownTimeout  = 10 * time.Second
	defaultNoSubWaitTimeout = 1 * time.Second
	autoOpenUIDebounce      = 5 * time.Minute
	defaultDaemonVersion    = "0.5.0"
	envDaemonIdleTimeout    = "WARDCAGE_DAEMON_IDLE_TIMEOUT"
	envHITLWait             = "WARDCAGE_HITL_WAIT"
	adaptivePortStart       = 8788
	adaptivePortEnd         = 8807
	maxIPCRequestBytes      = 1024 * 1024
	subWriteTimeout         = 25 * time.Millisecond
)

// Options configures the WardCage daemon control plane and HTTP server.
type Options struct {
	Config           *config.Config
	ConfigPath       string
	OnConfigReload   func(*config.Config) error
	StateDir         string
	ListenAddr       string
	StrictPort       bool
	WriteTokenFile   bool
	MCPHandler       http.Handler
	Store            *store.Store
	DockerRunner     *dockersandbox.Runner
	ShutdownTimeout  time.Duration
	IdleTimeout      time.Duration
	NoSubWaitTimeout time.Duration
	AutoOpenUIOnHITL *bool
	OpenUICallback   func(launchURL string)
	Version          string
	AuditFaultHook   func([]store.AuditEntry) error
}

// Daemon hosts the cross-platform IPC control plane and anti-CSRF HTTP server.
type Daemon struct {
	cfg               *config.Config
	cfgMu             sync.RWMutex
	configPath        string
	onConfigReload    func(*config.Config) error
	reloadMu          sync.Mutex
	stateDir          string
	listenAddr        string
	strictPort        bool
	writeTokenFile    bool
	mcpHandler        http.Handler
	shutdownTimeout   time.Duration
	idleTimeout       time.Duration
	noSubWaitTimeout  time.Duration
	noSubWaitExplicit bool
	noSubWaitFromOpts bool
	autoOpenUIOnHITL  *bool
	autoOpenFromOpts  bool
	openUICallback    func(launchURL string)
	version           string

	token      string
	tokenBytes []byte

	mu             sync.Mutex
	started        bool
	closed         bool
	ipcLn          ipc.Listener
	httpLn         net.Listener
	httpSrv        *http.Server
	httpCancel     context.CancelFunc
	httpPort       string
	allowedOrigins map[string]struct{}
	tokenFilePath  string
	store           *store.Store
	ownsStore       bool
	auditWriter     *store.AuditWriter
	metrics         *observability.Metrics
	otelExporter    *observability.OTLPExporter
	alertDispatcher *observability.AlertDispatcher
	mcpAuthToken    string
	startedAt       time.Time
	auditFaultHook  func([]store.AuditEntry) error

	conns map[ipc.Conn]struct{}
	subs  map[ipc.Conn]struct{}
	trees map[int]ManagedTree

	hitl   *hitlBroker
	taint  *taintTracker

	dockerMu     sync.Mutex
	dockerClient *dockersandbox.Client
	dockerRunner *dockersandbox.Runner

	activeHTTPRequests atomic.Int64
	inFlightHTTP       atomic.Int64
	lastActivityNs     atomic.Int64
	lastAutoOpenMu     sync.Mutex
	lastAutoOpenAt     time.Time

	shutdownCh chan struct{}
	closedCh   chan struct{}
	killed     atomic.Bool
	closeOnce  sync.Once
	wg         sync.WaitGroup
}

// New constructs a Daemon instance with a fresh 256-bit in-memory control token.
func New(opts Options) (*Daemon, error) {
	cfg := opts.Config
	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	for _, origin := range cfg.Daemon.AllowedOrigins {
		if err := config.ValidateOriginEntry(origin); err != nil {
			return nil, fmt.Errorf("invalid allowed_origins entry %q: %w", origin, err)
		}
	}

	rawStateDir := strings.TrimSpace(opts.StateDir)
	if rawStateDir == "" {
		rawStateDir = strings.TrimSpace(cfg.Daemon.StateDir)
	}
	stateDir, err := ipc.ResolveStateDir(rawStateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve state dir: %w", err)
	}

	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		listenAddr = strings.TrimSpace(cfg.Daemon.Listen)
	}
	if listenAddr == "" {
		listenAddr = config.DefaultListen
	}

	shutdownTimeout := opts.ShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = defaultShutdownTimeout
	}

	idleTimeout := opts.IdleTimeout
	if idleTimeout <= 0 && cfg.Daemon.IdleTimeoutSec > 0 {
		idleTimeout = time.Duration(cfg.Daemon.IdleTimeoutSec) * time.Second
	}
	if idleTimeout <= 0 {
		if rawIdle := strings.TrimSpace(os.Getenv(envDaemonIdleTimeout)); rawIdle != "" {
			parsed, perr := parseIdleTimeoutEnv(rawIdle)
			if perr != nil {
				return nil, fmt.Errorf("invalid %s %q: %w", envDaemonIdleTimeout, rawIdle, perr)
			}
			idleTimeout = parsed
		}
	}

	noSubWaitTimeout := defaultNoSubWaitTimeout
	noSubWaitExplicit := false
	if opts.NoSubWaitTimeout > 0 {
		noSubWaitTimeout = opts.NoSubWaitTimeout
		noSubWaitExplicit = true
	} else if cfg.Daemon.HitlNoSubFailFastMs > 0 {
		noSubWaitTimeout = time.Duration(cfg.Daemon.HitlNoSubFailFastMs) * time.Millisecond
		noSubWaitExplicit = true
	}

	var autoOpenUI *bool
	if opts.AutoOpenUIOnHITL != nil {
		v := *opts.AutoOpenUIOnHITL
		autoOpenUI = &v
	} else if cfg.Daemon.AutoOpenUIOnHITL != nil {
		v := *cfg.Daemon.AutoOpenUIOnHITL
		autoOpenUI = &v
	}

	ver := strings.TrimSpace(opts.Version)
	if ver == "" {
		ver = defaultDaemonVersion
	}

	rawToken := make([]byte, tokenByteLen)
	if _, err := rand.Read(rawToken); err != nil {
		return nil, fmt.Errorf("generate control token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(rawToken)

	d := &Daemon{
		cfg:               cfg,
		configPath:        strings.TrimSpace(opts.ConfigPath),
		onConfigReload:    opts.OnConfigReload,
		stateDir:          stateDir,
		listenAddr:        listenAddr,
		strictPort:        opts.StrictPort,
		writeTokenFile:    opts.WriteTokenFile || cfg.Daemon.WriteTokenFile,
		mcpHandler:        opts.MCPHandler,
		shutdownTimeout:   shutdownTimeout,
		idleTimeout:       idleTimeout,
		noSubWaitTimeout:  noSubWaitTimeout,
		noSubWaitExplicit: noSubWaitExplicit,
		noSubWaitFromOpts: opts.NoSubWaitTimeout > 0,
		autoOpenUIOnHITL:  autoOpenUI,
		autoOpenFromOpts:  opts.AutoOpenUIOnHITL != nil,
		openUICallback:    opts.OpenUICallback,
		version:           ver,
		token:             token,
		tokenBytes:        []byte(token),
		store:             opts.Store,
		metrics:           observability.NewMetrics(),
		auditFaultHook:    opts.AuditFaultHook,
		conns:             make(map[ipc.Conn]struct{}),
		subs:              make(map[ipc.Conn]struct{}),
		trees:             make(map[int]ManagedTree),
		hitl:              newHITLBroker(),
		taint:             newTaintTracker(),
		dockerRunner:      opts.DockerRunner,
		shutdownCh:        make(chan struct{}),
		closedCh:          make(chan struct{}),
	}
	d.touchActivity()
	return d, nil
}

// Start binds the IPC and HTTP listeners, optionally writes the token file when explicitly configured,
// and begins serving control-plane requests asynchronously.
func (d *Daemon) Start(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return errors.New("daemon already closed")
	}
	if d.started {
		d.mu.Unlock()
		return errors.New("daemon already started")
	}

	mcpAuthToken, err := config.ResolveConfigEnvValue(d.cfg.Daemon.MCPAuthToken)
	if err != nil {
		d.mu.Unlock()
		return fmt.Errorf("resolve daemon.mcp_auth_token: %w", err)
	}
	otelHeaders, err := config.ResolveConfigHeaders("observability.otel_headers", d.cfg.Observability.OtelHeaders)
	if err != nil {
		d.mu.Unlock()
		return fmt.Errorf("resolve observability.otel_headers: %w", err)
	}
	webhookHeaders, err := config.ResolveConfigHeaders("observability.webhook_alerts.headers", d.cfg.Observability.WebhookAlerts.Headers)
	if err != nil {
		d.mu.Unlock()
		return fmt.Errorf("resolve observability.webhook_alerts.headers: %w", err)
	}
	webhookSecret, err := config.ResolveConfigEnvValue(d.cfg.Observability.WebhookAlerts.Secret)
	if err != nil {
		d.mu.Unlock()
		return fmt.Errorf("resolve observability.webhook_alerts.secret: %w", err)
	}

	var openedStore *store.Store
	if d.store == nil {
		dbPath, err := config.ResolveSQLitePath(d.cfg, d.stateDir)
		if err != nil {
			d.mu.Unlock()
			return fmt.Errorf("resolve sqlite path: %w", err)
		}
		openedStore, err = store.Open(dbPath, d.cfg.Observability.SQLiteSynchronous)
		if err != nil {
			d.mu.Unlock()
			return fmt.Errorf("open store: %w", err)
		}
		d.store = openedStore
		d.ownsStore = true
	}
	cleanupStore := func() {
		if openedStore != nil {
			_ = openedStore.Close()
			d.store = nil
			d.ownsStore = false
		}
	}

	auditWriter, err := store.NewAuditWriter(d.store, d.cfg.Observability.AuditLowRiskFlushMs)
	if err != nil {
		cleanupStore()
		d.mu.Unlock()
		return fmt.Errorf("init audit writer: %w", err)
	}
	if d.auditFaultHook != nil {
		auditWriter.SetFaultHook(d.auditFaultHook)
	}

	var otelTLS *observability.OTLPTLSConfig
	if hasConfigTLS(d.cfg.Observability.OtelTLS) {
		otelTLS = toObservabilityTLSConfig(d.cfg.Observability.OtelTLS)
	}
	otelExporter, err := observability.NewOTLPExporterWithError(observability.OTLPOptions{
		Endpoint:        d.cfg.Observability.OtelEndpoint,
		RingBufferBytes: d.cfg.Observability.OtelRingBufferBytes,
		Metrics:         d.metrics,
		Headers:         otelHeaders,
		TLS:             otelTLS,
	})
	if err != nil {
		cctx, ccancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
		_ = auditWriter.Close(cctx)
		ccancel()
		cleanupStore()
		d.mu.Unlock()
		return fmt.Errorf("init otlp exporter: %w", err)
	}

	var webhookTLS *observability.OTLPTLSConfig
	if hasConfigTLS(d.cfg.Observability.WebhookAlerts.TLS) {
		webhookTLS = toObservabilityTLSConfig(d.cfg.Observability.WebhookAlerts.TLS)
	}
	alertDispatcher, err := observability.NewAlertDispatcher(observability.AlertDispatcherOptions{
		Enabled:      d.cfg.Observability.WebhookAlerts.Enabled,
		Endpoint:     d.cfg.Observability.WebhookAlerts.Endpoint,
		Events:       d.cfg.Observability.WebhookAlerts.Events,
		Headers:      webhookHeaders,
		Secret:       webhookSecret,
		Timeout:      time.Duration(d.cfg.Observability.WebhookAlerts.TimeoutMs) * time.Millisecond,
		AllowPrivate: d.cfg.Observability.WebhookAlerts.AllowPrivate,
		TLS:          webhookTLS,
		Metrics:      d.metrics,
	})
	if err != nil {
		cctx, ccancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
		_ = otelExporter.Close(cctx)
		_ = auditWriter.Close(cctx)
		ccancel()
		cleanupStore()
		d.mu.Unlock()
		return fmt.Errorf("init webhook alert dispatcher: %w", err)
	}

	cleanupObservability := func() {
		if alertDispatcher != nil {
			cctx, ccancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
			_ = alertDispatcher.Close(cctx)
			ccancel()
		}
		if otelExporter != nil {
			cctx, ccancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
			_ = otelExporter.Close(cctx)
			ccancel()
		}
		if auditWriter != nil {
			cctx, ccancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
			_ = auditWriter.Close(cctx)
			ccancel()
		}
	}

	nowMs := time.Now().UnixMilli()
	activeTaints, err := d.store.LoadAllSessionTaintsForRestore(ctx, nowMs)
	if err != nil {
		cleanupObservability()
		cleanupStore()
		d.mu.Unlock()
		return fmt.Errorf("load active session taints: %w", err)
	}
	if len(activeTaints) > 0 {
		restored := make([]ipc.TaintState, 0, len(activeTaints))
		for _, rec := range activeTaints {
			restored = append(restored, ipc.TaintState{
				SessionID:    rec.SessionID,
				TaintFlags:   rec.TaintLevel,
				ActiveTaints: append([]string(nil), rec.Sources...),
				TaintEpoch:   rec.TaintEpoch,
				TaintReason:  rec.TaintReason,
				ExpiresAtMs:  rec.ExpiresAt,
			})
		}
		d.taint.Restore(restored, nowMs)
	}

	ipcLn, err := ipc.Listen(d.stateDir)
	if err != nil {
		cleanupObservability()
		cleanupStore()
		d.mu.Unlock()
		return fmt.Errorf("listen ipc: %w", err)
	}

	httpLn, err := d.listenHTTP()
	if err != nil {
		_ = ipcLn.Close()
		cleanupObservability()
		cleanupStore()
		d.mu.Unlock()
		return fmt.Errorf("listen http %q: %w", d.listenAddr, err)
	}

	_, port, err := net.SplitHostPort(httpLn.Addr().String())
	if err != nil {
		_ = httpLn.Close()
		_ = ipcLn.Close()
		cleanupObservability()
		cleanupStore()
		d.mu.Unlock()
		return fmt.Errorf("parse http listener address %q: %w", httpLn.Addr().String(), err)
	}

	allowedOrigins := make(map[string]struct{})
	if len(d.cfg.Daemon.AllowedOrigins) > 0 {
		for _, origin := range d.cfg.Daemon.AllowedOrigins {
			allowedOrigins[origin] = struct{}{}
		}
	} else {
		allowedOrigins["http://127.0.0.1:"+port] = struct{}{}
		allowedOrigins["http://localhost:"+port] = struct{}{}
		allowedOrigins["http://[::1]:"+port] = struct{}{}
	}

	var tokenFilePath string
	if d.writeTokenFile {
		tokenFilePath = filepath.Join(d.stateDir, tokenFileName)
		if err := os.WriteFile(tokenFilePath, []byte(d.token), 0o600); err != nil {
			_ = httpLn.Close()
			_ = ipcLn.Close()
			cleanupObservability()
			cleanupStore()
			d.mu.Unlock()
			return fmt.Errorf("write control token file: %w", err)
		}
		if err := os.Chmod(tokenFilePath, 0o600); err != nil {
			_ = os.Remove(tokenFilePath)
			_ = httpLn.Close()
			_ = ipcLn.Close()
			cleanupObservability()
			cleanupStore()
			d.mu.Unlock()
			return fmt.Errorf("chmod control token file: %w", err)
		}
	}

	var idleTimeoutStr string
	if d.idleTimeout > 0 {
		idleTimeoutStr = d.idleTimeout.String()
	}
	runtimeInfo := ipc.RuntimeInfo{
		PID:         os.Getpid(),
		HTTPAddr:    httpLn.Addr().String(),
		IPCAddr:     ipcLn.Addr().String(),
		Version:     d.version,
		IdleTimeout: idleTimeoutStr,
		StartedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := ipc.WriteRuntimeInfo(d.stateDir, runtimeInfo); err != nil {
		if tokenFilePath != "" {
			_ = os.Remove(tokenFilePath)
		}
		_ = httpLn.Close()
		_ = ipcLn.Close()
		cleanupObservability()
		cleanupStore()
		d.mu.Unlock()
		return fmt.Errorf("write runtime info: %w", err)
	}

	httpBaseCtx, httpCancel := context.WithCancel(context.Background())
	srv := &http.Server{
		Handler:           d.httpHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return httpBaseCtx },
	}

	d.ipcLn = ipcLn
	d.httpLn = httpLn
	d.httpSrv = srv
	d.httpCancel = httpCancel
	d.httpPort = port
	d.allowedOrigins = allowedOrigins
	d.tokenFilePath = tokenFilePath
	d.auditWriter = auditWriter
	d.otelExporter = otelExporter
	d.alertDispatcher = alertDispatcher
	d.mcpAuthToken = mcpAuthToken
	d.startedAt = time.Now()
	d.started = true
	d.touchActivity()
	d.mu.Unlock()

	d.wg.Add(3)
	go d.serveIPC(ipcLn)
	go d.serveHTTP(srv, httpLn)
	go d.monitorTaintAndLeaseTTL()
	if runtime.GOOS != "windows" && d.configPath != "" {
		d.wg.Add(1)
		go d.monitorSignals()
	}
	if d.idleTimeout > 0 {
		d.wg.Add(1)
		go d.monitorIdle(d.idleTimeout)
	}

	return nil
}

// Close gracefully shuts down the HTTP server, IPC listener, active IPC connections,
// and deletes any control.token file written by this daemon instance.
func (d *Daemon) Close() error {
	var firstErr error
	d.closeOnce.Do(func() {
		defer close(d.closedCh)
		d.mu.Lock()
		d.closed = true
		ipcLn := d.ipcLn
		httpLn := d.httpLn
		httpSrv := d.httpSrv
		httpCancel := d.httpCancel
		d.httpCancel = nil
		tokenPath := d.tokenFilePath

		conns := make([]ipc.Conn, 0, len(d.conns))
		for c := range d.conns {
			conns = append(conns, c)
		}
		clear(d.conns)
		clear(d.subs)
		close(d.shutdownCh)
		d.mu.Unlock()

		if d.hitl != nil {
			d.hitl.CancelAllKilled()
		}
		if httpCancel != nil {
			httpCancel()
		}

		if httpSrv != nil {
			httpSrv.SetKeepAlivesEnabled(false)
			ctx, cancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
			if err := httpSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				_ = httpSrv.Close()
				firstErr = fmt.Errorf("shutdown http server: %w", err)
			}
			cancel()
		}
		if httpLn != nil {
			_ = httpLn.Close()
		}
		if ipcLn != nil {
			if err := ipcLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
				firstErr = err
			}
		}
		for _, c := range conns {
			_ = c.Close()
		}

		d.wg.Wait()

		d.dockerMu.Lock()
		dockerClient := d.dockerClient
		d.dockerClient = nil
		d.dockerMu.Unlock()
		if dockerClient != nil {
			_ = dockerClient.Close()
		}

		d.mu.Lock()
		auditWriter := d.auditWriter
		d.auditWriter = nil
		otelExporter := d.otelExporter
		d.otelExporter = nil
		alertDispatcher := d.alertDispatcher
		d.alertDispatcher = nil
		var storeToClose *store.Store
		if d.ownsStore && d.store != nil {
			storeToClose = d.store
			d.store = nil
			d.ownsStore = false
		}
		d.mu.Unlock()

		if auditWriter != nil {
			drainCtx, drainCancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
			if err := auditWriter.Close(drainCtx); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("drain audit writer: %w", err)
			}
			drainCancel()
		}

		if otelExporter != nil {
			drainCtx, drainCancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
			_ = otelExporter.Close(drainCtx)
			drainCancel()
		}

		if alertDispatcher != nil {
			drainCtx, drainCancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
			_ = alertDispatcher.Close(drainCtx)
			drainCancel()
		}

		if storeToClose != nil {
			if err := storeToClose.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}

		if tokenPath != "" {
			if err := os.Remove(tokenPath); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
		}
		if err := ipc.RemoveRuntimeInfo(d.stateDir, os.Getpid()); err != nil && firstErr == nil {
			firstErr = err
		}
	})
	return firstErr
}

// PinStore returns a scanner.PinStore adapter backed by the daemon's SQLite store.
func (d *Daemon) PinStore() scanner.PinStore {
	return &storePinAdapter{daemon: d}
}

func (d *Daemon) getConfig() *config.Config {
	if d == nil {
		return nil
	}
	d.cfgMu.RLock()
	cfg := d.cfg
	d.cfgMu.RUnlock()
	return cfg
}

// ReloadConfig 重新加载配置文件并预编译策略与观测组件，全部成功后原子切换 Daemon 状态并广播配置重载事件。
func (d *Daemon) ReloadConfig(ctx context.Context) error {
	if d == nil {
		return errors.New("daemon: nil daemon")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()

	d.mu.Lock()
	closed := d.closed
	started := d.started
	port := d.httpPort
	d.mu.Unlock()
	if closed {
		return errors.New("daemon already closed")
	}

	cfgPath := strings.TrimSpace(d.configPath)
	if cfgPath == "" {
		return errors.New("daemon: config_path is not configured")
	}

	newCfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("load config %q: %w", cfgPath, err)
	}
	if _, err := policy.NewEngine(newCfg); err != nil {
		return fmt.Errorf("validate policy engine: %w", err)
	}
	for _, origin := range newCfg.Daemon.AllowedOrigins {
		if err := config.ValidateOriginEntry(origin); err != nil {
			return fmt.Errorf("invalid allowed_origins entry %q: %w", origin, err)
		}
	}

	mcpAuthToken, err := config.ResolveConfigEnvValue(newCfg.Daemon.MCPAuthToken)
	if err != nil {
		return fmt.Errorf("resolve daemon.mcp_auth_token: %w", err)
	}
	otelHeaders, err := config.ResolveConfigHeaders("observability.otel_headers", newCfg.Observability.OtelHeaders)
	if err != nil {
		return fmt.Errorf("resolve observability.otel_headers: %w", err)
	}
	webhookHeaders, err := config.ResolveConfigHeaders("observability.webhook_alerts.headers", newCfg.Observability.WebhookAlerts.Headers)
	if err != nil {
		return fmt.Errorf("resolve observability.webhook_alerts.headers: %w", err)
	}
	webhookSecret, err := config.ResolveConfigEnvValue(newCfg.Observability.WebhookAlerts.Secret)
	if err != nil {
		return fmt.Errorf("resolve observability.webhook_alerts.secret: %w", err)
	}

	oldCfg := d.getConfig()
	var (
		newOtelExporter    *observability.OTLPExporter
		newAlertDispatcher *observability.AlertDispatcher
	)
	cleanupPending := func() {
		if newAlertDispatcher != nil {
			cctx, ccancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
			_ = newAlertDispatcher.Close(cctx)
			ccancel()
		}
		if newOtelExporter != nil {
			cctx, ccancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
			_ = newOtelExporter.Close(cctx)
			ccancel()
		}
	}

	if started {
		if oldCfg == nil || otelConfigChanged(oldCfg.Observability, newCfg.Observability) {
			var otelTLS *observability.OTLPTLSConfig
			if hasConfigTLS(newCfg.Observability.OtelTLS) {
				otelTLS = toObservabilityTLSConfig(newCfg.Observability.OtelTLS)
			}
			newOtelExporter, err = observability.NewOTLPExporterWithError(observability.OTLPOptions{
				Endpoint:        newCfg.Observability.OtelEndpoint,
				RingBufferBytes: newCfg.Observability.OtelRingBufferBytes,
				Metrics:         d.metrics,
				Headers:         otelHeaders,
				TLS:             otelTLS,
			})
			if err != nil {
				return fmt.Errorf("init otlp exporter: %w", err)
			}
		}

		if oldCfg == nil || webhookConfigChanged(oldCfg.Observability.WebhookAlerts, newCfg.Observability.WebhookAlerts) {
			var webhookTLS *observability.OTLPTLSConfig
			if hasConfigTLS(newCfg.Observability.WebhookAlerts.TLS) {
				webhookTLS = toObservabilityTLSConfig(newCfg.Observability.WebhookAlerts.TLS)
			}
			newAlertDispatcher, err = observability.NewAlertDispatcher(observability.AlertDispatcherOptions{
				Enabled:      newCfg.Observability.WebhookAlerts.Enabled,
				Endpoint:     newCfg.Observability.WebhookAlerts.Endpoint,
				Events:       newCfg.Observability.WebhookAlerts.Events,
				Headers:      webhookHeaders,
				Secret:       webhookSecret,
				Timeout:      time.Duration(newCfg.Observability.WebhookAlerts.TimeoutMs) * time.Millisecond,
				AllowPrivate: newCfg.Observability.WebhookAlerts.AllowPrivate,
				TLS:          webhookTLS,
				Metrics:      d.metrics,
			})
			if err != nil {
				cleanupPending()
				return fmt.Errorf("init webhook alert dispatcher: %w", err)
			}
		}
	}

	if d.onConfigReload != nil {
		if err := d.onConfigReload(newCfg); err != nil {
			cleanupPending()
			return fmt.Errorf("on_config_reload callback: %w", err)
		}
	}

	newAllowedOrigins := make(map[string]struct{})
	if len(newCfg.Daemon.AllowedOrigins) > 0 {
		for _, origin := range newCfg.Daemon.AllowedOrigins {
			newAllowedOrigins[origin] = struct{}{}
		}
	} else if port != "" {
		newAllowedOrigins["http://127.0.0.1:"+port] = struct{}{}
		newAllowedOrigins["http://localhost:"+port] = struct{}{}
		newAllowedOrigins["http://[::1]:"+port] = struct{}{}
	}

	var (
		oldOtelExporter    *observability.OTLPExporter
		oldAlertDispatcher *observability.AlertDispatcher
	)

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		cleanupPending()
		return errors.New("daemon already closed")
	}
	d.cfgMu.Lock()
	d.cfg = newCfg
	if len(newAllowedOrigins) > 0 {
		d.allowedOrigins = newAllowedOrigins
	}
	if !d.noSubWaitFromOpts {
		if newCfg.Daemon.HitlNoSubFailFastMs > 0 {
			d.noSubWaitTimeout = time.Duration(newCfg.Daemon.HitlNoSubFailFastMs) * time.Millisecond
			d.noSubWaitExplicit = true
		} else {
			d.noSubWaitTimeout = defaultNoSubWaitTimeout
			d.noSubWaitExplicit = false
		}
	}
	if !d.autoOpenFromOpts {
		if newCfg.Daemon.AutoOpenUIOnHITL != nil {
			v := *newCfg.Daemon.AutoOpenUIOnHITL
			d.autoOpenUIOnHITL = &v
		} else {
			d.autoOpenUIOnHITL = nil
		}
	}
	d.cfgMu.Unlock()

	d.mcpAuthToken = mcpAuthToken
	if newOtelExporter != nil {
		oldOtelExporter = d.otelExporter
		d.otelExporter = newOtelExporter
	}
	if newAlertDispatcher != nil {
		oldAlertDispatcher = d.alertDispatcher
		d.alertDispatcher = newAlertDispatcher
	}
	d.mu.Unlock()

	if oldAlertDispatcher != nil {
		cctx, ccancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
		_ = oldAlertDispatcher.Close(cctx)
		ccancel()
	}
	if oldOtelExporter != nil {
		cctx, ccancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
		_ = oldOtelExporter.Close(cctx)
		ccancel()
	}

	d.broadcastEvent(ipc.Event{
		Type:  ipc.EventTypeEvent,
		Event: ipc.EventConfigReloaded,
	})
	d.touchActivity()
	return nil
}

func otelConfigChanged(a, b config.ObservabilityConfig) bool {
	if a.OtelEndpoint != b.OtelEndpoint || a.OtelRingBufferBytes != b.OtelRingBufferBytes || a.OtelTLS != b.OtelTLS {
		return true
	}
	if len(a.OtelHeaders) != len(b.OtelHeaders) {
		return true
	}
	for k, v := range a.OtelHeaders {
		if bv, ok := b.OtelHeaders[k]; !ok || bv != v {
			return true
		}
	}
	return false
}

func webhookConfigChanged(a, b config.WebhookAlertsConfig) bool {
	if a.Enabled != b.Enabled ||
		a.Endpoint != b.Endpoint ||
		a.Secret != b.Secret ||
		a.TimeoutMs != b.TimeoutMs ||
		a.AllowPrivate != b.AllowPrivate ||
		a.TLS != b.TLS {
		return true
	}
	if len(a.Events) != len(b.Events) {
		return true
	}
	for i := range a.Events {
		if a.Events[i] != b.Events[i] {
			return true
		}
	}
	if len(a.Headers) != len(b.Headers) {
		return true
	}
	for k, v := range a.Headers {
		if bv, ok := b.Headers[k]; !ok || bv != v {
			return true
		}
	}
	return false
}

func (d *Daemon) monitorSignals() {
	defer d.wg.Done()
	if runtime.GOOS == "windows" {
		return
	}
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	for {
		select {
		case <-d.shutdownCh:
			return
		case <-sigCh:
			if strings.TrimSpace(d.configPath) == "" {
				continue
			}
			rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := d.ReloadConfig(rctx); err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "[wardcage] SIGHUP reload failed: %v\n", err)
			}
			cancel()
		}
	}
}

// NotifyPinTrusted 向所有已订阅 IPC 的代理广播工具签名信任晋升事件。
func (d *Daemon) NotifyPinTrusted(serverID, toolName string) {
	if d == nil {
		return
	}
	d.broadcastEvent(ipc.Event{
		Type:     ipc.EventTypeEvent,
		Event:    ipc.EventPinTrusted,
		ServerID: serverID,
		ToolName: toolName,
	})
}

func (d *Daemon) broadcastEvent(ev ipc.Event) {
	d.mu.Lock()
	if d.closed || len(d.subs) == 0 {
		d.mu.Unlock()
		return
	}
	subs := make([]ipc.Conn, 0, len(d.subs))
	for sub := range d.subs {
		subs = append(subs, sub)
	}
	d.mu.Unlock()

	payload, err := json.Marshal(ev)
	if err != nil {
		return
	}
	payload = append(payload, '\n')

	var wg sync.WaitGroup
	for _, sub := range subs {
		wg.Add(1)
		go func(c ipc.Conn) {
			defer wg.Done()
			_ = c.SetWriteDeadline(time.Now().Add(subWriteTimeout))
			_ = writeIPCBytes(c, payload)
			_ = c.SetWriteDeadline(time.Time{})
		}(sub)
	}
	wg.Wait()
}

func (d *Daemon) getStore() *store.Store {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	st := d.store
	d.mu.Unlock()
	return st
}

func (d *Daemon) getAuditWriter() *store.AuditWriter {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	aw := d.auditWriter
	d.mu.Unlock()
	return aw
}

func (d *Daemon) getOtelExporter() *observability.OTLPExporter {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	exp := d.otelExporter
	d.mu.Unlock()
	return exp
}

func (d *Daemon) getAlertDispatcher() *observability.AlertDispatcher {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	ad := d.alertDispatcher
	d.mu.Unlock()
	return ad
}

func (d *Daemon) getMCPAuthToken() string {
	if d == nil {
		return ""
	}
	d.mu.Lock()
	tok := d.mcpAuthToken
	d.mu.Unlock()
	return tok
}

func hasConfigTLS(c config.OtelTLSConfig) bool {
	return strings.TrimSpace(c.CAFile) != "" ||
		strings.TrimSpace(c.CertFile) != "" ||
		strings.TrimSpace(c.KeyFile) != "" ||
		strings.TrimSpace(c.ServerName) != "" ||
		c.InsecureSkipVerify
}

func toObservabilityTLSConfig(c config.OtelTLSConfig) *observability.OTLPTLSConfig {
	return &observability.OTLPTLSConfig{
		CAFile:             c.CAFile,
		CertFile:           c.CertFile,
		KeyFile:            c.KeyFile,
		ServerName:         c.ServerName,
		InsecureSkipVerify: c.InsecureSkipVerify,
	}
}

// SetAuditFaultHook sets or clears a test fault-injection hook on the daemon's audit writer.
func (d *Daemon) SetAuditFaultHook(fn func([]store.AuditEntry) error) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.auditFaultHook = fn
	aw := d.auditWriter
	d.mu.Unlock()
	if aw != nil {
		aw.SetFaultHook(fn)
	}
}

// Metrics returns the daemon's Prometheus observability metrics registry.
func (d *Daemon) Metrics() *observability.Metrics {
	if d == nil {
		return nil
	}
	return d.metrics
}

// RecordAudit persists an audit entry via the daemon's single-writer WAL audit ledger,
// updates Prometheus counters, and enqueues a non-blocking OTel GenAI span.
func (d *Daemon) RecordAudit(ctx context.Context, rec ipc.AuditRecord, forceSync bool) (int64, string, error) {
	if d == nil {
		return 0, "", errors.New("daemon: nil daemon")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	aw := d.getAuditWriter()
	if aw == nil {
		return 0, "", errors.New("daemon: audit writer unavailable")
	}

	if strings.TrimSpace(rec.TimestampUTC) == "" {
		rec.TimestampUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}
	rec.TraceID, rec.SpanID = observability.NormalizeTraceAndSpan(rec.TraceID, rec.SpanID)

	entry := store.AuditEntry{
		TimestampUTC: rec.TimestampUTC,
		TraceID:      rec.TraceID,
		SpanID:       rec.SpanID,
		SessionID:    rec.SessionID,
		ServerID:     rec.ServerID,
		ToolName:     rec.ToolName,
		ArgsSHA256:   rec.ArgsSHA256,
		Decision:     rec.Decision,
		ErrorCode:    rec.ErrorCode,
		RiskLevel:    rec.RiskLevel,
		TaintFlags:   rec.TaintFlags,
		LatencyUs:    rec.LatencyUs,
		ReasonCode:   rec.ReasonCode,
		Detail:       rec.Detail,
	}

	mode := "async"
	if store.IsAuditSyncRequired(entry, forceSync) {
		mode = "sync"
	}

	persisted, err := aw.Record(ctx, entry, forceSync)
	isClassifierTimeout := rec.ClassifierTimeout || rec.Decision == store.DecisionClassifierTimeout
	if d.metrics != nil {
		d.metrics.IncRequest(rec.Decision, rec.RiskLevel)
		if err != nil {
			d.metrics.IncAuditWrite(mode, "error")
		} else {
			d.metrics.IncAuditWrite(mode, "ok")
		}
		if rec.ErrorCode == protocol.ErrTaintFlowBlocked {
			d.metrics.IncTaintBlock()
		}
		if isClassifierTimeout {
			d.metrics.IncClassifierTimeout()
		}
	}
	d.dispatchAuditAlert(rec)
	if err != nil {
		return 0, "", err
	}

	if exp := d.getOtelExporter(); exp != nil {
		var startNs, endNs int64
		if ts, terr := time.Parse(time.RFC3339Nano, rec.TimestampUTC); terr == nil {
			startNs = ts.UnixNano()
			durNs := rec.LatencyUs * 1000
			if durNs < 0 {
				durNs = 0
			}
			endNs = startNs + durNs
		} else {
			endNs = time.Now().UnixNano()
			startNs = endNs
		}
		opName := strings.TrimSpace(rec.OperationName)
		if opName == "" {
			opName = "execute_tool"
		}
		exp.Enqueue(observability.OtelSpan{
			TraceID:           rec.TraceID,
			SpanID:            rec.SpanID,
			Name:              "wardcage.tool_call",
			StartTimeUnixNano: startNs,
			EndTimeUnixNano:   endNs,
			OperationName:     opName,
			ToolName:          rec.ToolName,
			ToolCallID:        rec.ToolCallID,
			Decision:          rec.Decision,
			TaintFlags:        rec.TaintFlags,
			OverheadMs:        float64(rec.LatencyUs) / 1000.0,
			ClassifierTimeout: isClassifierTimeout,
			ErrorCode:         rec.ErrorCode,
			ServerID:          rec.ServerID,
			SessionID:         rec.SessionID,
			EntryHash:         persisted.EntryHash,
		})
	}

	return persisted.Seq, persisted.EntryHash, nil
}

// IsKilled reports whether the global kill switch has been activated.
func (d *Daemon) IsKilled() bool {
	return d.killed.Load()
}

// Addr returns the bound IPC listener address string, or empty if not started.
func (d *Daemon) Addr() string {
	d.mu.Lock()
	ln := d.ipcLn
	d.mu.Unlock()
	if ln == nil {
		return ""
	}
	return ln.Addr().String()
}

// HTTPAddr returns the bound HTTP listener address string, or empty if not started.
func (d *Daemon) HTTPAddr() string {
	d.mu.Lock()
	ln := d.httpLn
	d.mu.Unlock()
	if ln == nil {
		return ""
	}
	return ln.Addr().String()
}

func (d *Daemon) httpURLAuthority() string {
	d.mu.Lock()
	ln := d.httpLn
	port := d.httpPort
	d.mu.Unlock()
	if port == "" {
		return ""
	}
	host := "127.0.0.1"
	if ln != nil {
		if h, p, err := net.SplitHostPort(ln.Addr().String()); err == nil {
			if p != "" {
				port = p
			}
			if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
				if ip.IsUnspecified() {
					host = "::1"
				} else {
					host = h
				}
			} else if strings.Contains(h, ":") {
				host = h
			}
		}
	}
	return net.JoinHostPort(host, port)
}

// BaseURL returns the base HTTP URL for the daemon control plane (e.g. http://127.0.0.1:8787).
func (d *Daemon) BaseURL() string {
	authority := d.httpURLAuthority()
	if authority == "" {
		return ""
	}
	return "http://" + authority
}

// LaunchURL returns the localhost UI URL carrying the in-memory control token in the URL fragment.
func (d *Daemon) LaunchURL() string {
	authority := d.httpURLAuthority()
	if authority == "" {
		return ""
	}
	return fmt.Sprintf("http://%s/#token=%s", authority, d.token)
}

// TriggerKill atomically activates the global kill switch, broadcasts an IPC kill event
// to all active subscribers, and forcibly terminates all registered child process trees.
func (d *Daemon) TriggerKill(reason string) int {
	if reason == "" {
		reason = "kill_switch_triggered"
	}

	d.mu.Lock()
	wasKilled := d.killed.Swap(true)

	trees := make([]ManagedTree, 0, len(d.trees))
	for _, t := range d.trees {
		trees = append(trees, t)
	}
	clear(d.trees)

	var subs []ipc.Conn
	if !wasKilled {
		subs = make([]ipc.Conn, 0, len(d.subs))
		for sub := range d.subs {
			subs = append(subs, sub)
		}
	}
	d.mu.Unlock()

	if d.hitl != nil {
		d.hitl.CancelAllKilled()
	}

	var wg sync.WaitGroup

	if len(subs) > 0 {
		ev := ipc.Event{
			Type:   ipc.EventTypeEvent,
			Event:  ipc.EventKill,
			Reason: reason,
		}
		payload, err := json.Marshal(ev)
		if err == nil {
			payload = append(payload, '\n')
			for _, sub := range subs {
				wg.Add(1)
				go func(c ipc.Conn) {
					defer wg.Done()
					_ = c.SetWriteDeadline(time.Now().Add(subWriteTimeout))
					_ = writeIPCBytes(c, payload)
					_ = c.SetWriteDeadline(time.Time{})
				}(sub)
			}
		}
	}

	for _, tree := range trees {
		wg.Add(1)
		go func(tr ManagedTree) {
			defer wg.Done()
			_ = KillProcessTree(tr.PID, tr.PGID)
		}(tree)
	}

	wg.Wait()
	d.revokeAllActiveLeases()

	if ad := d.getAlertDispatcher(); ad != nil {
		ad.Enqueue(observability.SecurityAlert{
			EventType: observability.AlertEventKillSwitch,
			Severity:  "critical",
			ServerID:  "daemon",
			SessionID: "daemon",
			ToolName:  "kill_switch",
			Decision:  store.DecisionKill,
			ErrorCode: protocol.ErrKillSwitchActive,
			Reason:    reason,
		})
	}

	if d.getAuditWriter() != nil {
		auditCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_, _, _ = d.RecordAudit(auditCtx, ipc.AuditRecord{
			TimestampUTC:  time.Now().UTC().Format(time.RFC3339Nano),
			SessionID:     "daemon",
			ServerID:      "daemon",
			ToolName:      "kill_switch",
			Decision:      store.DecisionKill,
			ErrorCode:     protocol.ErrKillSwitchActive,
			RiskLevel:     "critical",
			OperationName: "kill_switch",
		}, true)
		cancel()
	}

	return len(trees)
}

func (d *Daemon) activeTreeCount() int {
	d.mu.Lock()
	n := len(d.trees)
	d.mu.Unlock()
	return n
}

func (d *Daemon) isPIDInManagedTrees(pid int) bool {
	if pid <= 0 {
		return false
	}
	d.mu.Lock()
	if len(d.trees) == 0 {
		d.mu.Unlock()
		return false
	}
	roots := make(map[int]ManagedTree, len(d.trees))
	for k, v := range d.trees {
		roots[k] = v
	}
	d.mu.Unlock()

	return IsPIDOrDescendantOf(pid, roots)
}

func (d *Daemon) serveIPC(ln ipc.Listener) {
	defer d.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			d.mu.Lock()
			closed := d.closed
			d.mu.Unlock()
			if closed {
				return
			}
			if errors.Is(err, ipc.ErrPermissionDenied) {
				continue
			}
			select {
			case <-d.shutdownCh:
				return
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}

		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			_ = conn.Close()
			return
		}
		d.conns[conn] = struct{}{}
		d.wg.Add(1)
		d.mu.Unlock()

		go d.handleIPCConn(conn)
	}
}

func (d *Daemon) serveHTTP(srv *http.Server, ln net.Listener) {
	defer d.wg.Done()
	_ = srv.Serve(ln)
}

func (d *Daemon) handleIPCConn(conn ipc.Conn) {
	defer d.wg.Done()
	defer func() {
		d.touchActivity()
		d.mu.Lock()
		delete(d.conns, conn)
		delete(d.subs, conn)
		d.mu.Unlock()
		_ = conn.Close()
	}()

	reader := bufio.NewReaderSize(conn, 8192)
	for {
		line, err := readIPCLine(reader, maxIPCRequestBytes)
		if err != nil {
			return
		}
		if len(line) == 0 {
			continue
		}

		var req ipc.Request
		if err := json.Unmarshal(line, &req); err != nil {
			_ = writeIPCJSON(conn, ipc.Response{
				ID:    req.ID,
				OK:    false,
				Code:  ipc.CodeInvalidRequest,
				Error: fmt.Sprintf("invalid request json: %v", err),
			})
			continue
		}
		d.touchActivity()

		switch req.Op {
		case ipc.OpPing:
			_ = writeIPCJSON(conn, ipc.Response{
				ID:        req.ID,
				OK:        true,
				Killed:    d.IsKilled(),
				DaemonPID: os.Getpid(),
			})

		case ipc.OpRegisterPIDTree:
			if req.PID <= 0 {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInvalidRequest,
					Error: "pid must be positive",
				})
				continue
			}

			d.mu.Lock()
			killed := d.killed.Load()
			if !killed {
				d.trees[req.PID] = ManagedTree{
					PID:          req.PID,
					PGID:         req.PGID,
					ServerID:     req.ServerID,
					SessionID:    req.SessionID,
					RegisteredAt: time.Now(),
				}
			}
			d.mu.Unlock()

			if killed {
				_ = KillProcessTree(req.PID, req.PGID)
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:     req.ID,
				OK:     true,
				Killed: killed,
			})

		case ipc.OpUnregisterPIDTree:
			if req.PID <= 0 {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInvalidRequest,
					Error: "pid must be positive",
				})
				continue
			}

			d.mu.Lock()
			delete(d.trees, req.PID)
			d.mu.Unlock()

			_ = writeIPCJSON(conn, ipc.Response{
				ID:     req.ID,
				OK:     true,
				Killed: d.IsKilled(),
			})

		case ipc.OpSubscribe:
			preKilled := d.killed.Load()
			if err := writeIPCJSON(conn, ipc.Response{
				ID:     req.ID,
				OK:     true,
				Killed: preKilled,
			}); err != nil {
				return
			}
			if preKilled {
				if err := writeIPCJSON(conn, ipc.Event{
					Type:   ipc.EventTypeEvent,
					Event:  ipc.EventKill,
					Reason: "kill_switch_active",
				}); err != nil {
					return
				}
			}

			d.mu.Lock()
			if d.closed {
				d.mu.Unlock()
				return
			}
			if !preKilled && d.killed.Load() {
				d.mu.Unlock()
				if err := writeIPCJSON(conn, ipc.Event{
					Type:   ipc.EventTypeEvent,
					Event:  ipc.EventKill,
					Reason: "kill_switch_active",
				}); err != nil {
					return
				}
				d.mu.Lock()
				if d.closed {
					d.mu.Unlock()
					return
				}
			}
			d.subs[conn] = struct{}{}
			d.mu.Unlock()

			// Keep subscription open until the peer disconnects or daemon closes.
			for {
				if _, err := reader.ReadByte(); err != nil {
					return
				}
			}

		case ipc.OpGetUILaunchURL:
			cred := conn.PeerCred()
			if cred.PID <= 0 || d.isPIDInManagedTrees(cred.PID) {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodePermissionDenied,
					Error: "peer pid belongs to managed MCP process tree",
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:        req.ID,
				OK:        true,
				LaunchURL: d.LaunchURL(),
			})

		case ipc.OpKillAll:
			count := d.TriggerKill("ipc_kill_all")
			_ = writeIPCJSON(conn, ipc.Response{
				ID:              req.ID,
				OK:              true,
				Killed:          true,
				TerminatedTrees: count,
				DaemonPID:       os.Getpid(),
			})

		case ipc.OpDaemonStop:
			_ = writeIPCJSON(conn, ipc.Response{
				ID:        req.ID,
				OK:        true,
				Killed:    d.IsKilled(),
				DaemonPID: os.Getpid(),
			})
			go func() {
				_ = d.Close()
			}()
			return

		case ipc.OpDaemonResume:
			if err := d.Resume(context.Background()); err != nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:     req.ID,
					OK:     false,
					Code:   ipc.CodeAuditUnavailable,
					Killed: d.IsKilled(),
					Error:  err.Error(),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:        req.ID,
				OK:        true,
				Killed:    false,
				DaemonPID: os.Getpid(),
			})

		case ipc.OpVerifyToolPin:
			if strings.TrimSpace(req.ServerID) == "" {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInvalidRequest,
					Error: "server_id is required",
				})
				continue
			}
			st := d.getStore()
			if st == nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: "pin store unavailable",
				})
				continue
			}
			pinRecords, err := VerifyToolPinsWithMode(context.Background(), st, req.ServerID, req.TrustOnFirstUse, req.Profile, req.Pins)
			if err != nil {
				code := ipc.CodeInternalError
				if strings.Contains(err.Error(), "cannot be empty") {
					code = ipc.CodeInvalidRequest
				}
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  code,
					Error: err.Error(),
				})
				continue
			}
			if d.getAuditWriter() != nil {
				sessID := strings.TrimSpace(req.SessionID)
				if sessID == "" {
					sessID = "daemon"
				}
				for _, pr := range pinRecords {
					if !pr.AutoRefreshed {
						continue
					}
					_, _, _ = d.RecordAudit(context.Background(), ipc.AuditRecord{
						TimestampUTC:  time.Now().UTC().Format(time.RFC3339Nano),
						SessionID:     sessID,
						ServerID:      req.ServerID,
						ToolName:      pr.ToolName,
						ArgsSHA256:    pr.PinHash,
						Decision:      store.DecisionAllow,
						RiskLevel:     "low",
						OperationName: "PIN_AUTO_REFRESH",
					}, false)
				}
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:         req.ID,
				OK:         true,
				PinResults: pinRecords,
			})

		case ipc.OpTrustToolPin:
			if strings.TrimSpace(req.ServerID) == "" {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInvalidRequest,
					Error: "server_id is required",
				})
				continue
			}
			st := d.getStore()
			if st == nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: "pin store unavailable",
				})
				continue
			}
			updated, err := st.TrustToolPins(context.Background(), req.ServerID, req.ToolName, req.Force)
			if err != nil {
				code := ipc.CodeInternalError
				switch {
				case errors.Is(err, store.ErrPinNotFound):
					code = ipc.CodeNotFound
				case errors.Is(err, store.ErrDriftBlockedRequiresForce):
					code = ipc.CodeConflict
				}
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  code,
					Error: err.Error(),
				})
				continue
			}
			if updated > 0 {
				d.NotifyPinTrusted(req.ServerID, req.ToolName)
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:           req.ID,
				OK:           true,
				UpdatedCount: updated,
			})

		case ipc.OpListToolPins:
			st := d.getStore()
			if st == nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: "pin store unavailable",
				})
				continue
			}
			pins, err := st.ListToolPins(context.Background(), req.ServerID)
			if err != nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: err.Error(),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:         req.ID,
				OK:         true,
				PinResults: toIPCPinRecords(pins),
			})

		case ipc.OpConsumeScopedLease:
			if strings.TrimSpace(req.SessionID) == "" || strings.TrimSpace(req.ServerID) == "" || strings.TrimSpace(req.ToolName) == "" {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInvalidRequest,
					Error: "session_id, server_id, and tool_name are required",
				})
				continue
			}
			consumed, leaseID, rem, err := d.ConsumeScopedLease(
				context.Background(),
				req.SessionID,
				req.ServerID,
				req.ToolName,
				req.ArgScopeHash,
				req.ResolvedPaths,
				req.TaintEpoch,
			)
			if err != nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: err.Error(),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:             req.ID,
				OK:             true,
				Consumed:       consumed,
				LeaseID:        leaseID,
				RemainingCalls: rem,
			})

		case ipc.OpRequestHITL:
			if req.HITLCard == nil || strings.TrimSpace(req.HITLCard.SessionID) == "" || strings.TrimSpace(req.HITLCard.ServerID) == "" || strings.TrimSpace(req.HITLCard.ToolName) == "" {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInvalidRequest,
					Error: "hitl_card with session_id, server_id, and tool_name is required",
				})
				continue
			}
			resp, err := d.RequestHITL(context.Background(), *req.HITLCard, req.TimeoutSec)
			if err != nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: err.Error(),
				})
				continue
			}
			resp.ID = req.ID
			_ = writeIPCJSON(conn, resp)

		case ipc.OpExecDockerSandbox:
			if req.DockerRequest == nil || len(req.DockerRequest.Command) == 0 {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInvalidRequest,
					Error: "docker_request with non-empty command is required",
				})
				continue
			}
			res, err := d.ExecDockerSandbox(context.Background(), req.SessionID, req.ServerID, *req.DockerRequest)
			if err != nil {
				code := ipc.CodeInternalError
				killed := d.IsKilled()
				if killed {
					code = ipc.CodePermissionDenied
				} else if pe, ok := protocol.AsProtocolError(err); ok && (pe.Code == protocol.ErrPolicyDenied || pe.Code == protocol.ErrKillSwitchActive) {
					code = ipc.CodePermissionDenied
				}
				_ = writeIPCJSON(conn, ipc.Response{
					ID:     req.ID,
					OK:     false,
					Code:   code,
					Killed: killed,
					Error:  err.Error(),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:           req.ID,
				OK:           true,
				DockerResult: res,
			})

		case ipc.OpGetSessionTaint:
			if strings.TrimSpace(req.SessionID) == "" {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInvalidRequest,
					Error: "session_id is required",
				})
				continue
			}
			ts, err := d.GetSessionTaint(context.Background(), req.SessionID)
			if err != nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: err.Error(),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:         req.ID,
				OK:         true,
				TaintState: &ts,
			})

		case ipc.OpSetSessionTaint:
			if strings.TrimSpace(req.SessionID) == "" {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInvalidRequest,
					Error: "session_id is required",
				})
				continue
			}
			if req.ClearTaint {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodePermissionDenied,
					Error: "clear-taint requires authenticated out-of-band HTTP POST /api/v1/sessions/{id}/clear-taint",
				})
				continue
			}
			ts, err := d.SetSessionTaint(context.Background(), req.SessionID, req.TaintFlags, req.ActiveTaints, req.TaintReason, false)
			if err != nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: err.Error(),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:         req.ID,
				OK:         true,
				TaintState: &ts,
			})

		case ipc.OpRecordAudit:
			if req.Audit == nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInvalidRequest,
					Error: "audit record is required",
				})
				continue
			}
			seq, entryHash, err := d.RecordAudit(context.Background(), *req.Audit, req.AuditSync)
			if err != nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeAuditUnavailable,
					Error: err.Error(),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:             req.ID,
				OK:             true,
				AuditSeq:       seq,
				AuditEntryHash: entryHash,
			})

		case ipc.OpRecordObservation:
			if req.Observation == nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInvalidRequest,
					Error: "observation payload is required",
				})
				continue
			}
			st := d.getStore()
			if st == nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: "observation store unavailable",
				})
				continue
			}
			if err := st.RecordObservation(context.Background(), store.ObservationInput{
				ServerID:        req.Observation.ServerID,
				ToolName:        req.Observation.ToolName,
				ArgShape:        req.Observation.ArgShape,
				ServerKind:      req.Observation.ServerKind,
				LastDecision:    req.Observation.LastDecision,
				InferredRisk:    req.Observation.InferredRisk,
				InferredTags:    req.Observation.InferredTags,
				ArgKeys:         req.Observation.ArgKeys,
				PathRoots:       req.Observation.PathRoots,
				AnnotationsJSON: req.Observation.AnnotationsJSON,
			}); err != nil {
				code := ipc.CodeInternalError
				if strings.Contains(err.Error(), "cannot be empty") {
					code = ipc.CodeInvalidRequest
				}
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  code,
					Error: err.Error(),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID: req.ID,
				OK: true,
			})

		case ipc.OpListObservations:
			st := d.getStore()
			if st == nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: "observation store unavailable",
				})
				continue
			}
			obsList, err := st.ListObservations(context.Background(), req.ServerID, req.SinceUnixMs)
			if err != nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: err.Error(),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:           req.ID,
				OK:           true,
				Observations: toIPCObservationRecords(obsList),
			})

		case ipc.OpReloadConfig:
			if err := d.ReloadConfig(context.Background()); err != nil {
				code := ipc.CodeInvalidRequest
				if strings.Contains(err.Error(), "already closed") {
					code = ipc.CodeInternalError
				}
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  code,
					Error: err.Error(),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:       req.ID,
				OK:       true,
				Reloaded: true,
			})

		case ipc.OpListPendingHITL:
			pending := d.hitl.PendingCards()
			if pending == nil {
				pending = []ipc.HITLCard{}
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:          req.ID,
				OK:          true,
				PendingHITL: pending,
			})

		case ipc.OpResolveHITL:
			res, httpStatus, err := d.resolveHITL(context.Background(), req.ApprovalID, req.Decision, req.MaxCalls, req.TTLSec, nil)
			if err != nil {
				code := ipc.CodeInternalError
				switch httpStatus {
				case http.StatusBadRequest:
					code = ipc.CodeInvalidRequest
				case http.StatusNotFound:
					code = ipc.CodeNotFound
				case http.StatusForbidden:
					code = ipc.CodePermissionDenied
				}
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  code,
					Error: err.Error(),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:                req.ID,
				OK:                true,
				Approved:          res.EffectiveDecision != "deny",
				Decision:          res.EffectiveDecision,
				ApprovalID:        res.ApprovalID,
				EffectiveMaxCalls: res.EffectiveMaxCalls,
				LeaseID:           res.LeaseID,
				RemainingCalls:    res.RemainingCalls,
			})

		case ipc.OpListTaintedSessions:
			tainted := d.taint.ListTainted(time.Now().UnixMilli())
			_ = writeIPCJSON(conn, ipc.Response{
				ID:              req.ID,
				OK:              true,
				TaintedSessions: tainted,
			})

		case ipc.OpQueryAudit:
			st := d.getStore()
			if st == nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeAuditUnavailable,
					Error: "audit store unavailable",
				})
				continue
			}
			var filter store.AuditQueryFilter
			if req.AuditFilter != nil {
				filter = store.AuditQueryFilter{
					Limit:     req.AuditFilter.Limit,
					Offset:    req.AuditFilter.Offset,
					AfterSeq:  req.AuditFilter.AfterSeq,
					ServerID:  req.AuditFilter.ServerID,
					SessionID: req.AuditFilter.SessionID,
					Decision:  req.AuditFilter.Decision,
					RiskLevel: req.AuditFilter.RiskLevel,
					SinceUTC:  req.AuditFilter.SinceUTC,
					UntilUTC:  req.AuditFilter.UntilUTC,
				}
			}
			res, err := store.QueryAudit(context.Background(), st, filter)
			if err != nil {
				_ = writeIPCJSON(conn, ipc.Response{
					ID:    req.ID,
					OK:    false,
					Code:  ipc.CodeInternalError,
					Error: fmt.Sprintf("query audit: %v", err),
				})
				continue
			}
			_ = writeIPCJSON(conn, ipc.Response{
				ID:           req.ID,
				OK:           true,
				AuditRecords: toIPCAuditRecords(res.Records),
				AuditTotal:   res.Total,
				AuditHasMore: res.HasMore,
			})

		default:
			_ = writeIPCJSON(conn, ipc.Response{
				ID:    req.ID,
				OK:    false,
				Code:  ipc.CodeInvalidRequest,
				Error: fmt.Sprintf("unknown op %q", req.Op),
			})
		}
	}
}

func toIPCObservationRecords(obs []store.ObservationRecord) []ipc.ObservationRecord {
	out := make([]ipc.ObservationRecord, len(obs))
	for i, rec := range obs {
		out[i] = ipc.ObservationRecord{
			ServerID:        rec.ServerID,
			ToolName:        rec.ToolName,
			ArgShape:        rec.ArgShape,
			ServerKind:      rec.ServerKind,
			HitCount:        rec.HitCount,
			LastDecision:    rec.LastDecision,
			InferredRisk:    rec.InferredRisk,
			InferredTags:    append([]string(nil), rec.InferredTags...),
			ArgKeys:         append([]string(nil), rec.ArgKeys...),
			PathRoots:       append([]string(nil), rec.PathRoots...),
			AnnotationsJSON: rec.AnnotationsJSON,
			FirstSeenAt:     rec.FirstSeenAt,
			LastSeenAt:      rec.LastSeenAt,
		}
	}
	return out
}

func toIPCPinRecords(pins []store.ToolPin) []ipc.PinRecord {
	out := make([]ipc.PinRecord, len(pins))
	for i, p := range pins {
		var diffSummary []string
		if (p.Status == store.PinStatusDriftBlocked || p.Status == store.PinStatusPendingTrust) && p.PrevSchemaSnapshot != "" {
			diffSummary = scanner.DiffToolSnapshots(p.PrevSchemaSnapshot, p.SchemaSnapshot).Summary
		}
		out[i] = ipc.PinRecord{
			ServerID:           p.ServerID,
			ToolName:           p.ToolName,
			PinHash:            p.PinHash,
			SchemaSnapshot:     p.SchemaSnapshot,
			PrevPinHash:        p.PrevPinHash,
			PrevSchemaSnapshot: p.PrevSchemaSnapshot,
			DiffSummary:        diffSummary,
			Status:             p.Status,
			FirstSeenAt:        p.FirstSeenAt,
			UpdatedAt:          p.UpdatedAt,
			Drifted:            p.Drifted || p.Status == store.PinStatusDriftBlocked,
			AutoRefreshed:      p.AutoRefreshed,
		}
	}
	return out
}

func toIPCAuditRecords(recs []store.AuditRecord) []ipc.AuditRecord {
	out := make([]ipc.AuditRecord, len(recs))
	for i, r := range recs {
		out[i] = ipc.AuditRecord{
			Seq:          r.Seq,
			TimestampUTC: r.TimestampUTC,
			TraceID:      r.TraceID,
			SpanID:       r.SpanID,
			SessionID:    r.SessionID,
			ServerID:     r.ServerID,
			ToolName:     r.ToolName,
			ArgsSHA256:   r.ArgsSHA256,
			Decision:     r.Decision,
			ErrorCode:    r.ErrorCode,
			RiskLevel:    r.RiskLevel,
			TaintFlags:   r.TaintFlags,
			LatencyUs:    r.LatencyUs,
			ReasonCode:   r.ReasonCode,
			Detail:       r.Detail,
		}
	}
	return out
}

// Resume clears the daemon kill-switch state and writes a synchronous TAINT_CLEARED audit entry.
func (d *Daemon) Resume(ctx context.Context) error {
	if d == nil {
		return errors.New("daemon: nil daemon")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if d.getAuditWriter() != nil {
		auditCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, _, err := d.RecordAudit(auditCtx, ipc.AuditRecord{
			TimestampUTC:  time.Now().UTC().Format(time.RFC3339Nano),
			SessionID:     "daemon",
			ServerID:      "daemon",
			ToolName:      "kill_switch_resume",
			Decision:      store.DecisionTaintCleared,
			RiskLevel:     "high",
			OperationName: "kill_switch_cleared",
		}, true)
		cancel()
		if err != nil {
			return err
		}
	}
	d.killed.Store(false)
	if d.hitl != nil {
		d.hitl.ResumeKilled()
	}
	d.touchActivity()
	return nil
}

// TouchActivity records control-plane/HTTP activity to defer idle auto-exit.
func (d *Daemon) TouchActivity() {
	if d == nil {
		return
	}
	d.touchActivity()
}

func (d *Daemon) touchActivity() {
	d.lastActivityNs.Store(time.Now().UnixNano())
}

// OnActiveRequestChange updates the active HTTP proxy request count and refreshes activity timestamp.
func (d *Daemon) OnActiveRequestChange(delta int64) {
	if d == nil {
		return
	}
	d.activeHTTPRequests.Add(delta)
	d.touchActivity()
}

// ActiveHTTPRequests returns the current count of active HTTP proxy requests reported via OnActiveRequestChange.
func (d *Daemon) ActiveHTTPRequests() int64 {
	if d == nil {
		return 0
	}
	return d.activeHTTPRequests.Load()
}

// IdleTimeout returns the configured idle auto-exit duration (0 when disabled).
func (d *Daemon) IdleTimeout() time.Duration {
	if d == nil {
		return 0
	}
	return d.idleTimeout
}

func (d *Daemon) monitorTaintAndLeaseTTL() {
	defer d.wg.Done()
	tick := 5 * time.Second
	if cfg := d.getConfig(); cfg != nil && cfg.Security.TaintPolicy.TTLSec > 0 {
		candidate := time.Duration(cfg.Security.TaintPolicy.TTLSec) * time.Second / 2
		if candidate < 50*time.Millisecond {
			candidate = 50 * time.Millisecond
		}
		if candidate < tick {
			tick = candidate
		}
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-d.shutdownCh:
			return
		case <-ticker.C:
			nowMs := time.Now().UnixMilli()
			if d.taint != nil {
				d.taint.EvictExpired(nowMs)
			}
			if st := d.getStore(); st != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_, _ = st.CleanupExpiredSessionTaints(ctx, nowMs)
				_, _ = st.CleanupExpiredLeases(ctx, nowMs)
				d.maybeRotateAudit(ctx)
				cancel()
			}
		}
	}
}

func (d *Daemon) dispatchAuditAlert(rec ipc.AuditRecord) {
	ad := d.getAlertDispatcher()
	if ad == nil {
		return
	}
	var eventType, severity string
	switch {
	case rec.ErrorCode == protocol.ErrRugPullDetected:
		eventType = observability.AlertEventDriftBlocked
		severity = "critical"
	case rec.ErrorCode == protocol.ErrToolPoisoningDetected || rec.ErrorCode == protocol.ErrToolShadowingOrConflict:
		eventType = observability.AlertEventPoisonDetected
		severity = "high"
	case rec.Decision == store.DecisionSecretLeakAttempt:
		eventType = observability.AlertEventSecretLeak
		severity = "high"
	default:
		return
	}
	ad.Enqueue(observability.SecurityAlert{
		EventType: eventType,
		Severity:  severity,
		ServerID:  rec.ServerID,
		SessionID: rec.SessionID,
		ToolName:  rec.ToolName,
		Decision:  rec.Decision,
		ErrorCode: rec.ErrorCode,
		TraceID:   rec.TraceID,
		SpanID:    rec.SpanID,
		Reason:    rec.OperationName,
	})
}

func (d *Daemon) maybeRotateAudit(ctx context.Context) {
	if d == nil {
		return
	}
	cfg := d.getConfig()
	if cfg == nil || cfg.Observability.AuditRotateMaxRows <= 0 {
		return
	}
	st := d.getStore()
	aw := d.getAuditWriter()
	if st == nil || aw == nil {
		return
	}
	includeSegs := false
	res, err := store.QueryAudit(ctx, st, store.AuditQueryFilter{
		Limit:           1,
		IncludeSegments: &includeSegs,
	})
	if err != nil || res.Total < int64(cfg.Observability.AuditRotateMaxRows) {
		return
	}
	keepRows := cfg.Observability.AuditRotateMaxRows / 10
	if keepRows > 100 {
		keepRows = 100
	}
	_, _ = aw.Rotate(ctx, keepRows)
}

func (d *Daemon) monitorIdle(idleTimeout time.Duration) {
	defer d.wg.Done()
	tick := idleTimeout / 4
	if tick < 25*time.Millisecond {
		tick = 25 * time.Millisecond
	}
	if tick > 30*time.Second {
		tick = 30 * time.Second
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-d.shutdownCh:
			return
		case <-ticker.C:
			d.mu.Lock()
			treesEmpty := len(d.trees) == 0
			subsEmpty := len(d.subs) == 0
			closed := d.closed
			d.mu.Unlock()
			if closed {
				return
			}
			if !treesEmpty || !subsEmpty {
				continue
			}
			if d.hitl != nil && (d.hitl.SubscriberCount() > 0 || len(d.hitl.PendingCards()) > 0) {
				continue
			}
			if d.activeHTTPRequests.Load() > 0 || d.inFlightHTTP.Load() > 0 {
				continue
			}
			last := time.Unix(0, d.lastActivityNs.Load())
			if time.Since(last) >= idleTimeout {
				go func() {
					_ = d.Close()
				}()
				return
			}
		}
	}
}

func (d *Daemon) listenHTTP() (net.Listener, error) {
	addr := strings.TrimSpace(d.listenAddr)
	if addr == "" {
		addr = config.DefaultListen
	}
	if d.strictPort || addr != config.DefaultListen {
		return net.Listen("tcp", addr)
	}
	ln, err := net.Listen("tcp", config.DefaultListen)
	if err == nil {
		return ln, nil
	}
	if !isAddrInUse(err) {
		return nil, err
	}
	for port := adaptivePortStart; port <= adaptivePortEnd; port++ {
		candidate := fmt.Sprintf("127.0.0.1:%d", port)
		ln, perr := net.Listen("tcp", candidate)
		if perr == nil {
			return ln, nil
		}
		if !isAddrInUse(perr) {
			return nil, perr
		}
	}
	return net.Listen("tcp", "127.0.0.1:0")
}

func isAddrInUse(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == syscall.EADDRINUSE || errno == syscall.Errno(10048)) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "address already in use") ||
		strings.Contains(lower, "only one usage of each socket address")
}

func parseIdleTimeoutEnv(raw string) (time.Duration, error) {
	if d, err := time.ParseDuration(raw); err == nil {
		if d < 0 {
			return 0, errors.New("duration cannot be negative")
		}
		return d, nil
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs < 0 {
			return 0, errors.New("seconds cannot be negative")
		}
		return time.Duration(secs) * time.Second, nil
	}
	return 0, errors.New("expected Go duration (e.g. 15m) or integer seconds")
}

func (d *Daemon) shouldAutoOpenUIOnHITL() bool {
	if d == nil {
		return false
	}
	d.cfgMu.RLock()
	autoOpen := d.autoOpenUIOnHITL
	d.cfgMu.RUnlock()
	if autoOpen != nil && !*autoOpen {
		return false
	}
	if strings.TrimSpace(os.Getenv("CI")) != "" {
		return false
	}
	if strings.TrimSpace(os.Getenv("SSH_CONNECTION")) != "" || strings.TrimSpace(os.Getenv("SSH_TTY")) != "" {
		return false
	}
	if runtime.GOOS == "linux" && strings.TrimSpace(os.Getenv("DISPLAY")) == "" && strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == "" {
		return false
	}
	if d.openUICallback == nil && sandbox.IsTestBinary() {
		return false
	}
	return true
}

func (d *Daemon) tryAutoOpenUI() bool {
	if !d.shouldAutoOpenUIOnHITL() {
		return false
	}
	launchURL := d.LaunchURL()
	if launchURL == "" {
		return false
	}
	now := time.Now()
	d.lastAutoOpenMu.Lock()
	if !d.lastAutoOpenAt.IsZero() && now.Sub(d.lastAutoOpenAt) < autoOpenUIDebounce {
		d.lastAutoOpenMu.Unlock()
		return false
	}
	d.lastAutoOpenAt = now
	d.lastAutoOpenMu.Unlock()

	if d.openUICallback != nil {
		go d.openUICallback(launchURL)
	} else {
		go defaultOpenUIBrowser(launchURL)
	}
	return true
}

func parsePositiveDurationEnv(raw string) (time.Duration, bool) {
	if d, err := time.ParseDuration(raw); err == nil {
		if d > 0 {
			return d, true
		}
		return 0, false
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs > 0 {
			return time.Duration(secs) * time.Second, true
		}
		return 0, false
	}
	return 0, false
}

func (d *Daemon) effectiveNoSubWaitTimeout(timeoutSec int) time.Duration {
	opened := d.tryAutoOpenUI()
	if d.noSubWaitFromOpts {
		return d.noSubWaitTimeout
	}

	isCI := strings.TrimSpace(os.Getenv("CI")) != ""
	if !isCI {
		if rawWait := strings.TrimSpace(os.Getenv(envHITLWait)); rawWait != "" {
			if waitDur, ok := parsePositiveDurationEnv(rawWait); ok {
				return waitDur
			}
		}
	}

	d.cfgMu.RLock()
	explicit := d.noSubWaitExplicit
	cfgWait := d.noSubWaitTimeout
	d.cfgMu.RUnlock()

	if explicit {
		return cfgWait
	}
	if opened {
		grace := 5 * time.Second
		if timeoutSec > 0 {
			if maxT := time.Duration(timeoutSec) * time.Second; maxT < grace {
				grace = maxT
			}
		}
		return grace
	}
	if !isCI && (strings.TrimSpace(os.Getenv("SSH_CONNECTION")) != "" || strings.TrimSpace(os.Getenv("SSH_TTY")) != "") {
		return cfgWait
	}
	return cfgWait
}

func defaultOpenUIBrowser(launchURL string) {
	if sandbox.IsTestBinary() || strings.TrimSpace(launchURL) == "" {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", launchURL)
	case "darwin":
		cmd = exec.Command("open", launchURL)
	default:
		cmd = exec.Command("xdg-open", launchURL)
	}
	sandbox.ConfigureNoWindowCmd(cmd)
	if err := cmd.Start(); err == nil && cmd.Process != nil {
		_ = cmd.Process.Release()
	}
}

func readIPCLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			if len(buf)+len(frag) > maxBytes {
				return nil, fmt.Errorf("ipc frame exceeds %d bytes", maxBytes)
			}
			buf = append(buf, frag...)
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(buf) > 0 {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	trimmed := strings.TrimRight(string(buf), "\r\n")
	return []byte(trimmed), nil
}

func writeIPCJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writeIPCBytes(w, b)
}

func writeIPCBytes(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
