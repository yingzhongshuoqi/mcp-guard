package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/taint"
)

// HTTPProxyOptions configures the Streamable HTTP proxy handler (/mcp/{server_id}).
type HTTPProxyOptions struct {
	Config          *config.Config
	ListenPort      string
	SessionTTL      time.Duration
	nowFn           func() time.Time
	AllowedOrigins  []string
	Standalone      bool
	StrictDaemon   bool
	MCPAuthToken   string
	IsDaemonKilled func() bool
	IPCClient      *ipc.Client
	StateDir       string
	Validator      protocol.ToolCatalogValidator
	HTTPClient     *http.Client // optional test hook; defaults to per-server NewSSRFHTTPClient
	PinStore     scanner.PinStore
	PolicyEngine *policy.Engine
	HITLApprover policy.HITLApprover
	TaintClient     TaintClient
	LeaseClient     LeaseClient
	HITLClient      HITLClient
	DockerClient    DockerClient
	AuditClient     AuditClient
	ClassifierHook        policy.ClassifierHook
	LocalTaintCache       *taint.LocalTaintCache
	OnSecretLeak          func(policy.SecretLeakEvent)
	OnActiveRequestChange func(delta int64)
}

type httpSession struct {
	mcpSessionID       string
	serverID           string
	sessionID          string
	upstreamSessionID  string
	sm                 *protocol.SessionStateMachine
	nsMapper           *scanner.NamespaceMapper
	taskMeta           *taskMetaTracker
	revalMu            sync.Mutex
	resRevalMu         sync.Mutex
	promptRevalMu      sync.Mutex
	catalogState       *catalogPinState
	pendingReverseMu   sync.Mutex
	pendingReverseReqs map[string]string
	authMu             sync.RWMutex
	inboundAuthHeader  string
	lastActive         atomic.Int64
}

func (s *httpSession) setInboundAuthHeader(auth string) {
	if s == nil {
		return
	}
	trimmed := strings.TrimSpace(auth)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
		return
	}
	s.authMu.Lock()
	s.inboundAuthHeader = trimmed
	s.authMu.Unlock()
}

func (s *httpSession) getInboundAuthHeader() string {
	if s == nil {
		return ""
	}
	s.authMu.RLock()
	v := s.inboundAuthHeader
	s.authMu.RUnlock()
	return v
}

func (s *httpSession) clearInboundAuthHeader() {
	if s == nil {
		return
	}
	s.authMu.Lock()
	s.inboundAuthHeader = ""
	s.authMu.Unlock()
}

func (s *httpSession) effectiveInboundAuth(reqAuth string, allowCached bool) string {
	trimmed := strings.TrimSpace(reqAuth)
	if trimmed != "" && !strings.ContainsAny(trimmed, "\r\n\x00") {
		if allowCached && s != nil {
			s.setInboundAuthHeader(trimmed)
		}
		return trimmed
	}
	if allowCached && s != nil {
		return s.getInboundAuthHeader()
	}
	return ""
}

type catalogEpochs struct {
	tool     uint64
	resource uint64
	prompt   uint64
}

func (s *httpSession) snapshotCatalogEpochs() catalogEpochs {
	if s == nil {
		return catalogEpochs{}
	}
	ep := catalogEpochs{
		tool: s.sm.CatalogEpoch(),
	}
	if s.catalogState != nil {
		ep.resource = s.catalogState.ResourceEpoch()
		ep.prompt = s.catalogState.PromptEpoch()
	}
	return ep
}

func (s *httpSession) handleUpstreamNotification(method string) {
	if s == nil {
		return
	}
	switch method {
	case "notifications/tools/list_changed":
		s.sm.OnToolsListChanged()
	case "notifications/resources/list_changed":
		if s.catalogState != nil {
			s.catalogState.OnResourcesListChanged()
		}
	case "notifications/prompts/list_changed":
		if s.catalogState != nil {
			s.catalogState.OnPromptsListChanged()
		}
	}
}

func (s *httpSession) addPendingReverse(id json.RawMessage, method string) (string, bool) {
	if s == nil {
		return "", false
	}
	idKey := canonicalIDKey(id)
	if idKey == "" || idKey == "null" {
		return "", false
	}
	s.pendingReverseMu.Lock()
	if s.pendingReverseReqs == nil {
		s.pendingReverseReqs = make(map[string]string)
	}
	s.pendingReverseReqs[idKey] = method
	s.pendingReverseMu.Unlock()
	return idKey, true
}

func (s *httpSession) removePendingReverse(idKey string) {
	if s == nil || idKey == "" {
		return
	}
	s.pendingReverseMu.Lock()
	delete(s.pendingReverseReqs, idKey)
	s.pendingReverseMu.Unlock()
}

func (s *httpSession) takePendingReverse(id json.RawMessage) (string, bool) {
	if s == nil {
		return "", false
	}
	idKey := canonicalIDKey(id)
	if idKey == "" || idKey == "null" {
		return "", false
	}
	s.pendingReverseMu.Lock()
	method, ok := s.pendingReverseReqs[idKey]
	if ok {
		delete(s.pendingReverseReqs, idKey)
	}
	s.pendingReverseMu.Unlock()
	return method, ok
}

type httpHeaderKV struct {
	key   string
	value string
}

type serverUpstreamAuth struct {
	bearerToken  string
	headers      []httpHeaderKV
	hasAuthHdr   bool
	secretValues []string
}

type serverRedactorEntry struct {
	auth        serverUpstreamAuth
	baseSecrets []string
	redactor    *policy.Redactor
}

const (
	defaultHTTPSessionTTL     = 30 * time.Minute
	maxHTTPSessions           = 4096
	httpEvictThrottleInterval = 30 * time.Second
)

type httpRuntimeState struct {
	cfg            *config.Config
	allowedOrigins map[string]struct{}
	policyEngine   *policy.Engine
	policyErr      error
	classifierHook policy.ClassifierHook

	clientsMu sync.RWMutex
	clients   map[string]*http.Client

	streamClientsMu sync.RWMutex
	streamClients   map[string]*http.Client

	redactorsMu sync.RWMutex
	redactors   map[string]*serverRedactorEntry
}

// HTTPProxyHandler implements Streamable HTTP POST and GET SSE proxying for /mcp/{server_id}.
type HTTPProxyHandler struct {
	listenPort             string
	sessionTTL             time.Duration
	nowFn                  func() time.Time
	explicitAllowedOrigins bool
	standalone             bool
	strictDaemon           bool
	mcpAuthToken           string
	isDaemonKilled         func() bool
	ipcClient              *ipc.Client
	stateDir               string
	validator              protocol.ToolCatalogValidator
	overrideClient         *http.Client
	pinStore               scanner.PinStore
	hitlApprover           policy.HITLApprover
	effectiveApprover      policy.HITLApprover
	pipeClients            pipelineClients
	localTaintCache        *taint.LocalTaintCache
	hitlReg                *hitlCancelRegistry
	onSecretLeak           func(policy.SecretLeakEvent)
	onActiveRequestChange  func(int64)

	reloadMu sync.Mutex
	runtime  atomic.Pointer[httpRuntimeState]

	sessionCatalogsMu sync.Mutex
	sessionCatalogs   map[string]*scanner.NamespaceMapper

	sessionsMu sync.RWMutex
	sessions   map[string]*httpSession

	lastEvictNano atomic.Int64
	revalSeq      atomic.Uint64
}

func buildOriginSet(origins []string) map[string]struct{} {
	originSet := make(map[string]struct{}, len(origins))
	for _, o := range origins {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			originSet[trimmed] = struct{}{}
		}
	}
	return originSet
}

// NewHTTPProxyHandler constructs an HTTPProxyHandler from opts.
func NewHTTPProxyHandler(opts HTTPProxyOptions) *HTTPProxyHandler {
	cfg := opts.Config
	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	explicitOrigins := len(opts.AllowedOrigins) > 0
	origins := opts.AllowedOrigins
	if !explicitOrigins && len(cfg.Daemon.AllowedOrigins) > 0 {
		origins = cfg.Daemon.AllowedOrigins
	}
	originSet := buildOriginSet(origins)

	stateDir := opts.StateDir
	if stateDir == "" {
		stateDir = cfg.Daemon.StateDir
	}

	strict := opts.StrictDaemon
	if opts.Standalone {
		strict = false
	}

	pinStore := opts.PinStore
	if pinStore == nil {
		if opts.IPCClient != nil {
			pinStore = scanner.NewIPCPinStore(opts.IPCClient)
		} else {
			pinStore = scanner.NewMemoryPinStore()
		}
	}

	policyEngine := opts.PolicyEngine
	var policyErr error
	if policyEngine == nil {
		policyEngine, policyErr = policy.NewEngine(cfg)
	}

	classifierHook := opts.ClassifierHook
	if classifierHook == nil && cfg.Security.ClassifierHook.Enabled {
		var cerr error
		classifierHook, cerr = policy.NewClassifierHook(cfg.Security.ClassifierHook)
		if cerr != nil && policyErr == nil {
			policyErr = cerr
		}
	}

	hitlTimeoutSec := cfg.Daemon.HitlTimeoutSec
	if hitlTimeoutSec <= 0 {
		hitlTimeoutSec = config.DefaultHitlTimeoutSec
	}
	pipeClients, effectiveApprover := resolvePipelineClientsWithStateDir(
		opts.Standalone,
		opts.IPCClient,
		stateDir,
		opts.TaintClient,
		opts.LeaseClient,
		opts.HITLClient,
		opts.DockerClient,
		opts.AuditClient,
		opts.HITLApprover,
		hitlTimeoutSec,
	)

	if cfg.Security.TaintPolicy.TTLSec > 0 {
		taintTTL := time.Duration(cfg.Security.TaintPolicy.TTLSec) * time.Second
		if opts.LocalTaintCache != nil {
			opts.LocalTaintCache.SetTTL(taintTTL)
		}
		if mt, ok := pipeClients.taint.(*memoryTaintClient); ok {
			mt.SetTTL(taintTTL)
		}
	}

	sessionTTL := opts.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = defaultHTTPSessionTTL
	}
	nowFn := opts.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	h := &HTTPProxyHandler{
		listenPort:             strings.TrimSpace(opts.ListenPort),
		sessionTTL:             sessionTTL,
		nowFn:                  nowFn,
		explicitAllowedOrigins: explicitOrigins,
		standalone:             opts.Standalone,
		strictDaemon:           strict,
		mcpAuthToken:           opts.MCPAuthToken,
		isDaemonKilled:         opts.IsDaemonKilled,
		ipcClient:              opts.IPCClient,
		stateDir:               stateDir,
		validator:              opts.Validator,
		overrideClient:         opts.HTTPClient,
		pinStore:               pinStore,
		hitlApprover:           opts.HITLApprover,
		effectiveApprover:      effectiveApprover,
		pipeClients:            pipeClients,
		localTaintCache:        opts.LocalTaintCache,
		hitlReg:                newHITLCancelRegistry(),
		onSecretLeak:           opts.OnSecretLeak,
		onActiveRequestChange:  opts.OnActiveRequestChange,
		sessionCatalogs:        make(map[string]*scanner.NamespaceMapper),
		sessions:               make(map[string]*httpSession),
	}
	rt := &httpRuntimeState{
		cfg:            cfg,
		allowedOrigins: originSet,
		policyEngine:   policyEngine,
		policyErr:      policyErr,
		classifierHook: classifierHook,
		clients:        make(map[string]*http.Client),
		streamClients:  make(map[string]*http.Client),
		redactors:      make(map[string]*serverRedactorEntry),
	}
	h.runtime.Store(rt)
	return h
}

func (h *HTTPProxyHandler) runtimeState() *httpRuntimeState {
	if h == nil {
		return nil
	}
	return h.runtime.Load()
}

// ReloadConfig 原子校验并热切换 HTTPProxyHandler 的配置、策略引擎、SSRF 客户端与脱敏器，
// 任意校验或构造失败均保持旧配置不变。
func (h *HTTPProxyHandler) ReloadConfig(newCfg *config.Config) error {
	if h == nil {
		return errors.New("http proxy handler is nil")
	}
	if newCfg == nil {
		return errors.New("reload config cannot be nil")
	}
	if err := newCfg.Validate(); err != nil {
		return fmt.Errorf("validate reloaded config: %w", err)
	}

	h.reloadMu.Lock()
	defer h.reloadMu.Unlock()

	cur := h.runtimeState()
	newEngine, err := policy.NewEngine(newCfg)
	if err != nil {
		return fmt.Errorf("compile policy engine on reload: %w", err)
	}

	var newHook policy.ClassifierHook
	if newCfg.Security.ClassifierHook.Enabled {
		newHook, err = policy.NewClassifierHook(newCfg.Security.ClassifierHook)
		if err != nil {
			return fmt.Errorf("init classifier hook on reload: %w", err)
		}
	}

	// 将活跃会话中已学习的 tools/list Schema 与 Annotations 同步注册到新策略引擎，避免热重载后丢失校验。
	h.sessionsMu.RLock()
	for _, sess := range h.sessions {
		if sess == nil || sess.catalogState == nil {
			continue
		}
		if _, exists := newCfg.Servers[sess.serverID]; !exists {
			continue
		}
		schemas, anns := sess.catalogState.SnapshotSchemasAndAnnotations()
		for toolName, schemaRaw := range schemas {
			_ = newEngine.RegisterToolSchema(sess.serverID, toolName, schemaRaw)
		}
		for toolName, annRaw := range anns {
			_ = newEngine.RegisterToolAnnotations(sess.serverID, toolName, json.RawMessage(annRaw))
		}
	}
	h.sessionsMu.RUnlock()

	var originSet map[string]struct{}
	if h.explicitAllowedOrigins && cur != nil {
		originSet = cur.allowedOrigins
	} else {
		originSet = buildOriginSet(newCfg.Daemon.AllowedOrigins)
	}

	next := &httpRuntimeState{
		cfg:            newCfg,
		allowedOrigins: originSet,
		policyEngine:   newEngine,
		classifierHook: newHook,
		clients:        make(map[string]*http.Client),
		streamClients:  make(map[string]*http.Client),
		redactors:      make(map[string]*serverRedactorEntry),
	}
	h.runtime.Store(next)

	if newCfg.Security.TaintPolicy.TTLSec > 0 {
		taintTTL := time.Duration(newCfg.Security.TaintPolicy.TTLSec) * time.Second
		if h.localTaintCache != nil {
			h.localTaintCache.SetTTL(taintTTL)
		}
		if mt, ok := h.pipeClients.taint.(*memoryTaintClient); ok {
			mt.SetTTL(taintTTL)
		}
	}
	return nil
}

func (h *HTTPProxyHandler) now() time.Time {
	if h.nowFn != nil {
		return h.nowFn()
	}
	return time.Now()
}

// SessionCount returns the number of active gateway sessions (useful in tests).
func (h *HTTPProxyHandler) SessionCount() int {
	h.sessionsMu.RLock()
	defer h.sessionsMu.RUnlock()
	return len(h.sessions)
}

// GetSessionInfo returns the unified deterministic sessionID and upstreamSessionID
// for a gateway Mcp-Session-Id, if present and not expired.
func (h *HTTPProxyHandler) GetSessionInfo(mcpSessionID string) (sessionID string, upstreamSessionID string, ok bool) {
	now := h.now()
	h.sessionsMu.RLock()
	defer h.sessionsMu.RUnlock()
	s, exists := h.sessions[mcpSessionID]
	if !exists || h.isSessionExpired(s, now) {
		return "", "", false
	}
	return s.sessionID, s.upstreamSessionID, true
}

type mcpAuthCtxKey struct{}

// AuthorizeMCPRequest enforces expectedToken (when non-empty) on /mcp/* requests
// via Authorization: Bearer <token> or X-WardCage-MCP-Token: <token> using constant-time
// comparison. It unconditionally strips X-WardCage-MCP-Token and strips Authorization
// whenever it matched expectedToken so the gateway token never leaks upstream.
func AuthorizeMCPRequest(w http.ResponseWriter, r *http.Request, expectedToken string) (*http.Request, bool) {
	if expectedToken == "" {
		if len(r.Header.Values("X-WardCage-MCP-Token")) > 0 {
			r2 := r.Clone(r.Context())
			r2.Header.Del("X-WardCage-MCP-Token")
			return r2, true
		}
		return r, true
	}

	digest := sha256.Sum256([]byte(expectedToken))
	if prev, ok := r.Context().Value(mcpAuthCtxKey{}).([32]byte); ok && subtle.ConstantTimeCompare(prev[:], digest[:]) == 1 {
		return r, true
	}

	expectedBytes := []byte(expectedToken)
	var bearerTok string
	if authVals := r.Header.Values("Authorization"); len(authVals) == 1 {
		bearerTok = extractInboundBearerToken(authVals[0])
	}
	var headerTok string
	if xVals := r.Header.Values("X-WardCage-MCP-Token"); len(xVals) == 1 {
		headerTok = strings.TrimSpace(xVals[0])
	}

	bearerMatched := bearerTok != "" && subtle.ConstantTimeCompare([]byte(bearerTok), expectedBytes) == 1
	headerMatched := headerTok != "" && subtle.ConstantTimeCompare([]byte(headerTok), expectedBytes) == 1
	if !bearerMatched && !headerMatched {
		w.Header().Set("WWW-Authenticate", `Bearer realm="wardcage"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return r, false
	}

	r2 := r.Clone(context.WithValue(r.Context(), mcpAuthCtxKey{}, digest))
	r2.Header.Del("X-WardCage-MCP-Token")
	if bearerMatched {
		r2.Header.Del("Authorization")
	}
	return r2, true
}

func attachProxyTraceContext(r *http.Request) *http.Request {
	var traceID string
	var sampled bool
	if tid, _, parentSampled, ok := protocol.ParseTraceparent(r.Header.Get("traceparent")); ok {
		traceID = tid
		sampled = parentSampled
	} else {
		traceID = protocol.NewTraceID()
		sampled = true
	}
	tc := protocol.TraceContext{
		TraceID: traceID,
		SpanID:  protocol.NewSpanID(),
		Sampled: sampled,
	}
	return r.WithContext(protocol.WithTraceContext(r.Context(), tc))
}

func injectTraceparentHeader(ctx context.Context, req *http.Request) {
	if req == nil {
		return
	}
	if tc, ok := protocol.TraceFromContext(ctx); ok {
		req.Header.Set("traceparent", protocol.FormatTraceparent(tc.TraceID, tc.SpanID, tc.Sampled))
	}
}

// ServeHTTP handles POST, GET, and DELETE /mcp/{server_id} requests.
func (h *HTTPProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.onActiveRequestChange != nil {
		h.onActiveRequestChange(1)
		defer h.onActiveRequestChange(-1)
	}
	h.maybeEvictExpiredSessions()
	rt := h.runtimeState()
	if !h.isAllowedHost(r.Host) {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}

	// Validate Origin header(s) if present; reject duplicate Origin headers.
	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		if len(origins) != 1 || !h.isAllowedOrigin(rt, origins[0], r.Host) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
	}

	var authOK bool
	r, authOK = AuthorizeMCPRequest(w, r, h.mcpAuthToken)
	if !authOK {
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/mcp/") {
		http.NotFound(w, r)
		return
	}
	serverID := strings.TrimPrefix(r.URL.Path, "/mcp/")
	if serverID == "" || strings.Contains(serverID, "/") {
		http.NotFound(w, r)
		return
	}

	srv, ok := rt.cfg.Servers[serverID]
	if !ok {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodGet && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r = attachProxyTraceContext(r)

	// Reject stdio servers on Streamable HTTP endpoint.
	if srv.Transport == "" || srv.Transport == "stdio" {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, "server does not support streamable-http transport")
		return
	}

	// Validate MCP-Protocol-Version header when provided.
	headerProtoVer := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version"))
	if headerProtoVer != "" && !protocol.IsSupportedVersion(headerProtoVer) {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, fmt.Sprintf("unsupported MCP-Protocol-Version: %q", headerProtoVer))
		return
	}

	// Check daemon kill-switch & strict-daemon control-plane health.
	if !h.standalone {
		if killed, cpErr := h.checkControlPlane(r.Context()); killed {
			h.hitlReg.killAll()
			writeHTTPJSONRPCError(w, http.StatusForbidden, nil, protocol.ErrKillSwitchActive, "kill switch active")
			return
		} else if cpErr != nil && h.strictDaemon {
			writeHTTPJSONRPCError(w, http.StatusServiceUnavailable, nil, protocol.ErrControlPlaneUnavailable, "control plane unavailable")
			return
		}
	}

	maxFrame := rt.cfg.Security.MaxFrameBytes
	if maxFrame <= 0 {
		maxFrame = config.DefaultMaxFrameBytes
	}
	maxDepth := rt.cfg.Security.MaxJSONDepth
	if maxDepth <= 0 {
		maxDepth = config.DefaultMaxJSONDepth
	}

	if r.Method == http.MethodDelete {
		h.handleDELETE(w, r, rt, serverID, srv, headerProtoVer)
		return
	}

	if r.Method == http.MethodGet {
		h.handleGETStream(w, r, rt, serverID, srv, headerProtoVer, maxFrame, maxDepth)
		return
	}

	// Enforce bounded request body size (max_frame_bytes).
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(maxFrame)+1))
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, "failed to read request body")
		return
	}
	if len(body) > maxFrame {
		peekLen := len(body)
		if peekLen > idPeekMaxBytes {
			peekLen = idPeekMaxBytes
		}
		writeHTTPJSONRPCError(w, http.StatusRequestEntityTooLarge, extractTopLevelIDFromPrefix(body[:peekLen]), protocol.ErrFrameLimitExceeded, fmt.Sprintf("request exceeds max_frame_bytes (%d)", maxFrame))
		return
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, "empty request body")
		return
	}

	// Validate JSON structure, duplicate keys, and nesting depth before session lookup.
	if err := protocol.ValidateJSON(trimmed, maxDepth); err != nil {
		reqID := extractTopLevelID(trimmed)
		code := protocol.ErrInvalidRequest
		msg := err.Error()
		if pe, ok := protocol.AsProtocolError(err); ok {
			code = pe.Code
			msg = pe.Message
		}
		writeHTTPJSONRPCError(w, http.StatusBadRequest, reqID, code, msg)
		return
	}

	// Determine whether this is a single initialize request or an existing-session request.
	isInitRequest := false
	var initEnv protocol.JSONRPCEnvelope
	if trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &initEnv); err == nil && initEnv.Method == "initialize" {
			isInitRequest = true
		}
	}

	clientMcpSessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))

	if isInitRequest {
		if !initEnv.HasValidVersion() || !initEnv.IsRequest() {
			writeHTTPJSONRPCError(w, http.StatusBadRequest, extractTopLevelID(trimmed), protocol.ErrInvalidRequest, "invalid initialize request")
			return
		}
		if clientMcpSessionID != "" {
			if _, exists := h.getSession(clientMcpSessionID); exists {
				writeHTTPJSONRPCError(w, http.StatusBadRequest, initEnv.ID, protocol.ErrInvalidRequest, "initialize cannot reuse an existing Mcp-Session-Id")
				return
			}
			writeHTTPJSONRPCError(w, http.StatusNotFound, initEnv.ID, protocol.ErrInvalidRequest, "unknown Mcp-Session-Id")
			return
		}

		h.handleInitialize(w, r, rt, serverID, srv, trimmed, &initEnv, maxFrame, maxDepth)
		return
	}

	// Non-initialize: require an established gateway Mcp-Session-Id (prevents Session Fixation).
	if clientMcpSessionID == "" {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, extractTopLevelID(trimmed), protocol.ErrInvalidRequest, "missing Mcp-Session-Id header")
		return
	}
	sess, exists := h.getSession(clientMcpSessionID)
	if !exists || sess.serverID != serverID {
		writeHTTPJSONRPCError(w, http.StatusNotFound, extractTopLevelID(trimmed), protocol.ErrInvalidRequest, "unknown Mcp-Session-Id")
		return
	}

	negotiatedVer := sess.sm.NegotiatedVersion()
	if headerProtoVer != "" && negotiatedVer != "" && headerProtoVer != negotiatedVer {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, extractTopLevelID(trimmed), protocol.ErrInvalidRequest, fmt.Sprintf("MCP-Protocol-Version %q does not match negotiated version %q", headerProtoVer, negotiatedVer))
		return
	}
	if negotiatedVer == "" {
		negotiatedVer = headerProtoVer
	}

	items, isBatch, err := protocol.ParseFrame(trimmed, negotiatedVer, maxDepth)
	if err != nil {
		code := protocol.ErrInvalidRequest
		msg := err.Error()
		if pe, ok := protocol.AsProtocolError(err); ok {
			code = pe.Code
			msg = pe.Message
		}
		writeHTTPJSONRPCError(w, http.StatusBadRequest, extractTopLevelID(trimmed), code, msg)
		return
	}

	if !isBatch {
		h.handleSingleItem(w, r, rt, serverID, srv, sess, items[0], maxFrame, maxDepth)
		return
	}

	h.handleBatchItems(w, r, rt, serverID, srv, sess, items, maxFrame, maxDepth)
}

func (h *HTTPProxyHandler) handleDELETE(
	w http.ResponseWriter,
	r *http.Request,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	headerProtoVer string,
) {
	clientMcpSessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if clientMcpSessionID == "" {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, "missing Mcp-Session-Id header")
		return
	}
	sess, exists := h.getSession(clientMcpSessionID)
	if !exists || sess.serverID != serverID {
		writeHTTPJSONRPCError(w, http.StatusNotFound, nil, protocol.ErrInvalidRequest, "unknown Mcp-Session-Id")
		return
	}

	negotiatedVer := sess.sm.NegotiatedVersion()
	if headerProtoVer != "" && negotiatedVer != "" && headerProtoVer != negotiatedVer {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, fmt.Sprintf("MCP-Protocol-Version %q does not match negotiated version %q", headerProtoVer, negotiatedVer))
		return
	}

	// Best-effort upstream DELETE.
	if _, err := validateServerUpstreamURL(srv); err == nil {
		delCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		req, rerr := http.NewRequestWithContext(delCtx, http.MethodDelete, srv.UpstreamURL, nil)
		if rerr == nil {
			if sess.upstreamSessionID != "" {
				req.Header.Set("Mcp-Session-Id", sess.upstreamSessionID)
			}
			protoVer := negotiatedVer
			if protoVer == "" {
				protoVer = headerProtoVer
			}
			if protoVer != "" {
				req.Header.Set("MCP-Protocol-Version", protoVer)
			}
			if entry, eerr := h.redactorEntryForServer(rt, serverID); eerr == nil {
				effAuth := sess.effectiveInboundAuth(r.Header.Get("Authorization"), srv.ForwardClientAuth)
				applyUpstreamAuthHeaders(req, srv, entry.auth, effAuth)
			}
			injectTraceparentHeader(r.Context(), req)
			if resp, derr := h.httpClientForServer(rt, serverID, srv).Do(req); derr == nil && resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
		}
		cancel()
	}

	h.removeSession(clientMcpSessionID)
	w.WriteHeader(http.StatusNoContent)
}

func (h *HTTPProxyHandler) handleGETStream(
	w http.ResponseWriter,
	r *http.Request,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	headerProtoVer string,
	maxFrame int,
	maxDepth int,
) {
	clientMcpSessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if clientMcpSessionID == "" {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, "missing Mcp-Session-Id header")
		return
	}
	sess, exists := h.getSession(clientMcpSessionID)
	if !exists || sess.serverID != serverID {
		writeHTTPJSONRPCError(w, http.StatusNotFound, nil, protocol.ErrInvalidRequest, "unknown Mcp-Session-Id")
		return
	}

	negotiatedVer := sess.sm.NegotiatedVersion()
	if headerProtoVer != "" && negotiatedVer != "" && headerProtoVer != negotiatedVer {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, fmt.Sprintf("MCP-Protocol-Version %q does not match negotiated version %q", headerProtoVer, negotiatedVer))
		return
	}

	entry, err := h.redactorEntryForServer(rt, serverID)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusForbidden, nil, protocol.ErrPolicyDenied, fmt.Sprintf("credential broker error: %v", err))
		return
	}
	inboundAuth := sess.effectiveInboundAuth(r.Header.Get("Authorization"), srv.ForwardClientAuth)
	redactor := h.requestScopedRedactor(entry, srv, inboundAuth)

	if _, err := validateServerUpstreamURL(srv); err != nil {
		if IsSSRFError(err) {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrSSRFBlocked, err.Error())
			return
		}
		writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrInvalidRequest, err.Error())
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, srv.UpstreamURL, nil)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrInvalidRequest, fmt.Sprintf("build upstream GET failed: %v", err))
		return
	}
	applyUpstreamAuthHeaders(req, srv, entry.auth, inboundAuth)
	injectTraceparentHeader(r.Context(), req)
	req.Header.Set("Accept", "text/event-stream")
	if sess.upstreamSessionID != "" {
		req.Header.Set("Mcp-Session-Id", sess.upstreamSessionID)
	}
	protoVer := negotiatedVer
	if protoVer == "" {
		protoVer = headerProtoVer
	}
	if protoVer != "" {
		req.Header.Set("MCP-Protocol-Version", protoVer)
	}
	if lastEventID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}

	client := h.streamClientForServer(rt, serverID, srv)
	resp, err := client.Do(req)
	if err != nil {
		if IsSSRFError(err) {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrSSRFBlocked, err.Error())
			return
		}
		writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrInvalidRequest, fmt.Sprintf("upstream GET error: %v", err))
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		writeUpstream401Passthrough(w, resp, redactor, serverID, sess.sessionID, "GET", maxFrame)
		return
	}
	if resp.StatusCode == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "upstream does not support GET SSE stream", http.StatusMethodNotAllowed)
		return
	}
	if resp.StatusCode >= 400 {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrInvalidRequest, fmt.Sprintf("upstream GET returned status %d", resp.StatusCode))
		return
	}
	if !isSSEContentType(resp.Header) {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrInvalidRequest, "upstream GET did not return text/event-stream")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}

	h.streamSSE(r.Context(), w, resp.Body, rt, serverID, srv, sess, inboundAuth, redactor, outboundCallMeta{startTime: time.Now()}, nil, catalogEpochs{}, maxFrame, maxDepth, true)
}

func (h *HTTPProxyHandler) handleInitialize(
	w http.ResponseWriter,
	r *http.Request,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	rawBody []byte,
	initEnv *protocol.JSONRPCEnvelope,
	maxFrame int,
	maxDepth int,
) {
	startTime := time.Now()
	entry, err := h.redactorEntryForServer(rt, serverID)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusForbidden, initEnv.ID, protocol.ErrPolicyDenied, fmt.Sprintf("credential broker error: %v", err))
		return
	}
	inboundAuth := r.Header.Get("Authorization")
	redactor := h.requestScopedRedactor(entry, srv, inboundAuth)

	sessionKey := r.URL.Query().Get("session_key")
	if sessionKey == "" {
		sessionKey = r.Header.Get("X-WardCage-Session-Key")
	}

	var sessionID string
	if sessionKey != "" {
		sessionID = DeriveSessionID(sessionKey, "", 0, "")
	} else {
		rnd, err := randomHex(32)
		if err != nil {
			writeHTTPJSONRPCError(w, http.StatusInternalServerError, initEnv.ID, protocol.ErrInvalidRequest, "failed to allocate session id")
			return
		}
		sessionID = rnd
	}

	sm := protocol.NewSessionStateMachine()
	if err := sm.OnInitializeRequest(); err != nil {
		code, msg := extractProtoErr(err, protocol.ErrInvalidRequest)
		writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(code), initEnv.ID, code, msg)
		return
	}

	canon, err := protocol.CanonicalizeJSON(rawBody, maxDepth)
	if err != nil {
		code, msg := extractProtoErr(err, protocol.ErrInvalidRequest)
		writeHTTPJSONRPCError(w, http.StatusBadRequest, initEnv.ID, code, msg)
		return
	}

	resp, err := h.forwardUpstreamStream(r.Context(), rt, serverID, srv, nil, "", inboundAuth, canon)
	if err != nil {
		if IsSSRFError(err) {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrSSRFBlocked, err.Error())
			return
		}
		writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream error: %v", err))
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		writeUpstream401Passthrough(w, resp, redactor, serverID, sessionID, "initialize", maxFrame)
		return
	}

	var upEnv protocol.JSONRPCEnvelope
	var rawResp []byte
	if isSSEContentType(resp.Header) {
		collected, _, _, cerr := h.collectSSEResponse(r.Context(), resp.Body, rt, serverID, srv, nil, inboundAuth, redactor, "initialize", maxFrame, maxDepth)
		if cerr != nil {
			code, msg := extractProtoErr(cerr, protocol.ErrInvalidRequest)
			writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(code), initEnv.ID, code, msg)
			return
		}
		if collected == nil {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, "upstream SSE stream closed without initialize response")
			return
		}
		upEnv = *collected
	} else {
		upBody, rerr := readBoundedBody(resp.Body, maxFrame)
		if rerr != nil {
			code, msg := extractProtoErr(rerr, protocol.ErrInvalidRequest)
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, code, msg)
			return
		}
		if resp.StatusCode >= 400 && len(bytes.TrimSpace(upBody)) == 0 {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream returned status %d", resp.StatusCode))
			return
		}
		if err := protocol.ValidateJSON(upBody, maxDepth); err != nil {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc response")
			return
		}
		if err := json.Unmarshal(upBody, &upEnv); err != nil {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc envelope")
			return
		}
		rawResp = bytes.TrimSpace(upBody)
	}

	if redacted, rerr := redactor.RedactEnvelope(serverID, sessionID, "initialize", &upEnv); rerr != nil {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, "failed to redact upstream response")
		return
	} else if redacted {
		_ = emitAuditRecord(r.Context(), h.pipeClients.audit, h.standalone, ipc.AuditRecord{
			SessionID:     sessionID,
			ServerID:      serverID,
			ToolName:      "initialize",
			Decision:      "SECRET_LEAK_ATTEMPT",
			ErrorCode:     extractErrorCode(upEnv.Error),
			RiskLevel:     "low",
			LatencyUs:     time.Since(startTime).Microseconds(),
			OperationName: "initialize",
			ToolCallID:    canonicalIDKey(initEnv.ID),
			ReasonCode:    "RULE_SECRET_LEAK",
			Detail:        "outbound secret redacted in initialize response",
		}, true)
	}

	if len(bytes.TrimSpace(upEnv.Error)) > 0 {
		marshaled, err := upEnv.MarshalJSON()
		if err != nil {
			marshaled = rawResp
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(marshaled)
		return
	}

	if len(bytes.TrimSpace(upEnv.Result)) > 0 {
		var initRes struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if err := json.Unmarshal(upEnv.Result, &initRes); err == nil && initRes.ProtocolVersion != "" {
			sm.SetNegotiatedVersion(initRes.ProtocolVersion)
		}
	}

	mcpSessionID, err := randomCSPRNGToken(32)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusInternalServerError, initEnv.ID, protocol.ErrInvalidRequest, "failed to generate Mcp-Session-Id")
		return
	}

	sess := &httpSession{
		mcpSessionID:      mcpSessionID,
		serverID:          serverID,
		sessionID:         sessionID,
		upstreamSessionID: strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")),
		sm:                sm,
		nsMapper:          h.getOrCreateSessionMapper(sessionID),
		taskMeta:          newTaskMetaTracker(),
		catalogState:      newCatalogPinState(),
	}
	if srv.ForwardClientAuth {
		sess.setInboundAuthHeader(inboundAuth)
	}
	sess.lastActive.Store(h.now().UnixNano())

	h.EvictExpiredSessions()
	h.insertSessionBounded(mcpSessionID, sess)

	marshaled, err := upEnv.MarshalJSON()
	if err != nil {
		marshaled = rawResp
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Mcp-Session-Id", mcpSessionID)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(marshaled)
}

func (h *HTTPProxyHandler) handleSingleItem(
	w http.ResponseWriter,
	r *http.Request,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	rawItem json.RawMessage,
	maxFrame int,
	maxDepth int,
) {
	entry, err := h.redactorEntryForServer(rt, serverID)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusForbidden, extractTopLevelID(rawItem), protocol.ErrPolicyDenied, fmt.Sprintf("credential broker error: %v", err))
		return
	}
	inboundAuth := sess.effectiveInboundAuth(r.Header.Get("Authorization"), srv.ForwardClientAuth)
	redactor := h.requestScopedRedactor(entry, srv, inboundAuth)

	env, canon, meta, syntheticResult, perr, ok, isClientResponse := h.prepareInboundHTTPItem(r.Context(), rt, serverID, srv, sess, inboundAuth, redactor, rawItem, maxFrame, maxDepth)
	if !ok {
		if !env.IsNotification() {
			code, _ := extractProtoErr(perr, protocol.ErrPolicyDenied)
			writeHTTPProtoError(w, httpStatusForJSONRPCCode(code), env.ID, perr, code)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	reqEpochs := sess.snapshotCatalogEpochs()
	if len(syntheticResult) > 0 {
		if env.IsNotification() {
			if !meta.preAudited {
				decision := meta.decision
				if decision == "" {
					decision = "ALLOW"
				}
				_ = emitAuditRecord(r.Context(), h.pipeClients.audit, h.standalone, ipc.AuditRecord{
					SessionID:         sess.sessionID,
					ServerID:          serverID,
					ToolName:          meta.toolName,
					ArgsSHA256:        meta.argsSHA256,
					Decision:          decision,
					RiskLevel:         meta.riskLevel,
					TaintFlags:        meta.taintFlags,
					LatencyUs:         time.Since(meta.startTime).Microseconds(),
					ClassifierTimeout: meta.classifierTimedOut,
					OperationName:     "execute_tool",
					ReasonCode:        meta.reasonCode,
					Detail:            meta.detail,
				}, false)
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}
		upEnv := protocol.JSONRPCEnvelope{
			JSONRPC: "2.0",
			ID:      env.ID,
			Result:  syntheticResult,
		}
		if verr := h.processUpstreamEnvelope(r.Context(), rt, serverID, srv, sess, redactor, meta, &upEnv, true, reqEpochs); verr != nil {
			code, _ := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
			writeHTTPProtoError(w, httpStatusForJSONRPCCode(code), env.ID, verr, code)
			return
		}
		marshaled, merr := upEnv.MarshalJSON()
		if merr != nil {
			writeHTTPJSONRPCError(w, http.StatusInternalServerError, env.ID, protocol.ErrInvalidRequest, "failed to marshal synthetic response")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(marshaled)
		return
	}

	resp, err := h.forwardUpstreamStream(r.Context(), rt, serverID, srv, sess, sess.sm.NegotiatedVersion(), inboundAuth, canon)
	if err != nil {
		if IsSSRFError(err) {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrSSRFBlocked, err.Error())
			return
		}
		writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream error: %v", err))
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		writeUpstream401Passthrough(w, resp, redactor, serverID, sess.sessionID, env.Method, maxFrame)
		return
	}

	if isSSEContentType(resp.Header) {
		h.streamSSE(r.Context(), w, resp.Body, rt, serverID, srv, sess, inboundAuth, redactor, meta, env.ID, reqEpochs, maxFrame, maxDepth, false)
		return
	}

	upBody, rerr := readBoundedBody(resp.Body, maxFrame)
	if rerr != nil {
		code, _ := extractProtoErr(rerr, protocol.ErrInvalidRequest)
		writeHTTPProtoError(w, http.StatusBadGateway, env.ID, rerr, code)
		return
	}

	trimmedResp := bytes.TrimSpace(upBody)
	if (env.IsNotification() || isClientResponse) && (resp.StatusCode == http.StatusAccepted || len(trimmedResp) == 0) {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if resp.StatusCode >= 400 && len(trimmedResp) == 0 {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream returned status %d", resp.StatusCode))
		return
	}

	if err := protocol.ValidateJSON(trimmedResp, maxDepth); err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc response")
		return
	}
	var upEnv protocol.JSONRPCEnvelope
	if err := json.Unmarshal(trimmedResp, &upEnv); err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc envelope")
		return
	}

	// Intercept server -> client requests/notifications in JSON response before processUpstreamEnvelope.
	if upEnv.Method != "" {
		if upEnv.IsRequest() {
			if policy.IsGovernedReverseMethod(upEnv.Method) {
				revErr := h.evaluateReverseRequest(r.Context(), rt, serverID, srv, sess, upEnv.Method, upEnv.Params)
				if revErr != nil {
					code, _ := extractProtoErr(revErr, protocol.ErrPolicyDenied)
					h.postReverseErrorUpstream(r.Context(), rt, serverID, srv, sess, inboundAuth, upEnv.ID, revErr, code)
					writeHTTPProtoError(w, httpStatusForJSONRPCCode(code), env.ID, revErr, code)
					return
				}
			}
			idKey, validID := sess.addPendingReverse(upEnv.ID, upEnv.Method)
			if !validID {
				writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, "reverse request missing valid id")
				return
			}
			if _, rerr := redactor.RedactEnvelope(serverID, sess.sessionID, upEnv.Method, &upEnv); rerr != nil {
				sess.removePendingReverse(idKey)
				writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, "failed to redact reverse request")
				return
			}
			marshaled, merr := upEnv.MarshalJSON()
			if merr != nil {
				sess.removePendingReverse(idKey)
				marshaled = trimmedResp
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(marshaled)
			return
		}
		sess.handleUpstreamNotification(upEnv.Method)
		if _, rerr := redactor.RedactEnvelope(serverID, sess.sessionID, upEnv.Method, &upEnv); rerr != nil {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, "failed to redact upstream notification")
			return
		}
		marshaled, merr := upEnv.MarshalJSON()
		if merr != nil {
			marshaled = trimmedResp
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(marshaled)
		return
	}

	if verr := h.processUpstreamEnvelope(r.Context(), rt, serverID, srv, sess, redactor, meta, &upEnv, true, reqEpochs); verr != nil {
		code, _ := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
		writeHTTPProtoError(w, httpStatusForJSONRPCCode(code), env.ID, verr, code)
		return
	}

	marshaled, err := upEnv.MarshalJSON()
	if err != nil {
		marshaled = trimmedResp
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(marshaled)
}

func (h *HTTPProxyHandler) handleBatchItems(
	w http.ResponseWriter,
	r *http.Request,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	items []json.RawMessage,
	maxFrame int,
	maxDepth int,
) {
	entry, err := h.redactorEntryForServer(rt, serverID)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusForbidden, nil, protocol.ErrPolicyDenied, fmt.Sprintf("credential broker error: %v", err))
		return
	}
	inboundAuth := sess.effectiveInboundAuth(r.Header.Get("Authorization"), srv.ForwardClientAuth)
	redactor := h.requestScopedRedactor(entry, srv, inboundAuth)

	var responses []json.RawMessage

	for _, rawItem := range items {
		env, canon, meta, syntheticResult, perr, ok, isClientResponse := h.prepareInboundHTTPItem(r.Context(), rt, serverID, srv, sess, inboundAuth, redactor, rawItem, maxFrame, maxDepth)
		if !ok {
			if !env.IsNotification() {
				if resp, merr := marshalProtoErrorResponse(env.ID, perr, protocol.ErrPolicyDenied); merr == nil {
					responses = append(responses, resp)
				}
			}
			continue
		}

		reqEpochs := sess.snapshotCatalogEpochs()
		if len(syntheticResult) > 0 {
			if env.IsNotification() {
				if !meta.preAudited {
					decision := meta.decision
					if decision == "" {
						decision = "ALLOW"
					}
					_ = emitAuditRecord(r.Context(), h.pipeClients.audit, h.standalone, ipc.AuditRecord{
						SessionID:         sess.sessionID,
						ServerID:          serverID,
						ToolName:          meta.toolName,
						ArgsSHA256:        meta.argsSHA256,
						Decision:          decision,
						RiskLevel:         meta.riskLevel,
						TaintFlags:        meta.taintFlags,
						LatencyUs:         time.Since(meta.startTime).Microseconds(),
						ClassifierTimeout: meta.classifierTimedOut,
						OperationName:     "execute_tool",
						ReasonCode:        meta.reasonCode,
						Detail:            meta.detail,
					}, false)
				}
				continue
			}
			upEnv := protocol.JSONRPCEnvelope{
				JSONRPC: "2.0",
				ID:      env.ID,
				Result:  syntheticResult,
			}
			if verr := h.processUpstreamEnvelope(r.Context(), rt, serverID, srv, sess, redactor, meta, &upEnv, true, reqEpochs); verr != nil {
				if errResp, merr := marshalProtoErrorResponse(env.ID, verr, protocol.ErrToolPoisoningDetected); merr == nil {
					responses = append(responses, errResp)
				}
				continue
			}
			if marshaled, merr := upEnv.MarshalJSON(); merr == nil {
				responses = append(responses, marshaled)
			}
			continue
		}

		resp, err := h.forwardUpstreamStream(r.Context(), rt, serverID, srv, sess, sess.sm.NegotiatedVersion(), inboundAuth, canon)
		if err != nil {
			if IsSSRFError(err) {
				writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrSSRFBlocked, err.Error())
				return
			}
			if !env.IsNotification() && !isClientResponse {
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream error: %v", err)); merr == nil {
					responses = append(responses, errResp)
				}
			}
			continue
		}

		if resp.StatusCode == http.StatusUnauthorized {
			if len(responses) == 0 {
				writeUpstream401Passthrough(w, resp, redactor, serverID, sess.sessionID, env.Method, maxFrame)
				_ = resp.Body.Close()
				return
			}
			_, _ = readBoundedBody(resp.Body, maxFrame)
			_ = resp.Body.Close()
			if !env.IsNotification() && !isClientResponse {
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrPolicyDenied, "upstream returned 401 unauthorized"); merr == nil {
					responses = append(responses, errResp)
				}
			}
			continue
		}

		if isSSEContentType(resp.Header) {
			upEnv, approvedReqs, revErr, cerr := h.collectSSEResponse(r.Context(), resp.Body, rt, serverID, srv, sess, inboundAuth, redactor, env.Method, maxFrame, maxDepth)
			_ = resp.Body.Close()
			for _, revReq := range approvedReqs {
				if marshaled, merr := revReq.MarshalJSON(); merr == nil {
					responses = append(responses, marshaled)
				}
			}
			if env.IsNotification() || isClientResponse {
				continue
			}
			if cerr != nil {
				if errResp, merr := marshalProtoErrorResponse(env.ID, cerr, protocol.ErrInvalidRequest); merr == nil {
					responses = append(responses, errResp)
				}
				continue
			}
			if upEnv == nil && revErr != nil {
				if errResp, merr := marshalProtoErrorResponse(env.ID, revErr, protocol.ErrPolicyDenied); merr == nil {
					responses = append(responses, errResp)
				}
				continue
			}
			if upEnv == nil {
				continue
			}
			if verr := h.processUpstreamEnvelope(r.Context(), rt, serverID, srv, sess, redactor, meta, upEnv, true, reqEpochs); verr != nil {
				if errResp, merr := marshalProtoErrorResponse(env.ID, verr, protocol.ErrToolPoisoningDetected); merr == nil {
					responses = append(responses, errResp)
				}
				continue
			}
			if marshaled, merr := upEnv.MarshalJSON(); merr == nil {
				responses = append(responses, marshaled)
			}
			continue
		}

		upBody, rerr := readBoundedBody(resp.Body, maxFrame)
		statusCode := resp.StatusCode
		_ = resp.Body.Close()
		if rerr != nil {
			if !env.IsNotification() && !isClientResponse {
				if errResp, merr := marshalProtoErrorResponse(env.ID, rerr, protocol.ErrInvalidRequest); merr == nil {
					responses = append(responses, errResp)
				}
			}
			continue
		}

		trimmedResp := bytes.TrimSpace(upBody)
		if (env.IsNotification() || isClientResponse) && (statusCode == http.StatusAccepted || len(trimmedResp) == 0) {
			continue
		}
		if len(trimmedResp) == 0 {
			continue
		}

		if err := protocol.ValidateJSON(trimmedResp, maxDepth); err != nil {
			if !env.IsNotification() && !isClientResponse {
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc response"); merr == nil {
					responses = append(responses, errResp)
				}
			}
			continue
		}
		var upEnv protocol.JSONRPCEnvelope
		if err := json.Unmarshal(trimmedResp, &upEnv); err != nil {
			if !env.IsNotification() && !isClientResponse {
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc envelope"); merr == nil {
					responses = append(responses, errResp)
				}
			}
			continue
		}

		if upEnv.Method != "" {
			if upEnv.IsRequest() {
				if policy.IsGovernedReverseMethod(upEnv.Method) {
					revErr := h.evaluateReverseRequest(r.Context(), rt, serverID, srv, sess, upEnv.Method, upEnv.Params)
					if revErr != nil {
						code, _ := extractProtoErr(revErr, protocol.ErrPolicyDenied)
						h.postReverseErrorUpstream(r.Context(), rt, serverID, srv, sess, inboundAuth, upEnv.ID, revErr, code)
						if !env.IsNotification() && !isClientResponse {
							if errResp, merr := marshalProtoErrorResponse(env.ID, revErr, code); merr == nil {
								responses = append(responses, errResp)
							}
						}
						continue
					}
				}
				idKey, validID := sess.addPendingReverse(upEnv.ID, upEnv.Method)
				if !validID {
					if !env.IsNotification() && !isClientResponse {
						if errResp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "reverse request missing valid id"); merr == nil {
							responses = append(responses, errResp)
						}
					}
					continue
				}
				if _, rerr := redactor.RedactEnvelope(serverID, sess.sessionID, upEnv.Method, &upEnv); rerr != nil {
					sess.removePendingReverse(idKey)
					if !env.IsNotification() && !isClientResponse {
						if errResp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "failed to redact reverse request"); merr == nil {
							responses = append(responses, errResp)
						}
					}
					continue
				}
				if marshaled, merr := upEnv.MarshalJSON(); merr == nil {
					responses = append(responses, marshaled)
				} else {
					sess.removePendingReverse(idKey)
				}
				continue
			}
			sess.handleUpstreamNotification(upEnv.Method)
			continue
		}

		if verr := h.processUpstreamEnvelope(r.Context(), rt, serverID, srv, sess, redactor, meta, &upEnv, true, reqEpochs); verr != nil {
			if !env.IsNotification() && !isClientResponse {
				if errResp, merr := marshalProtoErrorResponse(env.ID, verr, protocol.ErrToolPoisoningDetected); merr == nil {
					responses = append(responses, errResp)
				}
			}
			continue
		}

		if env.IsNotification() || isClientResponse {
			continue
		}
		marshaled, err := upEnv.MarshalJSON()
		if err != nil {
			marshaled = trimmedResp
		}
		responses = append(responses, marshaled)
	}

	if out, ok := marshalBatchResponses(responses); ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *HTTPProxyHandler) prepareInboundHTTPItem(
	ctx context.Context,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	inboundAuthHeader string,
	redactor *policy.Redactor,
	rawItem json.RawMessage,
	maxFrame int,
	maxDepth int,
) (env protocol.JSONRPCEnvelope, canon []byte, meta outboundCallMeta, syntheticResult json.RawMessage, retErr error, ok bool, isClientResponse bool) {
	startTime := time.Now()
	if err := json.Unmarshal(rawItem, &env); err != nil || !env.HasValidVersion() {
		env.ID = extractTopLevelID(rawItem)
		return env, nil, meta, nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "invalid json-rpc 2.0 request"}, false, false
	}
	meta = outboundCallMeta{
		method:             env.Method,
		toolName:           env.Method,
		riskLevel:          "low",
		argsSHA256:         sha256Hex(env.Params),
		rawID:              append(json.RawMessage(nil), env.ID...),
		startTime:          startTime,
		toolsListHasCursor: env.Method == "tools/list" && extractParamsCursor(env.Params) != "",
	}
	if isReservedRevalID(env.ID) {
		return env, nil, meta, nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "reserved internal request id namespace"}, false, false
	}
	if env.Method == "" && env.IsResponse() {
		if revMethod, matched := sess.takePendingReverse(env.ID); matched {
			if revMethod == "roots/list" && len(bytes.TrimSpace(env.Result)) > 0 && rt.cfg != nil && len(rt.cfg.Security.AllowedWorkspaceRoots) > 0 {
				env.Result = filterRootsListResult(env.Result, rt.cfg.Security.AllowedWorkspaceRoots)
			}
			if _, rerr := redactor.RedactEnvelope(serverID, sess.sessionID, "", &env); rerr != nil {
				return env, nil, meta, nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "failed to redact client response"}, false, false
			}
			marshaled, merr := env.MarshalJSON()
			if merr != nil {
				return env, nil, meta, nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "failed to marshal client response"}, false, false
			}
			c, cerr := protocol.CanonicalizeJSON(marshaled, maxDepth)
			if cerr != nil {
				return env, nil, meta, nil, cerr, false, false
			}
			return env, c, meta, nil, nil, true, true
		}
		return env, nil, meta, nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "json-rpc object must specify method"}, false, false
	}
	if !env.IsRequest() && !env.IsNotification() {
		return env, nil, meta, nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "json-rpc object must specify method"}, false, false
	}

	forwardRaw := rawItem
	switch env.Method {
	case "tools/call":
		if rt.policyErr != nil {
			recordInboundDenialAudit(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, "tools/call", "tools/call", env.Params, "low", 0, false, env.ID, protocol.ErrPolicyDenied, startTime)
			return env, nil, meta, nil, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("policy engine error: %v", rt.policyErr)}, false, false
		}
		revalidateFn := func(rctx context.Context) error {
			return h.revalidateCatalogHTTP(rctx, rt, serverID, srv, sess, inboundAuthHeader, redactor, maxFrame, maxDepth)
		}
		recheckFn := func(rctx context.Context) error {
			pinsCopy := sess.catalogState.ToolPinsCopy()
			if len(pinsCopy) == 0 {
				return nil
			}
			updatedStatuses, rerr := recheckCachedPinsWithMode(rctx, serverID, rt.cfg, srv, h.pinStore, sess.sm, pinsCopy)
			if rerr != nil {
				return rerr
			}
			if updatedStatuses != nil {
				sess.catalogState.SetToolStatuses(updatedStatuses)
			}
			return nil
		}
		isMultiServer := rt.cfg != nil && len(rt.cfg.Servers) > 1
		res, perr := executeToolsCallPipeline(ctx, toolsCallPipelineInput{
			ServerID:          serverID,
			SessionID:         sess.sessionID,
			Config:            rt.cfg,
			Server:            srv,
			IsMultiServer:     isMultiServer,
			ToolPinStatusFn:   sess.catalogState.ToolStatus,
			ToolAnnotationsFn: sess.catalogState.ToolAnnotation,
			SM:                sess.sm,
			NSMapper:          sess.nsMapper,
			PolicyEngine:      rt.policyEngine,
			Redactor:          redactor,
			Clients:           h.pipeClients,
			HITLApprover:      h.hitlApprover,
			HITLRegistry:      h.hitlReg,
			ClassifierHook:    rt.classifierHook,
			LocalTaintCache:   h.localTaintCache,
			IsKilled:          h.isDaemonKilled,
			StrictDaemon:      h.strictDaemon,
			Standalone:        h.standalone,
			RequestID:         env.ID,
			StartTime:         startTime,
			RawItem:           rawItem,
			RawParams:         env.Params,
			RevalidateFn:      revalidateFn,
			RecheckPinsFn:     recheckFn,
			DriftGate:         sess.catalogState.DriftGate(),
		})
		if perr != nil {
			return env, nil, meta, nil, perr, false, false
		}
		meta.toolName = res.ToolName
		meta.tags = res.Tags
		meta.riskLevel = res.RiskLevel
		meta.decision = res.Decision
		meta.reasonCode = res.ReasonCode
		meta.detail = res.Detail
		meta.argsSHA256 = res.ArgsSHA256
		meta.taintFlags = res.TaintFlags
		meta.sensitiveRead = res.SensitiveRead
		meta.openWorld = res.OpenWorld
		meta.classifierTimedOut = res.ClassifierTimedOut
		meta.preAudited = res.PreAudited

		if len(res.SyntheticResult) > 0 {
			return env, nil, meta, res.SyntheticResult, nil, true, false
		}
		if env.IsNotification() && !res.PreAudited {
			decision := res.Decision
			if decision == "" {
				decision = "ALLOW"
			}
			_ = emitAuditRecord(ctx, h.pipeClients.audit, h.standalone, ipc.AuditRecord{
				SessionID:         sess.sessionID,
				ServerID:          serverID,
				ToolName:          res.ToolName,
				ArgsSHA256:        res.ArgsSHA256,
				Decision:          decision,
				RiskLevel:         res.RiskLevel,
				TaintFlags:        res.TaintFlags,
				LatencyUs:         time.Since(startTime).Microseconds(),
				ClassifierTimeout: res.ClassifierTimedOut,
				OperationName:     "execute_tool",
				ReasonCode:        res.ReasonCode,
				Detail:            res.Detail,
			}, false)
		}
		forwardRaw = res.ForwardRaw

	case "resources/read":
		resOut, rerr := evaluateResourcesReadPipeline(ctx, resourcesReadPipelineInput{
			ServerID:            serverID,
			SessionID:           sess.sessionID,
			Config:              rt.cfg,
			Server:              srv,
			SM:                  sess.sm,
			Clients:             h.pipeClients,
			HITLApprover:        h.hitlApprover,
			HITLRegistry:        h.hitlReg,
			LocalTaintCache:     h.localTaintCache,
			IsKilled:            h.isDaemonKilled,
			StrictDaemon:        h.strictDaemon,
			Standalone:          h.standalone,
			RequestID:           env.ID,
			StartTime:           startTime,
			RawParams:           env.Params,
			ResourcePinStatusFn: sess.catalogState.ResourceStatus,
			RevalidateResourceFn: func(rctx context.Context) error {
				return h.revalidateResourcesHTTP(rctx, rt, serverID, srv, sess, inboundAuthHeader, redactor, maxFrame, maxDepth)
			},
			RecheckResourcePinsFn: func(rctx context.Context) error {
				return sess.catalogState.RecheckResourcePins(rctx, serverID, rt.cfg, srv, h.pinStore)
			},
		})
		if rerr != nil {
			return env, nil, meta, nil, rerr, false, false
		}
		meta.resourceURI = resOut.URI
		meta.riskLevel = resOut.RiskLevel
		meta.decision = resOut.Decision
		meta.reasonCode = resOut.ReasonCode
		meta.detail = resOut.Detail
		meta.taintFlags = resOut.TaintFlags
		meta.argsSHA256 = resOut.ArgsSHA256
		meta.preAudited = resOut.PreAudited

	case "prompts/get":
		promptOut, perr := evaluatePromptsGetPipeline(ctx, promptsGetPipelineInput{
			ServerID:          serverID,
			SessionID:         sess.sessionID,
			Config:            rt.cfg,
			Server:            srv,
			SM:                sess.sm,
			Clients:           h.pipeClients,
			HITLApprover:      h.hitlApprover,
			HITLRegistry:      h.hitlReg,
			LocalTaintCache:   h.localTaintCache,
			IsKilled:          h.isDaemonKilled,
			StrictDaemon:      h.strictDaemon,
			Standalone:        h.standalone,
			RequestID:         env.ID,
			StartTime:         startTime,
			RawParams:         env.Params,
			PromptPinStatusFn: sess.catalogState.PromptStatus,
			RevalidatePromptFn: func(rctx context.Context) error {
				return h.revalidatePromptsHTTP(rctx, rt, serverID, srv, sess, inboundAuthHeader, redactor, maxFrame, maxDepth)
			},
			RecheckPromptPinsFn: func(rctx context.Context) error {
				return sess.catalogState.RecheckPromptPins(rctx, serverID, rt.cfg, srv, h.pinStore)
			},
		})
		if perr != nil {
			return env, nil, meta, nil, perr, false, false
		}
		meta.promptTaints = promptOut.PromptTaints
		meta.riskLevel = promptOut.RiskLevel
		meta.decision = promptOut.Decision
		meta.reasonCode = promptOut.ReasonCode
		meta.detail = promptOut.Detail
		meta.taintFlags = promptOut.TaintFlags
		meta.argsSHA256 = promptOut.ArgsSHA256
		meta.preAudited = promptOut.PreAudited

	case "resources/subscribe", "resources/unsubscribe":
		if rerr := evaluateResourceSubscriptionPipeline(ctx, resourceCheckPipelineInput{
			ServerID:   serverID,
			SessionID:  sess.sessionID,
			Method:     env.Method,
			Config:     rt.cfg,
			Server:     srv,
			SM:         sess.sm,
			Clients:    h.pipeClients,
			IsKilled:   h.isDaemonKilled,
			Standalone: h.standalone,
			RequestID:  env.ID,
			StartTime:  startTime,
			RawParams:  env.Params,
		}); rerr != nil {
			return env, nil, meta, nil, rerr, false, false
		}

	case "completion/complete":
		if cerr := evaluateCompletionCompletePipeline(ctx, resourceCheckPipelineInput{
			ServerID:   serverID,
			SessionID:  sess.sessionID,
			Method:     env.Method,
			Config:     rt.cfg,
			Server:     srv,
			SM:         sess.sm,
			Clients:    h.pipeClients,
			IsKilled:   h.isDaemonKilled,
			Standalone: h.standalone,
			RequestID:  env.ID,
			StartTime:  startTime,
			RawParams:  env.Params,
		}); cerr != nil {
			return env, nil, meta, nil, cerr, false, false
		}

	case "notifications/cancelled":
		if err := checkAndTransitionInbound(sess.sm, &env); err != nil {
			code, _ := extractProtoErr(err, protocol.ErrPolicyDenied)
			rc, detail := extractReasonCodeAndDetail(err, code)
			recordInboundDenialAuditWithDetail(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, env.Method, env.Method, env.Params, "low", 0, false, env.ID, code, rc, detail, startTime)
			return env, nil, meta, nil, err, false, false
		}
		var cancelParams struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		if len(bytes.TrimSpace(env.Params)) > 0 && json.Unmarshal(env.Params, &cancelParams) == nil && len(bytes.TrimSpace(cancelParams.RequestID)) > 0 {
			h.hitlReg.cancelByRequestID(sess.sessionID, cancelParams.RequestID)
		}

	case "tasks/get", "tasks/result":
		if err := checkAndTransitionInbound(sess.sm, &env); err != nil {
			code, _ := extractProtoErr(err, protocol.ErrPolicyDenied)
			rc, detail := extractReasonCodeAndDetail(err, code)
			recordInboundDenialAuditWithDetail(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, env.Method, env.Method, env.Params, "low", 0, false, env.ID, code, rc, detail, startTime)
			return env, nil, meta, nil, err, false, false
		}
		meta.taskID = extractTaskIDFromParams(env.Params)

	default:
		if err := checkAndTransitionInbound(sess.sm, &env); err != nil {
			code, _ := extractProtoErr(err, protocol.ErrPolicyDenied)
			rc, detail := extractReasonCodeAndDetail(err, code)
			recordInboundDenialAuditWithDetail(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, env.Method, env.Method, env.Params, "low", 0, false, env.ID, code, rc, detail, startTime)
			return env, nil, meta, nil, err, false, false
		}
	}

	c, cerr := protocol.CanonicalizeJSON(forwardRaw, maxDepth)
	if cerr != nil {
		return env, nil, meta, nil, cerr, false, false
	}
	return env, c, meta, nil, nil, true, false
}

func (h *HTTPProxyHandler) revalidateCatalogHTTP(
	ctx context.Context,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	inboundAuthHeader string,
	redactor *policy.Redactor,
	maxFrame int,
	maxDepth int,
) error {
	sess.revalMu.Lock()
	defer sess.revalMu.Unlock()

	effectiveAuth := sess.effectiveInboundAuth(inboundAuthHeader, srv.ForwardClientAuth)
	if entry, eerr := h.redactorEntryForServer(rt, serverID); eerr == nil {
		redactor = h.requestScopedRedactor(entry, srv, effectiveAuth)
	}

	const maxRevalAttempts = 5
	const maxCatalogPages = 64
	for attempt := 0; attempt < maxRevalAttempts; attempt++ {
		if sess.sm.ToolCatalogState() != protocol.ToolCatalogStaleRevalidating {
			return nil
		}

		expectedEpoch := sess.sm.CatalogEpoch()
		timeoutMs := srv.TimeoutMs
		if timeoutMs <= 0 {
			timeoutMs = config.DefaultServerTimeoutMs
		}

		var pages []json.RawMessage
		seenCursors := make(map[string]struct{})
		cursor := ""
		for page := 0; page < maxCatalogPages; page++ {
			revalCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
			revalID := fmt.Sprintf("%s%d", reservedRevalIDPrefix, h.revalSeq.Add(1))
			var reqPayload struct {
				JSONRPC string         `json:"jsonrpc"`
				ID      string         `json:"id"`
				Method  string         `json:"method"`
				Params  map[string]any `json:"params,omitempty"`
			}
			reqPayload.JSONRPC = "2.0"
			reqPayload.ID = revalID
			reqPayload.Method = "tools/list"
			if cursor != "" {
				reqPayload.Params = map[string]any{"cursor": cursor}
			}
			reqBytes, err := json.Marshal(reqPayload)
			if err != nil {
				cancel()
				return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "failed to construct tools/list revalidation"}
			}

			resp, err := h.forwardUpstreamStream(revalCtx, rt, serverID, srv, sess, sess.sm.NegotiatedVersion(), effectiveAuth, reqBytes)
			if err != nil {
				cancel()
				if IsSSRFError(err) {
					return err
				}
				return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("tools/list revalidation failed: %v", err)}
			}

			var upEnv protocol.JSONRPCEnvelope
			if isSSEContentType(resp.Header) {
				collected, _, _, cerr := h.collectSSEResponse(revalCtx, resp.Body, rt, serverID, srv, sess, effectiveAuth, redactor, "", maxFrame, maxDepth)
				_ = resp.Body.Close()
				cancel()
				if cerr != nil {
					return cerr
				}
				if collected == nil {
					return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "empty SSE response during tools/list revalidation"}
				}
				upEnv = *collected
			} else {
				upBody, rerr := readBoundedBody(resp.Body, maxFrame)
				statusCode := resp.StatusCode
				_ = resp.Body.Close()
				cancel()
				if rerr != nil {
					return rerr
				}
				if statusCode >= 400 && len(bytes.TrimSpace(upBody)) == 0 {
					return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("tools/list revalidation status %d", statusCode)}
				}
				if err := protocol.ValidateJSON(upBody, maxDepth); err != nil {
					return err
				}
				if err := json.Unmarshal(upBody, &upEnv); err != nil {
					return &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "invalid tools/list revalidation response"}
				}
			}

			if len(bytes.TrimSpace(upEnv.Error)) > 0 || len(bytes.TrimSpace(upEnv.Result)) == 0 {
				return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "upstream returned error during tools/list revalidation"}
			}

			pages = append(pages, upEnv.Result)
			nextCursor := extractNextCursor(upEnv.Result)
			if nextCursor == "" {
				break
			}
			if _, dup := seenCursors[nextCursor]; dup {
				return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "tools/list revalidation pagination cursor loop detected"}
			}
			seenCursors[nextCursor] = struct{}{}
			if page == maxCatalogPages-1 {
				return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "tools/list revalidation pagination exceeded max pages (64)"}
			}
			cursor = nextCursor
		}

		mergedResult, merr := mergePaginatedToolsResults(pages)
		if merr != nil {
			return merr
		}

		isMultiServer := rt.cfg != nil && len(rt.cfg.Servers) > 1
		vres, verr := validateAndProcessToolsListFull(
			ctx, serverID, serverID, mergedResult,
			rt.cfg, srv, h.pinStore, rt.policyEngine, sess.nsMapper, sess.sm, h.validator,
			isMultiServer, true, expectedEpoch, false, false,
		)
		if verr != nil {
			if pe, ok := protocol.AsProtocolError(verr); ok && pe.Code == protocol.ErrRugPullDetected && len(vres.pins) > 0 {
				sess.catalogState.SetToolsWithSchemas(vres.pins, vres.pinStatuses, vres.toolAnnotations, vres.toolSchemas, false)
			}
			return verr
		}
		sess.catalogState.SetToolsWithSchemas(vres.pins, vres.pinStatuses, vres.toolAnnotations, vres.toolSchemas, false)

		if sess.sm.ToolCatalogState() != protocol.ToolCatalogStaleRevalidating {
			return nil
		}
	}

	if sess.sm.ToolCatalogState() == protocol.ToolCatalogStaleRevalidating {
		return &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: "tools/list revalidation exceeded max attempts due to concurrent list_changed",
		}
	}
	return nil
}

func (h *HTTPProxyHandler) fetchInternalCatalogHTTP(
	ctx context.Context,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	inboundAuthHeader string,
	redactor *policy.Redactor,
	method string,
	maxFrame int,
	maxDepth int,
) (protocol.JSONRPCEnvelope, error) {
	timeoutMs := srv.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = config.DefaultServerTimeoutMs
	}
	revalCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	effectiveAuth := sess.effectiveInboundAuth(inboundAuthHeader, srv.ForwardClientAuth)
	if entry, eerr := h.redactorEntryForServer(rt, serverID); eerr == nil {
		redactor = h.requestScopedRedactor(entry, srv, effectiveAuth)
	}

	revalID := fmt.Sprintf("%s%d", reservedRevalIDPrefix, h.revalSeq.Add(1))
	reqBytes, err := json.Marshal(struct {
		JSONRPC string `json:"jsonrpc"`
		ID      string `json:"id"`
		Method  string `json:"method"`
	}{
		JSONRPC: "2.0",
		ID:      revalID,
		Method:  method,
	})
	if err != nil {
		return protocol.JSONRPCEnvelope{}, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("failed to construct %s revalidation", method)}
	}

	resp, err := h.forwardUpstreamStream(revalCtx, rt, serverID, srv, sess, sess.sm.NegotiatedVersion(), effectiveAuth, reqBytes)
	if err != nil {
		if IsSSRFError(err) {
			return protocol.JSONRPCEnvelope{}, err
		}
		return protocol.JSONRPCEnvelope{}, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("%s revalidation failed: %v", method, err)}
	}

	var upEnv protocol.JSONRPCEnvelope
	if isSSEContentType(resp.Header) {
		collected, _, _, cerr := h.collectSSEResponse(revalCtx, resp.Body, rt, serverID, srv, sess, effectiveAuth, redactor, "", maxFrame, maxDepth)
		_ = resp.Body.Close()
		if cerr != nil {
			return protocol.JSONRPCEnvelope{}, cerr
		}
		if collected == nil {
			return protocol.JSONRPCEnvelope{}, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("empty SSE response during %s revalidation", method)}
		}
		upEnv = *collected
	} else {
		upBody, rerr := readBoundedBody(resp.Body, maxFrame)
		statusCode := resp.StatusCode
		_ = resp.Body.Close()
		if rerr != nil {
			return protocol.JSONRPCEnvelope{}, rerr
		}
		if statusCode >= 400 && len(bytes.TrimSpace(upBody)) == 0 {
			return protocol.JSONRPCEnvelope{}, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("%s revalidation status %d", method, statusCode)}
		}
		if err := protocol.ValidateJSON(upBody, maxDepth); err != nil {
			return protocol.JSONRPCEnvelope{}, err
		}
		if err := json.Unmarshal(upBody, &upEnv); err != nil {
			return protocol.JSONRPCEnvelope{}, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: fmt.Sprintf("invalid %s revalidation response", method)}
		}
	}

	if len(bytes.TrimSpace(upEnv.Error)) > 0 || len(bytes.TrimSpace(upEnv.Result)) == 0 {
		return protocol.JSONRPCEnvelope{}, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("upstream returned error during %s revalidation", method)}
	}
	return upEnv, nil
}

func (h *HTTPProxyHandler) revalidateResourcesHTTP(
	ctx context.Context,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	inboundAuthHeader string,
	redactor *policy.Redactor,
	maxFrame int,
	maxDepth int,
) error {
	sess.resRevalMu.Lock()
	defer sess.resRevalMu.Unlock()

	const maxRevalAttempts = 5
	for attempt := 0; attempt < maxRevalAttempts; attempt++ {
		if sess.catalogState.IsResourceDriftBlocked() {
			return &protocol.ProtocolError{Code: protocol.ErrRugPullDetected, Message: "resource catalog drift detected"}
		}
		if !sess.catalogState.IsResourceStale() {
			return nil
		}
		expectedEpoch := sess.catalogState.ResourceEpoch()
		for _, method := range sess.catalogState.ResourceCatalogMethods() {
			if !sess.catalogState.IsResourceMethodStale(method) {
				continue
			}
			upEnv, err := h.fetchInternalCatalogHTTP(ctx, rt, serverID, srv, sess, inboundAuthHeader, redactor, method, maxFrame, maxDepth)
			if err != nil {
				return err
			}
			pins, statuses, verr := validateAndProcessResourceCatalog(ctx, serverID, serverID, upEnv.Result, rt.cfg, srv, h.pinStore)
			if verr != nil {
				if pe, ok := protocol.AsProtocolError(verr); ok && pe.Code == protocol.ErrRugPullDetected {
					sess.catalogState.ApplyResourcesCatalog(method, pins, statuses, true, true, expectedEpoch, false)
				}
				return verr
			}
			sess.catalogState.ApplyResourcesCatalog(method, pins, statuses, false, true, expectedEpoch, false)
		}
		if !sess.catalogState.IsResourceStale() {
			return nil
		}
	}
	if sess.catalogState.IsResourceStale() {
		return &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: "resources/list revalidation exceeded max attempts due to concurrent list_changed",
		}
	}
	return nil
}

func (h *HTTPProxyHandler) revalidatePromptsHTTP(
	ctx context.Context,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	inboundAuthHeader string,
	redactor *policy.Redactor,
	maxFrame int,
	maxDepth int,
) error {
	sess.promptRevalMu.Lock()
	defer sess.promptRevalMu.Unlock()

	const maxRevalAttempts = 5
	for attempt := 0; attempt < maxRevalAttempts; attempt++ {
		if sess.catalogState.IsPromptDriftBlocked() {
			return &protocol.ProtocolError{Code: protocol.ErrRugPullDetected, Message: "prompt catalog drift detected"}
		}
		if !sess.catalogState.IsPromptStale() {
			return nil
		}
		expectedEpoch := sess.catalogState.PromptEpoch()
		upEnv, err := h.fetchInternalCatalogHTTP(ctx, rt, serverID, srv, sess, inboundAuthHeader, redactor, "prompts/list", maxFrame, maxDepth)
		if err != nil {
			return err
		}
		pins, statuses, verr := validateAndProcessPromptCatalog(ctx, serverID, serverID, upEnv.Result, rt.cfg, srv, h.pinStore)
		if verr != nil {
			if pe, ok := protocol.AsProtocolError(verr); ok && pe.Code == protocol.ErrRugPullDetected {
				sess.catalogState.ApplyPromptsList(pins, statuses, true, true, expectedEpoch, false)
			}
			return verr
		}
		sess.catalogState.ApplyPromptsList(pins, statuses, false, true, expectedEpoch, false)
		if !sess.catalogState.IsPromptStale() {
			return nil
		}
	}
	if sess.catalogState.IsPromptStale() {
		return &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: "prompts/list revalidation exceeded max attempts due to concurrent list_changed",
		}
	}
	return nil
}

func (h *HTTPProxyHandler) processUpstreamEnvelope(
	ctx context.Context,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	redactor *policy.Redactor,
	meta outboundCallMeta,
	upEnv *protocol.JSONRPCEnvelope,
	checkEpoch bool,
	reqEpochs catalogEpochs,
) error {
	if len(bytes.TrimSpace(upEnv.Error)) == 0 && len(bytes.TrimSpace(upEnv.Result)) > 0 {
		switch meta.method {
		case "tools/list":
			isMultiServer := rt.cfg != nil && len(rt.cfg.Servers) > 1
			vres, verr := validateAndProcessToolsListFull(
				ctx, serverID, serverID, upEnv.Result,
				rt.cfg, srv, h.pinStore, rt.policyEngine, sess.nsMapper, sess.sm, h.validator,
				isMultiServer, checkEpoch, reqEpochs.tool, true, meta.toolsListHasCursor,
			)
			if verr != nil {
				if pe, ok := protocol.AsProtocolError(verr); ok && pe.Code == protocol.ErrRugPullDetected && len(vres.pins) > 0 {
					sess.catalogState.SetToolsWithSchemas(vres.pins, vres.pinStatuses, vres.toolAnnotations, vres.toolSchemas, meta.toolsListHasCursor)
				}
				code, _ := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
				rc, detail := extractReasonCodeAndDetail(verr, code)
				recordInboundDenialAuditWithDetail(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, meta.method, meta.method, nil, "low", 0, false, meta.rawID, code, rc, detail, meta.startTime)
				return verr
			}
			sess.catalogState.SetToolsWithSchemas(vres.pins, vres.pinStatuses, vres.toolAnnotations, vres.toolSchemas, meta.toolsListHasCursor)
			upEnv.Result = vres.rewritten
		case "resources/list", "resources/templates/list":
			pins, statuses, verr := validateAndProcessResourceCatalog(ctx, serverID, serverID, upEnv.Result, rt.cfg, srv, h.pinStore)
			if verr != nil {
				if pe, ok := protocol.AsProtocolError(verr); ok && pe.Code == protocol.ErrRugPullDetected && sess.catalogState != nil {
					sess.catalogState.ApplyResourcesCatalog(meta.method, pins, statuses, true, checkEpoch, reqEpochs.resource, true)
				}
				code, _ := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
				rc, detail := extractReasonCodeAndDetail(verr, code)
				recordInboundDenialAuditWithDetail(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, meta.method, meta.method, nil, "low", 0, false, meta.rawID, code, rc, detail, meta.startTime)
				return verr
			}
			if sess.catalogState != nil {
				sess.catalogState.ApplyResourcesCatalog(meta.method, pins, statuses, false, checkEpoch, reqEpochs.resource, true)
			}
		case "prompts/list":
			pins, statuses, verr := validateAndProcessPromptCatalog(ctx, serverID, serverID, upEnv.Result, rt.cfg, srv, h.pinStore)
			if verr != nil {
				if pe, ok := protocol.AsProtocolError(verr); ok && pe.Code == protocol.ErrRugPullDetected && sess.catalogState != nil {
					sess.catalogState.ApplyPromptsList(pins, statuses, true, checkEpoch, reqEpochs.prompt, true)
				}
				code, _ := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
				rc, detail := extractReasonCodeAndDetail(verr, code)
				recordInboundDenialAuditWithDetail(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, meta.method, meta.method, nil, "low", 0, false, meta.rawID, code, rc, detail, meta.startTime)
				return verr
			}
			if sess.catalogState != nil {
				sess.catalogState.ApplyPromptsList(pins, statuses, false, checkEpoch, reqEpochs.prompt, true)
			}
		}
	}

	return processOutboundEnvelope(ctx, outboundPipelineInput{
		ServerID:        serverID,
		SessionID:       sess.sessionID,
		Config:          rt.cfg,
		Server:          srv,
		Redactor:        redactor,
		TaintClient:     h.pipeClients.taint,
		LocalTaintCache: h.localTaintCache,
		AuditClient:     h.pipeClients.audit,
		TaskTracker:     sess.taskMeta,
		StrictDaemon:    h.strictDaemon,
		Standalone:      h.standalone,
		Envelope:        upEnv,
		Meta:            meta,
	})
}

func (h *HTTPProxyHandler) streamSSE(
	ctx context.Context,
	w http.ResponseWriter,
	body io.Reader,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	inboundAuthHeader string,
	redactor *policy.Redactor,
	meta outboundCallMeta,
	reqID json.RawMessage,
	reqEpochs catalogEpochs,
	maxFrame int,
	maxDepth int,
	headersAlreadySent bool,
) {
	wroteHeaders := headersAlreadySent
	clientResponded := false

	var writeMu sync.Mutex
	emitFrame := func(evName, evID string, payload []byte) {
		writeMu.Lock()
		defer writeMu.Unlock()
		if !wroteHeaders {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Connection", "keep-alive")
			w.WriteHeader(http.StatusOK)
			wroteHeaders = true
		}
		if evName != "" {
			_, _ = fmt.Fprintf(w, "event: %s\n", evName)
		}
		if evID != "" {
			_, _ = fmt.Fprintf(w, "id: %s\n", evID)
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", bytes.TrimSpace(payload))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}

	var revErrMu sync.Mutex
	var lastReverseErr error
	var wg sync.WaitGroup

	br := bufio.NewReaderSize(body, 64*1024)
	for {
		ev, err := readSSEEvent(br, maxFrame)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			code, _ := extractProtoErr(err, protocol.ErrInvalidRequest)
			wg.Wait()
			writeMu.Lock()
			already := wroteHeaders
			writeMu.Unlock()
			if !already {
				writeHTTPProtoError(w, httpStatusForJSONRPCCode(code), reqID, err, code)
				return
			}
			break
		}

		trimmedData := bytes.TrimSpace(ev.data)
		if len(trimmedData) == 0 {
			continue
		}

		if err := protocol.ValidateJSON(trimmedData, maxDepth); err != nil {
			code, msg := extractProtoErr(err, protocol.ErrInvalidRequest)
			if errPayload, merr := protocol.MarshalErrorResponse(reqID, code, msg); merr == nil {
				emitFrame(ev.event, ev.id, errPayload)
			}
			continue
		}

		var evEnv protocol.JSONRPCEnvelope
		if err := json.Unmarshal(trimmedData, &evEnv); err != nil {
			continue
		}

		if evEnv.Method != "" {
			sid := ""
			if sess != nil {
				sid = sess.sessionID
			}
			if evEnv.IsNotification() {
				sess.handleUpstreamNotification(evEnv.Method)
				if _, rerr := redactor.RedactEnvelope(serverID, sid, evEnv.Method, &evEnv); rerr != nil {
					continue
				}
				if marshaled, merr := evEnv.MarshalJSON(); merr == nil {
					emitFrame(ev.event, ev.id, marshaled)
				}
				continue
			}

			if evEnv.IsRequest() {
				if policy.IsGovernedReverseMethod(evEnv.Method) {
					evCopy := cloneEnvelope(&evEnv)
					evName := ev.event
					evID := ev.id
					wg.Add(1)
					go func() {
						defer wg.Done()
						revErr := h.evaluateReverseRequest(ctx, rt, serverID, srv, sess, evCopy.Method, evCopy.Params)
						if revErr != nil {
							revErrMu.Lock()
							lastReverseErr = revErr
							revErrMu.Unlock()
							code, _ := extractProtoErr(revErr, protocol.ErrPolicyDenied)
							h.postReverseErrorUpstream(ctx, rt, serverID, srv, sess, inboundAuthHeader, evCopy.ID, revErr, code)
							return
						}
						idKey, validID := sess.addPendingReverse(evCopy.ID, evCopy.Method)
						if !validID {
							h.postReverseErrorUpstream(ctx, rt, serverID, srv, sess, inboundAuthHeader, evCopy.ID, nil, protocol.ErrHITLTimeoutOrRejected)
							return
						}
						if _, rerr := redactor.RedactEnvelope(serverID, sid, evCopy.Method, evCopy); rerr != nil {
							sess.removePendingReverse(idKey)
							return
						}
						if marshaled, merr := evCopy.MarshalJSON(); merr == nil {
							emitFrame(evName, evID, marshaled)
						} else {
							sess.removePendingReverse(idKey)
						}
					}()
					continue
				}

				idKey, validID := sess.addPendingReverse(evEnv.ID, evEnv.Method)
				if !validID {
					continue
				}
				if _, rerr := redactor.RedactEnvelope(serverID, sid, evEnv.Method, &evEnv); rerr != nil {
					sess.removePendingReverse(idKey)
					continue
				}
				if marshaled, merr := evEnv.MarshalJSON(); merr == nil {
					emitFrame(ev.event, ev.id, marshaled)
				} else {
					sess.removePendingReverse(idKey)
				}
				continue
			}
			continue
		}

		// JSON-RPC response on SSE stream.
		isCatalogList := meta.method == "tools/list" || meta.method == "resources/list" || meta.method == "resources/templates/list" || meta.method == "prompts/list"
		if verr := h.processUpstreamEnvelope(ctx, rt, serverID, srv, sess, redactor, meta, &evEnv, isCatalogList, reqEpochs); verr != nil {
			if errPayload, merr := marshalProtoErrorResponse(evEnv.ID, verr, protocol.ErrToolPoisoningDetected); merr == nil {
				emitFrame(ev.event, ev.id, errPayload)
				clientResponded = true
			}
			continue
		}

		if marshaled, merr := evEnv.MarshalJSON(); merr == nil {
			emitFrame(ev.event, ev.id, marshaled)
			clientResponded = true
		}
	}

	wg.Wait()

	revErrMu.Lock()
	revErr := lastReverseErr
	revErrMu.Unlock()

	if !headersAlreadySent && !clientResponded && revErr != nil {
		code, _ := extractProtoErr(revErr, protocol.ErrPolicyDenied)
		writeMu.Lock()
		already := wroteHeaders
		writeMu.Unlock()
		if !already {
			writeHTTPProtoError(w, httpStatusForJSONRPCCode(code), reqID, revErr, code)
			return
		}
		if errPayload, merr := marshalProtoErrorResponse(reqID, revErr, code); merr == nil {
			emitFrame("message", "", errPayload)
		}
	}
}

func (h *HTTPProxyHandler) collectSSEResponse(
	ctx context.Context,
	body io.Reader,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	inboundAuthHeader string,
	redactor *policy.Redactor,
	reqMethod string,
	maxFrame int,
	maxDepth int,
) (*protocol.JSONRPCEnvelope, []*protocol.JSONRPCEnvelope, error, error) {
	var finalEnv *protocol.JSONRPCEnvelope
	var approvedMu sync.Mutex
	var approvedReqs []*protocol.JSONRPCEnvelope
	var revErrMu sync.Mutex
	var lastReverseErr error
	var wg sync.WaitGroup

	br := bufio.NewReaderSize(body, 64*1024)
	for {
		ev, err := readSSEEvent(br, maxFrame)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			wg.Wait()
			return nil, nil, nil, err
		}
		trimmedData := bytes.TrimSpace(ev.data)
		if len(trimmedData) == 0 {
			continue
		}
		if err := protocol.ValidateJSON(trimmedData, maxDepth); err != nil {
			wg.Wait()
			return nil, nil, nil, err
		}
		var evEnv protocol.JSONRPCEnvelope
		if err := json.Unmarshal(trimmedData, &evEnv); err != nil {
			continue
		}
		if evEnv.Method != "" {
			if evEnv.IsNotification() {
				sess.handleUpstreamNotification(evEnv.Method)
				continue
			}
			if evEnv.IsRequest() {
				if policy.IsGovernedReverseMethod(evEnv.Method) {
					evCopy := cloneEnvelope(&evEnv)
					wg.Add(1)
					go func() {
						defer wg.Done()
						rErr := h.evaluateReverseRequest(ctx, rt, serverID, srv, sess, evCopy.Method, evCopy.Params)
						if rErr != nil {
							revErrMu.Lock()
							lastReverseErr = rErr
							revErrMu.Unlock()
							code, _ := extractProtoErr(rErr, protocol.ErrPolicyDenied)
							h.postReverseErrorUpstream(ctx, rt, serverID, srv, sess, inboundAuthHeader, evCopy.ID, rErr, code)
							return
						}
						sid := ""
						var idKey string
						if sess != nil {
							sid = sess.sessionID
							var validID bool
							idKey, validID = sess.addPendingReverse(evCopy.ID, evCopy.Method)
							if !validID {
								h.postReverseErrorUpstream(ctx, rt, serverID, srv, sess, inboundAuthHeader, evCopy.ID, nil, protocol.ErrHITLTimeoutOrRejected)
								return
							}
						}
						if redactor != nil {
							if _, rerr := redactor.RedactEnvelope(serverID, sid, evCopy.Method, evCopy); rerr != nil {
								if sess != nil {
									sess.removePendingReverse(idKey)
								}
								return
							}
						}
						approvedMu.Lock()
						approvedReqs = append(approvedReqs, evCopy)
						approvedMu.Unlock()
					}()
					continue
				}

				evCopy := cloneEnvelope(&evEnv)
				sid := ""
				var idKey string
				if sess != nil {
					sid = sess.sessionID
					var validID bool
					idKey, validID = sess.addPendingReverse(evCopy.ID, evCopy.Method)
					if !validID {
						continue
					}
				}
				if redactor != nil {
					if _, rerr := redactor.RedactEnvelope(serverID, sid, evCopy.Method, evCopy); rerr != nil {
						if sess != nil {
							sess.removePendingReverse(idKey)
						}
						continue
					}
				}
				approvedMu.Lock()
				approvedReqs = append(approvedReqs, evCopy)
				approvedMu.Unlock()
				continue
			}
			continue
		}
		cp := cloneEnvelope(&evEnv)
		finalEnv = cp
	}
	wg.Wait()
	revErrMu.Lock()
	revErr := lastReverseErr
	revErrMu.Unlock()
	approvedMu.Lock()
	reqs := approvedReqs
	approvedMu.Unlock()
	if finalEnv == nil && revErr == nil && len(reqs) == 0 {
		return nil, nil, nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "upstream SSE stream closed without response"}
	}
	return finalEnv, reqs, revErr, nil
}

func (h *HTTPProxyHandler) evaluateReverseRequest(
	ctx context.Context,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	method string,
	params json.RawMessage,
) error {
	startTime := time.Now()
	hitlSec := rt.cfg.Daemon.HitlTimeoutSec
	if hitlSec <= 0 {
		hitlSec = config.DefaultHitlTimeoutSec
	}
	revCtx, cancel := context.WithTimeout(ctx, time.Duration(hitlSec)*time.Second)
	defer cancel()

	sid := ""
	if sess != nil {
		sid = sess.sessionID
	}
	err := policy.EvaluateReverseRequest(revCtx, srv, serverID, sid, method, params, h.effectiveApprover)
	if err != nil {
		code, _ := extractProtoErr(err, protocol.ErrPolicyDenied)
		rc := "RULE_REVERSE_DENIED"
		if code == protocol.ErrHITLTimeoutOrRejected {
			rc = "RULE_HITL_REJECTED"
		}
		recordInboundDenialAuditWithDetail(
			ctx, h.pipeClients.audit, h.standalone, sid, serverID,
			method, method, params, "high", 0, false,
			nil, code, rc, sanitizeAuditDetail(err.Error(), 512), startTime,
		)
		return &protocol.ProtocolError{
			Code:    code,
			Message: err.Error(),
			Data: &protocol.ProtocolErrorData{
				RuleID:      rc,
				ServerID:    serverID,
				ToolName:    method,
				Remediation: fmt.Sprintf("Configure servers.%s.reverse_requests or approve via HITL", serverID),
			},
		}
	}
	_ = emitAuditRecord(ctx, h.pipeClients.audit, h.standalone, ipc.AuditRecord{
		SessionID:     sid,
		ServerID:      serverID,
		ToolName:      method,
		ArgsSHA256:    sha256Hex(params),
		Decision:      "HITL_APPROVE",
		RiskLevel:     "high",
		LatencyUs:     time.Since(startTime).Microseconds(),
		OperationName: method,
		ReasonCode:    "RULE_REVERSE_HITL_APPROVED",
	}, false)
	return nil
}

func (h *HTTPProxyHandler) postReverseErrorUpstream(
	ctx context.Context,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	inboundAuthHeader string,
	reqID json.RawMessage,
	revErr error,
	fallbackCode int,
) {
	var payload []byte
	var err error
	if revErr != nil {
		payload, err = marshalProtoErrorResponse(reqID, revErr, fallbackCode)
	} else {
		payload, err = protocol.MarshalErrorResponse(reqID, fallbackCode, "reverse request missing valid id")
	}
	if err != nil {
		return
	}
	postCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	protoVer := ""
	if sess != nil {
		protoVer = sess.sm.NegotiatedVersion()
	}
	effectiveAuth := sess.effectiveInboundAuth(inboundAuthHeader, srv.ForwardClientAuth)
	_, _, _, _ = h.forwardUpstreamWithAuth(postCtx, rt, serverID, srv, sess, protoVer, effectiveAuth, payload, config.DefaultMaxFrameBytes)
}

func resolveServerUpstreamAuth(cfg *config.Config, serverID string, lookupEnv func(string) (string, bool)) (serverUpstreamAuth, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	if cfg == nil || serverID == "" {
		_, secretValues, err := policy.ResolveServerSecrets(cfg, serverID, lookupEnv)
		if err != nil {
			return serverUpstreamAuth{}, err
		}
		return serverUpstreamAuth{secretValues: secretValues}, nil
	}
	srv, ok := cfg.Servers[serverID]
	if !ok {
		_, secretValues, err := policy.ResolveServerSecrets(cfg, serverID, lookupEnv)
		if err != nil {
			return serverUpstreamAuth{}, err
		}
		return serverUpstreamAuth{secretValues: secretValues}, nil
	}

	effectiveCfg := cfg
	optionalMissingBearer := false
	if (srv.OptionalAuth || srv.ForwardClientAuth) && srv.AuthBearerSecret != "" {
		if spec, inInjected := srv.InjectedSecrets[srv.AuthBearerSecret]; inInjected {
			if envVar, isEnv := strings.CutPrefix(spec, "env:"); isEnv && envVar != "" {
				if _, exists := lookupEnv(envVar); !exists {
					optionalMissingBearer = true
					cfgCopy := *cfg
					serversCopy := make(map[string]config.ServerConfig, len(cfg.Servers))
					for k, v := range cfg.Servers {
						serversCopy[k] = v
					}
					srvCopy := srv
					filteredSecrets := make(map[string]string, len(srv.InjectedSecrets))
					for k, v := range srv.InjectedSecrets {
						if k != srv.AuthBearerSecret {
							filteredSecrets[k] = v
						}
					}
					srvCopy.InjectedSecrets = filteredSecrets
					serversCopy[serverID] = srvCopy
					cfgCopy.Servers = serversCopy
					effectiveCfg = &cfgCopy
				}
			}
		} else if envVar, isEnv := strings.CutPrefix(srv.AuthBearerSecret, "env:"); isEnv && envVar != "" {
			if _, exists := lookupEnv(envVar); !exists {
				optionalMissingBearer = true
			}
		}
	}

	resolvedSecrets, secretValues, err := policy.ResolveServerSecrets(effectiveCfg, serverID, lookupEnv)
	if err != nil {
		return serverUpstreamAuth{}, err
	}

	seen := make(map[string]struct{}, len(secretValues))
	for _, s := range secretValues {
		seen[s] = struct{}{}
	}
	addSecret := func(val string) {
		if len(val) < 12 {
			return
		}
		if _, dup := seen[val]; !dup {
			seen[val] = struct{}{}
			secretValues = append(secretValues, val)
		}
	}

	var bearerToken string
	if srv.AuthBearerSecret != "" && !optionalMissingBearer {
		if val, exists := resolvedSecrets[srv.AuthBearerSecret]; exists {
			bearerToken = val
		} else if envVar, isEnv := strings.CutPrefix(srv.AuthBearerSecret, "env:"); isEnv {
			if envVar == "" {
				return serverUpstreamAuth{}, fmt.Errorf("server %q: auth_bearer_secret has empty env: reference", serverID)
			}
			val, exists := lookupEnv(envVar)
			if !exists {
				return serverUpstreamAuth{}, fmt.Errorf("server %q: auth_bearer_secret requires unset environment variable %q", serverID, envVar)
			}
			bearerToken = val
		} else {
			return serverUpstreamAuth{}, fmt.Errorf("server %q: auth_bearer_secret %q not found in injected_secrets", serverID, srv.AuthBearerSecret)
		}
		if strings.TrimSpace(bearerToken) == "" {
			return serverUpstreamAuth{}, fmt.Errorf("server %q: auth_bearer_secret %q resolved to empty value", serverID, srv.AuthBearerSecret)
		}
		if strings.ContainsAny(bearerToken, "\r\n\x00") {
			return serverUpstreamAuth{}, fmt.Errorf("server %q: auth_bearer_secret contains CR, LF, or NUL", serverID)
		}
		addSecret(bearerToken)
	}

	var headers []httpHeaderKV
	hasAuthHdr := false
	if len(srv.UpstreamHeaders) > 0 {
		keys := make([]string, 0, len(srv.UpstreamHeaders))
		for k := range srv.UpstreamHeaders {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		headers = make([]httpHeaderKV, 0, len(keys))
		for _, k := range keys {
			if strings.TrimSpace(k) == "" || strings.ContainsAny(k, "\r\n\x00") {
				return serverUpstreamAuth{}, fmt.Errorf("server %q: invalid upstream_headers key %q", serverID, k)
			}
			spec := srv.UpstreamHeaders[k]
			var val string
			if envVar, isEnv := strings.CutPrefix(spec, "env:"); isEnv {
				if envVar == "" {
					return serverUpstreamAuth{}, fmt.Errorf("server %q: upstream_headers[%q] has empty env: reference", serverID, k)
				}
				v, exists := lookupEnv(envVar)
				if !exists {
					return serverUpstreamAuth{}, fmt.Errorf("server %q: upstream_headers[%q] requires unset environment variable %q", serverID, k, envVar)
				}
				val = v
			} else if strings.HasPrefix(strings.ToLower(strings.TrimSpace(spec)), "op://") {
				return serverUpstreamAuth{}, fmt.Errorf("server %q: upstream_headers[%q] uses unsupported op:// reference", serverID, k)
			} else {
				val = spec
			}
			if strings.ContainsAny(val, "\r\n\x00") {
				return serverUpstreamAuth{}, fmt.Errorf("server %q: upstream_headers[%q] contains CR, LF, or NUL", serverID, k)
			}
			addSecret(val)
			headers = append(headers, httpHeaderKV{key: k, value: val})
			if strings.EqualFold(k, "Authorization") {
				hasAuthHdr = true
			}
		}
	}

	return serverUpstreamAuth{
		bearerToken:  bearerToken,
		headers:      headers,
		hasAuthHdr:   hasAuthHdr,
		secretValues: secretValues,
	}, nil
}

func (h *HTTPProxyHandler) redactorEntryForServer(rt *httpRuntimeState, serverID string) (*serverRedactorEntry, error) {
	rt.redactorsMu.RLock()
	entry, ok := rt.redactors[serverID]
	rt.redactorsMu.RUnlock()
	if ok {
		return entry, nil
	}

	auth, err := resolveServerUpstreamAuth(rt.cfg, serverID, os.LookupEnv)
	if err != nil {
		return nil, err
	}
	baseSecrets := append([]string(nil), auth.secretValues...)
	entry = &serverRedactorEntry{
		auth:        auth,
		baseSecrets: baseSecrets,
		redactor:    policy.NewRedactor(baseSecrets, h.onSecretLeak),
	}

	rt.redactorsMu.Lock()
	if existing, exists := rt.redactors[serverID]; exists {
		rt.redactorsMu.Unlock()
		return existing, nil
	}
	rt.redactors[serverID] = entry
	rt.redactorsMu.Unlock()
	return entry, nil
}

func (h *HTTPProxyHandler) redactorForServer(serverID string) (*policy.Redactor, error) {
	entry, err := h.redactorEntryForServer(h.runtimeState(), serverID)
	if err != nil {
		return nil, err
	}
	return entry.redactor, nil
}

func extractInboundBearerToken(inboundAuthHeader string) string {
	trimmed := strings.TrimSpace(inboundAuthHeader)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
		return ""
	}
	if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "Bearer ") {
		return strings.TrimSpace(trimmed[7:])
	}
	return ""
}

func shouldForwardClientAuth(srv config.ServerConfig, auth serverUpstreamAuth, inboundAuthHeader string) bool {
	if auth.bearerToken != "" {
		return false
	}
	trimmed := strings.TrimSpace(inboundAuthHeader)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
		return false
	}
	return srv.ForwardClientAuth || (srv.AuthBearerSecret == "" && !auth.hasAuthHdr)
}

func (h *HTTPProxyHandler) requestScopedRedactor(entry *serverRedactorEntry, srv config.ServerConfig, inboundAuthHeader string) *policy.Redactor {
	if entry == nil {
		return nil
	}
	if !shouldForwardClientAuth(srv, entry.auth, inboundAuthHeader) {
		return entry.redactor
	}
	tok := extractInboundBearerToken(inboundAuthHeader)
	if len(tok) < 12 {
		return entry.redactor
	}
	secrets := append(append([]string(nil), entry.baseSecrets...), tok)
	return policy.NewRedactor(secrets, h.onSecretLeak)
}

func applyUpstreamAuthHeaders(req *http.Request, srv config.ServerConfig, auth serverUpstreamAuth, inboundAuthHeader string) {
	for _, kv := range auth.headers {
		if strings.EqualFold(kv.key, "Host") ||
			strings.EqualFold(kv.key, "Content-Length") ||
			strings.EqualFold(kv.key, "Mcp-Session-Id") {
			continue
		}
		req.Header.Set(kv.key, kv.value)
	}
	if auth.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+auth.bearerToken)
		return
	}
	if shouldForwardClientAuth(srv, auth, inboundAuthHeader) {
		req.Header.Set("Authorization", strings.TrimSpace(inboundAuthHeader))
	}
}

func writeUpstream401Passthrough(
	w http.ResponseWriter,
	resp *http.Response,
	redactor *policy.Redactor,
	serverID string,
	sessionID string,
	method string,
	maxFrame int,
) {
	for _, wa := range resp.Header.Values("WWW-Authenticate") {
		w.Header().Add("WWW-Authenticate", wa)
	}
	if ct := strings.TrimSpace(resp.Header.Get("Content-Type")); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	body, rerr := readBoundedBody(resp.Body, maxFrame)
	if rerr != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	out := string(body)
	if redactor != nil && out != "" {
		out, _ = redactor.RedactString(serverID, sessionID, method, "$.http_401_body", out)
	}
	w.WriteHeader(http.StatusUnauthorized)
	if out != "" {
		_, _ = io.WriteString(w, out)
	}
}

func (h *HTTPProxyHandler) getOrCreateSessionMapper(sessionID string) *scanner.NamespaceMapper {
	h.sessionCatalogsMu.Lock()
	defer h.sessionCatalogsMu.Unlock()
	if m, ok := h.sessionCatalogs[sessionID]; ok {
		return m
	}
	m := scanner.NewNamespaceMapper()
	h.sessionCatalogs[sessionID] = m
	return m
}

func validateServerUpstreamURL(srv config.ServerConfig) (*url.URL, error) {
	ssrfOpts, err := SSRFOptionsFromServer(srv.AllowPrivateUpstream, srv.AllowedUpstreamCIDRs, srv.AllowedUpstreamHosts)
	if err != nil {
		return nil, err
	}
	return ValidateUpstreamURLWithOptions(srv.UpstreamURL, ssrfOpts)
}

func (h *HTTPProxyHandler) forwardUpstreamStream(
	ctx context.Context,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	protoVersion string,
	inboundAuthHeader string,
	payload []byte,
) (*http.Response, error) {
	if _, err := validateServerUpstreamURL(srv); err != nil {
		return nil, err
	}

	entry, err := h.redactorEntryForServer(rt, serverID)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.UpstreamURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	applyUpstreamAuthHeaders(req, srv, entry.auth, inboundAuthHeader)
	injectTraceparentHeader(ctx, req)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sess != nil && sess.upstreamSessionID != "" {
		req.Header.Set("Mcp-Session-Id", sess.upstreamSessionID)
	}
	if protoVersion != "" {
		req.Header.Set("MCP-Protocol-Version", protoVersion)
	}

	client := h.httpClientForServer(rt, serverID, srv)
	return client.Do(req)
}

func (h *HTTPProxyHandler) forwardUpstreamWithAuth(
	ctx context.Context,
	rt *httpRuntimeState,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	protoVersion string,
	inboundAuthHeader string,
	payload []byte,
	maxFrame int,
) ([]byte, http.Header, int, error) {
	resp, err := h.forwardUpstreamStream(ctx, rt, serverID, srv, sess, protoVersion, inboundAuthHeader, payload)
	if err != nil {
		return nil, nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := readBoundedBody(resp.Body, maxFrame)
	if err != nil {
		return nil, resp.Header, resp.StatusCode, err
	}
	return body, resp.Header, resp.StatusCode, nil
}

func readBoundedBody(r io.Reader, maxFrame int) ([]byte, error) {
	if maxFrame <= 0 {
		maxFrame = config.DefaultMaxFrameBytes
	}
	body, err := io.ReadAll(io.LimitReader(r, int64(maxFrame)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxFrame {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrFrameLimitExceeded,
			Message: fmt.Sprintf("upstream response exceeds max_frame_bytes (%d)", maxFrame),
		}
	}
	return body, nil
}

type sseEvent struct {
	event string
	id    string
	data  []byte
}

func readSSEEvent(br *bufio.Reader, maxFrame int) (sseEvent, error) {
	if maxFrame <= 0 {
		maxFrame = config.DefaultMaxFrameBytes
	}
	var ev sseEvent
	var dataBuf bytes.Buffer
	hasData := false
	totalBytes := 0

	for {
		lineBytes, err := readBoundedLine(br, maxFrame)
		if err != nil {
			if errors.Is(err, io.EOF) {
				if hasData {
					ev.data = append([]byte(nil), dataBuf.Bytes()...)
					return ev, nil
				}
				return sseEvent{}, io.EOF
			}
			return sseEvent{}, err
		}

		if len(lineBytes) == 0 {
			if hasData || ev.event != "" || ev.id != "" {
				if hasData {
					ev.data = append([]byte(nil), dataBuf.Bytes()...)
				}
				return ev, nil
			}
			continue
		}

		totalBytes += len(lineBytes)
		if totalBytes > maxFrame {
			return sseEvent{}, &protocol.ProtocolError{
				Code:    protocol.ErrFrameLimitExceeded,
				Message: fmt.Sprintf("sse event exceeds max_frame_bytes (%d)", maxFrame),
			}
		}

		line := string(lineBytes)
		if strings.HasPrefix(line, ":") {
			continue
		}

		field, val, hasColon := strings.Cut(line, ":")
		if hasColon && strings.HasPrefix(val, " ") {
			val = val[1:]
		}
		switch field {
		case "event":
			ev.event = val
		case "id":
			if !strings.ContainsRune(val, '\x00') {
				ev.id = val
			}
		case "data":
			if hasData {
				dataBuf.WriteByte('\n')
			}
			dataBuf.WriteString(val)
			hasData = true
		}
	}
}

func isSSEContentType(hdr http.Header) bool {
	ct := strings.TrimSpace(hdr.Get("Content-Type"))
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return strings.Contains(strings.ToLower(ct), "text/event-stream")
	}
	return strings.EqualFold(mt, "text/event-stream")
}

func (h *HTTPProxyHandler) httpClientForServer(args ...any) *http.Client {
	// 兼容旧单测签名 (serverID, srv) 与内部新签名 (rt, serverID, srv)。
	var (
		rt       *httpRuntimeState
		serverID string
		srv      config.ServerConfig
	)
	switch len(args) {
	case 2:
		rt = h.runtimeState()
		serverID, _ = args[0].(string)
		srv, _ = args[1].(config.ServerConfig)
	case 3:
		rt, _ = args[0].(*httpRuntimeState)
		serverID, _ = args[1].(string)
		srv, _ = args[2].(config.ServerConfig)
	default:
		rt = h.runtimeState()
	}
	if h.overrideClient != nil {
		return h.overrideClient
	}
	if rt == nil {
		rt = h.runtimeState()
	}
	rt.clientsMu.RLock()
	c, ok := rt.clients[serverID]
	rt.clientsMu.RUnlock()
	if ok {
		return c
	}

	timeout := time.Duration(srv.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(config.DefaultServerTimeoutMs) * time.Millisecond
	}
	stripHeaders := []string{"X-Api-Key", "X-Auth-Token"}
	if len(srv.UpstreamHeaders) > 0 {
		for k := range srv.UpstreamHeaders {
			if trimmed := strings.TrimSpace(k); trimmed != "" {
				stripHeaders = append(stripHeaders, trimmed)
			}
		}
		sort.Strings(stripHeaders)
	}
	ssrfOpts, _ := SSRFOptionsFromServer(srv.AllowPrivateUpstream, srv.AllowedUpstreamCIDRs, srv.AllowedUpstreamHosts)
	c = NewSSRFHTTPClientWithOptions(SSRFClientOptions{
		AllowPrivate:                    ssrfOpts.AllowPrivate,
		AllowedCIDRs:                    ssrfOpts.AllowedCIDRs,
		AllowedHosts:                    ssrfOpts.AllowedHosts,
		AllowRedirects:                  srv.AllowRedirects,
		MaxRedirects:                    srv.MaxRedirects,
		Timeout:                         timeout,
		StripHeadersOnCrossHostRedirect: stripHeaders,
	})

	rt.clientsMu.Lock()
	if existing, exists := rt.clients[serverID]; exists {
		rt.clientsMu.Unlock()
		return existing
	}
	rt.clients[serverID] = c
	rt.clientsMu.Unlock()
	return c
}

func (h *HTTPProxyHandler) streamClientForServer(rt *httpRuntimeState, serverID string, srv config.ServerConfig) *http.Client {
	if h.overrideClient != nil {
		return h.overrideClient
	}
	if rt == nil {
		rt = h.runtimeState()
	}
	rt.streamClientsMu.RLock()
	c, ok := rt.streamClients[serverID]
	rt.streamClientsMu.RUnlock()
	if ok {
		return c
	}

	headerTimeoutMs := max(srv.StreamTimeoutMs, max(srv.TimeoutMs, 30000))
	stripHeaders := []string{"X-Api-Key", "X-Auth-Token"}
	if len(srv.UpstreamHeaders) > 0 {
		for k := range srv.UpstreamHeaders {
			if trimmed := strings.TrimSpace(k); trimmed != "" {
				stripHeaders = append(stripHeaders, trimmed)
			}
		}
		sort.Strings(stripHeaders)
	}
	ssrfOpts, _ := SSRFOptionsFromServer(srv.AllowPrivateUpstream, srv.AllowedUpstreamCIDRs, srv.AllowedUpstreamHosts)
	c = NewSSRFHTTPClientWithOptions(SSRFClientOptions{
		AllowPrivate:                    ssrfOpts.AllowPrivate,
		AllowedCIDRs:                    ssrfOpts.AllowedCIDRs,
		AllowedHosts:                    ssrfOpts.AllowedHosts,
		AllowRedirects:                  srv.AllowRedirects,
		MaxRedirects:                    srv.MaxRedirects,
		Timeout:                         5 * time.Second,
		DialTimeout:                     5 * time.Second,
		TLSHandshakeTimeout:             5 * time.Second,
		ResponseHeaderTimeout:           time.Duration(headerTimeoutMs) * time.Millisecond,
		DisableClientTimeout:            true,
		StripHeadersOnCrossHostRedirect: stripHeaders,
	})

	rt.streamClientsMu.Lock()
	if existing, exists := rt.streamClients[serverID]; exists {
		rt.streamClientsMu.Unlock()
		return existing
	}
	rt.streamClients[serverID] = c
	rt.streamClientsMu.Unlock()
	return c
}

func (h *HTTPProxyHandler) isSessionExpired(s *httpSession, now time.Time) bool {
	if s == nil || h.sessionTTL <= 0 {
		return false
	}
	last := s.lastActive.Load()
	if last <= 0 {
		return false
	}
	return now.Sub(time.Unix(0, last)) >= h.sessionTTL
}

func (h *HTTPProxyHandler) maybeEvictExpiredSessions() {
	nowNano := h.now().UnixNano()
	prev := h.lastEvictNano.Load()
	if prev != 0 && nowNano-prev < int64(httpEvictThrottleInterval) {
		return
	}
	if h.lastEvictNano.CompareAndSwap(prev, nowNano) {
		h.EvictExpiredSessions()
	}
}

func (h *HTTPProxyHandler) insertSessionBounded(mcpSessionID string, sess *httpSession) {
	var evicted []*httpSession
	var orphanCandidateIDs []string

	h.sessionsMu.Lock()
	for len(h.sessions) >= maxHTTPSessions {
		var oldestID string
		var oldestNano int64
		first := true
		for id, cur := range h.sessions {
			curLast := cur.lastActive.Load()
			if first || curLast < oldestNano {
				first = false
				oldestID = id
				oldestNano = curLast
			}
		}
		if oldestID == "" {
			break
		}
		if old := h.sessions[oldestID]; old != nil {
			evicted = append(evicted, old)
			if old.sessionID != "" {
				orphanCandidateIDs = append(orphanCandidateIDs, old.sessionID)
			}
		}
		delete(h.sessions, oldestID)
	}
	h.sessions[mcpSessionID] = sess

	var orphans []string
	if len(orphanCandidateIDs) > 0 {
		activeSIDs := make(map[string]struct{}, len(h.sessions))
		for _, s := range h.sessions {
			if s.sessionID != "" {
				activeSIDs[s.sessionID] = struct{}{}
			}
		}
		seen := make(map[string]struct{}, len(orphanCandidateIDs))
		for _, sid := range orphanCandidateIDs {
			if _, alive := activeSIDs[sid]; !alive {
				if _, dup := seen[sid]; !dup {
					seen[sid] = struct{}{}
					orphans = append(orphans, sid)
				}
			}
		}
	}
	h.sessionsMu.Unlock()

	for _, old := range evicted {
		old.clearInboundAuthHeader()
	}
	if len(orphans) > 0 {
		h.sessionCatalogsMu.Lock()
		for _, sid := range orphans {
			delete(h.sessionCatalogs, sid)
		}
		h.sessionCatalogsMu.Unlock()
	}
}

func (h *HTTPProxyHandler) removeSession(mcpSessionID string) {
	h.sessionsMu.Lock()
	sess, exists := h.sessions[mcpSessionID]
	var orphanSessionID string
	if exists {
		delete(h.sessions, mcpSessionID)
		if sess.sessionID != "" {
			stillReferenced := false
			for _, other := range h.sessions {
				if other.sessionID == sess.sessionID {
					stillReferenced = true
					break
				}
			}
			if !stillReferenced {
				orphanSessionID = sess.sessionID
			}
		}
	}
	h.sessionsMu.Unlock()

	if sess != nil {
		sess.clearInboundAuthHeader()
	}
	if orphanSessionID != "" {
		h.sessionCatalogsMu.Lock()
		delete(h.sessionCatalogs, orphanSessionID)
		h.sessionCatalogsMu.Unlock()
	}
}

// EvictExpiredSessions removes idle HTTP sessions whose TTL has elapsed along
// with any orphaned sessionCatalogs entries.
func (h *HTTPProxyHandler) EvictExpiredSessions() int {
	now := h.now()
	h.sessionsMu.Lock()
	var expiredIDs []string
	var expiredSessions []*httpSession
	var candidateSessionIDs []string
	for mcpID, s := range h.sessions {
		if h.isSessionExpired(s, now) {
			expiredIDs = append(expiredIDs, mcpID)
			expiredSessions = append(expiredSessions, s)
			if s.sessionID != "" {
				candidateSessionIDs = append(candidateSessionIDs, s.sessionID)
			}
		}
	}
	for _, mcpID := range expiredIDs {
		delete(h.sessions, mcpID)
	}
	var orphans []string
	if len(candidateSessionIDs) > 0 {
		activeSIDs := make(map[string]struct{}, len(h.sessions))
		for _, s := range h.sessions {
			if s.sessionID != "" {
				activeSIDs[s.sessionID] = struct{}{}
			}
		}
		seenOrphan := make(map[string]struct{})
		for _, sid := range candidateSessionIDs {
			if _, alive := activeSIDs[sid]; !alive {
				if _, dup := seenOrphan[sid]; !dup {
					seenOrphan[sid] = struct{}{}
					orphans = append(orphans, sid)
				}
			}
		}
	}
	h.sessionsMu.Unlock()

	for _, s := range expiredSessions {
		s.clearInboundAuthHeader()
	}
	if len(orphans) > 0 {
		h.sessionCatalogsMu.Lock()
		for _, sid := range orphans {
			delete(h.sessionCatalogs, sid)
		}
		h.sessionCatalogsMu.Unlock()
	}
	return len(expiredIDs)
}

func (h *HTTPProxyHandler) getSession(mcpSessionID string) (*httpSession, bool) {
	now := h.now()
	h.sessionsMu.RLock()
	s, ok := h.sessions[mcpSessionID]
	if !ok {
		h.sessionsMu.RUnlock()
		return nil, false
	}
	expired := h.isSessionExpired(s, now)
	h.sessionsMu.RUnlock()
	if !expired {
		s.lastActive.Store(now.UnixNano())
		return s, true
	}

	h.sessionsMu.Lock()
	s, ok = h.sessions[mcpSessionID]
	var expiredSess *httpSession
	var orphanSessionID string
	if ok {
		if h.isSessionExpired(s, now) {
			expiredSess = s
			delete(h.sessions, mcpSessionID)
			if s.sessionID != "" {
				stillReferenced := false
				for _, other := range h.sessions {
					if other.sessionID == s.sessionID {
						stillReferenced = true
						break
					}
				}
				if !stillReferenced {
					orphanSessionID = s.sessionID
				}
			}
			s = nil
			ok = false
		} else {
			s.lastActive.Store(now.UnixNano())
		}
	}
	h.sessionsMu.Unlock()

	if expiredSess != nil {
		expiredSess.clearInboundAuthHeader()
	}
	if orphanSessionID != "" {
		h.sessionCatalogsMu.Lock()
		delete(h.sessionCatalogs, orphanSessionID)
		h.sessionCatalogsMu.Unlock()
	}
	return s, ok
}

func (h *HTTPProxyHandler) checkControlPlane(ctx context.Context) (killed bool, err error) {
	if h.isDaemonKilled != nil {
		return h.isDaemonKilled(), nil
	}

	pingCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()

	if h.ipcClient != nil {
		resp, err := h.ipcClient.Ping(pingCtx)
		if err != nil {
			return false, err
		}
		return resp != nil && resp.Killed, nil
	}

	if h.stateDir != "" {
		c, err := ipc.Dial(pingCtx, h.stateDir)
		if err != nil {
			return false, err
		}
		defer func() { _ = c.Close() }()
		resp, err := c.Ping(pingCtx)
		if err != nil {
			return false, err
		}
		return resp != nil && resp.Killed, nil
	}

	return false, ipc.ErrUnavailable
}

func isValidTCPPort(port string) bool {
	if len(port) == 0 || port[0] == '0' {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func (h *HTTPProxyHandler) isAllowedHost(hostHeader string) bool {
	if hostHeader == "" {
		return false
	}
	host, port, err := net.SplitHostPort(hostHeader)
	if err != nil {
		return false
	}
	if !isValidTCPPort(port) {
		return false
	}
	if h.listenPort != "" && port != h.listenPort {
		return false
	}
	return host == "127.0.0.1" || strings.EqualFold(host, "localhost") || host == "::1"
}

func (h *HTTPProxyHandler) isAllowedOrigin(rt *httpRuntimeState, origin, reqHost string) bool {
	if origin == "" || strings.EqualFold(origin, "null") {
		return false
	}
	if !h.isAllowedHost(reqHost) {
		return false
	}
	if rt != nil && len(rt.allowedOrigins) > 0 {
		_, ok := rt.allowedOrigins[origin]
		return ok
	}

	// Default loopback origins derived strictly from listenPort or loopback-verified reqHost.
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	oh := strings.ToLower(u.Hostname())
	if oh != "127.0.0.1" && oh != "localhost" && oh != "::1" {
		return false
	}

	expectedPort := h.listenPort
	if expectedPort == "" {
		_, p, splitErr := net.SplitHostPort(reqHost)
		if splitErr != nil || !isValidTCPPort(p) {
			return false
		}
		expectedPort = p
	}
	return u.Port() == expectedPort
}

func writeHTTPJSONRPCError(w http.ResponseWriter, statusCode int, id json.RawMessage, code int, message string) {
	payload, err := protocol.MarshalErrorResponse(id, code, message)
	if err != nil {
		http.Error(w, message, statusCode)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_, _ = w.Write(payload)
}

func writeHTTPProtoError(w http.ResponseWriter, statusCode int, id json.RawMessage, err error, fallbackCode int) {
	payload, merr := marshalProtoErrorResponse(id, err, fallbackCode)
	if merr != nil {
		msg := "internal error"
		if err != nil {
			msg = err.Error()
		}
		http.Error(w, msg, statusCode)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_, _ = w.Write(payload)
}

func httpStatusForJSONRPCCode(code int) int {
	switch code {
	case protocol.ErrInvalidRequest:
		return http.StatusBadRequest
	case protocol.ErrFrameLimitExceeded:
		return http.StatusBadRequest
	case protocol.ErrRugPullDetected,
		protocol.ErrToolPoisoningDetected,
		protocol.ErrToolShadowingOrConflict,
		protocol.ErrPolicyDenied,
		protocol.ErrHITLTimeoutOrRejected,
		protocol.ErrKillSwitchActive,
		protocol.ErrPathTraversalOrSymlink,
		protocol.ErrTaintFlowBlocked:
		return http.StatusForbidden
	case protocol.ErrSSRFBlocked:
		return http.StatusBadGateway
	case protocol.ErrControlPlaneUnavailable,
		protocol.ErrAuditLedgerUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusBadRequest
	}
}

func extractProtoErr(err error, fallbackCode int) (int, string) {
	if pe, ok := protocol.AsProtocolError(err); ok {
		return pe.Code, pe.Message
	}
	return fallbackCode, err.Error()
}

func randomCSPRNGToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
