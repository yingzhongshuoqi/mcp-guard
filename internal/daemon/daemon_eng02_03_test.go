package daemon

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/observability"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/proxy"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

type testDaemonAuditClient struct {
	dPtr *atomic.Pointer[Daemon]
}

func (c *testDaemonAuditClient) RecordAudit(ctx context.Context, rec ipc.AuditRecord, syncWrite bool) error {
	if c == nil || c.dPtr == nil {
		return nil
	}
	d := c.dPtr.Load()
	if d == nil {
		return nil
	}
	_, _, err := d.RecordAudit(ctx, rec, syncWrite)
	return err
}

func TestDaemonENG03_StartupEnvResolutionFailClosedAndInvalidTLS(t *testing.T) {
	t.Run("unset_mcp_auth_token_env_fails_closed", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Daemon.Listen = "127.0.0.1:0"
		cfg.Daemon.MCPAuthToken = "env:WARDCAGE_UNSET_MCP_AUTH_TOK"
		d, err := New(Options{Config: cfg, StateDir: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = d.Close() }()
		if err := d.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "mcp_auth_token") {
			t.Fatalf("expected mcp_auth_token startup failure, got %v", err)
		}
	})

	t.Run("unset_otel_header_env_fails_closed", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Daemon.Listen = "127.0.0.1:0"
		cfg.Observability.OtelHeaders = map[string]string{
			"Authorization": "env:WARDCAGE_UNSET_OTEL_HDR",
		}
		d, err := New(Options{Config: cfg, StateDir: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = d.Close() }()
		if err := d.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "otel_headers") {
			t.Fatalf("expected otel_headers startup failure, got %v", err)
		}
	})

	t.Run("unset_webhook_secret_env_fails_closed", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Daemon.Listen = "127.0.0.1:0"
		cfg.Observability.WebhookAlerts = config.WebhookAlertsConfig{
			Enabled:      true,
			Endpoint:     "http://127.0.0.1:9999/hook",
			AllowPrivate: true,
			Secret:       "env:WARDCAGE_UNSET_WEBHOOK_SECRET",
		}
		d, err := New(Options{Config: cfg, StateDir: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = d.Close() }()
		if err := d.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "webhook_alerts.secret") {
			t.Fatalf("expected webhook_alerts.secret startup failure, got %v", err)
		}
	})

	t.Run("invalid_otel_tls_fails_startup", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Daemon.Listen = "127.0.0.1:0"
		cfg.Observability.OtelEndpoint = "https://127.0.0.1:4318/v1/traces"
		cfg.Observability.OtelTLS = config.OtelTLSConfig{
			CAFile: filepath.Join(t.TempDir(), "missing-ca.pem"),
		}
		d, err := New(Options{Config: cfg, StateDir: t.TempDir()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = d.Close() }()
		if err := d.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "otlp exporter") {
			t.Fatalf("expected OTLP TLS startup failure, got %v", err)
		}
	})
}

func TestDaemonENG03_MCPAuthTokenAndTraceparentPropagation(t *testing.T) {
	const (
		gatewayToken  = "wc-gw-auth-" + "local-token-01"
		upstreamToken = "wc-up-auth-" + "remote-token-02"
	)

	type capturedUpstreamReq struct {
		AuthHeader  string
		XTokenHdr   string
		Traceparent string
		Method      string
	}
	var capMu sync.Mutex
	var captured []capturedUpstreamReq

	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env protocol.JSONRPCEnvelope
		_ = json.Unmarshal(body, &env)

		capMu.Lock()
		captured = append(captured, capturedUpstreamReq{
			AuthHeader:  r.Header.Get("Authorization"),
			XTokenHdr:   r.Header.Get("X-WardCage-MCP-Token"),
			Traceparent: r.Header.Get("traceparent"),
			Method:      env.Method,
		})
		capMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "up-sess-1")
		switch env.Method {
		case "initialize":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"mock","version":"1.0"}}}`))
		case "tools/list":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo","description":"Echo text","inputSchema":{"type":"object","properties":{"msg":{"type":"string"}}}}]}}`))
		case "tools/call":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"ok"}]}}`))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":99,"result":{}}`))
		}
	}))
	defer upstreamSrv.Close()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Daemon.MCPAuthToken = "env:WARDCAGE_TEST_MCP_GW_TOKEN"
	cfg.Security.NamespacePrefix = false
	cfg.Servers["mock"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstreamSrv.URL,
		AllowPrivateUpstream: true,
		ForwardClientAuth:    true,
		TrustOnFirstUse:      true,
		AllowTools: []config.AllowToolConfig{
			{Name: "echo", RiskLevel: "low"},
		},
	}

	t.Setenv("WARDCAGE_TEST_MCP_GW_TOKEN", gatewayToken)

	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "mcp_auth_trace.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	var dPtr atomic.Pointer[Daemon]
	mcpHandler := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
		Config:       cfg,
		Standalone:   false,
		StrictDaemon: false,
		PinStore:     scanner.NewMemoryPinStore(),
		AuditClient:  &testDaemonAuditClient{dPtr: &dPtr},
		IsDaemonKilled: func() bool {
			if d := dPtr.Load(); d != nil {
				return d.IsKilled()
			}
			return false
		},
		OnActiveRequestChange: func(delta int64) {
			if d := dPtr.Load(); d != nil {
				d.OnActiveRequestChange(delta)
			}
		},
	})

	d, err := New(Options{
		Config:     cfg,
		StateDir:   stateDir,
		ListenAddr: "127.0.0.1:0",
		Store:      st,
		MCPHandler: mcpHandler,
	})
	if err != nil {
		t.Fatalf("New daemon: %v", err)
	}
	dPtr.Store(d)
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("Start daemon: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	httpClient := &http.Client{Timeout: 5 * time.Second}
	mcpURL := d.BaseURL() + "/mcp/mock"

	// 1. Missing and wrong tokens return 401 with WWW-Authenticate.
	for _, tc := range []struct {
		name string
		auth string
		xtok string
	}{
		{name: "no_token"},
		{name: "wrong_bearer", auth: "Bearer wrong-token"},
		{name: "wrong_x_header", xtok: "wrong-token"},
	} {
		req, _ := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`))
		req.Header.Set("Content-Type", "application/json")
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		if tc.xtok != "" {
			req.Header.Set("X-WardCage-MCP-Token", tc.xtok)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s request: %v", tc.name, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s status = %d, want 401", tc.name, resp.StatusCode)
		}
		if wa := resp.Header.Get("WWW-Authenticate"); !strings.Contains(wa, `Bearer realm="wardcage"`) {
			t.Fatalf("%s WWW-Authenticate = %q, want Bearer realm=\"wardcage\"", tc.name, wa)
		}
	}

	// 2. Bearer gateway token succeeds, is stripped before upstream even with forward_client_auth=true,
	// and propagates W3C traceparent.
	const inboundTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const inboundParentSpanID = "00f067aa0ba902b7"
	inboundTraceparent := "00-" + inboundTraceID + "-" + inboundParentSpanID + "-01"

	initReq, _ := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`))
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Authorization", "Bearer "+gatewayToken)
	initReq.Header.Set("traceparent", inboundTraceparent)
	initResp, err := httpClient.Do(initReq)
	if err != nil {
		t.Fatalf("init with Bearer gatewayToken: %v", err)
	}
	_ = initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("init status = %d, want 200", initResp.StatusCode)
	}
	mcpSessID := initResp.Header.Get("Mcp-Session-Id")
	if mcpSessID == "" {
		t.Fatal("expected non-empty Mcp-Session-Id")
	}

	initNotifReq, _ := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	initNotifReq.Header.Set("Content-Type", "application/json")
	initNotifReq.Header.Set("Mcp-Session-Id", mcpSessID)
	initNotifReq.Header.Set("Authorization", "Bearer "+gatewayToken)
	initNotifResp, err := httpClient.Do(initNotifReq)
	if err != nil {
		t.Fatalf("notifications/initialized: %v", err)
	}
	_ = initNotifResp.Body.Close()
	if initNotifResp.StatusCode != http.StatusAccepted {
		t.Fatalf("notifications/initialized status = %d, want 202", initNotifResp.StatusCode)
	}

	// 3. X-WardCage-MCP-Token + separate upstream Authorization preserves upstream Bearer token
	// while stripping X-WardCage-MCP-Token, and propagates traceparent into AuditRecord.
	listReq, _ := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	listReq.Header.Set("Content-Type", "application/json")
	listReq.Header.Set("Mcp-Session-Id", mcpSessID)
	listReq.Header.Set("X-WardCage-MCP-Token", gatewayToken)
	listReq.Header.Set("Authorization", "Bearer "+upstreamToken)
	listResp, err := httpClient.Do(listReq)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	listRespBody, _ := io.ReadAll(listResp.Body)
	_ = listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("tools/list status = %d, want 200: %s", listResp.StatusCode, string(listRespBody))
	}

	callReq, _ := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"hello"}}}`))
	callReq.Header.Set("Content-Type", "application/json")
	callReq.Header.Set("Mcp-Session-Id", mcpSessID)
	callReq.Header.Set("X-WardCage-MCP-Token", gatewayToken)
	callReq.Header.Set("Authorization", "Bearer "+upstreamToken)
	callReq.Header.Set("traceparent", inboundTraceparent)
	callResp, err := httpClient.Do(callReq)
	if err != nil {
		t.Fatalf("tools/call: %v", err)
	}
	callRespBody, _ := io.ReadAll(callResp.Body)
	_ = callResp.Body.Close()
	if callResp.StatusCode != http.StatusOK {
		t.Fatalf("tools/call status = %d, want 200: %s", callResp.StatusCode, string(callRespBody))
	}

	capMu.Lock()
	reqs := append([]capturedUpstreamReq(nil), captured...)
	capMu.Unlock()
	if len(reqs) != 4 {
		t.Fatalf("expected 4 upstream requests, got %d", len(reqs))
	}
	// Request 0 (initialize with Authorization: Bearer gatewayToken): Authorization MUST NOT leak upstream!
	if reqs[0].AuthHeader != "" || reqs[0].XTokenHdr != "" {
		t.Fatalf("gateway token leaked upstream on req 0: auth=%q xtok=%q", reqs[0].AuthHeader, reqs[0].XTokenHdr)
	}
	// Request 3 (tools/call with X-WardCage-MCP-Token + separate upstream Authorization):
	if reqs[3].XTokenHdr != "" {
		t.Fatalf("X-WardCage-MCP-Token leaked upstream: %q", reqs[3].XTokenHdr)
	}
	if reqs[3].AuthHeader != "Bearer "+upstreamToken {
		t.Fatalf("separate upstream Authorization = %q, want %q", reqs[3].AuthHeader, "Bearer "+upstreamToken)
	}
	upTID, upSID, upSampled, ok := protocol.ParseTraceparent(reqs[3].Traceparent)
	if !ok || upTID != inboundTraceID || upSID == inboundParentSpanID || !upSampled {
		t.Fatalf("unexpected upstream traceparent %q (parsed tid=%q sid=%q sampled=%v ok=%v)", reqs[3].Traceparent, upTID, upSID, upSampled, ok)
	}

	// Verify AuditRecord in store inherited inboundTraceID and hop span_id upSID.
	deadline := time.Now().Add(2 * time.Second)
	var echoRec *store.AuditRecord
	for time.Now().Before(deadline) {
		qRes, qerr := store.QueryAudit(context.Background(), st, store.AuditQueryFilter{ServerID: "mock", Limit: 20})
		if qerr == nil {
			for i := range qRes.Records {
				if qRes.Records[i].ToolName == "echo" {
					recCopy := qRes.Records[i]
					echoRec = &recCopy
					break
				}
			}
			if echoRec != nil {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if echoRec == nil {
		t.Fatal("expected audit record for tools/call echo")
	}
	if echoRec.TraceID != inboundTraceID || echoRec.SpanID != upSID {
		t.Fatalf("audit trace mismatch: got (trace=%q span=%q), want (trace=%q span=%q)", echoRec.TraceID, echoRec.SpanID, inboundTraceID, upSID)
	}

	// 4. Auth check MUST run BEFORE KillSwitch so unauthenticated callers cannot probe kill status.
	d.TriggerKill("probe_protection_test")
	probeReq, _ := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"ping"}`))
	probeReq.Header.Set("Content-Type", "application/json")
	probeResp, err := httpClient.Do(probeReq)
	if err != nil {
		t.Fatalf("unauthenticated post-kill probe: %v", err)
	}
	_ = probeResp.Body.Close()
	if probeResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated post-kill status = %d, want 401 (must not expose 403 kill switch)", probeResp.StatusCode)
	}

	// Authenticated post-kill request still gets 403 KillSwitchActive.
	authKillReq, _ := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"ping"}`))
	authKillReq.Header.Set("Content-Type", "application/json")
	authKillReq.Header.Set("Authorization", "Bearer "+gatewayToken)
	authKillResp, err := httpClient.Do(authKillReq)
	if err != nil {
		t.Fatalf("authenticated post-kill request: %v", err)
	}
	_ = authKillResp.Body.Close()
	if authKillResp.StatusCode != http.StatusForbidden {
		t.Fatalf("authenticated post-kill status = %d, want 403", authKillResp.StatusCode)
	}

	// 5. Standalone HTTPProxyHandler (wardcage proxy mode) enforces MCPAuthToken directly too.
	proxyHandler := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
		Config:       cfg,
		Standalone:   true,
		MCPAuthToken: gatewayToken,
	})
	proxySrv := httptest.NewServer(proxyHandler)
	defer proxySrv.Close()

	unauthProxyResp, err := httpClient.Post(proxySrv.URL+"/mcp/mock", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatalf("standalone proxy unauth: %v", err)
	}
	_ = unauthProxyResp.Body.Close()
	if unauthProxyResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("standalone proxy unauth status = %d, want 401", unauthProxyResp.StatusCode)
	}

	authProxyReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/mcp/mock", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`))
	authProxyReq.Header.Set("Content-Type", "application/json")
	authProxyReq.Header.Set("Authorization", "Bearer "+gatewayToken)
	authProxyResp, err := httpClient.Do(authProxyReq)
	if err != nil {
		t.Fatalf("standalone proxy auth: %v", err)
	}
	_ = authProxyResp.Body.Close()
	if authProxyResp.StatusCode != http.StatusOK {
		t.Fatalf("standalone proxy auth status = %d, want 200", authProxyResp.StatusCode)
	}
}

func TestDaemonENG02_AuditQueryExportRotateAndAutoRotate(t *testing.T) {
	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "audit_http.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Observability.AuditRotateMaxRows = 8

	d := startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    st,
	})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	httpClient := &http.Client{Timeout: 5 * time.Second}
	ctx := context.Background()

	// Anti-CSRF & auth checks on /api/v1/audit and /api/v1/audit/rotate.
	unauthResp, err := httpClient.Get(d.BaseURL() + "/api/v1/audit")
	if err != nil {
		t.Fatalf("unauth GET /api/v1/audit: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET /api/v1/audit status = %d, want 401", unauthResp.StatusCode)
	}

	badOriginReq, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/audit", nil)
	badOriginReq.Header.Set("Authorization", "Bearer "+token)
	badOriginReq.Header.Set("Origin", "https://evil.example.com")
	badOriginResp, err := httpClient.Do(badOriginReq)
	if err != nil {
		t.Fatalf("bad Origin GET /api/v1/audit: %v", err)
	}
	_ = badOriginResp.Body.Close()
	if badOriginResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad Origin GET /api/v1/audit status = %d, want 403", badOriginResp.StatusCode)
	}

	badCTReq, _ := http.NewRequest(http.MethodPost, d.BaseURL()+"/api/v1/audit/rotate", strings.NewReader(`{"keep_rows":2}`))
	badCTReq.Header.Set("Authorization", "Bearer "+token)
	badCTReq.Header.Set("Content-Type", "text/plain")
	badCTResp, err := httpClient.Do(badCTReq)
	if err != nil {
		t.Fatalf("bad Content-Type POST /api/v1/audit/rotate: %v", err)
	}
	_ = badCTResp.Body.Close()
	if badCTResp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("bad Content-Type POST /api/v1/audit/rotate status = %d, want 415", badCTResp.StatusCode)
	}

	// Write 6 audit entries.
	for i := 0; i < 6; i++ {
		srvID := "fs"
		dec := store.DecisionAllow
		risk := "low"
		if i%2 == 1 {
			srvID = "github"
			dec = store.DecisionDeny
			risk = "high"
		}
		if _, _, err := d.RecordAudit(ctx, ipc.AuditRecord{
			SessionID: "sess-a",
			ServerID:  srvID,
			ToolName:  "tool_" + string(rune('a'+i)),
			Decision:  dec,
			RiskLevel: risk,
			LatencyUs: int64(100 + i),
		}, true); err != nil {
			t.Fatalf("RecordAudit %d: %v", i, err)
		}
	}

	// Rotate keeping 2 active rows (rows 1..4 move to sealed segment).
	rotReq, _ := http.NewRequest(http.MethodPost, d.BaseURL()+"/api/v1/audit/rotate", strings.NewReader(`{"keep_rows":2}`))
	rotReq.Header.Set("Authorization", "Bearer "+token)
	rotReq.Header.Set("Content-Type", "application/json")
	rotResp, err := httpClient.Do(rotReq)
	if err != nil {
		t.Fatalf("POST /api/v1/audit/rotate: %v", err)
	}
	var rotBody struct {
		Rotated bool                `json:"rotated"`
		Segment *store.AuditSegment `json:"segment"`
	}
	_ = json.NewDecoder(rotResp.Body).Decode(&rotBody)
	_ = rotResp.Body.Close()
	if rotResp.StatusCode != http.StatusOK || !rotBody.Rotated || rotBody.Segment == nil {
		t.Fatalf("unexpected rotate response status=%d body=%+v", rotResp.StatusCode, rotBody)
	}
	if rotBody.Segment.StartSeq != 1 || rotBody.Segment.EndSeq != 4 || rotBody.Segment.RowCount != 4 {
		t.Fatalf("unexpected rotated segment: %+v", rotBody.Segment)
	}

	// Query JSON across sealed segment + active rows with pagination & filter.
	jsonReq, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/audit?format=json&limit=2&offset=1&server_id=github&decision=DENY&risk_level=high", nil)
	jsonReq.Header.Set("Authorization", "Bearer "+token)
	jsonResp, err := httpClient.Do(jsonReq)
	if err != nil {
		t.Fatalf("GET /api/v1/audit json: %v", err)
	}
	var qRes store.AuditQueryResult
	_ = json.NewDecoder(jsonResp.Body).Decode(&qRes)
	_ = jsonResp.Body.Close()
	if jsonResp.StatusCode != http.StatusOK || qRes.Total != 3 || len(qRes.Records) != 2 || qRes.HasMore {
		t.Fatalf("unexpected JSON query result status=%d res=%+v", jsonResp.StatusCode, qRes)
	}

	// Export JSONL across sealed segment + active rows -> VerifyAuditJSONL passes.
	jsonlReq, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/audit?format=jsonl", nil)
	jsonlReq.Header.Set("Authorization", "Bearer "+token)
	jsonlResp, err := httpClient.Do(jsonlReq)
	if err != nil {
		t.Fatalf("GET /api/v1/audit jsonl: %v", err)
	}
	jsonlBytes, _ := io.ReadAll(jsonlResp.Body)
	_ = jsonlResp.Body.Close()
	if jsonlResp.StatusCode != http.StatusOK || !strings.Contains(jsonlResp.Header.Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("unexpected JSONL status=%d ct=%q", jsonlResp.StatusCode, jsonlResp.Header.Get("Content-Type"))
	}
	verRes, err := store.VerifyAuditJSONL(bytes.NewReader(jsonlBytes))
	if err != nil || !verRes.Valid || verRes.Count != 6 {
		t.Fatalf("VerifyAuditJSONL failed: res=%+v err=%v\n%s", verRes, err, string(jsonlBytes))
	}

	// Export CSV across sealed segment + active rows.
	csvReq, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/audit?format=csv", nil)
	csvReq.Header.Set("Authorization", "Bearer "+token)
	csvResp, err := httpClient.Do(csvReq)
	if err != nil {
		t.Fatalf("GET /api/v1/audit csv: %v", err)
	}
	csvBytes, _ := io.ReadAll(csvResp.Body)
	_ = csvResp.Body.Close()
	if csvResp.StatusCode != http.StatusOK || !strings.Contains(csvResp.Header.Get("Content-Type"), "text/csv") {
		t.Fatalf("unexpected CSV status=%d ct=%q", csvResp.StatusCode, csvResp.Header.Get("Content-Type"))
	}
	csvRecords, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil {
		t.Fatalf("parse exported CSV: %v", err)
	}
	if len(csvRecords) != 7 { // 1 header + 6 rows
		t.Fatalf("expected 7 CSV rows (header + 6), got %d", len(csvRecords))
	}

	// Write 6 more rows so active rows == 8 (reaching AuditRotateMaxRows=8) and invoke maybeRotateAudit.
	for i := 0; i < 6; i++ {
		if _, _, err := d.RecordAudit(ctx, ipc.AuditRecord{
			SessionID: "sess-b",
			ServerID:  "fs",
			ToolName:  "auto_rot",
			Decision:  store.DecisionAllow,
			RiskLevel: "medium",
			LatencyUs: 50,
		}, true); err != nil {
			t.Fatalf("RecordAudit auto %d: %v", i, err)
		}
	}
	d.maybeRotateAudit(ctx)

	segs, err := st.ListAuditSegments(ctx)
	if err != nil {
		t.Fatalf("ListAuditSegments: %v", err)
	}
	if len(segs) != 2 {
		t.Fatalf("expected 2 sealed segments after auto-rotation, got %d (%+v)", len(segs), segs)
	}
	dbVerify, err := store.VerifyAuditDB(ctx, st)
	if err != nil || !dbVerify.Valid || dbVerify.Count != 12 {
		t.Fatalf("VerifyAuditDB after auto-rotation: res=%+v err=%v", dbVerify, err)
	}
}

func TestDaemonENG03_TopEndpointSchemaAndCounters(t *testing.T) {
	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "top.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	d := startTestDaemon(t, Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    st,
		Version:  "0.5.0-test",
	})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	ctx := context.Background()

	client, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.RegisterPIDTree(ctx, 4242, 4242, "fs", "sess-top"); err != nil {
		t.Fatalf("RegisterPIDTree: %v", err)
	}
	if _, err := d.SetSessionTaint(ctx, "sess-top", policy.TaintUntrustedExternal, nil, "external read", false); err != nil {
		t.Fatalf("SetSessionTaint: %v", err)
	}
	d.OnActiveRequestChange(2)
	defer d.OnActiveRequestChange(-2)

	// Submit a pending HITL request in the background.
	hitlDone := make(chan struct{})
	go func() {
		defer close(hitlDone)
		hctx, hcancel := context.WithTimeout(ctx, 5*time.Second)
		defer hcancel()
		_, _ = d.RequestHITL(hctx, ipc.HITLCard{
			ApprovalID: "hitl_top_1",
			SessionID:  "sess-top",
			ServerID:   "fs",
			ToolName:   "write_file",
			RiskLevel:  "high",
		}, 5)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for len(d.hitl.PendingCards()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	_, _, _ = d.RecordAudit(ctx, ipc.AuditRecord{
		SessionID: "sess-top", ServerID: "fs", ToolName: "read_file",
		Decision: store.DecisionAllow, RiskLevel: "low", LatencyUs: 10,
	}, true)
	_, _, _ = d.RecordAudit(ctx, ipc.AuditRecord{
		SessionID: "sess-top", ServerID: "fs", ToolName: "shell_exec",
		Decision: store.DecisionDeny, ErrorCode: protocol.ErrTaintFlowBlocked, RiskLevel: "high", LatencyUs: 20,
	}, true)
	_, _, _ = d.RecordAudit(ctx, ipc.AuditRecord{
		SessionID: "sess-top", ServerID: "fs", ToolName: "cls",
		Decision: store.DecisionClassifierTimeout, RiskLevel: "low", ClassifierTimeout: true, LatencyUs: 30,
	}, true)

	httpClient := &http.Client{Timeout: 3 * time.Second}
	unauthResp, err := httpClient.Get(d.BaseURL() + "/api/v1/top")
	if err != nil {
		t.Fatalf("unauth GET /api/v1/top: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth /api/v1/top status = %d, want 401", unauthResp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/top", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/top: %v", err)
	}
	var top struct {
		DaemonPID               int               `json:"daemon_pid"`
		Version                 string            `json:"version"`
		UptimeSec               int64             `json:"uptime_sec"`
		Killed                  bool              `json:"killed"`
		ActiveTrees             []topActiveTree   `json:"active_trees"`
		ActiveHTTPRequests      int64             `json:"active_http_requests"`
		PendingHITLCount        int               `json:"pending_hitl_count"`
		RequestsTotal           uint64            `json:"requests_total"`
		RequestsByDecision      map[string]uint64 `json:"requests_by_decision"`
		TaintBlocksTotal        uint64            `json:"taint_blocks_total"`
		ClassifierTimeoutsTotal uint64            `json:"classifier_timeouts_total"`
		ActiveTaintedSessions   int               `json:"active_tainted_sessions"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&top)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/v1/top status = %d, want 200", resp.StatusCode)
	}
	if top.DaemonPID != os.Getpid() || top.Version != "0.5.0-test" || top.Killed {
		t.Fatalf("unexpected top identity/state: %+v", top)
	}
	if len(top.ActiveTrees) != 1 || top.ActiveTrees[0].PID != 4242 || top.ActiveTrees[0].ServerID != "fs" {
		t.Fatalf("unexpected active_trees: %+v", top.ActiveTrees)
	}
	if top.ActiveHTTPRequests != 2 || top.PendingHITLCount != 1 {
		t.Fatalf("unexpected active_http_requests=%d pending_hitl_count=%d", top.ActiveHTTPRequests, top.PendingHITLCount)
	}
	if top.RequestsTotal != 3 || top.RequestsByDecision["ALLOW"] != 1 || top.RequestsByDecision["DENY"] != 1 || top.RequestsByDecision["CLASSIFIER_TIMEOUT"] != 1 {
		t.Fatalf("unexpected request counters: total=%d by_dec=%+v", top.RequestsTotal, top.RequestsByDecision)
	}
	if top.TaintBlocksTotal != 1 || top.ClassifierTimeoutsTotal != 1 || top.ActiveTaintedSessions != 1 {
		t.Fatalf("unexpected security counters: %+v", top)
	}

	_ = d.Close()
	<-hitlDone
}

func TestDaemonENG03_WebhookAlertsAndOtelHeadersDelivery(t *testing.T) {
	const (
		otelHeaderVal = "wc-otel-hdr-" + "val-01"
		hookHeaderVal = "wc-hook-hdr-" + "val-02"
		hookHMACKey   = "wc-hook-hmac-" + "key-03"
	)

	var otelAuthSeen atomic.Value
	otelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otelAuthSeen.Store(r.Header.Get("X-Otel-Auth"))
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer otelSrv.Close()

	type receivedHook struct {
		Alert     observability.SecurityAlert
		Signature string
		CustomHdr string
	}
	var hookMu sync.Mutex
	var hooks []receivedHook
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(hookHMACKey))
		_, _ = mac.Write(body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		gotSig := r.Header.Get("X-WardCage-Signature-256")
		if gotSig != wantSig {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		var alert observability.SecurityAlert
		if err := json.Unmarshal(body, &alert); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		hookMu.Lock()
		hooks = append(hooks, receivedHook{
			Alert:     alert,
			Signature: gotSig,
			CustomHdr: r.Header.Get("X-Hook-Token"),
		})
		hookMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	t.Setenv("WARDCAGE_TEST_OTEL_AUTH", otelHeaderVal)
	t.Setenv("WARDCAGE_TEST_HOOK_HDR", hookHeaderVal)
	t.Setenv("WARDCAGE_TEST_HOOK_HMAC", hookHMACKey)

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Observability.OtelEndpoint = otelSrv.URL + "/v1/traces"
	cfg.Observability.OtelHeaders = map[string]string{
		"X-Otel-Auth": "env:WARDCAGE_TEST_OTEL_AUTH",
	}
	cfg.Observability.WebhookAlerts = config.WebhookAlertsConfig{
		Enabled:      true,
		Endpoint:     hookSrv.URL + "/alerts",
		AllowPrivate: true,
		Headers: map[string]string{
			"X-Hook-Token": "env:WARDCAGE_TEST_HOOK_HDR",
		},
		Secret: "env:WARDCAGE_TEST_HOOK_HMAC",
	}

	stateDir := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "alerts.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	d, err := New(Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    st,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Trigger all 4 critical security alert types.
	_, _, _ = d.RecordAudit(ctx, ipc.AuditRecord{
		SessionID: "s1", ServerID: "fs", ToolName: "read_file",
		Decision: store.DecisionDeny, ErrorCode: protocol.ErrRugPullDetected, RiskLevel: "critical", LatencyUs: 10,
	}, true)
	_, _, _ = d.RecordAudit(ctx, ipc.AuditRecord{
		SessionID: "s1", ServerID: "fs", ToolName: "poisoned",
		Decision: store.DecisionDeny, ErrorCode: protocol.ErrToolPoisoningDetected, RiskLevel: "high", LatencyUs: 10,
	}, true)
	_, _, _ = d.RecordAudit(ctx, ipc.AuditRecord{
		SessionID: "s1", ServerID: "fs", ToolName: "leak_tool",
		Decision: store.DecisionSecretLeakAttempt, RiskLevel: "high", LatencyUs: 10,
	}, true)
	d.TriggerKill("webhook_test_kill")

	// Close daemon cleanly to flush OTel and drain all 4 async webhook alerts.
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if gotOtel, _ := otelAuthSeen.Load().(string); gotOtel != otelHeaderVal {
		t.Fatalf("OTLP X-Otel-Auth = %q, want %q", gotOtel, otelHeaderVal)
	}

	hookMu.Lock()
	gotHooks := append([]receivedHook(nil), hooks...)
	hookMu.Unlock()
	if len(gotHooks) != 4 {
		t.Fatalf("expected 4 webhook alerts delivered, got %d (%+v)", len(gotHooks), gotHooks)
	}
	seenTypes := make(map[string]bool, 4)
	for _, h := range gotHooks {
		if h.CustomHdr != hookHeaderVal {
			t.Fatalf("webhook X-Hook-Token = %q, want %q", h.CustomHdr, hookHeaderVal)
		}
		seenTypes[h.Alert.EventType] = true
	}
	for _, wantType := range []string{
		observability.AlertEventDriftBlocked,
		observability.AlertEventPoisonDetected,
		observability.AlertEventSecretLeak,
		observability.AlertEventKillSwitch,
	} {
		if !seenTypes[wantType] {
			t.Errorf("missing webhook alert type %q in %+v", wantType, gotHooks)
		}
	}

	snap := d.Metrics().Snapshot()
	if snap.WebhookAlertsSent != 4 || snap.WebhookAlertsDropped != 0 || snap.WebhookAlertsErrors != 0 {
		t.Fatalf("unexpected webhook metrics: %+v", snap)
	}
}

func TestDaemonM2C_WebhookHITLRequiredAlert(t *testing.T) {
	const hookHMACKey = "wc-hitl-hmac-" + "key-99"
	var (
		mu     sync.Mutex
		alerts []observability.SecurityAlert
	)
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(hookHMACKey))
		_, _ = mac.Write(body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if r.Header.Get("X-WardCage-Signature-256") != wantSig {
			http.Error(w, "bad sig", http.StatusUnauthorized)
			return
		}
		var a observability.SecurityAlert
		if err := json.Unmarshal(body, &a); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		mu.Lock()
		alerts = append(alerts, a)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	t.Setenv("CI", "1")
	t.Setenv("WARDCAGE_TEST_HITL_HMAC", hookHMACKey)

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Observability.WebhookAlerts = config.WebhookAlertsConfig{
		Enabled:      true,
		Endpoint:     hookSrv.URL + "/alerts",
		AllowPrivate: true,
		Events:       []string{observability.AlertEventHITLRequired},
		Secret:       "env:WARDCAGE_TEST_HITL_HMAC",
	}

	d, err := New(Options{
		Config:           cfg,
		StateDir:         t.TempDir(),
		NoSubWaitTimeout: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	resp, err := d.RequestHITL(ctx, ipc.HITLCard{
		ApprovalID:  "hitl_webhook_1",
		SessionID:   "sess-wh",
		ServerID:    "fs",
		ToolName:    "delete_file",
		RiskLevel:   "critical",
		TaintReason: "external_source",
	}, 5)
	if err != nil || resp.Decision != "no_subscriber" {
		_ = d.Close()
		t.Fatalf("RequestHITL: resp=%+v err=%v", resp, err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(alerts) != 1 {
		t.Fatalf("expected 1 HITL_REQUIRED webhook alert, got %d (%+v)", len(alerts), alerts)
	}
	if alerts[0].EventType != observability.AlertEventHITLRequired || alerts[0].ToolName != "delete_file" || alerts[0].Reason != "external_source" {
		t.Fatalf("unexpected HITL_REQUIRED alert: %+v", alerts[0])
	}
}
