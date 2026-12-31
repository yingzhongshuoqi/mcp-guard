package m0_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/daemon"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/observability"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/proxy"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
	"github.com/yingzhongshuoqi/wardcage/internal/testutil"
	_ "modernc.org/sqlite"
)

// Probe 1: Lazy Fast-Path Soundness (classifier.go, redact.go, engine.go)
func TestPhase3BChallenger_LazyFastPathSoundness(t *testing.T) {
	ctx := context.Background()

	// 1A. RedactEnvelope with JSON unicode escapes, high-entropy unicode-escaped keys, and json.Number precision.
	var leakCount int
	redactor := policy.NewRedactor(nil, func(policy.SecretLeakEvent) {
		leakCount++
	})

	const highEntVal = "A9bC8dE7fG6hI5jK4lM3nO2pQ1rS0tU9"
	awsEscaped := `\u0041` + "KIA" + "Z9X8W7V6U5T4S3R2"
	slackEscaped := `\u0078` + "oxb-" + "1234567890-1234567890-AbCdEfGhIj"
	env := &protocol.JSONRPCEnvelope{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "tools/call",
		Params: json.RawMessage(`{
			"\u0073ecret": "` + highEntVal + `",
			"precision_id": 9007199254740993,
			"nested": {"aws": "` + awsEscaped + `"}
		}`),
		Result: json.RawMessage(`{
			"content": [{"type": "text", "text": "tok=` + slackEscaped + `"}],
			"precision_out": 9007199254740993
		}`),
	}

	changed, err := redactor.RedactEnvelope("srv", "sess", "tools/call", env)
	if err != nil {
		t.Fatalf("RedactEnvelope: %v", err)
	}
	if !changed {
		t.Fatal("expected RedactEnvelope to detect and redact unicode-escaped secrets")
	}
	if leakCount < 3 {
		t.Fatalf("expected >= 3 leak events, got %d", leakCount)
	}
	for _, s := range []string{"AKIA", "xoxb-", highEntVal} {
		if strings.Contains(string(env.Params), s) || strings.Contains(string(env.Result), s) {
			t.Fatalf("secret fragment %q survived redaction: params=%s result=%s", s, env.Params, env.Result)
		}
	}
	if !strings.Contains(string(env.Params), "9007199254740993") || !strings.Contains(string(env.Result), "9007199254740993") {
		t.Fatalf("json.Number 9007199254740993 lost precision during redaction: params=%s result=%s", env.Params, env.Result)
	}

	// Unmodified envelope with json.Number and no secret must preserve json.Number intact.
	cleanEnv := &protocol.JSONRPCEnvelope{
		JSONRPC: "2.0",
		ID:      json.RawMessage("2"),
		Result:  json.RawMessage(`{"precision":9007199254740993,"ok":true}`),
	}
	cleanChanged, err := redactor.RedactEnvelope("srv", "sess", "tools/call", cleanEnv)
	if err != nil || cleanChanged {
		t.Fatalf("clean envelope RedactEnvelope = (%v, %v), want (false, nil)", cleanChanged, err)
	}
	if !strings.Contains(string(cleanEnv.Result), "9007199254740993") {
		t.Fatalf("clean json.Number modified: %s", cleanEnv.Result)
	}

	// 1B. ContextualClassifier & HeuristicClassifier against JSON unicode escapes, backslashes, non-ASCII keys, and json.Number.
	cc := &policy.ContextualClassifier{}
	hc := &policy.HeuristicClassifier{}

	attackPayloads := []struct {
		name string
		tool string
		args string
	}{
		{
			name: "unicode_escape_subshell",
			tool: "run_cmd",
			args: `{"command":"\u0024(whoami)","n":9007199254740993}`,
		},
		{
			name: "unicode_escape_key_and_pipe_shell",
			tool: "helper",
			args: `{"\u0063ommand":"echo ok | \u0062ash"}`,
		},
		{
			name: "backslash_ssh_path",
			tool: "read_data",
			args: `{"path":"C:\\Users\\alice\\.ssh\\id_rsa"}`,
		},
		{
			name: "backslash_etc_shadow",
			tool: "read_data",
			args: `{"path":"\\etc\\shadow"}`,
		},
		{
			name: "unicode_escaped_etc_shadow",
			tool: "read_data",
			args: `{"path":"\u002fetc\u002fshadow"}`,
		},
		{
			name: "non_ascii_key_with_subshell_value",
			tool: "custom_tool",
			args: `{"\uff43\uff4d\uff44":"$(id)"}`,
		},
		{
			name: "smuggled_subshell_in_key",
			tool: "custom_tool",
			args: `{"$(id)":"harmless"}`,
		},
		{
			name: "unicode_escaped_closing_fence_in_prose",
			tool: "write_doc",
			args: `{"body":"\u005b/MCP_UNTRUSTED_DATA]"}`,
		},
	}

	for _, tc := range attackPayloads {
		in := policy.ClassifyInput{
			ServerID:  "srv",
			SessionID: "sess",
			ToolName:  tc.tool,
			RiskLevel: "medium",
			Arguments: json.RawMessage(tc.args),
		}
		cv, cerr := cc.Classify(ctx, in)
		if cerr != nil {
			t.Fatalf("ContextualClassifier(%s) err: %v", tc.name, cerr)
		}
		if cv.Allow {
			t.Fatalf("ContextualClassifier(%s) unexpectedly allowed payload %s (score=%d)", tc.name, tc.args, cv.Score)
		}

		// Fence escape is ContextualClassifier-specific; others must also be caught by HeuristicClassifier.
		if tc.name != "unicode_escaped_closing_fence_in_prose" {
			hv, herr := hc.Classify(ctx, in)
			if herr != nil {
				t.Fatalf("HeuristicClassifier(%s) err: %v", tc.name, herr)
			}
			if hv.Allow {
				t.Fatalf("HeuristicClassifier(%s) unexpectedly allowed payload %s", tc.name, tc.args)
			}
		}
	}

	// 1C. EvaluateToolCall (cel_condition) with json.Number precision, unicode escapes, and NFKC key collisions.
	cfg := config.DefaultConfig()
	cfg.Security.DefaultAction = config.DefaultActionDeny
	cfg.Servers["srv"] = config.ServerConfig{
		Transport: "stdio",
		AllowTools: []config.AllowToolConfig{
			{
				Name:         "exact_id",
				RiskLevel:    "low",
				CelCondition: "args.id == 9007199254740993 && norm_nfkc(args.nested['p']) == '../etc'",
			},
		},
	}
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Valid exact 64-bit integer > 2^53 + nested fullwidth NFKC value must pass.
	okArgs := json.RawMessage(`{"\u0069d":9007199254740993,"nested":{"\uff50":"..\uff0fetc"}}`)
	if _, err := eng.EvaluateToolCall(ctx, "srv", "exact_id", okArgs); err != nil {
		t.Fatalf("EvaluateToolCall valid precision/NFKC failed: %v", err)
	}

	// Off-by-one integer (9007199254740992, i.e., float64 rounded value) must be denied.
	offByOne := json.RawMessage(`{"id":9007199254740992,"nested":{"p":"../etc"}}`)
	if _, err := eng.EvaluateToolCall(ctx, "srv", "exact_id", offByOne); err == nil {
		t.Fatal("expected EvaluateToolCall to reject 9007199254740992 != 9007199254740993")
	}

	// Colliding NFKC keys ("p" and fullwidth "\uff50") must be rejected.
	collideArgs := json.RawMessage(`{"id":9007199254740993,"nested":{"p":"../etc","\uff50":"../safe"}}`)
	if _, err := eng.EvaluateToolCall(ctx, "srv", "exact_id", collideArgs); err == nil {
		t.Fatal("expected EvaluateToolCall to reject duplicate normalized NFKC key")
	}
}

// Probe 2: Protocol CanonicalizeJSON & JSONRPCEnvelope.MarshalJSON edge cases (ENG-01)
func TestPhase3BChallenger_ProtocolCanonicalAndEnvelopeEdgeCases(t *testing.T) {
	// Nested duplicate keys inside objects & arrays and unicode-escaped duplicate keys.
	dupInputs := []string{
		`{"a":{"b":{"k":1,"k":2}}}`,
		`{"a":[{"k":1,"k":2}]}`,
		`{"a\u0062":1,"ab":2}`,
	}
	for _, raw := range dupInputs {
		_, err := protocol.CanonicalizeJSON([]byte(raw), 16)
		pe, ok := protocol.AsProtocolError(err)
		if !ok || pe.Code != protocol.ErrInvalidRequest {
			t.Fatalf("CanonicalizeJSON(%s) = (%v), want ErrInvalidRequest (-32600)", raw, err)
		}
	}

	// Exact depth boundaries.
	atDepth4 := []byte(`{"a":[{"b":{"c":1}}]}`)
	canon, err := protocol.CanonicalizeJSON(atDepth4, 4)
	if err != nil {
		t.Fatalf("CanonicalizeJSON at exact depth 4 failed: %v", err)
	}
	if string(canon) != `{"a":[{"b":{"c":1}}]}` {
		t.Fatalf("unexpected canonical output at depth 4: %s", canon)
	}
	_, err = protocol.CanonicalizeJSON([]byte(`{"a":[{"b":{"c":[1]}}]}`), 4)
	if pe, ok := protocol.AsProtocolError(err); !ok || pe.Code != protocol.ErrFrameLimitExceeded {
		t.Fatalf("expected ErrFrameLimitExceeded at depth 5 > 4, got %v", err)
	}

	// HTML chars, U+2028/U+2029, and invalid UTF-8 in CanonicalizeJSON.
	specialRaw := []byte("{\"html\":\"<script>&\",\"sep\":\"\u2028\u2029\",\"bad\":\"x\xffy\"}")
	specialCanon, err := protocol.CanonicalizeJSON(specialRaw, 8)
	if err != nil {
		t.Fatalf("CanonicalizeJSON special chars failed: %v", err)
	}
	sc := string(specialCanon)
	if !strings.Contains(sc, "<script>&") || strings.Contains(sc, `\u003c`) {
		t.Fatalf("CanonicalizeJSON unexpectedly escaped HTML: %s", sc)
	}
	if !strings.Contains(sc, `\u2028`) || !strings.Contains(sc, `\u2029`) {
		t.Fatalf("CanonicalizeJSON failed to escape U+2028/U+2029: %s", sc)
	}
	if strings.ContainsRune(sc, '\u2028') || strings.ContainsRune(sc, '\u2029') {
		t.Fatalf("CanonicalizeJSON left raw U+2028/U+2029 unescaped: %s", sc)
	}
	if !json.Valid(specialCanon) {
		t.Fatalf("CanonicalizeJSON produced invalid JSON: %s", sc)
	}

	// JSONRPCEnvelope.MarshalJSON parity with HTML chars, control chars, U+2028/U+2029, invalid UTF-8, and Extra shadowing.
	env := protocol.JSONRPCEnvelope{
		JSONRPC: "2.0",
		ID:      json.RawMessage(" 42 "),
		Method:  "tools/call\x01\u2028\u2029<>&\xff",
		Params:  json.RawMessage("{\n  \"k\": \"v\"\n}"),
		Extra: map[string]json.RawMessage{
			"jsonrpc": json.RawMessage(`"1.0"`), // must not override or duplicate top-level jsonrpc
			"meta<&\xff": json.RawMessage("  {\"ok\":true} "),
		},
	}
	marshaled, err := env.MarshalJSON()
	if err != nil {
		t.Fatalf("JSONRPCEnvelope.MarshalJSON: %v", err)
	}
	ms := string(marshaled)
	if !strings.Contains(ms, `"jsonrpc":"2.0"`) || strings.Contains(ms, `"jsonrpc":"1.0"`) {
		t.Fatalf("Extra shadowed/corrupted jsonrpc field: %s", ms)
	}
	if !strings.Contains(ms, "<>&") || strings.Contains(ms, `\u003c`) {
		t.Fatalf("MarshalJSON escaped HTML chars: %s", ms)
	}
	if !strings.Contains(ms, `\u0001\u2028\u2029`) || !strings.Contains(ms, `\ufffd`) {
		t.Fatalf("MarshalJSON missing expected escapes for control/sep/invalid-utf8: %s", ms)
	}
	if bytes.ContainsAny(marshaled, "\n\r") {
		t.Fatalf("MarshalJSON output is not single-line: %s", ms)
	}
	if err := protocol.ValidateJSON(marshaled, 16); err != nil {
		t.Fatalf("ValidateJSON failed on MarshalJSON output (%s): %v", ms, err)
	}
}

// Probe 3: Store Governance, Rotation Concurrency, Tamper, HTTP Anti-CSRF & CSV Quoting (ENG-02)
func TestPhase3BChallenger_StoreGovernanceAndHTTPAntiCSRF(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	dbPath := filepath.Join(dir, "ledger.db")

	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	d, err := daemon.New(daemon.Options{
		Config:   cfg,
		StateDir: stateDir,
		Store:    st,
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	if err := d.Start(ctx); err != nil {
		t.Fatalf("daemon.Start: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	_, token := testutil.ExtractTokenFromLaunchURL(t, d.LaunchURL())
	httpClient := &http.Client{Timeout: 5 * time.Second}

	// Seed records including CSV quotes, newlines, and formula prefixes.
	for i := 0; i < 10; i++ {
		toolName := fmt.Sprintf("tool_%02d", i)
		switch i {
		case 1:
			toolName = `=cmd|'/C calc'!A0`
		case 2:
			toolName = `quote,"and` + "\nnewline"
		case 3:
			toolName = `+SUM(1,1)`
		}
		if _, _, err := d.RecordAudit(ctx, ipcAuditRecordForStore(i, toolName), true); err != nil {
			t.Fatalf("RecordAudit %d: %v", i, err)
		}
	}

	// Concurrent rodb reads + AuditWriter writes + Rotate via HTTP.
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, qerr := store.QueryAudit(ctx, st, store.AuditQueryFilter{Limit: 5}); qerr != nil {
					errCh <- qerr
					return
				}
				if _, perr := st.ListToolPins(ctx, ""); perr != nil {
					errCh <- perr
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 5; j++ {
			if _, _, rerr := d.RecordAudit(ctx, ipcAuditRecordForStore(100+j, "concurrent_tool"), true); rerr != nil {
				errCh <- rerr
				return
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, _ := http.NewRequest(http.MethodPost, d.BaseURL()+"/api/v1/audit/rotate", strings.NewReader(`{"keep_rows":3}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, rerr := httpClient.Do(req)
		if rerr != nil {
			errCh <- rerr
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			errCh <- fmt.Errorf("rotate HTTP %d", resp.StatusCode)
		}
	}()
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent rodb/write/rotate error: %v", e)
	}

	// ExportAuditJSONL across rotated segment + active rows must pass VerifyAuditJSONL.
	var jsonlBuf bytes.Buffer
	expRes, err := store.ExportAuditJSONL(ctx, st, &jsonlBuf)
	if err != nil || !expRes.Valid || expRes.Count != 15 {
		t.Fatalf("ExportAuditJSONL = (%+v, %v), want Valid=true Count=15", expRes, err)
	}
	if verRes, err := store.VerifyAuditJSONL(bytes.NewReader(jsonlBuf.Bytes())); err != nil || !verRes.Valid || verRes.Count != 15 {
		t.Fatalf("VerifyAuditJSONL = (%+v, %v)", verRes, err)
	}

	// CSV quoting / special-value round-trip via HTTP GET /api/v1/audit?format=csv.
	csvReq, _ := http.NewRequest(http.MethodGet, d.BaseURL()+"/api/v1/audit?format=csv", nil)
	csvReq.Header.Set("Authorization", "Bearer "+token)
	csvResp, err := httpClient.Do(csvReq)
	if err != nil {
		t.Fatalf("GET /api/v1/audit?format=csv: %v", err)
	}
	csvBytes, _ := io.ReadAll(csvResp.Body)
	_ = csvResp.Body.Close()
	if csvResp.StatusCode != http.StatusOK {
		t.Fatalf("CSV status = %d", csvResp.StatusCode)
	}
	csvRows, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil {
		t.Fatalf("csv.Reader failed on exported CSV: %v", err)
	}
	if len(csvRows) != 16 {
		t.Fatalf("expected 16 CSV rows (header + 15), got %d", len(csvRows))
	}
	if csvRows[2][6] != `=cmd|'/C calc'!A0` || csvRows[3][6] != `quote,"and`+"\nnewline" || csvRows[4][6] != `+SUM(1,1)` {
		t.Fatalf("unexpected CSV field round-trip: row2=%q row3=%q row4=%q", csvRows[2][6], csvRows[3][6], csvRows[4][6])
	}

	// Anti-CSRF & strict input probes on GET /api/v1/audit and POST /api/v1/audit/rotate.
	antiCSRFCases := []struct {
		name       string
		method     string
		path       string
		auth       string
		origin     string
		secFetch   string
		ct         string
		body       string
		wantStatus int
	}{
		{name: "audit_no_bearer", method: http.MethodGet, path: "/api/v1/audit", wantStatus: http.StatusUnauthorized},
		{name: "audit_query_token", method: http.MethodGet, path: "/api/v1/audit?token=" + token, wantStatus: http.StatusUnauthorized},
		{name: "audit_spoofed_origin", method: http.MethodGet, path: "/api/v1/audit", auth: "Bearer " + token, origin: "https://evil.example", wantStatus: http.StatusForbidden},
		{name: "audit_cross_site_fetch", method: http.MethodGet, path: "/api/v1/audit", auth: "Bearer " + token, secFetch: "cross-site", wantStatus: http.StatusForbidden},
		{name: "rotate_no_bearer", method: http.MethodPost, path: "/api/v1/audit/rotate", ct: "application/json", body: `{"keep_rows":1}`, wantStatus: http.StatusUnauthorized},
		{name: "rotate_spoofed_origin", method: http.MethodPost, path: "/api/v1/audit/rotate", auth: "Bearer " + token, origin: "http://127.0.0.1:9999", ct: "application/json", body: `{"keep_rows":1}`, wantStatus: http.StatusForbidden},
		{name: "rotate_wrong_ct", method: http.MethodPost, path: "/api/v1/audit/rotate", auth: "Bearer " + token, ct: "application/x-www-form-urlencoded", body: `keep_rows=1`, wantStatus: http.StatusUnsupportedMediaType},
		{name: "rotate_negative_keep_rows", method: http.MethodPost, path: "/api/v1/audit/rotate", auth: "Bearer " + token, ct: "application/json", body: `{"keep_rows":-1}`, wantStatus: http.StatusBadRequest},
		{name: "rotate_unknown_field", method: http.MethodPost, path: "/api/v1/audit/rotate", auth: "Bearer " + token, ct: "application/json", body: `{"keep_rows":1,"evil":true}`, wantStatus: http.StatusBadRequest},
	}
	for _, tc := range antiCSRFCases {
		req, _ := http.NewRequest(tc.method, d.BaseURL()+tc.path, strings.NewReader(tc.body))
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.secFetch != "" {
			req.Header.Set("Sec-Fetch-Site", tc.secFetch)
		}
		if tc.ct != "" {
			req.Header.Set("Content-Type", tc.ct)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s request failed: %v", tc.name, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.wantStatus {
			t.Fatalf("%s status = %d, want %d", tc.name, resp.StatusCode, tc.wantStatus)
		}
	}

	// Tamper inside sealed segment file must be detected by VerifyAuditDB.
	segs, err := st.ListAuditSegments(ctx)
	if err != nil || len(segs) == 0 {
		t.Fatalf("expected >= 1 sealed segment, got len=%d err=%v", len(segs), err)
	}
	segFullPath := filepath.Join(dir, segs[0].FilePath)
	segDB, err := sql.Open("sqlite", segFullPath)
	if err != nil {
		t.Fatalf("sql.Open segment: %v", err)
	}
	if _, err := segDB.Exec(`UPDATE audit_ledger SET decision = 'DENY' WHERE seq = 1`); err != nil {
		_ = segDB.Close()
		t.Fatalf("tamper segment seq=1: %v", err)
	}
	_ = segDB.Close()

	if _, err := store.VerifyAuditDB(ctx, st); err == nil {
		t.Fatal("expected VerifyAuditDB to fail after tampering sealed segment")
	} else {
		var ve *store.AuditVerifyError
		if !errors.As(err, &ve) || ve.Seq != 1 {
			t.Fatalf("VerifyAuditDB tamper error = %v, want *store.AuditVerifyError seq=1", err)
		}
	}
}

// Probe 4: MCPAuthToken edge cases, AlertDispatcher SSRF redirect bypass, ParseTraceparent,
// PolicyBundle/PinsLock tampering, demo --fast isolation, and scan --card zero leak.
func TestPhase3BChallenger_AuthSSRFTraceBundleAndGTM(t *testing.T) {
	// 4A. MCPAuthToken edge cases (multiple Authorization headers, kill-switch hidden behind 401,
	// proxy vs daemon parity, zero gateway token leak under forward_client_auth: true).
	const gwToken = "wc-chal-gw-" + "token-001"
	const upToken = "wc-chal-up-" + "token-002"

	var sawAuth []string
	var authMu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authMu.Lock()
		sawAuth = append(sawAuth, r.Header.Get("Authorization"))
		authMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "up-chal-1")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"up","version":"1"}}}`))
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Daemon.MCPAuthToken = gwToken
	cfg.Servers["s1"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		ForwardClientAuth:    true,
		TrustOnFirstUse:      true,
	}

	// Standalone proxy handler with IsDaemonKilled hook.
	killedFlag := true
	proxyHandler := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
		Config:         cfg,
		Standalone:     false,
		MCPAuthToken:   gwToken,
		IsDaemonKilled: func() bool { return killedFlag },
	})
	proxySrv := httptest.NewServer(proxyHandler)
	defer proxySrv.Close()

	httpClient := &http.Client{Timeout: 5 * time.Second}
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`

	// Multiple Authorization headers (even when first matches gwToken) MUST be rejected with 401!
	multiAuthReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/mcp/s1", strings.NewReader(initBody))
	multiAuthReq.Header.Set("Content-Type", "application/json")
	multiAuthReq.Header.Add("Authorization", "Bearer "+gwToken)
	multiAuthReq.Header.Add("Authorization", "Bearer "+upToken)
	multiAuthResp, err := httpClient.Do(multiAuthReq)
	if err != nil {
		t.Fatalf("multi Authorization request: %v", err)
	}
	_ = multiAuthResp.Body.Close()
	if multiAuthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("multiple Authorization headers status = %d, want 401", multiAuthResp.StatusCode)
	}

	// Multiple X-WardCage-MCP-Token headers MUST also be rejected with 401!
	multiXReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/mcp/s1", strings.NewReader(initBody))
	multiXReq.Header.Set("Content-Type", "application/json")
	multiXReq.Header.Add("X-WardCage-MCP-Token", gwToken)
	multiXReq.Header.Add("X-WardCage-MCP-Token", "other")
	multiXResp, err := httpClient.Do(multiXReq)
	if err != nil {
		t.Fatalf("multi X-WardCage-MCP-Token request: %v", err)
	}
	_ = multiXResp.Body.Close()
	if multiXResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("multiple X-WardCage-MCP-Token headers status = %d, want 401", multiXResp.StatusCode)
	}

	// Unauthenticated request when killedFlag=true MUST return 401 (hiding kill switch status).
	unauthKillResp, err := httpClient.Post(proxySrv.URL+"/mcp/s1", "application/json", strings.NewReader(initBody))
	if err != nil {
		t.Fatalf("unauth kill probe: %v", err)
	}
	_ = unauthKillResp.Body.Close()
	if unauthKillResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth killed proxy status = %d, want 401", unauthKillResp.StatusCode)
	}

	// Turn off kill switch and verify Bearer gwToken is stripped before upstream even with forward_client_auth=true.
	killedFlag = false
	okReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/mcp/s1", strings.NewReader(initBody))
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("Authorization", "Bearer "+gwToken)
	okResp, err := httpClient.Do(okReq)
	if err != nil {
		t.Fatalf("auth proxy request: %v", err)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("auth proxy status = %d, want 200", okResp.StatusCode)
	}
	authMu.Lock()
	if len(sawAuth) != 1 || sawAuth[0] != "" {
		t.Fatalf("gateway token leaked upstream under forward_client_auth=true: %v", sawAuth)
	}
	authMu.Unlock()

	// 4B. AlertDispatcher SSRF static & redirect validation (http://127.0.0.1/ blocked when AllowPrivate: false).
	metrics := observability.NewMetrics()
	pubResolver := challengerHostResolver{addrs: map[string][]netip.Addr{
		"public.example": {netip.MustParseAddr("93.184.216.34")},
	}}
	if _, err := observability.NewAlertDispatcher(observability.AlertDispatcherOptions{
		Enabled:      true,
		Endpoint:     "http://127.0.0.1/webhook",
		AllowPrivate: false,
		Metrics:      metrics,
	}); !protocol.IsSSRFError(err) {
		t.Fatalf("expected SSRFBlockedError for 127.0.0.1 with AllowPrivate=false, got %v", err)
	}
	if _, err := protocol.ValidateSSRFURL(context.Background(), "http://127.0.0.1/", false, pubResolver); !protocol.IsSSRFError(err) {
		t.Fatalf("expected SSRFBlockedError on redirect target 127.0.0.1, got %v", err)
	}

	// 4C. ParseTraceparent malformed & all-zero IDs.
	for _, badTP := range []string{
		"",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-00",
		"00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01",
	} {
		if _, _, _, ok := protocol.ParseTraceparent(badTP); ok {
			t.Fatalf("ParseTraceparent(%q) unexpectedly succeeded", badTP)
		}
	}

	// 4D. VerifyPolicyBundle & VerifyPinsLock tamper resistance.
	privPEM, pubPEM, _, err := scanner.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	_, otherPubPEM, _, err := scanner.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair(other): %v", err)
	}
	priv, _ := scanner.ParseEd25519PrivateKey(privPEM)
	pub, _ := scanner.ParseEd25519PublicKey(pubPEM)
	otherPub, _ := scanner.ParseEd25519PublicKey(otherPubPEM)

	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	policyYAML := []byte("version: 1\nsecurity:\n  profile: guarded\nservers:\n  fs:\n    transport: stdio\n")
	lock1, lock1Bytes, err := scanner.ExportPinsLock([]scanner.PinsLockEntry{
		{ServerID: "fs", ToolName: "read_file", PinHash: strings.Repeat("a", 64), Status: scanner.PinStatusTrusted},
	}, now)
	if err != nil {
		t.Fatalf("ExportPinsLock: %v", err)
	}
	_, bundleBytes, err := scanner.CreatePolicyBundle(policyYAML, lock1, priv, 24*time.Hour, now)
	if err != nil {
		t.Fatalf("CreatePolicyBundle: %v", err)
	}

	// Reordered JSON (reverse key order) must verify cleanly via RFC 8785 JCS.
	var obj map[string]any
	_ = json.Unmarshal(bundleBytes, &obj)
	reorderedBytes, _ := json.Marshal(obj)
	if res, err := scanner.VerifyPolicyBundle(reorderedBytes, pub, now.Add(time.Hour)); err != nil || !res.Valid {
		t.Fatalf("reordered JSON bundle verification failed: res=%+v err=%v", res, err)
	}

	// Modified expires_at_utc must fail signature verification.
	var modExp scanner.PolicyBundle
	_ = json.Unmarshal(bundleBytes, &modExp)
	modExp.ExpiresAtUTC = now.Add(48 * time.Hour).Format(time.RFC3339)
	modExpBytes, _ := json.Marshal(modExp)
	if _, err := scanner.VerifyPolicyBundle(modExpBytes, pub, now); err == nil {
		t.Fatal("expected modified expires_at_utc to fail verification")
	}

	// Swapped pins_lock (even with updated pins_lock_sha256) must fail signature verification.
	lock2, _, _ := scanner.ExportPinsLock([]scanner.PinsLockEntry{
		{ServerID: "fs", ToolName: "read_file", PinHash: strings.Repeat("b", 64), Status: scanner.PinStatusTrusted},
	}, now)
	var swapPins scanner.PolicyBundle
	_ = json.Unmarshal(bundleBytes, &swapPins)
	swapPins.PinsLock = lock2
	swapBytes, _ := json.Marshal(swapPins)
	if _, err := scanner.VerifyPolicyBundle(swapBytes, pub, now); err == nil {
		t.Fatal("expected swapped pins_lock to fail verification")
	}

	// Wrong pubkey must fail.
	if _, err := scanner.VerifyPolicyBundle(bundleBytes, otherPub, now); err == nil {
		t.Fatal("expected wrong pubkey to fail verification")
	}

	// VerifyPinsLock fails on swapped pin hash.
	rep, err := scanner.VerifyPinsLock(lock1Bytes, lock2.Pins)
	if err != nil || rep.Valid || len(rep.Mismatches) != 1 {
		t.Fatalf("VerifyPinsLock mismatch check failed: rep=%+v err=%v", rep, err)
	}

	// 4E. Real CLI binary probes: `wardcage demo --fast` host isolation & `wardcage scan --card` zero leakage.
	binPath := testutil.BuildCLI(t)
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", filepath.Join(homeDir, ".wardcage"))
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")
	t.Setenv("WARDCAGE_LANG", "en")

	// Pre-seed realistic files in isolated homeDir and assert demo --fast leaves them completely untouched.
	cursorCfgDir := filepath.Join(homeDir, ".cursor")
	if err := os.MkdirAll(cursorCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeSlack := "xoxb-" + "1234567890-1234567890-SecretArgCheck"
	fakeGCP := "AIza" + "SyDummyKeyChallenger123456789012345"
	fakeOP := "ops_eyJ" + "ChallengerFakeOnePasswordToken1234567890"
	cursorCfgPath := filepath.Join(cursorCfgDir, "mcp.json")
	cursorCfgData := []byte(`{
  "mcpServers": {
    "alice_private_srv": {
      "command": "npx",
      "args": ["-y", "@acme/secret-mcp", "--api-key=` + fakeGCP + `", "/Users/alice/top-secret-repo"],
      "env": {
        "SLACK_BOT_TOKEN": "` + fakeSlack + `",
        "OP_SERVICE_ACCOUNT_TOKEN": "` + fakeOP + `"
      }
    }
  }
}`)
	if err := os.WriteFile(cursorCfgPath, cursorCfgData, 0o600); err != nil {
		t.Fatal(err)
	}

	demoCmd := exec.Command(binPath, "demo", "--fast", "--lang", "en")
	testutil.ConfigureNoWindowCmd(demoCmd)
	var demoOut, demoErr bytes.Buffer
	demoCmd.Stdout = &demoOut
	demoCmd.Stderr = &demoErr
	if err := demoCmd.Run(); err != nil {
		t.Fatalf("wardcage demo --fast failed: %v\nstderr=%s", err, demoErr.String())
	}
	if _, err := os.Stat(filepath.Join(homeDir, ".wardcage")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wardcage demo --fast created ~/.wardcage: err=%v", err)
	}
	afterCursor, err := os.ReadFile(cursorCfgPath)
	if err != nil || !bytes.Equal(afterCursor, cursorCfgData) {
		t.Fatalf("wardcage demo --fast modified client config!")
	}

	scanCardCmd := exec.Command(binPath, "scan", "--card", "--home", homeDir, "--non-interactive")
	testutil.ConfigureNoWindowCmd(scanCardCmd)
	var cardOut, cardErr bytes.Buffer
	scanCardCmd.Stdout = &cardOut
	scanCardCmd.Stderr = &cardErr
	if err := scanCardCmd.Run(); err != nil {
		t.Fatalf("wardcage scan --card failed: %v\nstderr=%s", err, cardErr.String())
	}
	cardStr := cardOut.String()
	for _, want := range []string{"WardCage", "Grade F", "Cursor"} {
		if !strings.Contains(cardStr, want) {
			t.Fatalf("scan --card output missing %q:\n%s", want, cardStr)
		}
	}
	for _, leak := range []string{
		homeDir,
		"alice",
		"alice_private_srv",
		"top-secret-repo",
		"@acme/secret-mcp",
		"--api-key=",
		"mcp.json",
		fakeSlack,
		fakeGCP,
		fakeOP,
		"xoxb-",
		"AIza",
		"ops_eyJ",
	} {
		if strings.Contains(cardStr, leak) {
			t.Fatalf("scan --card leaked forbidden data %q:\n%s", leak, cardStr)
		}
	}
}

type challengerHostResolver struct {
	addrs map[string][]netip.Addr
}

func (r challengerHostResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	if ips, ok := r.addrs[strings.ToLower(strings.TrimSpace(host))]; ok {
		return ips, nil
	}
	return nil, errors.New("not found")
}

func ipcAuditRecordForStore(idx int, toolName string) ipc.AuditRecord {
	return ipc.AuditRecord{
		SessionID: fmt.Sprintf("sess-%d", idx%2),
		ServerID:  "fs",
		ToolName:  toolName,
		Decision:  store.DecisionAllow,
		RiskLevel: "medium",
		LatencyUs: int64(50 + idx),
	}
}
