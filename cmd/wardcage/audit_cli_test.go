package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
	_ "modernc.org/sqlite"
)

func seedAuditLedgerForCLI(t *testing.T, dbPath string, count int) store.AuditVerifyResult {
	t.Helper()

	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open(%q): %v", dbPath, err)
	}
	aw, err := store.NewAuditWriter(st, 5)
	if err != nil {
		_ = st.Close()
		t.Fatalf("NewAuditWriter: %v", err)
	}

	ctx := context.Background()
	var lastRec store.AuditRecord
	for i := 1; i <= count; i++ {
		risk := "low"
		decision := store.DecisionAllow
		errCode := 0
		if i%5 == 0 {
			risk = "medium"
			decision = store.DecisionHITLApprove
		} else if i%7 == 0 {
			risk = "high"
			decision = store.DecisionDeny
			errCode = protocol.ErrPolicyDenied
		}
		entry := store.AuditEntry{
			TimestampUTC: time.Unix(1700000000+int64(i), int64(i)*1000).UTC().Format(time.RFC3339Nano),
			TraceID:      fmt.Sprintf("%032x", i),
			SpanID:       fmt.Sprintf("%016x", i),
			SessionID:    "sess_cli_test",
			ServerID:     "srv_cli",
			ToolName:     fmt.Sprintf("tool_%02d", i),
			ArgsSHA256:   fmt.Sprintf("%064x", i),
			Decision:     decision,
			ErrorCode:    errCode,
			RiskLevel:    risk,
			TaintFlags:   uint32(i % 4),
			LatencyUs:    int64(100*i + 7),
		}
		rec, rerr := aw.Record(ctx, entry, true)
		if rerr != nil {
			_ = aw.Close(ctx)
			_ = st.Close()
			t.Fatalf("aw.Record(%d): %v", i, rerr)
		}
		lastRec = rec
	}

	if err := aw.Close(ctx); err != nil {
		_ = st.Close()
		t.Fatalf("aw.Close: %v", err)
	}
	res, verr := store.VerifyAuditDB(ctx, st)
	if err := st.Close(); err != nil {
		t.Fatalf("st.Close: %v", err)
	}
	if verr != nil {
		t.Fatalf("VerifyAuditDB after seed: %v", verr)
	}
	if res.TailHash != lastRec.EntryHash || res.Count != int64(count) {
		t.Fatalf("unexpected seeded verify result: %+v (lastRec.EntryHash=%s)", res, lastRec.EntryHash)
	}
	return res
}

func TestAuditHelpAndUsageErrors(t *testing.T) {
	helpCases := [][]string{
		{"help", "audit"},
		{"audit", "--help"},
		{"audit", "-h"},
		{"audit", "help"},
		{"audit", "help", "export"},
		{"audit", "help", "verify"},
		{"audit", "export", "--help"},
		{"audit", "verify", "--help"},
	}
	for _, args := range helpCases {
		var out, errBuf bytes.Buffer
		code := run(args, nil, &out, &errBuf)
		if code != 0 {
			t.Fatalf("args %v: expected exit 0, got %d (stderr=%q)", args, code, errBuf.String())
		}
		if out.Len() == 0 {
			t.Fatalf("args %v: expected non-empty stdout", args)
		}
		if errBuf.Len() != 0 {
			t.Fatalf("args %v: expected empty stderr, got %q", args, errBuf.String())
		}
	}

	badCases := [][]string{
		{"audit"},
		{"audit", "unknown"},
		{"audit", "help", "unknown"},
		{"audit", "export"},
		{"audit", "export", "--jsonl", "   "},
		{"audit", "export", "--jsonl", "out.jsonl", "extra-pos"},
		{"audit", "export", "--no-such-flag"},
		{"audit", "verify", "--db", "a.db", "--jsonl", "b.jsonl"},
		{"audit", "verify", "--db", ""},
		{"audit", "verify", "--jsonl", ""},
		{"audit", "verify", "extra-pos"},
		{"audit", "verify", "--no-such-flag"},
	}
	for _, args := range badCases {
		var out, errBuf bytes.Buffer
		code := run(args, nil, &out, &errBuf)
		if code != 2 {
			t.Fatalf("args %v: expected exit 2, got %d (stdout=%q stderr=%q)", args, code, errBuf.String(), out.String())
		}
		if out.Len() != 0 {
			t.Fatalf("args %v: expected zero stdout on usage error, got %q", args, out.String())
		}
		if errBuf.Len() == 0 {
			t.Fatalf("args %v: expected diagnostic on stderr", args)
		}
	}
}

func TestAuditExportAndVerifyRoundTrip(t *testing.T) {
	stateDir := t.TempDir()
	dbPath := filepath.Join(stateDir, "ledger.db")
	seedRes := seedAuditLedgerForCLI(t, dbPath, 18)

	// 1. audit verify --db <path>
	var verOut, verErr bytes.Buffer
	if code := run([]string{"audit", "verify", "--db", dbPath}, nil, &verOut, &verErr); code != 0 {
		t.Fatalf("audit verify --db failed (%d): %s", code, verErr.String())
	}
	if verErr.Len() != 0 {
		t.Fatalf("expected empty stderr, got %q", verErr.String())
	}
	var verJSON struct {
		Status   string `json:"status"`
		Valid    bool   `json:"valid"`
		Count    int64  `json:"count"`
		TailSeq  int64  `json:"tail_seq"`
		TailHash string `json:"tail_hash"`
	}
	if err := json.Unmarshal(verOut.Bytes(), &verJSON); err != nil {
		t.Fatalf("unmarshal verify stdout %q: %v", verOut.String(), err)
	}
	if !verJSON.Valid || verJSON.Count != 18 || verJSON.TailSeq != 18 || verJSON.TailHash != seedRes.TailHash {
		t.Fatalf("unexpected verify JSON: %+v (want tail=%s)", verJSON, seedRes.TailHash)
	}

	// 2. audit verify --state-dir <dir> (default ledger.db resolution)
	var sdOut, sdErr bytes.Buffer
	if code := run([]string{"audit", "verify", "--state-dir", stateDir}, nil, &sdOut, &sdErr); code != 0 {
		t.Fatalf("audit verify --state-dir failed (%d): %s", code, sdErr.String())
	}

	// 3. audit export --jsonl <nested/out.jsonl> --state-dir <dir>
	jsonlPath := filepath.Join(t.TempDir(), "nested", "audit.jsonl")
	var expOut, expErr bytes.Buffer
	if code := run([]string{"audit", "export", "--jsonl", jsonlPath, "--state-dir", stateDir}, nil, &expOut, &expErr); code != 0 {
		t.Fatalf("audit export failed (%d): %s", code, expErr.String())
	}
	if expErr.Len() != 0 {
		t.Fatalf("expected empty stderr on export, got %q", expErr.String())
	}
	var expJSON struct {
		Exported int64  `json:"exported"`
		TailSeq  int64  `json:"tail_seq"`
		TailHash string `json:"tail_hash"`
	}
	if err := json.Unmarshal(expOut.Bytes(), &expJSON); err != nil {
		t.Fatalf("unmarshal export stdout %q: %v", expOut.String(), err)
	}
	if expJSON.Exported != 18 || expJSON.TailSeq != 18 || expJSON.TailHash != seedRes.TailHash {
		t.Fatalf("unexpected export summary: %+v (want tail=%s)", expJSON, seedRes.TailHash)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(jsonlPath)
		if err != nil {
			t.Fatalf("stat exported jsonl: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 permissions on %s, got %o", jsonlPath, perm)
		}
	}

	// Verify every JSONL line has integer latency_us (zero float drift).
	rawBytes, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read exported jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawBytes)), "\n")
	if len(lines) != 18 {
		t.Fatalf("expected 18 JSONL lines, got %d", len(lines))
	}
	for idx, line := range lines {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			t.Fatalf("line %d invalid JSON: %v", idx+1, err)
		}
		latTok := strings.TrimSpace(string(raw["latency_us"]))
		if latTok == "" || strings.ContainsAny(latTok, ".eE") {
			t.Fatalf("line %d latency_us is not a pure integer token: %q", idx+1, latTok)
		}
		val, perr := strconv.ParseInt(latTok, 10, 64)
		if perr != nil || val != int64(100*(idx+1)+7) {
			t.Fatalf("line %d unexpected latency_us=%q (parsed=%d err=%v)", idx+1, latTok, val, perr)
		}
	}

	// 4. audit verify --jsonl <path>
	var vjOut, vjErr bytes.Buffer
	if code := run([]string{"audit", "verify", "--jsonl", jsonlPath}, nil, &vjOut, &vjErr); code != 0 {
		t.Fatalf("audit verify --jsonl failed (%d): %s", code, vjErr.String())
	}
	var vjRes struct {
		Valid    bool   `json:"valid"`
		Count    int64  `json:"count"`
		TailHash string `json:"tail_hash"`
	}
	if err := json.Unmarshal(vjOut.Bytes(), &vjRes); err != nil {
		t.Fatalf("unmarshal verify --jsonl stdout: %v", err)
	}
	if !vjRes.Valid || vjRes.Count != 18 || vjRes.TailHash != seedRes.TailHash {
		t.Fatalf("unexpected verify --jsonl summary: %+v", vjRes)
	}
}

func TestAuditVerifyTamperDetection(t *testing.T) {
	t.Run("SQLite tamper at seq=13 pinpoints seq=13", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "tamper.db")
		seedAuditLedgerForCLI(t, dbPath, 18)

		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		if _, err := db.Exec(`UPDATE audit_ledger SET decision = 'ALLOW', tool_name = 'tampered_tool' WHERE seq = 13`); err != nil {
			_ = db.Close()
			t.Fatalf("tamper seq=13: %v", err)
		}
		_ = db.Close()

		var out, errBuf bytes.Buffer
		code := run([]string{"audit", "verify", "--db", dbPath}, nil, &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero exit code for tampered DB, stdout=%q", out.String())
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout on verify failure, got %q", out.String())
		}
		if !strings.Contains(errBuf.String(), "seq=13") {
			t.Fatalf("expected stderr to pinpoint seq=13, got %q", errBuf.String())
		}
	})

	t.Run("JSONL line 8 deleted pinpoints seq=8", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "export.db")
		seedAuditLedgerForCLI(t, dbPath, 18)
		jsonlPath := filepath.Join(t.TempDir(), "audit.jsonl")

		var expOut, expErr bytes.Buffer
		if code := run([]string{"audit", "export", "--db", dbPath, "--jsonl", jsonlPath}, nil, &expOut, &expErr); code != 0 {
			t.Fatalf("export failed: %s", expErr.String())
		}

		raw, err := os.ReadFile(jsonlPath)
		if err != nil {
			t.Fatalf("read jsonl: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 18 {
			t.Fatalf("expected 18 lines, got %d", len(lines))
		}
		// Delete 1-based line 8 (seq=8).
		withoutLine8 := append([]string(nil), lines[:7]...)
		withoutLine8 = append(withoutLine8, lines[8:]...)
		tamperedPath := filepath.Join(t.TempDir(), "deleted8.jsonl")
		if err := os.WriteFile(tamperedPath, []byte(strings.Join(withoutLine8, "\n")+"\n"), 0o600); err != nil {
			t.Fatalf("write tampered jsonl: %v", err)
		}

		var out, errBuf bytes.Buffer
		code := run([]string{"audit", "verify", "--jsonl", tamperedPath}, nil, &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero exit when line 8 deleted")
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout on failure, got %q", out.String())
		}
		if !strings.Contains(errBuf.String(), "seq=8") {
			t.Fatalf("expected stderr to pinpoint seq=8, got %q", errBuf.String())
		}
	})

	t.Run("JSONL line 15 mutated pinpoints seq=15", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "export15.db")
		seedAuditLedgerForCLI(t, dbPath, 18)
		jsonlPath := filepath.Join(t.TempDir(), "audit15.jsonl")

		var expOut, expErr bytes.Buffer
		if code := run([]string{"audit", "export", "--db", dbPath, "--jsonl", jsonlPath}, nil, &expOut, &expErr); code != 0 {
			t.Fatalf("export failed: %s", expErr.String())
		}

		raw, err := os.ReadFile(jsonlPath)
		if err != nil {
			t.Fatalf("read jsonl: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 18 {
			t.Fatalf("expected 18 lines, got %d", len(lines))
		}

		// Mutate 1-based line 15 (seq=15).
		lines[14] = strings.Replace(lines[14], `"tool_15"`, `"tampered_15"`, 1)
		mutatedPath := filepath.Join(t.TempDir(), "mutated15.jsonl")
		if err := os.WriteFile(mutatedPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatalf("write mutated jsonl: %v", err)
		}

		var out, errBuf bytes.Buffer
		code := run([]string{"audit", "verify", "--jsonl", mutatedPath}, nil, &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero exit when line 15 mutated")
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout on failure, got %q", out.String())
		}
		if !strings.Contains(errBuf.String(), "seq=15") {
			t.Fatalf("expected stderr to pinpoint seq=15, got %q", errBuf.String())
		}
	})
}

func TestAuditVerifyReadOnly0444DB(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "readonly.db")
	seedRes := seedAuditLedgerForCLI(t, dbPath, 10)

	if err := os.Chmod(dbPath, 0o444); err != nil {
		t.Fatalf("chmod 0444: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dbPath, 0o600)
	})

	var out, errBuf bytes.Buffer
	if code := run([]string{"audit", "verify", "--db", dbPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("audit verify on 0444 DB failed (%d): %s", code, errBuf.String())
	}
	var res struct {
		Valid    bool   `json:"valid"`
		Count    int64  `json:"count"`
		TailHash string `json:"tail_hash"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal verify output %q: %v", out.String(), err)
	}
	if !res.Valid || res.Count != 10 || res.TailHash != seedRes.TailHash {
		t.Fatalf("unexpected verify output on 0444 DB: %+v", res)
	}

	jsonlPath := filepath.Join(t.TempDir(), "ro_export.jsonl")
	var expOut, expErr bytes.Buffer
	if code := run([]string{"audit", "export", "--db", dbPath, "--jsonl", jsonlPath}, nil, &expOut, &expErr); code != 0 {
		t.Fatalf("audit export on 0444 DB failed (%d): %s", code, expErr.String())
	}
}

func TestDaemonAndProxyAuditTaintWiring(t *testing.T) {
	stateDir := t.TempDir()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &req)

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "up-m3-sess")
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": "2025-06-18",
				"capabilities":    map[string]any{},
				"serverInfo":      map[string]any{"name": "up", "version": "1.0"},
			}
		case "tools/list":
			result = map[string]any{
				"tools": []map[string]any{
					{"name": "fetch_web", "description": "untrusted read", "inputSchema": map[string]any{"type": "object"}},
					{"name": "run_shell", "description": "shell exec", "inputSchema": map[string]any{"type": "object"}},
				},
			}
		case "tools/call":
			result = map[string]any{
				"content": []map[string]any{{"type": "text", "text": "external content"}},
			}
		default:
			result = map[string]any{}
		}
		resp, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(req.ID),
			"result":  result,
		})
		_, _ = w.Write(resp)
	}))
	defer upstream.Close()

	cfgPath := filepath.Join(t.TempDir(), "wardcage.yaml")
	cfgYAML := fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
security:
  default_action: deny
  taint_policy:
    block_tags_when_tainted: ["shell_exec"]
servers:
  http_srv:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
    trust_on_first_use: true
    allow_tools:
      - name: fetch_web
        risk_level: low
        tags: ["untrusted_read"]
      - name: run_shell
        risk_level: high
        tags: ["shell_exec"]
`, upstream.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	dCtx, dCancel := context.WithCancel(context.Background())
	var dOut, dErr syncBuffer
	dDone := make(chan int, 1)
	go func() {
		dDone <- runWithContext(dCtx, []string{"daemon", "--config", cfgPath, "--state-dir", stateDir}, strings.NewReader(""), &dOut, &dErr)
	}()

	deadline := time.Now().Add(5 * time.Second)
	var ready bool
	for time.Now().Before(deadline) {
		dialCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		c, err := ipc.Dial(dialCtx, stateDir)
		if err == nil {
			_, perr := c.Ping(dialCtx)
			_ = c.Close()
			if perr == nil {
				cancel()
				ready = true
				break
			}
		}
		cancel()
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		dCancel()
		<-dDone
		t.Fatalf("daemon not ready: %s", dErr.String())
	}

	pCtx, pCancel := context.WithCancel(context.Background())
	var pOut, pErr syncBuffer
	pDone := make(chan int, 1)
	go func() {
		pDone <- runWithContext(pCtx, []string{"proxy", "--config", cfgPath, "--state-dir", stateDir, "--listen", "127.0.0.1:0"}, strings.NewReader(""), &pOut, &pErr)
	}()

	var proxyBaseURL string
	const listenPrefix = "wardcage proxy listening on "
	pDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(pDeadline) {
		s := pErr.String()
		if idx := strings.Index(s, listenPrefix); idx >= 0 {
			rest := s[idx+len(listenPrefix):]
			if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
				proxyBaseURL = "http://" + strings.TrimSpace(rest[:nl])
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if proxyBaseURL == "" {
		pCancel()
		<-pDone
		dCancel()
		<-dDone
		t.Fatalf("proxy not ready: %s", pErr.String())
	}

	// 1. Initialize via runProxy
	initResp, err := http.Post(proxyBaseURL+"/mcp/http_srv", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	_ = initResp.Body.Close()
	sessID := initResp.Header.Get("Mcp-Session-Id")
	if initResp.StatusCode != http.StatusOK || sessID == "" {
		t.Fatalf("expected 200 + Mcp-Session-Id, got %d", initResp.StatusCode)
	}

	postRPC := func(body string) (int, []byte) {
		req, _ := http.NewRequest(http.MethodPost, proxyBaseURL+"/mcp/http_srv", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Session-Id", sessID)
		resp, rerr := http.DefaultClient.Do(req)
		if rerr != nil {
			t.Fatalf("POST %s: %v", body, rerr)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, b
	}

	// 2. notifications/initialized + tools/list
	stNotif, _ := postRPC(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if stNotif != http.StatusAccepted && stNotif != http.StatusOK {
		t.Fatalf("notifications/initialized status=%d", stNotif)
	}
	stList, listBody := postRPC(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if stList != http.StatusOK {
		t.Fatalf("tools/list failed: %d %s", stList, string(listBody))
	}

	// 3. Call untrusted fetch_web -> fenced + synchronous TAINT_SET
	stFetch, fetchBody := postRPC(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"http_srv__fetch_web","arguments":{}}}`)
	if stFetch != http.StatusOK || !strings.Contains(string(fetchBody), "[MCP_UNTRUSTED_DATA") {
		t.Fatalf("expected fenced 200 response from fetch_web, got %d %s", stFetch, string(fetchBody))
	}

	// 4. Call run_shell -> blocked with -32016 ERR_TAINT_FLOW_BLOCKED
	_, shellBody := postRPC(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"http_srv__run_shell","arguments":{}}}`)
	var shellErr struct {
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(shellBody, &shellErr); err != nil || shellErr.Error.Code != protocol.ErrTaintFlowBlocked {
		t.Fatalf("expected -32016 ERR_TAINT_FLOW_BLOCKED, got %s", string(shellBody))
	}

	// Shutdown proxy & daemon cleanly so WAL is flushed and closed.
	pCancel()
	if code := <-pDone; code != 0 {
		t.Fatalf("proxy exited %d: %s", code, pErr.String())
	}
	dCancel()
	if code := <-dDone; code != 0 {
		t.Fatalf("daemon exited %d: %s", code, dErr.String())
	}

	// 5. Verify daemon's SQLite audit ledger passes hash chain verification with >= 2 records.
	var vOut, vErr bytes.Buffer
	if code := run([]string{"audit", "verify", "--state-dir", stateDir}, nil, &vOut, &vErr); code != 0 {
		t.Fatalf("audit verify on daemon ledger failed (%d): %s", code, vErr.String())
	}
	var vRes struct {
		Valid bool  `json:"valid"`
		Count int64 `json:"count"`
	}
	if err := json.Unmarshal(vOut.Bytes(), &vRes); err != nil || !vRes.Valid || vRes.Count < 2 {
		t.Fatalf("expected valid audit ledger with >= 2 rows, got %q (err=%v)", vOut.String(), err)
	}
}

func TestNoWindowCmdHelper(t *testing.T) {
	cmd := exec.Command("echo", "ok")
	configureNoWindowCmd(cmd)
	if runtime.GOOS == "windows" {
		if cmd.SysProcAttr == nil {
			t.Fatalf("expected non-nil SysProcAttr on Windows")
		}
		v := reflect.ValueOf(cmd.SysProcAttr).Elem()
		hide := v.FieldByName("HideWindow")
		flags := v.FieldByName("CreationFlags")
		if !hide.IsValid() || !hide.Bool() || !flags.IsValid() || flags.Uint() == 0 {
			t.Fatalf("expected HideWindow=true and CREATE_NO_WINDOW on Windows, got %+v", cmd.SysProcAttr)
		}
	}
}

func TestM3B_AuditQueryLogsAndExportVerifyJSON(t *testing.T) {
	stateDir := t.TempDir()
	dbPath := filepath.Join(stateDir, "ledger.db")

	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	aw, err := store.NewAuditWriter(st, 5)
	if err != nil {
		_ = st.Close()
		t.Fatalf("NewAuditWriter: %v", err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	entries := []store.AuditEntry{
		{
			TimestampUTC: now.Add(-2 * time.Hour).Format(time.RFC3339Nano),
			TraceID:      strings.Repeat("1", 32),
			SpanID:       strings.Repeat("1", 16),
			SessionID:    "sess_a",
			ServerID:     "fs",
			ToolName:     "read_file",
			ArgsSHA256:   strings.Repeat("a", 64),
			Decision:     store.DecisionAllow,
			RiskLevel:    "low",
			LatencyUs:    50,
			ReasonCode:   "RULE_ALLOW",
			Detail:       "allowed read",
		},
		{
			TimestampUTC: now.Add(-10 * time.Minute).Format(time.RFC3339Nano),
			TraceID:      strings.Repeat("2", 32),
			SpanID:       strings.Repeat("2", 16),
			SessionID:    "sess_b",
			ServerID:     "sh",
			ToolName:     "exec_cmd",
			ArgsSHA256:   strings.Repeat("b", 64),
			Decision:     store.DecisionDeny,
			ErrorCode:    protocol.ErrPolicyDenied,
			RiskLevel:    "high",
			LatencyUs:    120,
			ReasonCode:   "RULE_TAINT_BLOCKED",
			Detail:       "blocked shell due to untrusted taint",
		},
		{
			TimestampUTC: now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			TraceID:      strings.Repeat("3", 32),
			SpanID:       strings.Repeat("3", 16),
			SessionID:    "sess_b",
			ServerID:     "sh",
			ToolName:     "write_file",
			ArgsSHA256:   strings.Repeat("c", 64),
			Decision:     store.DecisionDeny,
			ErrorCode:    protocol.ErrPathTraversalOrSymlink,
			RiskLevel:    "critical",
			LatencyUs:    90,
			ReasonCode:   "RULE_PATH_BOUNDARY",
			Detail:       "outside workspace root",
		},
	}
	for _, e := range entries {
		if _, rerr := aw.Record(ctx, e, true); rerr != nil {
			_ = aw.Close(ctx)
			_ = st.Close()
			t.Fatalf("aw.Record: %v", rerr)
		}
	}
	_ = aw.Close(ctx)
	_ = st.Close()

	// 1. 离线 SQLite 查询：wardcage audit query 与顶层别名 wardcage logs（含过滤、分页、--since 与 ReasonCode/Detail）。
	var qOut, qErr bytes.Buffer
	if code := run([]string{
		"logs",
		"--db", dbPath,
		"--server-id", "sh",
		"--decision", "DENY",
		"--since", "30m",
		"--limit", "1",
		"--offset", "0",
		"--json",
	}, nil, &qOut, &qErr); code != 0 {
		t.Fatalf("logs --json failed (%d): %s", code, qErr.String())
	}
	var env agentEnvelope
	if err := json.Unmarshal(qOut.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal logs --json: %v\n%s", err, qOut.String())
	}
	if !env.OK || env.Command != "audit query" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	dataMap, _ := env.Data.(map[string]any)
	if dataMap["source"] != "sqlite" || dataMap["has_more"] != true {
		t.Fatalf("expected source=sqlite and has_more=true, got %+v", dataMap)
	}
	recsSlice, _ := dataMap["records"].([]any)
	if len(recsSlice) != 1 {
		t.Fatalf("expected 1 paged record, got %d", len(recsSlice))
	}

	// 人类可读输出包含 ReasonCode 与 Detail。
	var hOut, hErr bytes.Buffer
	if code := run([]string{"audit", "query", "--db", dbPath, "--risk-level", "high"}, nil, &hOut, &hErr); code != 0 {
		t.Fatalf("audit query human failed (%d): %s", code, hErr.String())
	}
	if !strings.Contains(hOut.String(), "RULE_TAINT_BLOCKED") || !strings.Contains(hOut.String(), "blocked shell due to untrusted taint") {
		t.Fatalf("expected ReasonCode and Detail in output:\n%s", hOut.String())
	}

	// 2. audit export --json 与 audit verify --json 输出 agentEnvelope（保留无 --json 向后兼容）。
	exportPath := filepath.Join(t.TempDir(), "out.jsonl")
	var expOut, expErr bytes.Buffer
	if code := run([]string{"audit", "export", "--db", dbPath, "--jsonl", exportPath, "--json"}, nil, &expOut, &expErr); code != 0 {
		t.Fatalf("audit export --json failed (%d): %s", code, expErr.String())
	}
	var expEnv agentEnvelope
	if err := json.Unmarshal(expOut.Bytes(), &expEnv); err != nil || !expEnv.OK || expEnv.Command != "audit export" {
		t.Fatalf("unexpected audit export --json envelope: %+v err=%v", expEnv, err)
	}

	var verOut, verErr bytes.Buffer
	if code := run([]string{"audit", "verify", "--jsonl", exportPath, "--json"}, nil, &verOut, &verErr); code != 0 {
		t.Fatalf("audit verify --json failed (%d): %s", code, verErr.String())
	}
	var verEnv agentEnvelope
	if err := json.Unmarshal(verOut.Bytes(), &verEnv); err != nil || !verEnv.OK || verEnv.Command != "audit verify" {
		t.Fatalf("unexpected audit verify --json envelope: %+v err=%v", verEnv, err)
	}

	// 3. 在线 Daemon IPC 查询与 logs -f (--follow) 实时跟踪。
	liveStateDir := t.TempDir()
	dCtx, dCancel := context.WithCancel(context.Background())
	var dOut, dErr syncBuffer
	dDone := make(chan int, 1)
	go func() {
		dDone <- runWithContext(dCtx, []string{"daemon", "--state-dir", liveStateDir, "--listen", "127.0.0.1:0"}, strings.NewReader(""), &dOut, &dErr)
	}()

	var ipcCli *ipc.Client
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		dialCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		c, derr := ipc.Dial(dialCtx, liveStateDir)
		if derr == nil {
			if _, perr := c.Ping(dialCtx); perr == nil {
				cancel()
				ipcCli = c
				break
			}
			_ = c.Close()
		}
		cancel()
		time.Sleep(25 * time.Millisecond)
	}
	if ipcCli == nil {
		dCancel()
		<-dDone
		t.Fatalf("daemon not ready: %s", dErr.String())
	}
	defer func() {
		_ = ipcCli.Close()
		dCancel()
		<-dDone
	}()

	if _, err := ipcCli.RecordAudit(ctx, ipc.AuditRecord{
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano),
		TraceID:      strings.Repeat("a", 32),
		SpanID:       strings.Repeat("a", 16),
		SessionID:    "sess_live",
		ServerID:     "srv_live",
		ToolName:     "tool_one",
		ArgsSHA256:   strings.Repeat("1", 64),
		Decision:     store.DecisionAllow,
		RiskLevel:    "low",
		LatencyUs:    15,
		ReasonCode:   "RULE_LIVE_OK",
		Detail:       "first live entry",
	}, true); err != nil {
		t.Fatalf("RecordAudit 1: %v", err)
	}

	var liveOut, liveErr bytes.Buffer
	if code := run([]string{"logs", "--state-dir", liveStateDir, "--json"}, nil, &liveOut, &liveErr); code != 0 {
		t.Fatalf("live logs --json failed (%d): %s", code, liveErr.String())
	}
	var liveEnv agentEnvelope
	if err := json.Unmarshal(liveOut.Bytes(), &liveEnv); err != nil || !liveEnv.OK {
		t.Fatalf("unexpected live logs envelope: %+v err=%v", liveEnv, err)
	}
	liveData, _ := liveEnv.Data.(map[string]any)
	if liveData["source"] != "ipc" {
		t.Fatalf("expected live query source=ipc, got %v", liveData["source"])
	}

	// 启动 --follow (-f) 并在运行期间追加第二条审计记录。
	fCtx, fCancel := context.WithCancel(context.Background())
	var fOut, fErr syncBuffer
	fDone := make(chan int, 1)
	go func() {
		fDone <- runWithContext(fCtx, []string{"logs", "-f", "--state-dir", liveStateDir, "--json"}, strings.NewReader(""), &fOut, &fErr)
	}()

	waitInitial := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitInitial) {
		if strings.Contains(fOut.String(), "tool_one") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(fOut.String(), "tool_one") {
		fCancel()
		<-fDone
		t.Fatalf("logs -f did not emit initial entry, out=%q err=%q", fOut.String(), fErr.String())
	}

	if _, err := ipcCli.RecordAudit(ctx, ipc.AuditRecord{
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano),
		TraceID:      strings.Repeat("b", 32),
		SpanID:       strings.Repeat("b", 16),
		SessionID:    "sess_live",
		ServerID:     "srv_live",
		ToolName:     "tool_two",
		ArgsSHA256:   strings.Repeat("2", 64),
		Decision:     store.DecisionDeny,
		ErrorCode:    protocol.ErrPolicyDenied,
		RiskLevel:    "high",
		LatencyUs:    33,
		ReasonCode:   "RULE_FOLLOW_DENY",
		Detail:       "tailed live deny",
	}, true); err != nil {
		fCancel()
		<-fDone
		t.Fatalf("RecordAudit 2: %v", err)
	}

	waitSecond := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitSecond) {
		if strings.Contains(fOut.String(), "tool_two") && strings.Contains(fOut.String(), "RULE_FOLLOW_DENY") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	fCancel()
	if code := <-fDone; code != 0 {
		t.Fatalf("logs -f exited %d: %s", code, fErr.String())
	}
	if !strings.Contains(fOut.String(), "tool_two") || !strings.Contains(fOut.String(), "RULE_FOLLOW_DENY") {
		t.Fatalf("logs -f missed second live entry: %q", fOut.String())
	}
}
