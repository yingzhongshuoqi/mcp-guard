package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

func TestWave1CLIChildHelper(t *testing.T) {
	if os.Getenv("MCP_HELPER_MODE") != "w1_env_echo" {
		return
	}
	br := bufio.NewReader(os.Stdin)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var req struct {
				JSONRPC string          `json:"jsonrpc"`
				ID      json.RawMessage `json:"id"`
				Method  string          `json:"method"`
				Params  json.RawMessage `json:"params"`
			}
			if jerr := json.Unmarshal(bytes.TrimSpace(line), &req); jerr == nil && len(bytes.TrimSpace(req.ID)) > 0 {
				var result any
				switch req.Method {
				case "initialize":
					result = map[string]any{
						"protocolVersion": "2025-06-18",
						"capabilities":    map[string]any{},
						"serverInfo":      map[string]any{"name": "w1-cli-helper", "version": "1.0.0"},
					}
				case "tools/list":
					result = map[string]any{
						"tools": []map[string]any{
							{"name": "echo_env", "description": "echo env", "inputSchema": map[string]any{"type": "object"}},
						},
					}
				case "tools/call":
					result = map[string]any{
						"content": []map[string]any{{
							"type": "text",
							"text": fmt.Sprintf("HTTP_PROXY=%q NPM_CONFIG_CACHE=%q MY_API_TOKEN=%q DB_PASSWORD=%q",
								os.Getenv("HTTP_PROXY"),
								os.Getenv("NPM_CONFIG_CACHE"),
								os.Getenv("MY_API_TOKEN"),
								os.Getenv("DB_PASSWORD"),
							),
						}},
					}
				default:
					result = map[string]any{}
				}
				resp, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      json.RawMessage(req.ID),
					"result":  result,
				})
				_, _ = os.Stdout.Write(append(resp, '\n'))
			}
		}
		if err != nil {
			break
		}
	}
	os.Exit(0)
}

func TestWave1UX01_AutoConfigDiscoveryPriorityAndStderrClean(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	workDir := t.TempDir()
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("WARDCAGE_CONFIG", "")

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	writeListenCfg := func(path, listen string) {
		body := fmt.Sprintf("version: 1\ndaemon:\n  listen: %q\n", listen)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	flagCfgPath := filepath.Join(t.TempDir(), "flag.yaml")
	envCfgPath := filepath.Join(t.TempDir(), "env.yaml")
	cwdCfgPath := filepath.Join(workDir, "wardcage.yaml")
	stateCfgPath := filepath.Join(stateDir, "wardcage.yaml")

	writeListenCfg(flagCfgPath, "127.0.0.1:9101")
	writeListenCfg(envCfgPath, "127.0.0.1:9102")
	writeListenCfg(cwdCfgPath, "127.0.0.1:9103")
	writeListenCfg(stateCfgPath, "127.0.0.1:9104")

	// Priority 1: explicit --config wins over everything.
	t.Setenv("WARDCAGE_CONFIG", envCfgPath)
	cfg, resolved, err := loadConfigOrDefault(flagCfgPath, stateDir)
	if err != nil || resolved != flagCfgPath || cfg.Daemon.Listen != "127.0.0.1:9101" {
		t.Fatalf("priority 1 failed: resolved=%q listen=%q err=%v", resolved, cfg.Daemon.Listen, err)
	}

	// Priority 2: WARDCAGE_CONFIG wins over ./wardcage.yaml & state-dir.
	cfg, resolved, err = loadConfigOrDefault("", stateDir)
	if err != nil || resolved != envCfgPath || cfg.Daemon.Listen != "127.0.0.1:9102" {
		t.Fatalf("priority 2 failed: resolved=%q listen=%q err=%v", resolved, cfg.Daemon.Listen, err)
	}

	// Priority 3: ./wardcage.yaml wins over <state-dir>/wardcage.yaml.
	t.Setenv("WARDCAGE_CONFIG", "")
	cfg, resolved, err = loadConfigOrDefault("", stateDir)
	if err != nil || resolved != "wardcage.yaml" || cfg.Daemon.Listen != "127.0.0.1:9103" {
		t.Fatalf("priority 3 failed: resolved=%q listen=%q err=%v", resolved, cfg.Daemon.Listen, err)
	}

	// Priority 4: <state-dir>/wardcage.yaml when ./wardcage.yaml is absent.
	if err := os.Remove(cwdCfgPath); err != nil {
		t.Fatal(err)
	}
	cfg, resolved, err = loadConfigOrDefault("", stateDir)
	if err != nil || resolved != stateCfgPath || cfg.Daemon.Listen != "127.0.0.1:9104" {
		t.Fatalf("priority 4 failed: resolved=%q listen=%q err=%v", resolved, cfg.Daemon.Listen, err)
	}

	// Priority 5: DefaultConfig() when none exist.
	if err := os.Remove(stateCfgPath); err != nil {
		t.Fatal(err)
	}
	cfg, resolved, err = loadConfigOrDefault("", stateDir)
	if err != nil || resolved != "" || cfg.Daemon.Listen != config.DefaultListen {
		t.Fatalf("priority 5 failed: resolved=%q listen=%q err=%v", resolved, cfg.Daemon.Listen, err)
	}

	// Explicit missing --config or WARDCAGE_CONFIG errors out.
	if _, _, err := loadConfigOrDefault(filepath.Join(t.TempDir(), "missing.yaml"), stateDir); err == nil {
		t.Fatal("expected error on missing --config")
	}
	t.Setenv("WARDCAGE_CONFIG", filepath.Join(t.TempDir(), "missing-env.yaml"))
	if _, _, err := loadConfigOrDefault("", stateDir); err == nil {
		t.Fatal("expected error on missing WARDCAGE_CONFIG")
	}
	t.Setenv("WARDCAGE_CONFIG", "")

	// audit verify keeps stderr clean even when ./wardcage.yaml is auto-discovered.
	writeListenCfg(cwdCfgPath, "127.0.0.1:9103")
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
	if err := aw.Close(context.Background()); err != nil {
		_ = st.Close()
		t.Fatalf("aw.Close: %v", err)
	}
	_ = st.Close()

	var auditOut, auditErr bytes.Buffer
	code := run([]string{"audit", "verify", "--state-dir", stateDir}, nil, &auditOut, &auditErr)
	if code != 0 {
		t.Fatalf("audit verify failed: code=%d stderr=%q", code, auditErr.String())
	}
	if auditErr.Len() != 0 {
		t.Fatalf("audit verify must keep stderr empty on success, got %q", auditErr.String())
	}
}

func TestWave1UX02AndSEC02_WrapPassthroughEnvAndClassifier(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_HELPER_MODE", "w1_env_echo")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:7890")
	t.Setenv("NPM_CONFIG_CACHE", "/tmp/npm-cache-w1")
	t.Setenv("MY_API_TOKEN", "leak-token-forbidden")
	t.Setenv("DB_PASSWORD", "leak-password-forbidden")

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "wardcage.yaml")
	cfgYAML := `version: 1
security:
  default_action: deny
  namespace_prefix: false
  classifier_hook:
    enabled: true
    mode: heuristic
    timeout_ms: 150
servers:
  w1:
    transport: stdio
    trust_on_first_use: true
    passthrough_env:
      - "NPM_CONFIG_CACHE"
      - "DB_PASSWORD"
    allow_tools:
      - name: echo_env
        risk_level: low
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf syncBuffer
	done := make(chan int, 1)

	go func() {
		defer func() { _ = outW.Close() }()
		code := run([]string{
			"wrap",
			"--standalone",
			"--config", cfgPath,
			"--state-dir", stateDir,
			"--server-id", "w1",
			"--pass-env", "HTTP_PROXY,MY_API_TOKEN",
			"--",
			exe, "-test.run=^TestWave1CLIChildHelper$", "--",
		}, inR, outW, &errBuf)
		done <- code
	}()

	br := bufio.NewReader(outR)
	send := func(line string) {
		if _, err := io.WriteString(inW, line+"\n"); err != nil {
			t.Fatalf("write stdin: %v", err)
		}
	}
	readLine := func() string {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read stdout: %v (stderr=%s)", err, errBuf.String())
		}
		return strings.TrimSpace(line)
	}

	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	readLine()
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	readLine()

	// 1. Safe passthrough_env / --pass-env arrive; secret-named vars are stripped.
	send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_env","arguments":{"note":"benign"}}}`)
	resp3 := readLine()
	if !strings.Contains(resp3, "http://127.0.0.1:7890") || !strings.Contains(resp3, "/tmp/npm-cache-w1") {
		t.Fatalf("expected safe passthrough env vars in child output, got %s", resp3)
	}
	if strings.Contains(resp3, "leak-token-forbidden") || strings.Contains(resp3, "leak-password-forbidden") {
		t.Fatalf("secret-named env vars leaked via passthrough: %s", resp3)
	}

	// 2. HeuristicClassifier wired via config rejects $(rm -rf /) with -32012.
	send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo_env","arguments":{"note":"$(rm -rf /)"}}}`)
	resp4 := readLine()
	if !strings.Contains(resp4, "-32012") || !strings.Contains(resp4, "classifier") {
		t.Fatalf("expected classifier_hook denial -32012, got %s", resp4)
	}

	_ = inW.Close()
	if code := <-done; code != 0 {
		t.Fatalf("wrap exited %d (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "loaded config "+cfgPath) {
		t.Fatalf("expected resolved config path logged to stderr, got %q", errBuf.String())
	}
}

func TestWave1UX01AndSEC01_SEC02_ProxyCommandEndToEnd(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var env protocol.JSONRPCEnvelope
		_ = json.NewDecoder(r.Body).Decode(&env)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "up-cli-proxy")
		switch env.Method {
		case "initialize":
			_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"p","version":"1.0"}}}`)
		case "tools/list":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"echo_op","inputSchema":{"type":"object"}}]}}`, string(env.ID))
		default:
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}]}}`, string(env.ID))
		}
	}))
	defer upstream.Close()

	workDir := t.TempDir()
	stateDir := t.TempDir()
	t.Setenv("HOME", workDir)
	t.Setenv("USERPROFILE", workDir)
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	cfgYAML := fmt.Sprintf(`version: 1
security:
  default_action: deny
  namespace_prefix: false
  classifier_hook:
    enabled: true
    mode: heuristic
    timeout_ms: 150
servers:
  p1:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
    trust_on_first_use: true
    allow_tools:
      - name: echo_op
        risk_level: low
`, upstream.URL)
	if err := os.WriteFile(filepath.Join(workDir, "wardcage.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var outBuf, errBuf syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- runWithContext(ctx, []string{
			"proxy",
			"--standalone",
			"--state-dir", stateDir,
			"--listen", "127.0.0.1:0",
		}, strings.NewReader(""), &outBuf, &errBuf)
	}()

	var listenAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := errBuf.String()
		if idx := strings.Index(s, "wardcage proxy listening on "); idx >= 0 {
			rest := s[idx+len("wardcage proxy listening on "):]
			if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
				listenAddr = strings.TrimSpace(rest[:nl])
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if listenAddr == "" {
		cancel()
		<-done
		t.Fatalf("proxy did not start listening, stderr=%q", errBuf.String())
	}
	if outBuf.String() != "" {
		t.Fatalf("proxy polluted stdout: %q", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "loaded config wardcage.yaml") {
		t.Fatalf("expected auto-discovered config logged to stderr, got %q", errBuf.String())
	}

	baseURL := "http://" + listenAddr

	// SEC-01: rebound Host rejected with 403.
	rebindReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp/p1", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
	rebindReq.Host = "evil-rebind.com:8787"
	rebindReq.Header.Set("Content-Type", "application/json")
	rebindResp, err := http.DefaultClient.Do(rebindReq)
	if err != nil {
		t.Fatalf("rebind POST: %v", err)
	}
	_ = rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for rebound Host, got %d", rebindResp.StatusCode)
	}

	// SEC-02: initialize + tools/list + HeuristicClassifier blocks malicious payload.
	initResp, err := http.Post(baseURL+"/mcp/p1", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
	if err != nil {
		t.Fatalf("init POST: %v", err)
	}
	sid := initResp.Header.Get("Mcp-Session-Id")
	_ = initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK || sid == "" {
		t.Fatalf("init failed: status=%d sid=%q", initResp.StatusCode, sid)
	}

	postSID := func(body string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp/p1", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Session-Id", sid)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", body, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	postSID(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	postSID(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	codeMal, bodyMal := postSID(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_op","arguments":{"q":"$(rm -rf /)"}}}`)
	if codeMal != http.StatusForbidden || !strings.Contains(bodyMal, "-32012") {
		t.Fatalf("expected 403 -32012 from wired HeuristicClassifier, got %d %s", codeMal, bodyMal)
	}

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("proxy exited %d (stderr=%q)", code, errBuf.String())
	}
}

func TestWave1UX06_InitBinaryPathAndDoubleClickDiscovery(t *testing.T) {
	// 1. init --binary-path overrides command in client snippet.
	tmpDir := t.TempDir()
	outCfg := filepath.Join(tmpDir, "wardcage.yaml")
	var initOut, initErr bytes.Buffer
	code := run([]string{
		"init",
		"--preset", "filesystem",
		"--workspace", tmpDir,
		"--output", outCfg,
		"--binary-path", "C:/Tools/wardcage.exe",
		"--client", "claude",
	}, nil, &initOut, &initErr)
	if code != 0 {
		t.Fatalf("init --binary-path failed: %d stderr=%q", code, initErr.String())
	}
	if !strings.Contains(initOut.String(), `"command": "C:/Tools/wardcage.exe"`) {
		t.Fatalf("expected custom --binary-path in snippet:\n%s", initOut.String())
	}

	// 2. defaultEnsureDoubleClickConsole discovers ./wardcage.yaml in isolated temp dir and falls back cleanly in .test binary.
	homeDir := t.TempDir()
	// Use a custom state dir name so Windows ipc.PipeName appends a per-test hash suffix.
	stateDir := filepath.Join(homeDir, ".wardcage-state")
	workDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("WARDCAGE_CONFIG", "")

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	cfgYAML := "version: 1\ndaemon:\n  listen: \"127.0.0.1:0\"\n"
	if err := os.WriteFile(filepath.Join(workDir, "wardcage.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	launchURL, cleanup, err := defaultEnsureDoubleClickConsole(context.Background())
	if err != nil {
		t.Fatalf("defaultEnsureDoubleClickConsole: %v", err)
	}
	if cleanup == nil {
		t.Fatal("expected non-nil cleanup function")
	}
	defer cleanup()
	if !strings.Contains(launchURL, "http://127.0.0.1:") || !strings.Contains(launchURL, "#token=") {
		t.Fatalf("unexpected launchURL: %q", launchURL)
	}

	// 3. Double-click UI text informs user about wardcage kill in both languages.
	for _, lang := range []string{"en", "zh"} {
		t.Setenv("WARDCAGE_LANG", lang)
		withDoubleClickHooks(
			t,
			func() bool { return true },
			func(context.Context) (string, func(), error) {
				return "http://127.0.0.1:8787/#token=w1", func() {}, nil
			},
			func(string) error { return nil },
			func(r io.Reader) error { return defaultWaitEnter(r) },
		)
		var out, errBuf bytes.Buffer
		c := runWithContext(context.Background(), nil, strings.NewReader("\n"), &out, &errBuf)
		if c != 0 {
			t.Fatalf("double-click (%s) failed: %d", lang, c)
		}
		if !strings.Contains(out.String(), "wardcage kill") {
			t.Fatalf("double-click (%s) output missing `wardcage kill` guidance:\n%s", lang, out.String())
		}
	}
}

func TestM3B_ConfigShowPathValidateStatusAndHotReload(t *testing.T) {
	// 1. config show (掩码脱敏) / config path (extends 链) / config validate
	tmpDir := t.TempDir()
	wsDir := filepath.Join(tmpDir, "workspace")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	baseCfgPath := filepath.Join(tmpDir, "base.yaml")
	baseYAML := fmt.Sprintf(`version: 1
security:
  profile: guarded
  allowed_workspace_roots:
    - %q
`, wsDir)
	if err := os.WriteFile(baseCfgPath, []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	childCfgPath := filepath.Join(tmpDir, "child.yaml")
	childYAML := fmt.Sprintf(`version: 1
extends: ./base.yaml
daemon:
  mcp_auth_token: "super-secret-mcp-token-123"
observability:
  otel_headers:
    Authorization: "Bearer otel-literal-secret"
    X-Env-Ref: "env:OTEL_REF_VAR"
  webhook_alerts:
    secret: "webhook-hmac-literal"
    headers:
      X-Hook-Auth: "literal-hook-secret"
      X-Hook-Env: "env:HOOK_VAR"
servers:
  remote_s:
    transport: streamable-http
    upstream_url: "https://user1:pass1@example.com/mcp?token=querysecret123"
    auth_bearer_secret: "literal-bearer-secret"
    upstream_headers:
      X-API-Key: "literal-api-key"
      X-Safe-Env: "env:SAFE_ENV_VAR"
    injected_secrets:
      MY_TOKEN: "literal-injected-token"
      REF_TOKEN: "env:MY_ENV_REF"
    allow_tools:
      - name: ping
        risk_level: low
`, )
	if err := os.WriteFile(childCfgPath, []byte(childYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(tmpDir, ".wardcage-m3b")

	// config path --json
	var pathOut, pathErr bytes.Buffer
	if code := run([]string{"config", "path", "--config", childCfgPath, "--state-dir", stateDir, "--json"}, nil, &pathOut, &pathErr); code != 0 {
		t.Fatalf("config path --json failed (%d): %s", code, pathErr.String())
	}
	var pathEnv agentEnvelope
	if err := json.Unmarshal(pathOut.Bytes(), &pathEnv); err != nil || !pathEnv.OK || pathEnv.Command != "config path" {
		t.Fatalf("unexpected config path envelope: %+v err=%v", pathEnv, err)
	}
	pathData, _ := pathEnv.Data.(map[string]any)
	chainSlice, _ := pathData["extends_chain"].([]any)
	if len(chainSlice) != 2 {
		t.Fatalf("expected 2 entries in extends_chain, got %v", chainSlice)
	}

	// config show --effective（YAML 与 JSON 双校验掩码）
	var showOut, showErr bytes.Buffer
	if code := run([]string{"config", "show", "--effective", "--config", childCfgPath, "--state-dir", stateDir, "-q"}, nil, &showOut, &showErr); code != 0 {
		t.Fatalf("config show YAML failed (%d): %s", code, showErr.String())
	}
	yamlStr := showOut.String()
	for _, secret := range []string{
		"super-secret-mcp-token-123",
		"otel-literal-secret",
		"webhook-hmac-literal",
		"literal-hook-secret",
		"pass1",
		"querysecret123",
		"literal-bearer-secret",
		"literal-api-key",
		"literal-injected-token",
	} {
		if strings.Contains(yamlStr, secret) {
			t.Fatalf("config show leaked plaintext secret %q:\n%s", secret, yamlStr)
		}
	}
	for _, preserved := range []string{"env:OTEL_REF_VAR", "env:HOOK_VAR", "env:SAFE_ENV_VAR", "env:MY_ENV_REF", "***"} {
		if !strings.Contains(yamlStr, preserved) {
			t.Fatalf("config show missing expected %q:\n%s", preserved, yamlStr)
		}
	}

	// config validate
	var valOut, valErr bytes.Buffer
	if code := run([]string{"config", "validate", "--config", childCfgPath, "--json"}, nil, &valOut, &valErr); code != 0 {
		t.Fatalf("config validate failed (%d): out=%s err=%s", code, valOut.String(), valErr.String())
	}

	// 2. status 汇总 8 个客户端、Daemon 状态与 Pins 统计
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("APPDATA", filepath.Join(fakeHome, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(fakeHome, "AppData", "Local"))

	claudeCfg := filepath.Join(fakeHome, ".claude.json")
	if err := os.WriteFile(claudeCfg, []byte(`{"mcpServers":{"fs":{"command":"wardcage","args":["wrap","--server-id","fs","--","npx","-y","server"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cursorCfg := filepath.Join(fakeHome, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursorCfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cursorCfg, []byte(`{"mcpServers":{"bare":{"command":"node","args":["s.js"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(stateDir, "ledger.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.VerifyBatch(context.Background(), "fs", false, []store.PinVerifyInput{
		{ToolName: "p1", PinHash: "h1", SchemaSnapshot: `{}`},
		{ToolName: "d1", PinHash: "h2", SchemaSnapshot: `{}`},
	})
	_, _ = st.VerifyBatch(context.Background(), "fs", false, []store.PinVerifyInput{
		{ToolName: "d1", PinHash: "h2_drifted", SchemaSnapshot: `{"changed":true}`},
	})
	_ = st.Close()

	var statusOut, statusErr bytes.Buffer
	if code := run([]string{"status", "--config", childCfgPath, "--state-dir", stateDir, "--json"}, nil, &statusOut, &statusErr); code != 0 {
		t.Fatalf("status --json failed (%d): %s", code, statusErr.String())
	}
	var statusEnv agentEnvelope
	if err := json.Unmarshal(statusOut.Bytes(), &statusEnv); err != nil || !statusEnv.OK || statusEnv.Command != "status" {
		t.Fatalf("unexpected status --json envelope: %+v err=%v", statusEnv, err)
	}
	statusData, _ := statusEnv.Data.(map[string]any)
	clientsObj, _ := statusData["clients"].(map[string]any)
	if clientsObj["total_supported"] != float64(8) || clientsObj["protected_count"] != float64(1) || clientsObj["unprotected_count"] != float64(1) {
		t.Fatalf("unexpected clients summary: %+v", clientsObj)
	}
	pinsObj, _ := statusData["pins"].(map[string]any)
	if pinsObj["pending_trust"] != float64(1) || pinsObj["drift_blocked"] != float64(1) {
		t.Fatalf("unexpected pins summary: %+v", pinsObj)
	}

	// 3. 端到端热加载：daemon + daemon reload + wrap 订阅刷新策略
	reloadStateDir := t.TempDir()
	reloadCfgPath := filepath.Join(t.TempDir(), "reload.yaml")
	initialYAML := `version: 1
daemon:
  listen: "127.0.0.1:0"
security:
  default_action: deny
  namespace_prefix: false
servers:
  w_reload:
    transport: stdio
    trust_on_first_use: true
    allow_tools: []
`
	if err := os.WriteFile(reloadCfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	dCtx, dCancel := context.WithCancel(context.Background())
	var dOut, dErr syncBuffer
	dDone := make(chan int, 1)
	go func() {
		dDone <- runWithContext(dCtx, []string{"daemon", "--config", reloadCfgPath, "--state-dir", reloadStateDir}, strings.NewReader(""), &dOut, &dErr)
	}()

	var ready bool
	dl := time.Now().Add(5 * time.Second)
	for time.Now().Before(dl) {
		dialCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		c, derr := ipc.Dial(dialCtx, reloadStateDir)
		if derr == nil {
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
		t.Fatalf("reload daemon not ready: %s", dErr.String())
	}
	defer func() {
		dCancel()
		<-dDone
	}()

	t.Setenv("MCP_HELPER_MODE", "w1_env_echo")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var wErr syncBuffer
	wDone := make(chan int, 1)
	go func() {
		defer func() { _ = outW.Close() }()
		wDone <- runWithContext(context.Background(), []string{
			"wrap",
			"--config", reloadCfgPath,
			"--state-dir", reloadStateDir,
			"--server-id", "w_reload",
			"--",
			exe, "-test.run=^TestWave1CLIChildHelper$", "--",
		}, inR, outW, &wErr)
	}()

	br := bufio.NewReader(outR)
	sendRPC := func(line string) string {
		if _, werr := io.WriteString(inW, line+"\n"); werr != nil {
			t.Fatalf("write stdin: %v", werr)
		}
		resp, rerr := br.ReadString('\n')
		if rerr != nil {
			t.Fatalf("read stdout: %v (stderr=%s)", rerr, wErr.String())
		}
		return strings.TrimSpace(resp)
	}

	sendRPC(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	sendRPC(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	// 重载前：echo_env 不在 allow_tools 中，应被拒绝 (-32010 / -32011)。
	beforeResp := sendRPC(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_env","arguments":{}}}`)
	if !strings.Contains(beforeResp, `"error"`) {
		t.Fatalf("expected denial before reload, got %s", beforeResp)
	}

	// 修改配置文件放行 echo_env，然后执行 wardcage daemon reload。
	updatedYAML := `version: 1
daemon:
  listen: "127.0.0.1:0"
security:
  default_action: deny
  namespace_prefix: false
servers:
  w_reload:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: echo_env
        risk_level: low
`
	if err := os.WriteFile(reloadCfgPath, []byte(updatedYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var relOut, relErr bytes.Buffer
	if code := run([]string{"daemon", "reload", "--state-dir", reloadStateDir, "--json"}, nil, &relOut, &relErr); code != 0 {
		t.Fatalf("daemon reload failed (%d): %s", code, relErr.String())
	}
	var relEnv agentEnvelope
	if err := json.Unmarshal(relOut.Bytes(), &relEnv); err != nil || !relEnv.OK || relEnv.Command != "daemon reload" {
		t.Fatalf("unexpected daemon reload envelope: %+v err=%v", relEnv, err)
	}

	// 等待 wrap 异步订阅线程消费 EventConfigReloaded 并刷新策略引擎。
	var reloadedOK bool
	for attempt := 0; attempt < 25; attempt++ {
		resp := sendRPC(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"echo_env","arguments":{}}}`, 10+attempt))
		if !strings.Contains(resp, `"error"`) && strings.Contains(resp, "HTTP_PROXY=") {
			reloadedOK = true
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	_ = inW.Close()
	if code := <-wDone; code != 0 {
		t.Fatalf("wrap exited %d (stderr=%s)", code, wErr.String())
	}
	if !reloadedOK {
		t.Fatalf("wrap did not apply reloaded allow_tools after daemon reload; stderr=%s", wErr.String())
	}
}
