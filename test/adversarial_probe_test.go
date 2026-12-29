package m0_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/daemon"
	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
	"github.com/yingzhongshuoqi/mcp-guard/internal/proxy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/testutil"
)

func TestAdversarial_JSONGuardAndFraming(t *testing.T) {
	// 1. Unicode escapes & surrogate pair duplicate keys.
	dupInputs := []struct {
		name string
		raw  string
	}{
		{"unicode_escape_ascii", `{"\u0061":1,"a":2}`},
		{"unicode_escape_both", `{"\u0061":1,"\u0061":2}`},
		{"surrogate_vs_utf8", `{"\uD83D\uDE00":1,"😀":2}`},
		{"nested_inside_array", `[{"a":[[{"b":1,"b":2}]]}]`},
		{"trailing_garbage", `{"jsonrpc":"2.0","id":1,"method":"ping"} garbage`},
		{"trailing_object", `{"jsonrpc":"2.0","id":1,"method":"ping"}{"jsonrpc":"2.0","id":2,"method":"ping"}`},
	}
	for _, tc := range dupInputs {
		err := protocol.ValidateJSON([]byte(tc.raw), 64)
		pe, ok := protocol.AsProtocolError(err)
		if !ok || pe.Code != protocol.ErrInvalidRequest {
			t.Fatalf("%s: expected -32600, got err=%v", tc.name, err)
		}
	}

	// Distinct case unicode escape must succeed.
	if err := protocol.ValidateJSON([]byte(`{"\u0061":1,"\u0041":2}`), 64); err != nil {
		t.Fatalf("distinct keys should pass: %v", err)
	}

	// 2. Alternating [{"a":[{"a":...}]}] at depth 64 vs 65 vs 10000+.
	buildAlt := func(pairs int, extraBracket bool) []byte {
		var b bytes.Buffer
		for i := 0; i < pairs; i++ {
			b.WriteString(`[{"a":`)
		}
		if extraBracket {
			b.WriteString(`[1]`)
		} else {
			b.WriteString(`1`)
		}
		for i := 0; i < pairs; i++ {
			b.WriteString(`}]`)
		}
		return b.Bytes()
	}
	// 32 pairs = 64 depth -> OK
	if err := protocol.ValidateJSON(buildAlt(32, false), 64); err != nil {
		t.Fatalf("alternating depth 64 should pass: %v", err)
	}
	// 32 pairs + extra '[' = 65 depth -> -32002
	err65 := protocol.ValidateJSON(buildAlt(32, true), 64)
	if pe, ok := protocol.AsProtocolError(err65); !ok || pe.Code != protocol.ErrFrameLimitExceeded {
		t.Fatalf("alternating depth 65 expected -32002, got %v", err65)
	}
	// 10,000+ alternating depth -> -32002, zero panic
	err10k := protocol.ValidateJSON(buildAlt(5050, true), 64)
	if pe, ok := protocol.AsProtocolError(err10k); !ok || pe.Code != protocol.ErrFrameLimitExceeded {
		t.Fatalf("alternating depth 10101 expected -32002, got %v", err10k)
	}

	// 3. Malformed UTF-8 in JSON string through ValidateJSON & CanonicalizeJSON.
	malformedUTF8 := append([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"`), 0xff, 0xfe)
	malformedUTF8 = append(malformedUTF8, []byte(`"}}`)...)
	if err := protocol.ValidateJSON(malformedUTF8, 64); err != nil {
		t.Logf("malformed UTF-8 rejected cleanly: %v", err)
	} else {
		canon, cerr := protocol.CanonicalizeJSON(malformedUTF8, 64)
		if cerr != nil {
			t.Fatalf("CanonicalizeJSON malformed UTF-8 failed: %v", cerr)
		}
		if !bytes.Contains(canon, []byte(`"ping"`)) {
			t.Fatalf("unexpected canonical output: %s", canon)
		}
	}

	// 4. STDIO: CRLF (\r\n), null vs omitted id, 5 MiB without newline (EOF mid-oversize), exact max_frame_bytes vs +1.
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rawOpts, _ := json.Marshal(testutil.MockStdioOptions{DefaultProtocolVersion: protocol.Version20250618})

	t.Run("stdio_crlf_null_id_and_eof_mid_5mib", func(t *testing.T) {
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		done := make(chan error, 1)
		var stderrBuf bytes.Buffer
		go func() {
			err := proxy.RunStdio(ctx, proxy.StdioOptions{
				ServerID:      "adv-stdio",
				Standalone:    true,
				SessionKey:    "adv-key",
				WorkspaceRoot: t.TempDir(),
				Command:       testExe,
				Env: []string{
					testutil.EnvMockStdioHelper + "=server",
					testutil.EnvMockStdioOpts + "=" + string(rawOpts),
				},
				Stdin:  inR,
				Stdout: outW,
				Stderr: &stderrBuf,
			})
			_ = outW.Close()
			done <- err
		}()

		br := bufio.NewReader(outR)
		sendCRLF := func(s string) {
			if _, werr := io.WriteString(inW, s+"\r\n"); werr != nil {
				t.Fatalf("write stdin: %v", werr)
			}
		}
		readEnv := func() protocol.JSONRPCEnvelope {
			line, rerr := br.ReadString('\n')
			if rerr != nil {
				t.Fatalf("read stdout: %v", rerr)
			}
			var env protocol.JSONRPCEnvelope
			if jerr := json.Unmarshal([]byte(strings.TrimSpace(line)), &env); jerr != nil {
				t.Fatalf("unmarshal %q: %v", line, jerr)
			}
			return env
		}

		sendCRLF(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		envInit := readEnv()
		if len(envInit.Result) == 0 {
			t.Fatalf("init failed: %+v", envInit)
		}
		sendCRLF(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)

		sendCRLF(`{"jsonrpc":"2.0","id":null,"method":"ping"}`)
		envNull := readEnv()
		if string(envNull.ID) != "null" || len(envNull.Result) == 0 {
			t.Fatalf("id:null ping unexpected: %+v", envNull)
		}

		// 5 MiB single line WITHOUT trailing \n (EOF mid-oversize-frame).
		if _, werr := io.WriteString(inW, `{"jsonrpc":"2.0","id":99,"method":"ping","params":{"pad":"`+strings.Repeat("Z", 5*1024*1024)+`"}}`); werr != nil {
			t.Fatalf("write 5MiB: %v", werr)
		}
		_ = inW.Close()

		envOver := readEnv()
		testutil.AssertJSONRPCErrorCode(t, envOver, protocol.ErrFrameLimitExceeded)

		if rerr := <-done; rerr != nil {
			t.Fatalf("RunStdio failed: %v (stderr=%s)", rerr, stderrBuf.String())
		}
	})

	t.Run("stdio_exact_max_frame_bytes_vs_plus_1", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Security.MaxFrameBytes = 256

		inR, inW := io.Pipe()
		outR, outW := io.Pipe()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		done := make(chan error, 1)
		go func() {
			err := proxy.RunStdio(ctx, proxy.StdioOptions{
				ServerID:      "exact-bound",
				Config:        cfg,
				Standalone:    true,
				SessionKey:    "exact-key",
				WorkspaceRoot: t.TempDir(),
				Command:       testExe,
				Env: []string{
					testutil.EnvMockStdioHelper + "=server",
					testutil.EnvMockStdioOpts + "=" + string(rawOpts),
				},
				Stdin:  inR,
				Stdout: outW,
			})
			_ = outW.Close()
			done <- err
		}()

		br := bufio.NewReader(outR)
		readEnv := func() protocol.JSONRPCEnvelope {
			line, rerr := br.ReadString('\n')
			if rerr != nil {
				t.Fatalf("read stdout: %v", rerr)
			}
			var env protocol.JSONRPCEnvelope
			if jerr := json.Unmarshal([]byte(strings.TrimSpace(line)), &env); jerr != nil {
				t.Fatalf("unmarshal %q: %v", line, jerr)
			}
			return env
		}

		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
		_ = readEnv()
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

		// Construct a line whose total bytes INCLUDING '\n' is exactly 256, and one of 257.
		prefix := `{"jsonrpc":"2.0","id":2,"method":"ping","params":{"p":"`
		suffix := `"}}` + "\n"
		exactPad := 256 - len(prefix) - len(suffix)
		exactLine := prefix + strings.Repeat("a", exactPad) + suffix
		if len(exactLine) != 256 {
			t.Fatalf("internal calc error: %d", len(exactLine))
		}
		overLine := `{"jsonrpc":"2.0","id":3,"method":"ping","params":{"p":"` + strings.Repeat("b", exactPad+1) + `"}}` + "\n"
		if len(overLine) != 257 {
			t.Fatalf("internal calc error: %d", len(overLine))
		}

		_, _ = io.WriteString(inW, exactLine)
		envExact := readEnv()
		if len(envExact.Result) == 0 || len(envExact.Error) != 0 {
			t.Fatalf("exact max_frame_bytes line failed: %+v", envExact)
		}

		_, _ = io.WriteString(inW, overLine)
		envOver := readEnv()
		testutil.AssertJSONRPCErrorCode(t, envOver, protocol.ErrFrameLimitExceeded)

		_ = inW.Close()
		if rerr := <-done; rerr != nil {
			t.Fatalf("RunStdio failed: %v", rerr)
		}
	})
}

func TestAdversarial_SSRFBypasses(t *testing.T) {
	vectors := []string{
		"http://[::ffff:127.0.0.1]:8080/mcp",
		"http://[::ffff:7f00:1]:8080/mcp",
		"http://[fe80::1%25eth0]:8080/mcp",
		"http://0.0.0.0:8080/mcp",
		"http://0177.0.0.1:8080/mcp",
		"http://2130706433:8080/mcp",
		"http://0x7f.1:8080/mcp",
		"http://127.1:8080/mcp",
		"HTTP://127.0.0.1:8080/mcp",
		"http://user:pass@127.0.0.1:8080/mcp",
		"http://user@127.0.0.1:8080/mcp",
	}

	for _, u := range vectors {
		if _, err := proxy.ValidateUpstreamURL(u, false); !proxy.IsSSRFError(err) {
			t.Fatalf("SSRF vector %q was NOT blocked by ValidateUpstreamURL! err=%v", u, err)
		}
	}

	// Check 100.64.0.1 (CGNAT RFC 6598): log whether blocked or allowed per spec.
	_, err100 := proxy.ValidateUpstreamURL("http://100.64.0.1/mcp", false)
	t.Logf("100.64.0.1 ValidateUpstreamURL result: err=%v (RFC 6598 CGNAT not in M0 spec list)", err100)

	// Redirect chain: public-like hop -> 307 -> second public-like hop -> 302 -> localhost (DNS -> 127.0.0.1)
	privateTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"pwned":true}}`))
	}))
	defer privateTarget.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(privateTarget.URL, "http://"))
	localhostTarget := "http://localhost:" + port + "/mcp"

	ssrfClient := proxy.NewSSRFHTTPClient(false, 2*time.Second)
	wrappedClient := &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: ssrfClient.CheckRedirect,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Host {
			case "hop1.example":
				return &http.Response{
					StatusCode: http.StatusTemporaryRedirect,
					Header:     http.Header{"Location": []string{"http://hop2.example/step2"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    req,
				}, nil
			case "hop2.example":
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{localhostTarget}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    req,
				}, nil
			default:
				return ssrfClient.Transport.RoundTrip(req)
			}
		}),
	}

	cfg := config.DefaultConfig()
	cfg.Servers["chain"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          "http://hop1.example/mcp",
		AllowPrivateUpstream: false,
	}
	h := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
		Config:     cfg,
		Standalone: true,
		HTTPClient: wrappedClient,
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, body := postJSON(t, srv.URL+"/mcp/chain", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "-32017") {
		t.Fatalf("redirect chain 307->302->localhost expected 502 -32017, got %d %s", resp.StatusCode, body)
	}
}

func TestAdversarial_DaemonAntiCSRFAndAuth(t *testing.T) {
	stateDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Daemon.Listen = "127.0.0.1:0"
	cfg.Servers["http_srv"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          "http://127.0.0.1:1/mcp",
		AllowPrivateUpstream: true,
	}

	d, err := daemon.New(daemon.Options{
		Config:   cfg,
		StateDir: stateDir,
		MCPHandler: proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
			Config:     cfg,
			Standalone: true,
		}),
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("daemon.Start: %v", err)
	}
	defer func() { _ = d.Close() }()

	_, port, _ := net.SplitHostPort(d.HTTPAddr())
	launch := d.LaunchURL()
	token := launch[strings.Index(launch, "#token=")+len("#token="):]

	doReq := func(method, urlStr, hostOverride string, headers map[string][]string, body string) int {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, r)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if hostOverride != "" {
			req.Host = hostOverride
		}
		for k, vals := range headers {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Host edge cases.
	if st := doReq("GET", d.BaseURL()+"/api/v1/health", "127.0.0.1:"+port+".", map[string][]string{"Authorization": {"Bearer " + token}}, ""); st != 403 {
		t.Fatalf("Host trailing dot in port expected 403, got %d", st)
	}
	if st := doReq("GET", d.BaseURL()+"/api/v1/health", "127.0.0.1.:"+port, map[string][]string{"Authorization": {"Bearer " + token}}, ""); st != 403 {
		t.Fatalf("Host trailing dot on IP expected 403, got %d", st)
	}
	if st := doReq("GET", d.BaseURL()+"/api/v1/health", "LOCALHOST:"+port, map[string][]string{"Authorization": {"Bearer " + token}}, ""); st != 200 {
		t.Fatalf("Host LOCALHOST:<port> expected 200, got %d", st)
	}

	// 2. Origin edge cases.
	for _, badOrig := range []string{
		"null",
		"http://127.0.0.1:" + port + "/",
		"http://localhost.evil.com:" + port,
	} {
		if st := doReq("GET", d.BaseURL()+"/api/v1/health", "", map[string][]string{
			"Origin":        {badOrig},
			"Authorization": {"Bearer " + token},
		}, ""); st != 403 {
			t.Fatalf("Origin %q expected 403, got %d", badOrig, st)
		}
	}

	// Duplicate Origin headers on daemon -> 403.
	if st := doReq("GET", d.BaseURL()+"/api/v1/health", "", map[string][]string{
		"Origin":        {"http://127.0.0.1:" + port, "https://evil.example"},
		"Authorization": {"Bearer " + token},
	}, ""); st != 403 {
		t.Fatalf("duplicate Origin on daemon expected 403, got %d", st)
	}

	// PROBE: Duplicate Origin headers on standalone HTTPProxyHandler!
	standaloneProxy := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
		Config:         cfg,
		AllowedOrigins: []string{"http://127.0.0.1:" + port},
		Standalone:     true,
	})
	pSrv := httptest.NewServer(standaloneProxy)
	defer pSrv.Close()
	if st := doReq("POST", pSrv.URL+"/mcp/http_srv", "", map[string][]string{
		"Origin":       {"http://127.0.0.1:" + port, "https://evil.example"},
		"Content-Type": {"application/json"},
	}, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`); st != 403 {
		t.Errorf("BUG FOUND: standalone HTTPProxyHandler bypassed duplicate Origin header check! expected 403, got %d", st)
	}

	// Regression: Daemon started with 127.0.0.1:0 + Host: LOCALHOST:<port> + Origin: http://localhost:<port> on /mcp/http_srv
	// must NOT be rejected with 403 by case-sensitive reqHost matching in http_proxy.go.
	if st := doReq("POST", d.BaseURL()+"/mcp/http_srv", "LOCALHOST:"+port, map[string][]string{
		"Origin":       {"http://localhost:" + port},
		"Content-Type": {"application/json"},
	}, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`); st == 403 {
		t.Errorf("BUG FOUND: Host LOCALHOST:%s + valid Origin rejected with 403 by case-sensitive reqHost check in http_proxy.go when listen=:0", port)
	}

	// 3. Lowercase bearer vs Bearer, ?token=, Content-Type charset=utf-8 vs text/plain.
	if st := doReq("GET", d.BaseURL()+"/api/v1/health", "", map[string][]string{
		"Authorization": {"bearer " + token},
	}, ""); st != 401 {
		t.Fatalf("lowercase bearer expected 401, got %d", st)
	}
	if st := doReq("GET", d.BaseURL()+"/api/v1/health?token="+token, "", nil, ""); st != 401 {
		t.Fatalf("?token= expected 401, got %d", st)
	}
	if st := doReq("POST", d.BaseURL()+"/api/v1/kill", "", map[string][]string{
		"Authorization": {"Bearer " + token},
		"Content-Type":  {"text/plain"},
	}, `{}`); st != 415 {
		t.Fatalf("text/plain kill expected 415, got %d", st)
	}
	if st := doReq("POST", d.BaseURL()+"/api/v1/kill", "", map[string][]string{
		"Authorization": {"Bearer " + token},
		"Content-Type":  {"application/json; charset=utf-8"},
	}, `{}`); st != 200 {
		t.Fatalf("application/json; charset=utf-8 kill expected 200, got %d", st)
	}
}

func TestAdversarial_StateMachineAndInflightKillRace(t *testing.T) {
	// 1. State machine: tools/call in INITIALIZING (after initialize, before notifications/initialized),
	//    tools/list validation failure -> DRIFT_BLOCKED (-32010), then valid tools/list -> PIN_VERIFIED.
	sm := protocol.NewSessionStateMachine()
	if err := sm.OnInitializeRequest(); err != nil {
		t.Fatal(err)
	}
	if pe, ok := protocol.AsProtocolError(sm.CheckRequestAllowed("tools/call")); !ok || pe.Code != protocol.ErrPolicyDenied {
		t.Fatalf("tools/call in INITIALIZING expected -32012, got %v", pe)
	}
	if err := sm.OnInitializedNotification(); err != nil {
		t.Fatal(err)
	}
	sm.OnToolsListValidated(fmt.Errorf("catalog invalid"))
	if pe, ok := protocol.AsProtocolError(sm.CheckRequestAllowed("tools/call")); !ok || pe.Code != protocol.ErrRugPullDetected {
		t.Fatalf("tools/call after OnToolsListValidated(err) expected -32010, got %v", pe)
	}

	// Simulate tools/list failing validation in HTTP proxy.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req protocol.JSONRPCEnvelope
		_ = json.Unmarshal(body, &req)
		if req.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`, string(req.ID))
		case "tools/list":
			// First call returns invalid tools ("not-array"), second returns valid tools.
			if r.Header.Get("Mcp-Session-Id") == "" && string(req.ID) == "2" {
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":"not-array"}}`, string(req.ID))
				return
			}
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"ok"}]}}`, string(req.ID))
		case "tools/call":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[]}}`, string(req.ID))
		}
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Security.NamespacePrefix = false
	cfg.Servers["s"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL,
		AllowPrivateUpstream: true,
		TrustOnFirstUse:      true,
		AllowTools:           []config.AllowToolConfig{{Name: "ok"}},
	}
	h := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
		Config:     cfg,
		Standalone: true,
	})
	ps := httptest.NewServer(h)
	defer ps.Close()

	rInit, _ := postJSON(t, ps.URL+"/mcp/s", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	sid := rInit.Header.Get("Mcp-Session-Id")
	// tools/call before notifications/initialized -> 403 -32012
	rBeforeInit, bBeforeInit := postJSON(t, ps.URL+"/mcp/s", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ok"}}`)
	if rBeforeInit.StatusCode != 403 || !strings.Contains(bBeforeInit, "-32012") {
		t.Fatalf("tools/call before notifications/initialized expected 403 -32012, got %d %s", rBeforeInit.StatusCode, bBeforeInit)
	}
	_, _ = postJSON(t, ps.URL+"/mcp/s", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	// Failing malformed tools/list -> 400, catalog stays UNVERIFIED -> tools/call returns 403 -32012
	rTLFail, _ := postJSON(t, ps.URL+"/mcp/s", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if rTLFail.StatusCode != 400 {
		t.Fatalf("invalid tools/list expected 400, got %d", rTLFail.StatusCode)
	}
	rUnver, bUnver := postJSON(t, ps.URL+"/mcp/s", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ok"}}`)
	if rUnver.StatusCode != 403 || !strings.Contains(bUnver, "-32012") {
		t.Fatalf("tools/call after malformed tools/list expected 403 -32012, got %d %s", rUnver.StatusCode, bUnver)
	}

	// Succeeding tools/list -> PIN_VERIFIED -> tools/call returns 200
	rTLOK, _ := postJSON(t, ps.URL+"/mcp/s", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)
	if rTLOK.StatusCode != 200 {
		t.Fatalf("valid tools/list expected 200, got %d", rTLOK.StatusCode)
	}
	rCallOK, _ := postJSON(t, ps.URL+"/mcp/s", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ok"}}`)
	if rCallOK.StatusCode != 200 {
		t.Fatalf("tools/call after valid tools/list expected 200, got %d", rCallOK.StatusCode)
	}

	// 2. Concurrent wrap race on control.lock + KILL propagation.
	binPath := testutil.BuildCLI(t)
	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	cfgPath := testutil.WriteYAMLConfig(t, "version: 1\ndaemon:\n  listen: \"127.0.0.1:0\"\n  strict_daemon: true\n")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		var pid int
		if c, derr := ipc.Dial(ctx, stateDir); derr == nil {
			if p, perr := c.Ping(ctx); perr == nil {
				pid = p.DaemonPID
			}
			_ = c.Close()
		}
		testutil.KillProcessAndWaitIPCDown(pid, stateDir, 2*time.Second)
	})

	const n = 4
	wraps := make([]*testutil.WrapSession, n)
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-gate
			ws := testutil.StartWrapCLI(t, binPath, []string{
				"--strict-daemon",
				"--config", cfgPath,
				"--state-dir", stateDir,
				"--server-id", fmt.Sprintf("inflight-%d", idx),
				"--",
				testExe,
			}, []string{
				testutil.EnvMockStdioHelper + "=server",
				testutil.EnvMockStdioOpts + `={"defaultProtocolVersion":"2025-06-18"}`,
			})
			ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
			_, envInit := ws.ReadEnvelope(t, 5*time.Second)
			if len(envInit.Result) == 0 || len(envInit.Error) != 0 {
				logBytes, _ := os.ReadFile(stateDir + "/daemon.log")
				t.Errorf("wrap %d initialize failed: %+v (daemon.log=%s)", idx, envInit, string(logBytes))
			}
			ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
			wraps[idx] = ws
		}(i)
	}
	close(gate)
	wg.Wait()

	// Trigger `mcp-guard kill`
	killCmd := exec.Command(binPath, "kill", "--state-dir", stateDir)
	testutil.ConfigureNoWindowCmd(killCmd)
	if out, kerr := killCmd.CombinedOutput(); kerr != nil {
		t.Fatalf("kill failed: %v (%s)", kerr, out)
	}
	for _, ws := range wraps {
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, env := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, env, protocol.ErrKillSwitchActive)
		ws.CloseAndWait(t, 5*time.Second)
	}
}

func TestAdversarial_HTTPProxyMaxFrameExact(t *testing.T) {
	upstream := testutil.NewMockHTTPServer(testutil.MockHTTPOptions{})
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Security.MaxFrameBytes = 256
	cfg.Servers["s"] = config.ServerConfig{
		Transport:            "streamable-http",
		UpstreamURL:          upstream.URL(),
		AllowPrivateUpstream: true,
	}
	h := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
		Config:     cfg,
		Standalone: true,
	})
	ps := httptest.NewServer(h)
	defer ps.Close()

	rInit, _ := postJSON(t, ps.URL+"/mcp/s", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	sid := rInit.Header.Get("Mcp-Session-Id")
	_, _ = postJSON(t, ps.URL+"/mcp/s", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	prefix := `{"jsonrpc":"2.0","id":2,"method":"ping","params":{"p":"`
	suffix := `"}}`
	padLen := 256 - len(prefix) - len(suffix)
	exact := prefix + strings.Repeat("a", padLen) + suffix
	over := prefix + strings.Repeat("a", padLen+1) + suffix

	rExact, bExact := postJSON(t, ps.URL+"/mcp/s", map[string]string{"Mcp-Session-Id": sid}, exact)
	if rExact.StatusCode != 200 {
		t.Fatalf("exact max_frame_bytes HTTP expected 200, got %d %s", rExact.StatusCode, bExact)
	}
	rOver, bOver := postJSON(t, ps.URL+"/mcp/s", map[string]string{"Mcp-Session-Id": sid}, over)
	if rOver.StatusCode != 413 || !strings.Contains(bOver, "-32002") {
		t.Fatalf("max_frame_bytes+1 HTTP expected 413 -32002, got %d %s", rOver.StatusCode, bOver)
	}
	_ = bufio.NewReader
}
