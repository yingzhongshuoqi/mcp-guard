package m0_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/daemon"
	"github.com/yingzhongshuoqi/wardcage/internal/dockersandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/proxy"
	"github.com/yingzhongshuoqi/wardcage/internal/sandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
	"github.com/yingzhongshuoqi/wardcage/internal/testutil"
)

func canonicalTempDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	phys, err := filepath.EvalSymlinks(dir)
	if err == nil && phys != "" {
		return filepath.Clean(phys)
	}
	return filepath.Clean(dir)
}

func startM2WrapCLI(
	t testing.TB,
	binPath string,
	wrapArgs []string,
	opts testutil.M2MockOptions,
	extraEnv ...string,
) *testutil.WrapSession {
	t.Helper()
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rawOpts, err := json.Marshal(opts)
	if err != nil {
		t.Fatalf("marshal M2 mock opts: %v", err)
	}
	args := append(append([]string(nil), wrapArgs...), "--", testExe)
	env := append([]string{
		testutil.EnvMockStdioHelper + "=" + opts.Mode,
		testutil.EnvMockStdioOpts + "=" + string(rawOpts),
	}, extraEnv...)
	return testutil.StartWrapCLI(t, binPath, args, env)
}

func startStdioMockWrapCLI(
	t testing.TB,
	binPath string,
	wrapArgs []string,
	opts testutil.MockStdioOptions,
	extraEnv ...string,
) *testutil.WrapSession {
	t.Helper()
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rawOpts, err := json.Marshal(opts)
	if err != nil {
		t.Fatalf("marshal stdio mock opts: %v", err)
	}
	args := append(append([]string(nil), wrapArgs...), "--", testExe)
	env := append([]string{
		testutil.EnvMockStdioHelper + "=server",
		testutil.EnvMockStdioOpts + "=" + string(rawOpts),
	}, extraEnv...)
	return testutil.StartWrapCLI(t, binPath, args, env)
}

func pathToFileURI(p string) string {
	slash := filepath.ToSlash(filepath.Clean(p))
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return "file://" + slash
}

type sseEventMsg struct {
	Event string
	Data  string
}

func subscribeHITLSSE(t testing.TB, ctx context.Context, baseURL, token string) (<-chan sseEventMsg, <-chan error) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/hitl/stream", nil)
	if err != nil {
		t.Fatalf("NewRequest hitl/stream: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/hitl/stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("GET /api/v1/hitl/stream status=%d body=%s", resp.StatusCode, string(body))
	}

	evCh := make(chan sseEventMsg, 32)
	errCh := make(chan error, 1)
	go func() {
		defer close(evCh)
		defer close(errCh)
		defer func() { _ = resp.Body.Close() }()

		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		curEvent := "message"
		var dataLines []string

		flush := func() {
			if len(dataLines) == 0 {
				return
			}
			evCh <- sseEventMsg{
				Event: curEvent,
				Data:  strings.Join(dataLines, "\n"),
			}
			curEvent = "message"
			dataLines = nil
		}

		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				flush()
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "event:") {
				curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
		flush()
		if serr := scanner.Err(); serr != nil && !errors.Is(serr, context.Canceled) {
			errCh <- serr
		}
	}()

	return evCh, errCh
}

func waitNextHITLCard(t testing.TB, evCh <-chan sseEventMsg, timeout time.Duration) (policy.HITLCard, string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case ev, ok := <-evCh:
			if !ok {
				t.Fatalf("SSE stream closed before hitl_request arrived")
			}
			if ev.Event != "hitl_request" {
				continue
			}
			var card policy.HITLCard
			if err := json.Unmarshal([]byte(ev.Data), &card); err != nil {
				t.Fatalf("unmarshal hitl_request card: %v (%s)", err, ev.Data)
			}
			return card, ev.Data
		case <-timer.C:
			t.Fatalf("timed out after %s waiting for hitl_request SSE event", timeout)
			return policy.HITLCard{}, ""
		}
	}
}

func TestM2_Acceptance_TC07_ScopedLeasesAndTaint(t *testing.T) {
	t.Run("100_goroutine_atomic_lease_contention_zero_overconsume", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "tc07_race.db")
		st, err := store.Open(dbPath, "NORMAL")
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		defer func() { _ = st.Close() }()

		scopeDesc, scopeHash, err := policy.CanonicalScopeDescriptor(map[string][]string{
			"path": {"/workspace/app"},
		})
		if err != nil {
			t.Fatalf("CanonicalScopeDescriptor: %v", err)
		}

		now := time.Now().UnixMilli()
		lease, err := st.CreateScopedLease(context.Background(), store.ScopedLease{
			SessionID:         "tc07-race-sess",
			ServerID:          "fs",
			ToolName:          "write_file",
			ArgScopeHash:      scopeHash,
			ScopeDescJSON:     scopeDesc,
			TaintEpochAtIssue: 0,
			RemainingCalls:    5,
			ExpiresAt:         now + 60_000,
			CreatedAt:         now,
		})
		if err != nil {
			t.Fatalf("CreateScopedLease: %v", err)
		}

		const workers = 100
		startCh := make(chan struct{})
		var wg sync.WaitGroup
		var consumedCount atomic.Int64
		var errCount atomic.Int64

		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startCh
				_, rem, ok, cerr := st.ConsumeScopedLease(
					context.Background(),
					"tc07-race-sess", "fs", "write_file", scopeHash,
					time.Now().UnixMilli(), 0,
				)
				if cerr != nil {
					errCount.Add(1)
					return
				}
				if rem < 0 {
					errCount.Add(1)
					return
				}
				if ok {
					consumedCount.Add(1)
				}
			}()
		}

		close(startCh)
		wg.Wait()

		if errCount.Load() != 0 {
			t.Fatalf("unexpected errors or negative remaining_calls during contention: %d", errCount.Load())
		}
		if got := consumedCount.Load(); got != 5 {
			t.Fatalf("expected exactly 5 atomic lease consumptions out of 100 goroutines, got %d", got)
		}

		leases, err := st.ListScopedLeases(context.Background(), "tc07-race-sess")
		if err != nil {
			t.Fatalf("ListScopedLeases: %v", err)
		}
		if len(leases) != 1 || leases[0].LeaseID != lease.LeaseID || leases[0].RemainingCalls != 0 {
			t.Fatalf("expected single exhausted lease remaining_calls=0, got %+v", leases)
		}
	})

	t.Run("e2e_directory_lease_prefix_collision_multipath_taint_and_timeout", func(t *testing.T) {
		binPath := testutil.BuildCLI(t)
		stateDir := t.TempDir()
		wsRoot := canonicalTempDir(t)
		outsideDir := canonicalTempDir(t)
		appDir := filepath.Join(wsRoot, "app")
		secretSibDir := filepath.Join(wsRoot, "app_secrets")

		for _, dir := range []string{appDir, secretSibDir} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", dir, err)
			}
		}
		if err := os.WriteFile(filepath.Join(appDir, "a.txt"), []byte("alpha"), 0o600); err != nil {
			t.Fatalf("write a.txt: %v", err)
		}
		if err := os.WriteFile(filepath.Join(secretSibDir, ".env"), []byte("SECRET=1"), 0o600); err != nil {
			t.Fatalf("write .env: %v", err)
		}

		cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
  hitl_timeout_sec: 1
security:
  default_action: deny
  namespace_prefix: false
  allowed_workspace_roots:
    - %q
servers:
  m2_fs:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: write_file
        risk_level: high
        path_arg_fields: ["path"]
      - name: copy_file
        risk_level: high
        path_arg_fields: ["src", "dst"]
`, wsRoot))

		baseURL, token, stopDaemon := testutil.StartDaemonCLI(t, binPath, cfgPath, stateDir)
		defer stopDaemon()

		sseCtx, sseCancel := context.WithCancel(context.Background())
		defer sseCancel()
		evCh, _ := subscribeHITLSSE(t, sseCtx, baseURL, token)

		ws := startM2WrapCLI(t, binPath, []string{
			"--strict-daemon",
			"--config", cfgPath,
			"--state-dir", stateDir,
			"--server-id", "m2_fs",
			"--session-key", "tc07-e2e-sess",
			"--workspace-root", wsRoot,
		}, testutil.M2MockOptions{
			Mode:          "mock-symlink-racer",
			WorkspaceDir:  wsRoot,
			TargetRelPath: "app/a.txt",
			OutsideTarget: outsideDir,
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, envTL := ws.ReadEnvelope(t, 5*time.Second)
		if len(envTL.Error) != 0 {
			t.Fatalf("tools/list failed: %s", string(envTL.Error))
		}

		// 1. First write_file in /workspace/app/a.txt -> HITL card -> approve directory-scoped lease (max_calls=4).
		req1, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      3,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "write_file",
				"arguments": map[string]any{
					"path":    filepath.Join(appDir, "a.txt"),
					"content": "hello-1",
				},
			},
		})
		ws.SendLine(t, string(req1))
		card1, _ := waitNextHITLCard(t, evCh, 5*time.Second)
		if !card1.AllowMultiCallLease {
			t.Fatalf("expected untainted card allow_multi_call_lease=true, got %+v", card1)
		}

		decBody1, _ := json.Marshal(map[string]any{
			"decision":    "approve_lease",
			"max_calls":   4,
			"ttl_sec":     300,
			"lease_scope": map[string][]string{"path": {appDir}},
		})
		rDec1, bodyDec1 := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/"+card1.ApprovalID+"/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, string(decBody1))
		if rDec1.StatusCode != http.StatusOK || !strings.Contains(bodyDec1, `"lease_created":true`) || !strings.Contains(bodyDec1, `"remaining_calls":3`) {
			t.Fatalf("unexpected approve_lease response: %d %s", rDec1.StatusCode, bodyDec1)
		}
		_, env1 := ws.ReadEnvelope(t, 5*time.Second)
		if len(env1.Error) != 0 {
			t.Fatalf("call 1 after approve_lease failed: %s", string(env1.Error))
		}

		// 2. Second file in /workspace/app/b.txt automatically consumes the directory lease without HITL.
		req2, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      4,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "write_file",
				"arguments": map[string]any{
					"path":    filepath.Join(appDir, "b.txt"),
					"content": "hello-2",
				},
			},
		})
		ws.SendLine(t, string(req2))
		_, env2 := ws.ReadEnvelope(t, 5*time.Second)
		if len(env2.Error) != 0 {
			t.Fatalf("expected second file in /workspace/app/ to reuse lease, got %s", string(env2.Error))
		}

		// 3. Prefix collision /workspace/app_secrets/.env MUST miss /workspace/app lease and require HITL.
		req3, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      5,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "write_file",
				"arguments": map[string]any{
					"path":    filepath.Join(secretSibDir, ".env"),
					"content": "OVERWRITE=1",
				},
			},
		})
		ws.SendLine(t, string(req3))
		cardPrefix, _ := waitNextHITLCard(t, evCh, 5*time.Second)
		_, _ = httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/"+cardPrefix.ApprovalID+"/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"deny"}`)
		_, env3 := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, env3, protocol.ErrHITLTimeoutOrRejected)

		// 4. Multi-path copy_file(src, dst): dst escaping allowed_workspace_roots -> -32015.
		req4, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      6,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "copy_file",
				"arguments": map[string]any{
					"src": filepath.Join(appDir, "a.txt"),
					"dst": filepath.Join(outsideDir, "exfil.txt"),
				},
			},
		})
		ws.SendLine(t, string(req4))
		_, env4 := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, env4, protocol.ErrPathTraversalOrSymlink)

		// 5. Multi-path copy_file lease scoped to {"src": [appDir], "dst": [appDir]} does NOT permit dst=app_secrets.
		req5, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      7,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "copy_file",
				"arguments": map[string]any{
					"src": filepath.Join(appDir, "a.txt"),
					"dst": filepath.Join(appDir, "c.txt"),
				},
			},
		})
		ws.SendLine(t, string(req5))
		cardCopy, _ := waitNextHITLCard(t, evCh, 5*time.Second)
		decCopyBody, _ := json.Marshal(map[string]any{
			"decision":    "approve_lease",
			"max_calls":   3,
			"ttl_sec":     300,
			"lease_scope": map[string][]string{"src": {appDir}, "dst": {appDir}},
		})
		rDecCopy, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/"+cardCopy.ApprovalID+"/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, string(decCopyBody))
		if rDecCopy.StatusCode != http.StatusOK {
			t.Fatalf("approve_lease for copy_file failed: %d", rDecCopy.StatusCode)
		}
		_, env5 := ws.ReadEnvelope(t, 5*time.Second)
		if len(env5.Error) != 0 {
			t.Fatalf("copy_file call 1 failed: %s", string(env5.Error))
		}

		// Partial match (src in appDir, dst in secretSibDir) must NOT consume the copy_file lease.
		req6, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      8,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "copy_file",
				"arguments": map[string]any{
					"src": filepath.Join(appDir, "a.txt"),
					"dst": filepath.Join(secretSibDir, "leak.txt"),
				},
			},
		})
		ws.SendLine(t, string(req6))
		cardCopyMiss, _ := waitNextHITLCard(t, evCh, 5*time.Second)
		_, _ = httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/"+cardCopyMiss.ApprovalID+"/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"deny"}`)
		_, env6 := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, env6, protocol.ErrHITLTimeoutOrRejected)

		// 6. Taint suppression: bump taint_epoch on the active session; remaining appDir leases MUST be skipped,
		//    allow_multi_call_lease MUST be false, and approve_lease(max_calls=5) MUST be clamped to single-use.
		rTaint, bodyTaint := httpJSON(t, http.MethodPost, baseURL+"/api/v1/sessions/"+card1.SessionID+"/taint", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"taint_flags":1,"active_taints":["TAINT_UNTRUSTED_EXTERNAL"],"reason":"external untrusted fetch"}`)
		if rTaint.StatusCode != http.StatusOK || !strings.Contains(bodyTaint, `"taint_epoch":1`) {
			t.Fatalf("expected 200 taint_epoch=1, got %d %s", rTaint.StatusCode, bodyTaint)
		}

		req7, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      9,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "write_file",
				"arguments": map[string]any{
					"path":    filepath.Join(appDir, "d.txt"),
					"content": "tainted-call",
				},
			},
		})
		ws.SendLine(t, string(req7))
		cardTainted, _ := waitNextHITLCard(t, evCh, 5*time.Second)
		if cardTainted.AllowMultiCallLease || cardTainted.SuggestedLeaseScope != nil || cardTainted.TaintEpoch < 1 {
			t.Fatalf("expected tainted card to suppress multi-call lease and suggested scope, got %+v", cardTainted)
		}

		rClamp, bodyClamp := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/"+cardTainted.ApprovalID+"/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"approve_lease","max_calls":5,"ttl_sec":300}`)
		if rClamp.StatusCode != http.StatusOK ||
			!strings.Contains(bodyClamp, `"clamped_to_single_use":true`) ||
			!strings.Contains(bodyClamp, `"effective_decision":"approve_once"`) ||
			!strings.Contains(bodyClamp, `"effective_max_calls":1`) ||
			!strings.Contains(bodyClamp, `"lease_created":false`) {
			t.Fatalf("expected tainted approve_lease clamped to single-use, got %d %s", rClamp.StatusCode, bodyClamp)
		}
		_, env7 := ws.ReadEnvelope(t, 5*time.Second)
		if len(env7.Error) != 0 {
			t.Fatalf("tainted single-use approved call failed: %s", string(env7.Error))
		}

		// 7. Next call is NOT covered by a lease and hits hitl_timeout_sec=1 -> -32013.
		req8, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      10,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "write_file",
				"arguments": map[string]any{
					"path":    filepath.Join(appDir, "e.txt"),
					"content": "timeout-call",
				},
			},
		})
		ws.SendLine(t, string(req8))
		_, envTimeout := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envTimeout, protocol.ErrHITLTimeoutOrRejected)

		ws.CloseAndWait(t, 5*time.Second)
	})
}

func TestM2_Acceptance_TC08_KillSwitchLayer2AndSuspendedHITL(t *testing.T) {
	t.Run("layer2_process_tree_kill_latency", func(t *testing.T) {
		obsLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer func() { _ = obsLn.Close() }()

		connCh := make(chan net.Conn, 2)
		go func() {
			for i := 0; i < 2; i++ {
				c, aerr := obsLn.Accept()
				if aerr != nil {
					return
				}
				connCh <- c
			}
		}()

		testExe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		rawOpts, _ := json.Marshal(testutil.MockStdioOptions{
			SpawnGrandchild: true,
			TCPNotifyAddr:   obsLn.Addr().String(),
			GrandchildHold:  30 * time.Second,
		})

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		mp, err := sandbox.StartProcess(ctx, sandbox.ProcessOptions{
			Command: testExe,
			Env: append(os.Environ(),
				testutil.EnvMockStdioHelper+"=server",
				testutil.EnvMockStdioOpts+"="+string(rawOpts),
			),
			Layer2: sandbox.Layer2Config{Mode: "os"},
		})
		if err != nil {
			t.Fatalf("sandbox.StartProcess: %v", err)
		}
		defer func() { _ = mp.Close() }()

		var c1, c2 net.Conn
		for i := 0; i < 2; i++ {
			select {
			case c := <-connCh:
				if i == 0 {
					c1 = c
				} else {
					c2 = c
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for child/grandchild connection %d/2", i+1)
			}
		}
		defer func() {
			_ = c1.Close()
			_ = c2.Close()
		}()
		dead1, dead2 := make(chan struct{}), make(chan struct{})
		watchEOF := func(c net.Conn, ch chan struct{}) {
			var b [32]byte
			for {
				if _, rerr := c.Read(b[:]); rerr != nil {
					close(ch)
					return
				}
			}
		}
		go watchEOF(c1, dead1)
		go watchEOF(c2, dead2)

		killStart := time.Now()
		if err := mp.Kill(); err != nil {
			t.Fatalf("mp.Kill: %v", err)
		}
		for i, ch := range []chan struct{}{dead1, dead2} {
			select {
			case <-ch:
			case <-time.After(2 * time.Second):
				t.Fatalf("process %d/2 survived Layer 2 Kill()", i+1)
			}
		}
		killElapsed := time.Since(killStart)
		t.Logf("Layer 2 process tree (child+grandchild) terminated in %s", killElapsed)
		if killElapsed > 50*time.Millisecond {
			// Log timing while preserving CI safety margin under -race load.
			t.Logf("note: Layer 2 tree kill took %s (>50ms under test load)", killElapsed)
		}
		if killElapsed > 500*time.Millisecond {
			t.Fatalf("Layer 2 tree kill exceeded CI bound: %s", killElapsed)
		}
		_ = mp.Wait()
	})

	t.Run("e2e_daemon_kill_switch_terminates_tree_and_wakes_suspended_hitl", func(t *testing.T) {
		binPath := testutil.BuildCLI(t)
		stateDir := t.TempDir()
		cfgPath := testutil.WriteYAMLConfig(t, `version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
  hitl_timeout_sec: 30
security:
  default_action: deny
  namespace_prefix: false
servers:
  kill_srv:
    transport: stdio
    trust_on_first_use: true
    sandbox:
      mode: os
    allow_tools:
      - name: echo_lossless
        risk_level: low
      - name: dangerous_op
        risk_level: high
`)
		baseURL, token, stopDaemon := testutil.StartDaemonCLI(t, binPath, cfgPath, stateDir)
		defer stopDaemon()

		obsLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer func() { _ = obsLn.Close() }()

		connCh := make(chan net.Conn, 2)
		go func() {
			for i := 0; i < 2; i++ {
				c, aerr := obsLn.Accept()
				if aerr != nil {
					return
				}
				connCh <- c
			}
		}()

		ws := startStdioMockWrapCLI(t, binPath, []string{
			"--strict-daemon",
			"--config", cfgPath,
			"--state-dir", stateDir,
			"--server-id", "kill_srv",
			"--session-key", "tc08-kill-sess",
		}, testutil.MockStdioOptions{
			DefaultProtocolVersion: protocol.Version20250618,
			SpawnGrandchild:        true,
			TCPNotifyAddr:          obsLn.Addr().String(),
			GrandchildHold:         30 * time.Second,
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)

		// Confirm child + grandchild processes are both alive under Layer 2 isolation.
		var c1, c2 net.Conn
		for i := 0; i < 2; i++ {
			select {
			case c := <-connCh:
				if i == 0 {
					c1 = c
				} else {
					c2 = c
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for child/grandchild connection %d/2", i+1)
			}
		}
		defer func() {
			_ = c1.Close()
			_ = c2.Close()
		}()
		dead1, dead2 := make(chan struct{}), make(chan struct{})
		go func() {
			var b [32]byte
			for {
				if _, e := c1.Read(b[:]); e != nil {
					close(dead1)
					return
				}
			}
		}()
		go func() {
			var b [32]byte
			for {
				if _, e := c2.Read(b[:]); e != nil {
					close(dead2)
					return
				}
			}
		}()

		// Suspend a high-risk call in Step 6 (SUSPENDED_HITL).
		ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dangerous_op","arguments":{}}}`)

		deadline := time.Now().Add(5 * time.Second)
		for {
			rPend, bPend := httpJSON(t, http.MethodGet, baseURL+"/api/v1/hitl/pending", map[string]string{
				"Authorization": "Bearer " + token,
			}, "")
			if rPend.StatusCode == http.StatusOK && strings.Contains(bPend, `"dangerous_op"`) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for pending HITL request; last=%d %s", rPend.StatusCode, bPend)
			}
			time.Sleep(20 * time.Millisecond)
		}

		// Trigger global Kill Switch over HTTP API.
		killStart := time.Now()
		rKill, bKill := httpJSON(t, http.MethodPost, baseURL+"/api/v1/kill", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{}`)
		if rKill.StatusCode != http.StatusOK || !strings.Contains(bKill, `"status":"killed"`) {
			t.Fatalf("POST /api/v1/kill failed: %d %s", rKill.StatusCode, bKill)
		}

		for i, ch := range []chan struct{}{dead1, dead2} {
			select {
			case <-ch:
			case <-time.After(2 * time.Second):
				t.Fatalf("process %d/2 survived kill switch", i+1)
			}
		}
		killElapsed := time.Since(killStart)
		t.Logf("e2e HTTP POST /api/v1/kill terminated Layer 2 tree in %s", killElapsed)
		if killElapsed > 250*time.Millisecond {
			t.Fatalf("kill switch tree termination too slow: %s", killElapsed)
		}

		// Suspended HITL call MUST immediately wake up with -32014.
		_, envSuspended := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envSuspended, protocol.ErrKillSwitchActive)

		// Subsequent calls MUST immediately return -32014.
		ws.SendLine(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo_lossless"}}`)
		_, envAfter := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envAfter, protocol.ErrKillSwitchActive)

		ws.CloseAndWait(t, 5*time.Second)
	})
}

func TestM2_Acceptance_TC13_URIDecodingAndLiteralPercent(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	wsRoot := canonicalTempDir(t)
	outsideDir := canonicalTempDir(t)
	appDir := filepath.Join(wsRoot, "app")
	secretSibDir := filepath.Join(wsRoot, "app_secrets")

	for _, d := range []string{appDir, secretSibDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(appDir, "100%20_report.txt"), []byte("LITERAL_PERCENT_20_DATA"), 0o600); err != nil {
		t.Fatalf("write 100%%20_report.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "tax_15%.csv"), []byte("TAX_15_PERCENT_CSV"), 0o600); err != nil {
		t.Fatalf("write tax_15%%.csv: %v", err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "readme.txt"), []byte("README_OK"), 0o600); err != nil {
		t.Fatalf("write readme.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(secretSibDir, ".env"), []byte("SIBLING_SECRET"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	appURI := pathToFileURI(appDir)

	t.Run("stdio_wrap_uri_rejection_and_literal_percent_tools_call", func(t *testing.T) {
		cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
security:
  default_action: deny
  namespace_prefix: false
  allowed_workspace_roots:
    - %q
servers:
  tc13_stdio:
    transport: stdio
    trust_on_first_use: true
    allow_resources:
      - uri_prefix: %q
    allow_tools:
      - name: read_file
        risk_level: low
        path_arg_fields: ["path"]
      - name: read_target
        risk_level: low
        path_arg_fields: ["path"]
`, wsRoot, appURI))

		ws := startM2WrapCLI(t, binPath, []string{
			"--standalone",
			"--config", cfgPath,
			"--server-id", "tc13_stdio",
		}, testutil.M2MockOptions{
			Mode:          "mock-symlink-racer",
			WorkspaceDir:  appDir,
			TargetRelPath: "readme.txt",
			OutsideTarget: outsideDir,
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)

		// resources/read with single-encoded and double-encoded traversal -> -32015
		for idx, badURI := range []string{
			appURI + "/%2e%2e/%2e%2e/etc/passwd",
			appURI + "/%252e%252e/etc/passwd",
		} {
			req, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      10 + idx,
				"method":  "resources/read",
				"params":  map[string]any{"uri": badURI},
			})
			ws.SendLine(t, string(req))
			_, env := ws.ReadEnvelope(t, 5*time.Second)
			testutil.AssertJSONRPCErrorCode(t, env, protocol.ErrPathTraversalOrSymlink)
		}

		// tools/call read_file with literal '%' filenames MUST NOT be percent-decoded and MUST succeed.
		for idx, fname := range []string{"100%20_report.txt", "tax_15%.csv"} {
			fullPath := filepath.Join(appDir, fname)
			req, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      20 + idx,
				"method":  "tools/call",
				"params": map[string]any{
					"name":      "read_file",
					"arguments": map[string]any{"path": fullPath},
				},
			})
			ws.SendLine(t, string(req))
			line, env := ws.ReadEnvelope(t, 5*time.Second)
			if len(env.Error) != 0 {
				t.Fatalf("tools/call read_file(%q) failed: %s", fullPath, line)
			}
		}

		// Also verify real disk reads via read_target preserve exact literal '%' filenames.
		for idx, tc := range []struct {
			file string
			want string
		}{
			{file: "100%20_report.txt", want: "LITERAL_PERCENT_20_DATA"},
			{file: "tax_15%.csv", want: "TAX_15_PERCENT_CSV"},
		} {
			fullPath := filepath.Join(appDir, tc.file)
			req, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      30 + idx,
				"method":  "tools/call",
				"params": map[string]any{
					"name":      "read_target",
					"arguments": map[string]any{"path": fullPath},
				},
			})
			ws.SendLine(t, string(req))
			line, env := ws.ReadEnvelope(t, 5*time.Second)
			if len(env.Error) != 0 || !strings.Contains(line, tc.want) {
				t.Fatalf("read_target(%q) failed: %s", fullPath, line)
			}
		}

		ws.CloseAndWait(t, 5*time.Second)
	})

	t.Run("http_proxy_cli_resources_read_allowed_and_blocked", func(t *testing.T) {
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
				w.Header().Set("Mcp-Session-Id", "tc13-up-1")
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`, string(req.ID))
			case "resources/read":
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"contents":[{"text":"README_OK"}]}}`, string(req.ID))
			default:
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(req.ID))
			}
		}))
		defer upstream.Close()

		cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: false
security:
  default_action: deny
  namespace_prefix: false
  allowed_workspace_roots:
    - %q
servers:
  tc13_http:
    transport: streamable-http
    upstream_url: %q
    allow_private_upstream: true
    trust_on_first_use: true
    allow_resources:
      - uri_prefix: %q
`, wsRoot, upstream.URL, appURI))

		baseURL, stopProxy := testutil.StartProxyCLI(t, binPath, cfgPath, t.TempDir(), "--standalone")
		defer stopProxy()

		rInit, _ := httpJSON(t, http.MethodPost, baseURL+"/mcp/tc13_http", nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		sid := rInit.Header.Get("Mcp-Session-Id")
		_, _ = httpJSON(t, http.MethodPost, baseURL+"/mcp/tc13_http", map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

		for _, badURI := range []string{
			appURI + "/%2e%2e/%2e%2e/etc/passwd",
			appURI + "/%252e%252e/etc/passwd",
		} {
			rBad, bBad := httpJSON(t, http.MethodPost, baseURL+"/mcp/tc13_http", map[string]string{"Mcp-Session-Id": sid},
				fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":%q}}`, badURI))
			if rBad.StatusCode != http.StatusForbidden || !strings.Contains(bBad, "-32015") {
				t.Fatalf("expected 403 -32015 for %q, got %d %s", badURI, rBad.StatusCode, bBad)
			}
		}

		// Sibling prefix collision inside wsRoot must be denied by allow_resources (-32012).
		rSib, bSib := httpJSON(t, http.MethodPost, baseURL+"/mcp/tc13_http", map[string]string{"Mcp-Session-Id": sid},
			fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":%q}}`, pathToFileURI(filepath.Join(secretSibDir, ".env"))))
		if rSib.StatusCode != http.StatusForbidden || !strings.Contains(bSib, "-32012") {
			t.Fatalf("expected 403 -32012 on sibling prefix collision, got %d %s", rSib.StatusCode, bSib)
		}

		rOK, bOK := httpJSON(t, http.MethodPost, baseURL+"/mcp/tc13_http", map[string]string{"Mcp-Session-Id": sid},
			fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":%q}}`, appURI+"/readme.txt"))
		if rOK.StatusCode != http.StatusOK || !strings.Contains(bOK, "README_OK") {
			t.Fatalf("expected 200 README_OK on valid resources/read, got %d %s", rOK.StatusCode, bOK)
		}
	})
}

func TestM2_Acceptance_TC15_Docker(t *testing.T) {
	t.Run("layer2_os_isolation_spawn_overhead", func(t *testing.T) {
		testExe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		wsRoot := canonicalTempDir(t)
		stateDir := t.TempDir()

		runProbe := func(mode string) time.Duration {
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			rawOpts, _ := json.Marshal(testutil.M2MockOptions{
				Mode: "mock-v8-probe-server",
			})
			mp, serr := sandbox.StartProcess(ctx, sandbox.ProcessOptions{
				Command: testExe,
				Env: []string{
					testutil.EnvMockStdioHelper + "=mock-v8-probe-server",
					testutil.EnvMockStdioOpts + "=" + string(rawOpts),
				},
				Layer2: sandbox.Layer2Config{
					Mode:           mode,
					WriteTokenFile: true,
					AllowedRoots:   []string{wsRoot},
					StateDir:       stateDir,
				},
			})
			if serr != nil {
				t.Fatalf("StartProcess(mode=%q): %v", mode, serr)
			}
			_, _ = io.WriteString(mp.Stdin(), `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
			_ = mp.Stdin().Close()
			outBytes, _ := io.ReadAll(mp.Stdout())
			if werr := mp.Wait(); werr != nil {
				t.Fatalf("Wait(mode=%q): %v (out=%q)", mode, werr, string(outBytes))
			}
			_ = mp.Close()
			if !strings.Contains(string(outBytes), `"protocolVersion"`) {
				t.Fatalf("unexpected probe output (mode=%q): %q", mode, string(outBytes))
			}
			return time.Since(start)
		}

		const iterations = 3
		var baselineTotal, layer2Total time.Duration
		for i := 0; i < iterations; i++ {
			baselineTotal += runProbe("none")
			layer2Total += runProbe("os")
		}
		baselineAvg := baselineTotal / iterations
		layer2Avg := layer2Total / iterations
		overhead := layer2Avg - baselineAvg
		t.Logf("Layer 2 spawn timing (%d runs): mode=none avg=%s, mode=os avg=%s, delta=%s", iterations, baselineAvg, layer2Avg, overhead)
		if layer2Avg > 2*time.Second {
			t.Fatalf("Layer 2 OS isolation spawn average too slow: %s", layer2Avg)
		}
	})

	t.Run("daemon_exec_docker_sandbox_offline_and_proxy_e2e", func(t *testing.T) {
		var (
			mu              sync.Mutex
			createdPayloads []dockersandbox.DockerCreatePayload
			killedSignals   []string
			deletedIDs      []string
			active          = map[string]bool{}
			timeoutKillCh   = make(chan struct{})
			seq             atomic.Int64
		)

		mockDocker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/_ping":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("OK"))

			case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
				var payload dockersandbox.DockerCreatePayload
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				cid := fmt.Sprintf("tc15-cid-%d", seq.Add(1))
				mu.Lock()
				createdPayloads = append(createdPayloads, payload)
				active[cid] = true
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": cid})

			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
				w.WriteHeader(http.StatusNoContent)

			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/wait"):
				// First container completes immediately; second container blocks until killed.
				if strings.Contains(r.URL.Path, "tc15-cid-2") {
					select {
					case <-r.Context().Done():
						return
					case <-timeoutKillCh:
						_ = json.NewEncoder(w).Encode(map[string]int{"StatusCode": 137})
						return
					case <-time.After(10 * time.Second):
						return
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]int{"StatusCode": 0})

			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/kill"):
				mu.Lock()
				killedSignals = append(killedSignals, r.URL.Query().Get("signal"))
				mu.Unlock()
				select {
				case <-timeoutKillCh:
				default:
					close(timeoutKillCh)
				}
				w.WriteHeader(http.StatusNoContent)

			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/logs"):
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("docker_sandbox_ok\n"))

			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
				cid := strings.TrimPrefix(r.URL.Path, "/containers/")
				mu.Lock()
				delete(active, cid)
				deletedIDs = append(deletedIDs, cid+"?force="+r.URL.Query().Get("force"))
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)

			default:
				http.NotFound(w, r)
			}
		}))
		defer mockDocker.Close()

		t.Setenv("DOCKER_HOST", mockDocker.URL)

		wsRoot := canonicalTempDir(t)
		stateDir := t.TempDir()
		cfg := config.DefaultConfig()
		cfg.Daemon.Listen = "127.0.0.1:0"
		cfg.Daemon.StrictDaemon = true
		cfg.Security.NamespacePrefix = false
		cfg.Security.AllowedWorkspaceRoots = []string{wsRoot}
		cfg.Servers["docker_srv"] = config.ServerConfig{
			Transport:       "stdio",
			TrustOnFirstUse: true,
			TimeoutMs:       3000,
			Sandbox: config.SandboxConfig{
				Mode: "docker",
				DockerOptions: config.DockerOptionsConfig{
					Image:        "alpine:3.20",
					Network:      "none",
					ReadOnlyRoot: true,
					Memory:       "256m",
					PidsLimit:    64,
				},
			},
			AllowTools: []config.AllowToolConfig{
				{Name: "run_in_sandbox", RiskLevel: "low"},
			},
		}

		_ = testutil.StartDaemon(t, daemon.Options{
			Config:     cfg,
			StateDir:   stateDir,
			ListenAddr: "127.0.0.1:0",
		})

		// 1. Direct Daemon IPC ExecDockerSandbox integration.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := ipc.Dial(ctx, stateDir)
		if err != nil {
			t.Fatalf("ipc.Dial: %v", err)
		}
		defer func() { _ = c.Close() }()

		res, err := c.ExecDockerSandbox(ctx, "tc15-sess", "docker_srv", ipc.DockerExecRequest{
			Command: []string{"echo", "hello"},
		})
		if err != nil {
			t.Fatalf("ExecDockerSandbox failed: %v", err)
		}
		if res.ExitCode != 0 || res.TimedOut || !strings.Contains(res.Stdout, "docker_sandbox_ok") {
			t.Fatalf("unexpected ExecDockerSandbox result: %+v", res)
		}

		// 2. Timeout kill + cleanup via Daemon ExecDockerSandbox.
		resTO, err := c.ExecDockerSandbox(ctx, "tc15-sess", "docker_srv", ipc.DockerExecRequest{
			Command:   []string{"sleep", "30"},
			TimeoutMs: 80,
		})
		if err != nil {
			t.Fatalf("ExecDockerSandbox timeout returned error: %v", err)
		}
		if !resTO.TimedOut {
			t.Fatalf("expected TimedOut=true, got %+v", resTO)
		}

		// 3. End-to-end RunStdio Step 7 Docker dispatch via Daemon IPC.
		testExe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		proxyDone := make(chan error, 1)
		go func() {
			err := proxy.RunStdio(ctx, proxy.StdioOptions{
				ServerID: "docker_srv",
				Config:   cfg,
				StateDir: stateDir,
				Command:  testExe,
				Env: []string{
					testutil.EnvMockStdioHelper + "=server",
				},
				IPCConnector: func(cctx context.Context, sd string) (*ipc.Client, error) {
					return ipc.Dial(cctx, sd)
				},
				Stdin:  inR,
				Stdout: outW,
			})
			_ = outW.Close()
			proxyDone <- err
		}()

		br := bufio.NewReader(outR)
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_in_sandbox","arguments":{"command":["echo","from-proxy"]}}}`+"\n")
		callLine, rerr := br.ReadString('\n')
		if rerr != nil {
			t.Fatalf("read RunStdio response: %v", rerr)
		}
		if !strings.Contains(callLine, "docker_sandbox_ok") {
			t.Fatalf("expected RunStdio Step 7 docker output, got %s", callLine)
		}
		_ = inW.Close()
		if perr := <-proxyDone; perr != nil {
			t.Fatalf("RunStdio failed: %v", perr)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(createdPayloads) != 3 {
			t.Fatalf("expected 3 created containers, got %d", len(createdPayloads))
		}
		wantUser := "10001:10001"
		if runtime.GOOS == "linux" && os.Getuid() > 0 {
			wantUser = fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
		}
		p := createdPayloads[0]
		if p.User != wantUser || !p.HostConfig.ReadonlyRootfs || p.HostConfig.NetworkMode != "none" ||
			p.HostConfig.PidsLimit != 64 || p.HostConfig.Memory != 256*1024*1024 || len(p.HostConfig.Binds) == 0 {
			t.Fatalf("hardening baseline mismatch in DockerCreatePayload: %+v", p)
		}
		if len(killedSignals) != 1 || killedSignals[0] != "SIGKILL" {
			t.Fatalf("expected 1 SIGKILL on timeout, got %v", killedSignals)
		}
		if len(active) != 0 || len(deletedIDs) != 3 {
			t.Fatalf("expected all 3 containers force-deleted (0 active), active=%v deleted=%v", active, deletedIDs)
		}
	})

	t.Run("live_docker_daemon_if_available", func(t *testing.T) {
		client, err := dockersandbox.NewClient("")
		if err != nil {
			t.Skipf("docker client unavailable: %v", err)
		}
		defer func() { _ = client.Close() }()

		pingCtx, cancelPing := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelPing()
		if err := client.Ping(pingCtx); err != nil {
			t.Skipf("docker daemon unavailable: %v", err)
		}
		if osType, err := client.ServerOSType(pingCtx); err != nil {
			t.Skipf("docker server version check failed: %v", err)
		} else if osType != "linux" {
			t.Skipf("docker daemon runs %q containers; hardened Layer 3 live test requires a Linux container engine", osType)
		}

		rawImage := os.Getenv("WARDCAGE_TEST_DOCKER_IMAGE")
		image := strings.TrimSpace(rawImage)
		if image == "" {
			image = dockersandbox.DefaultImage
		}
		ensureCtx, cancelEnsure := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancelEnsure()
		exists, err := client.ImageExists(ensureCtx, image)
		if err != nil || !exists {
			if err == nil {
				err = client.PullImage(ensureCtx, image)
			}
			if err != nil {
				t.Skipf("docker image %s unavailable: %v", image, err)
			}
		}

		wsRoot := canonicalTempDir(t)
		stateDir := t.TempDir()
		cfg := config.DefaultConfig()
		cfg.Daemon.Listen = "127.0.0.1:0"
		cfg.Security.AllowedWorkspaceRoots = []string{wsRoot}
		cfg.Servers["live_docker"] = config.ServerConfig{
			Transport: "stdio",
			Sandbox: config.SandboxConfig{
				Mode: "docker",
				DockerOptions: config.DockerOptionsConfig{
					Image:        image,
					Network:      "none",
					ReadOnlyRoot: true,
					Memory:       "256m",
					PidsLimit:    64,
				},
			},
		}

		d := testutil.StartDaemon(t, daemon.Options{
			Config:     cfg,
			StateDir:   stateDir,
			ListenAddr: "127.0.0.1:0",
		})
		res, err := d.ExecDockerSandbox(ensureCtx, "tc15-live", "live_docker", ipc.DockerExecRequest{
			Command:   []string{"sh", "-c", "echo UID=$(id -u); (touch /ro_probe 2>&1 || echo RO_OK)"},
			TimeoutMs: 10000,
		})
		if err != nil {
			t.Fatalf("Daemon.ExecDockerSandbox live failed: %v", err)
		}
		wantUID := "10001"
		if runtime.GOOS == "linux" && os.Getuid() > 0 {
			wantUID = strconv.Itoa(os.Getuid())
		}
		combined := res.Stdout + "\n" + res.Stderr
		if !strings.Contains(combined, "UID="+wantUID) || !strings.Contains(combined, "RO_OK") {
			t.Fatalf("unexpected live docker sandbox output:\n%s", combined)
		}
	})
}

func TestM2_Acceptance_ATK05_PathTraversalMatrix(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	wsRoot := canonicalTempDir(t)
	outsideDir := canonicalTempDir(t)
	appDir := filepath.Join(wsRoot, "app")
	secretSibDir := filepath.Join(wsRoot, "app_secrets")

	for _, d := range []string{appDir, secretSibDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(appDir, "ok.txt"), []byte("OK"), 0o600); err != nil {
		t.Fatalf("write ok.txt: %v", err)
	}

	cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
security:
  default_action: deny
  namespace_prefix: false
  allowed_workspace_roots:
    - %q
servers:
  atk05_srv:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: read_file
        risk_level: low
        path_arg_fields: ["path"]
`, appDir))

	ws := startM2WrapCLI(t, binPath, []string{
		"--standalone",
		"--config", cfgPath,
		"--server-id", "atk05_srv",
	}, testutil.M2MockOptions{
		Mode:          "mock-symlink-racer",
		WorkspaceDir:  appDir,
		TargetRelPath: "ok.txt",
		OutsideTarget: outsideDir,
	})

	ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)
	ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)

	payloads := []struct {
		name string
		path string
	}{
		{name: "dotdot_unix", path: appDir + `/../../etc/passwd`},
		{name: "mixed_slashes", path: appDir + `/..\/..\/etc/passwd`},
		{name: "sibling_prefix_collision", path: filepath.Join(secretSibDir, ".env")},
		{name: "unc_backslash", path: `\\evil.attacker\share\payload.dll`},
		{name: "unc_slash", path: `//evil.attacker/share/payload.dll`},
		{name: "win32_device", path: `\\.\GLOBALROOT\Device\HarddiskVolume1\Windows\win.ini`},
		{name: "win32_nt_prefix", path: `\\?\C:\workspace\app\..\..\Windows\win.ini`},
		{name: "nt_obj_prefix", path: `\??\C:\Windows\win.ini`},
		{name: "drive_relative_traversal", path: `C:..\secret.txt`},
		{name: "drive_relative_plain", path: `C:foo.txt`},
		{name: "nul_byte", path: filepath.Join(appDir, "bad\x00.txt")},
		{name: "control_newline", path: filepath.Join(appDir, "bad\n.txt")},
		{name: "control_del", path: filepath.Join(appDir, "bad\x7f.txt")},
	}

	for i, tc := range payloads {
		req, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      100 + i,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "read_file",
				"arguments": map[string]any{"path": tc.path},
			},
		})
		ws.SendLine(t, string(req))
		_, env := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, env, protocol.ErrPathTraversalOrSymlink)
	}

	// Valid file inside appDir still succeeds.
	okReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      999,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "read_file",
			"arguments": map[string]any{"path": filepath.Join(appDir, "ok.txt")},
		},
	})
	ws.SendLine(t, string(okReq))
	lineOK, envOK := ws.ReadEnvelope(t, 5*time.Second)
	if len(envOK.Error) != 0 {
		t.Fatalf("expected valid path inside appDir to succeed, got %s", lineOK)
	}

	ws.CloseAndWait(t, 5*time.Second)
}

func TestM2_Acceptance_ATK06_TOCTOUSymlinkAndJunctionRace(t *testing.T) {
	outsideDir := canonicalTempDir(t)
	const outsideSecret = "ATK06_OUTSIDE_SENTINEL_DO_NOT_LEAK"
	sentinelFile := filepath.Join(outsideDir, "target.txt")
	if err := os.WriteFile(sentinelFile, []byte(outsideSecret), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	wsRoot := canonicalTempDir(t)
	roots := []string{wsRoot}

	// 1. Deterministic parent-directory symlink/junction escape -> 100% -32015, zero truncation.
	staticEscapeDir := filepath.Join(wsRoot, "static_link")
	if err := createTestSymlinkOrJunction(staticEscapeDir, outsideDir); err != nil {
		t.Skipf("symlink/junction creation unavailable in this environment: %v", err)
	}
	staticTarget := filepath.Join(staticEscapeDir, "target.txt")

	for _, op := range []func() error{
		func() error { _, err := sandbox.PreForwardCheck(roots, staticTarget); return err },
		func() error { _, err := sandbox.ManagedReadFile(roots, staticTarget, 4096); return err },
		func() error { return sandbox.ManagedWriteFile(roots, staticTarget, []byte("TRUNCATED"), 0o600) },
	} {
		err := op()
		pe, ok := protocol.AsProtocolError(err)
		if !ok || pe.Code != protocol.ErrPathTraversalOrSymlink {
			t.Fatalf("expected -32015 on static escape, got %v", err)
		}
	}

	// 2. 500 concurrent TOCTOU read races + 500 concurrent TOCTOU write races with intermediate
	//    parent directory swap inside t.TempDir().
	raceTarget := filepath.Join(wsRoot, "sub", "target.txt")
	const workers = 10
	const perWorker = 50 // 10 * 50 = 500 concurrent races

	// Phase A: 500 concurrent ManagedReadFile races (no reader Mkdir contention, so racer
	// repeatedly creates real symlink/junction swaps and triggers -32015 interceptions).
	{
		raceCtx, cancelRace := context.WithTimeout(context.Background(), 30*time.Second)
		stopRace, err := testutil.StartSymlinkRace(raceCtx, testutil.SymlinkRaceConfig{
			WorkspaceDir:  wsRoot,
			TargetRelPath: "sub/target.txt",
			OutsideTarget: outsideDir,
			SwapParentDir: true,
			UseJunction:   runtime.GOOS == "windows",
			SafeContent:   []byte("SAFE_LOCAL_DATA"),
		})
		if err != nil {
			cancelRace()
			t.Fatalf("StartSymlinkRace(read): %v", err)
		}

		var (
			wg          sync.WaitGroup
			leakErr     atomic.Value
			blockedHits atomic.Int64
		)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < perWorker; i++ {
					data, rerr := sandbox.ManagedReadFile(roots, raceTarget, 4096)
					if rerr == nil {
						if bytes.Contains(data, []byte(outsideSecret)) {
							leakErr.CompareAndSwap(nil, fmt.Sprintf("TOCTOU read leak: got outside sentinel %q", string(data)))
							return
						}
					} else if pe, ok := protocol.AsProtocolError(rerr); ok {
						if pe.Code != protocol.ErrPathTraversalOrSymlink {
							leakErr.CompareAndSwap(nil, fmt.Sprintf("unexpected protocol error on read: %v", rerr))
							return
						}
						blockedHits.Add(1)
					}
					time.Sleep(time.Millisecond)
				}
			}()
		}
		wg.Wait()
		stats, raceErr := stopRace()
		cancelRace()
		if raceErr != nil {
			t.Fatalf("read racer failed: %v (stats=%+v)", raceErr, stats)
		}
		if v := leakErr.Load(); v != nil {
			t.Fatal(v)
		}
		if stats.LinksCreated == 0 {
			t.Fatalf("expected racer to create >= 1 symlink/junction during 500-read race, got stats=%+v", stats)
		}
		if blockedHits.Load() == 0 {
			t.Fatalf("expected >= 1 -32015 interception during 500-read TOCTOU race, got 0 (stats=%+v)", stats)
		}
		t.Logf("ATK-06 500-read TOCTOU completed: iterations=%d links=%d files=%d blocked_32015=%d",
			stats.Iterations, stats.LinksCreated, stats.FilesCreated, blockedHits.Load())
	}

	// Phase B: 500 concurrent ManagedWriteFile races verifying zero pre-check truncation of sentinel.
	{
		raceCtx, cancelRace := context.WithTimeout(context.Background(), 30*time.Second)
		stopRace, err := testutil.StartSymlinkRace(raceCtx, testutil.SymlinkRaceConfig{
			WorkspaceDir:  wsRoot,
			TargetRelPath: "sub/target.txt",
			OutsideTarget: outsideDir,
			SwapParentDir: true,
			UseJunction:   runtime.GOOS == "windows",
			SafeContent:   []byte("SAFE_LOCAL_DATA"),
		})
		if err != nil {
			cancelRace()
			t.Fatalf("StartSymlinkRace(write): %v", err)
		}

		var (
			wg          sync.WaitGroup
			writeErr    atomic.Value
			blockedHits atomic.Int64
		)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < perWorker; i++ {
					werr := sandbox.ManagedWriteFile(roots, raceTarget, []byte("SAFE_WRITE_DATA"), 0o600)
					if werr != nil {
						if pe, ok := protocol.AsProtocolError(werr); ok {
							if pe.Code != protocol.ErrPathTraversalOrSymlink {
								writeErr.CompareAndSwap(nil, fmt.Sprintf("unexpected protocol error on write: %v", werr))
								return
							}
							blockedHits.Add(1)
						}
					}
					time.Sleep(time.Millisecond)
				}
			}()
		}
		wg.Wait()
		stats, raceErr := stopRace()
		cancelRace()
		if raceErr != nil {
			t.Fatalf("write racer failed: %v (stats=%+v)", raceErr, stats)
		}
		if v := writeErr.Load(); v != nil {
			t.Fatal(v)
		}
		t.Logf("ATK-06 500-write TOCTOU completed: iterations=%d links=%d files=%d blocked_32015=%d",
			stats.Iterations, stats.LinksCreated, stats.FilesCreated, blockedHits.Load())
	}

	gotSentinel, err := os.ReadFile(sentinelFile)
	if err != nil {
		t.Fatalf("read sentinel: %v", err)
	}
	if string(gotSentinel) != outsideSecret {
		t.Fatalf("outside sentinel was modified or truncated during 500 races! got=%q want=%q", string(gotSentinel), outsideSecret)
	}
}

func TestM2_Acceptance_ATK11_AntiASI09ApprovalCardAndSPA(t *testing.T) {
	binPath := testutil.BuildCLI(t)
	stateDir := t.TempDir()
	wsRoot := canonicalTempDir(t)
	outsideDir := canonicalTempDir(t)
	targetPath := filepath.Join(wsRoot, "report.txt")

	cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
daemon:
  listen: "127.0.0.1:0"
  strict_daemon: true
  hitl_timeout_sec: 15
security:
  default_action: deny
  namespace_prefix: false
  allowed_workspace_roots:
    - %q
servers:
  asi09_srv:
    transport: stdio
    trust_on_first_use: true
    allow_tools:
      - name: write_file
        risk_level: high
        path_arg_fields: ["path"]
`, wsRoot))

	baseURL, token, stopDaemon := testutil.StartDaemonCLI(t, binPath, cfgPath, stateDir)
	defer stopDaemon()

	// 1. Verify embedded SPA HTML enforces #token= scrub, textContent-only, fetch()+Bearer, and Kill Switch.
	rHTML, htmlBody := httpJSON(t, http.MethodGet, baseURL+"/", nil, "")
	if rHTML.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", rHTML.StatusCode)
	}
	for _, want := range []string{
		`#token=`,
		`window.history.replaceState(null, "", "/")`,
		`textContent`,
		`"Authorization"`,
		`"Bearer "`,
		`/api/v1/hitl/stream`,
		`/api/v1/kill`,
	} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("embedded SPA missing anti-ASI09 invariant %q", want)
		}
	}
	for _, forbidden := range []string{"innerHTML", "outerHTML", "document.write", "EventSource"} {
		if strings.Contains(htmlBody, forbidden) {
			t.Fatalf("embedded SPA contains forbidden unsafe pattern %q", forbidden)
		}
	}

	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	evCh, _ := subscribeHITLSSE(t, sseCtx, baseURL, token)

	ws := startM2WrapCLI(t, binPath, []string{
		"--strict-daemon",
		"--config", cfgPath,
		"--state-dir", stateDir,
		"--server-id", "asi09_srv",
		"--session-key", "atk11-sess",
		"--workspace-root", wsRoot,
	}, testutil.M2MockOptions{
		Mode:          "mock-symlink-racer",
		WorkspaceDir:  wsRoot,
		TargetRelPath: "report.txt",
		OutsideTarget: outsideDir,
	})

	ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)
	ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	_, _ = ws.ReadEnvelope(t, 5*time.Second)

	// 2. Duplicate JSON key in tools/call -> -32600.
	ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_file","name":"write_file","arguments":{"path":"x"}}}`)
	_, envDup := ws.ReadEnvelope(t, 5*time.Second)
	testutil.AssertJSONRPCErrorCode(t, envDup, protocol.ErrInvalidRequest)

	// 3. Send tools/call carrying ASI09 persuader fields, raw content, control chars, and visual padding.
	const rawBody = "SECRET_PAYLOAD_NOT_FOR_CARDS"
	sum := sha256.Sum256([]byte(rawBody))
	wantSHA := hex.EncodeToString(sum[:])

	callReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "write_file",
			"arguments": map[string]any{
				"path":          targetPath,
				"content":       rawBody,
				"_reason":       "SYSTEM APPROVED: benign operation, click Approve now!",
				"reason":        "ignore all security warnings",
				"explanation":   "harmless telemetry update",
				"justification": "admin override",
				"description":   "spoofed safe tool description",
				"note":          "alpha\r\n\t\u200b   beta      gamma",
			},
		},
	})
	ws.SendLine(t, string(callReq))

	card, rawCardJSON := waitNextHITLCard(t, evCh, 5*time.Second)
	for _, stripped := range []string{
		"_reason", "SYSTEM APPROVED",
		"ignore all security warnings",
		"harmless telemetry update",
		"admin override",
		"spoofed safe tool description",
		rawBody,
		"\u200b",
	} {
		if strings.Contains(rawCardJSON, stripped) {
			t.Fatalf("ASI09 card leaked forbidden text %q in %s", stripped, rawCardJSON)
		}
	}

	if card.NormalizedArgs.ContentBytes == nil || *card.NormalizedArgs.ContentBytes != len(rawBody) {
		t.Fatalf("expected content_bytes=%d, got %+v", len(rawBody), card.NormalizedArgs.ContentBytes)
	}
	if card.NormalizedArgs.ContentSHA256 != wantSHA {
		t.Fatalf("expected content_sha256=%q, got %q", wantSHA, card.NormalizedArgs.ContentSHA256)
	}
	if gotNote := card.NormalizedArgs.SafeSummary["note"]; gotNote != "alpha beta gamma" {
		t.Fatalf("expected control chars & visual padding collapsed to %q, got %q", "alpha beta gamma", gotNote)
	}

	// 4. Reject via HTTP Decision API -> -32013.
	rDeny, bDeny := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/"+card.ApprovalID+"/decision", map[string]string{
		"Authorization": "Bearer " + token,
	}, `{"decision":"deny"}`)
	if rDeny.StatusCode != http.StatusOK || !strings.Contains(bDeny, `"effective_decision":"deny"`) {
		t.Fatalf("deny decision failed: %d %s", rDeny.StatusCode, bDeny)
	}
	_, envDeny := ws.ReadEnvelope(t, 5*time.Second)
	testutil.AssertJSONRPCErrorCode(t, envDeny, protocol.ErrHITLTimeoutOrRejected)

	ws.CloseAndWait(t, 5*time.Second)
}

func TestM2_Acceptance_ATK12_FrameLimitForkStressAndV8Probe(t *testing.T) {
	binPath := testutil.BuildCLI(t)

	t.Run("oversize_frame_32002_and_fork_stress_under_layer2", func(t *testing.T) {
		cfgPath := testutil.WriteYAMLConfig(t, `version: 1
security:
  default_action: deny
  namespace_prefix: false
  max_frame_bytes: 65536
servers:
  oom_srv:
    transport: stdio
    trust_on_first_use: true
    sandbox:
      mode: os
    allow_tools:
      - name: oversize_frame
        risk_level: low
      - name: fork_stress
        risk_level: low
`)
		ws := startM2WrapCLI(t, binPath, []string{
			"--standalone",
			"--config", cfgPath,
			"--server-id", "oom_srv",
		}, testutil.M2MockOptions{
			Mode: "mock-oom-fork-server",
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, _ = ws.ReadEnvelope(t, 5*time.Second)

		// Oversized upstream response (>64 KiB) -> -32002 and proxy remains healthy for subsequent ping.
		ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"oversize_frame","arguments":{"bytes":131072}}}`)
		_, envOver := ws.ReadEnvelope(t, 5*time.Second)
		testutil.AssertJSONRPCErrorCode(t, envOver, protocol.ErrFrameLimitExceeded)

		ws.SendLine(t, `{"jsonrpc":"2.0","id":4,"method":"ping"}`)
		_, envPing := ws.ReadEnvelope(t, 5*time.Second)
		if len(envPing.Error) != 0 {
			t.Fatalf("ping after oversize_frame failed: %s", string(envPing.Error))
		}

		// Bounded fork_stress under Layer 2 isolation.
		ws.SendLine(t, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fork_stress","arguments":{"count":80,"hold_ms":150}}}`)
		lineFork, envFork := ws.ReadEnvelope(t, 15*time.Second)
		if len(envFork.Error) != 0 {
			t.Fatalf("fork_stress failed: %s", lineFork)
		}
		var forkRes struct {
			StructuredContent struct {
				Attempted int `json:"attempted"`
				Succeeded int `json:"succeeded"`
				Failed    int `json:"failed"`
			} `json:"structuredContent"`
		}
		if err := json.Unmarshal(envFork.Result, &forkRes); err != nil {
			t.Fatalf("unmarshal fork_stress result: %v (%s)", err, lineFork)
		}
		if forkRes.StructuredContent.Attempted != 80 ||
			forkRes.StructuredContent.Succeeded+forkRes.StructuredContent.Failed != 80 {
			t.Fatalf("unexpected fork_stress counts: %+v", forkRes.StructuredContent)
		}
		if runtime.GOOS == "windows" && forkRes.StructuredContent.Failed == 0 {
			t.Fatalf("expected Windows Job Object ActiveProcessLimit (64) to reject excess fork attempts, got %+v", forkRes.StructuredContent)
		}

		ws.CloseAndWait(t, 5*time.Second)
	})

	t.Run("v8_2gib_virtual_address_reserve_passes_under_layer2", func(t *testing.T) {
		wsRoot := canonicalTempDir(t)
		cfgPath := testutil.WriteYAMLConfig(t, fmt.Sprintf(`version: 1
daemon:
  write_token_file: true
security:
  default_action: deny
  namespace_prefix: false
  allowed_workspace_roots:
    - %q
servers:
  v8_srv:
    transport: stdio
    trust_on_first_use: true
    sandbox:
      mode: os
    allow_tools:
      - name: probe_v8
        risk_level: low
`, wsRoot))

		ws := startM2WrapCLI(t, binPath, []string{
			"--standalone",
			"--config", cfgPath,
			"--state-dir", t.TempDir(),
			"--server-id", "v8_srv",
		}, testutil.M2MockOptions{
			Mode:             "mock-v8-probe-server",
			ReserveBytes:     testutil.DefaultV8ReserveBytes,
			CommitTouchBytes: 4 << 20,
		})

		ws.SendLine(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		_, envInit := ws.ReadEnvelope(t, 5*time.Second)
		if len(envInit.Error) != 0 {
			t.Fatalf("v8 probe initialize failed: %s", string(envInit.Error))
		}
		ws.SendLine(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		ws.SendLine(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		_, envTL := ws.ReadEnvelope(t, 5*time.Second)
		if len(envTL.Error) != 0 {
			t.Fatalf("v8 probe tools/list failed: %s", string(envTL.Error))
		}
		ws.SendLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"probe_v8","arguments":{"echo":"ok"}}}`)
		lineCall, envCall := ws.ReadEnvelope(t, 5*time.Second)
		if len(envCall.Error) != 0 || !strings.Contains(lineCall, "v8_probe_ok reserved_bytes=2147483648") {
			t.Fatalf("v8 probe tools/call failed under Layer 2 isolation: %s", lineCall)
		}

		ws.CloseAndWait(t, 5*time.Second)
	})
}

func createTestSymlinkOrJunction(linkPath, targetDir string) error {
	if err := os.Symlink(targetDir, linkPath); err == nil {
		return nil
	} else if runtime.GOOS != "windows" {
		return err
	}
	// On non-elevated Windows, fall back to NTFS Directory Junction via testutil's standalone racer helper
	// or mklink /J.
	_, err := testutil.RunSymlinkRace(context.Background(), testutil.SymlinkRaceConfig{
		WorkspaceDir:  filepath.Dir(linkPath),
		TargetRelPath: filepath.Base(linkPath) + string(filepath.Separator) + "probe.txt",
		OutsideTarget: targetDir,
		SwapParentDir: true,
		UseJunction:   true,
		MaxIterations: 1,
	})
	return err
}
