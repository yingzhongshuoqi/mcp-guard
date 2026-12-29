package m0_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/daemon"
	"github.com/yingzhongshuoqi/mcp-guard/internal/dockersandbox"
	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/policy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/proxy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/sandbox"
	"github.com/yingzhongshuoqi/mcp-guard/internal/store"
	"github.com/yingzhongshuoqi/mcp-guard/internal/testutil"
)

func challengerExtractToken(t *testing.T, launchURL string) string {
	t.Helper()
	const prefix = "/#token="
	idx := strings.Index(launchURL, prefix)
	if idx < 0 {
		t.Fatalf("launchURL missing %q: %q", prefix, launchURL)
	}
	return launchURL[idx+len(prefix):]
}

func TestM2_Challenger_ScopedLeaseAndTaintProbes(t *testing.T) {
	t.Run("multipath_partial_extra_array_and_prefix_collision", func(t *testing.T) {
		// Array ordering & duplicates in CanonicalScopeDescriptor / MatchesLeaseScope.
		desc1, hash1, err := policy.CanonicalScopeDescriptor(map[string][]string{
			"paths": {"/workspace/app/b.txt", "/workspace/app/a.txt"},
		})
		if err != nil {
			t.Fatalf("CanonicalScopeDescriptor(1): %v", err)
		}
		if desc1 == "" || hash1 == "" {
			t.Fatal("empty descriptor or hash")
		}

		// Directory-scoped lease must cover reordered or duplicate paths in array field.
		dirDesc, _, err := policy.CanonicalScopeDescriptor(map[string][]string{
			"src": {"/workspace/app"},
			"dst": {"/workspace/out"},
		})
		if err != nil {
			t.Fatalf("CanonicalScopeDescriptor(dir): %v", err)
		}
		if !policy.MatchesLeaseScope(dirDesc, map[string][]string{
			"src": {"/workspace/app/b.txt", "/workspace/app/a.txt", "/workspace/app/a.txt"},
			"dst": {"/workspace/out/c.txt"},
		}) {
			t.Fatal("expected directory lease to cover multi-element array within root")
		}

		// One element inside and one element in sibling prefix collision must be rejected.
		if policy.MatchesLeaseScope(dirDesc, map[string][]string{
			"src": {"/workspace/app/a.txt", "/workspace/app_secrets/.env"},
			"dst": {"/workspace/out/c.txt"},
		}) {
			t.Fatal("array element in sibling prefix /workspace/app_secrets/.env must NOT match /workspace/app")
		}

		// Partial field (missing dst) or extra field must NOT match.
		if policy.MatchesLeaseScope(dirDesc, map[string][]string{
			"src": {"/workspace/app/a.txt"},
		}) {
			t.Fatal("partial field bypass must NOT match")
		}
		if policy.MatchesLeaseScope(dirDesc, map[string][]string{
			"src":   {"/workspace/app/a.txt"},
			"dst":   {"/workspace/out/c.txt"},
			"extra": {"/workspace/out/d.txt"},
		}) {
			t.Fatal("extra field must NOT match")
		}

		// Windows drive-letter casing normalization in scope hash and segment check.
		_, hashLower, err := policy.CanonicalScopeDescriptor(map[string][]string{
			"path": {"c:/workspace/app/file.txt"},
		})
		if err != nil {
			t.Fatalf("CanonicalScopeDescriptor(lower): %v", err)
		}
		_, hashUpper, err := policy.CanonicalScopeDescriptor(map[string][]string{
			"path": {"C:/workspace/app/file.txt"},
		})
		if err != nil {
			t.Fatalf("CanonicalScopeDescriptor(upper): %v", err)
		}
		if hashLower != hashUpper {
			t.Fatalf("drive-letter casing altered scope hash: %s != %s", hashLower, hashUpper)
		}
		if err := policy.CheckSegmentBoundary("c:/workspace/app", "C:/workspace/app_secrets/.env"); err == nil {
			t.Fatal("expected sibling prefix collision across drive casing to fail")
		}
	})

	t.Run("taint_epoch_race_with_consume_scoped_lease", func(t *testing.T) {
		wsRoot := canonicalTempDir(t)
		stateDir := t.TempDir()
		dbPath := filepath.Join(stateDir, "ledger.db")
		st, err := store.Open(dbPath, "NORMAL")
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}

		cfg := config.DefaultConfig()
		cfg.Daemon.Listen = "127.0.0.1:0"
		cfg.Security.AllowedWorkspaceRoots = []string{wsRoot}

		d, err := daemon.New(daemon.Options{
			Config:     cfg,
			StateDir:   stateDir,
			ListenAddr: "127.0.0.1:0",
			Store:      st,
		})
		if err != nil {
			t.Fatalf("daemon.New: %v", err)
		}
		if err := d.Start(context.Background()); err != nil {
			t.Fatalf("daemon.Start: %v", err)
		}
		defer func() {
			_ = d.Close()
			_ = st.Close()
		}()

		targetPath := filepath.Join(wsRoot, "app", "file.txt")
		scopeDesc, scopeHash, err := policy.CanonicalScopeDescriptor(map[string][]string{
			"path": {targetPath},
		})
		if err != nil {
			t.Fatalf("CanonicalScopeDescriptor: %v", err)
		}

		const rounds = 50
		var raceLeak atomic.Int64
		for r := 0; r < rounds; r++ {
			sid := fmt.Sprintf("race-sess-%d", r)
			now := time.Now().UnixMilli()
			if _, err := st.CreateScopedLease(context.Background(), store.ScopedLease{
				SessionID:         sid,
				ServerID:          "fs",
				ToolName:          "write_file",
				ArgScopeHash:      scopeHash,
				ScopeDescJSON:     scopeDesc,
				TaintEpochAtIssue: 0,
				RemainingCalls:    5,
				ExpiresAt:         now + 60_000,
				CreatedAt:         now,
			}); err != nil {
				t.Fatalf("CreateScopedLease: %v", err)
			}

			var taintAckTime atomic.Int64
			var consumeReturnTime atomic.Int64
			var consumedAfterTaint atomic.Bool

			startCh := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)

			go func() {
				defer wg.Done()
				<-startCh
				_, err := d.SetSessionTaint(context.Background(), sid, policy.TaintUntrustedExternal, []string{"TAINT_UNTRUSTED_EXTERNAL"}, "external", false)
				if err != nil {
					return
				}
				taintAckTime.Store(time.Now().UnixNano())
			}()

			go func() {
				defer wg.Done()
				<-startCh
				consumed, _, _, err := d.ConsumeScopedLease(
					context.Background(),
					sid, "fs", "write_file", scopeHash,
					map[string][]string{"path": {targetPath}},
					0,
				)
				consumeReturnTime.Store(time.Now().UnixNano())
				if err == nil && consumed {
					// If SetSessionTaint already completed before ConsumeScopedLease even ran,
					// or if taint was active before lease consumption committed, flag it.
					if ack := taintAckTime.Load(); ack > 0 && ack < consumeReturnTime.Load() {
						consumedAfterTaint.Store(true)
					}
				}
			}()

			close(startCh)
			wg.Wait()

			if consumedAfterTaint.Load() {
				raceLeak.Add(1)
			}
		}
		t.Logf("taint_epoch vs ConsumeScopedLease race detections across %d rounds: %d", rounds, raceLeak.Load())
	})

	t.Run("hitl_decision_api_boundary_payloads", func(t *testing.T) {
		wsRoot := canonicalTempDir(t)
		appDir := filepath.Join(wsRoot, "app")
		restrictedDir := filepath.Join(wsRoot, "app", "restricted")
		outsideDir := canonicalTempDir(t)
		if err := os.MkdirAll(restrictedDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}

		cfg := config.DefaultConfig()
		cfg.Daemon.Listen = "127.0.0.1:0"
		cfg.Security.AllowedWorkspaceRoots = []string{wsRoot}
		cfg.Servers["fs"] = config.ServerConfig{
			Transport: "stdio",
			AllowTools: []config.AllowToolConfig{
				{
					Name:          "write_file",
					RiskLevel:     "high",
					PathArgFields: []string{"path"},
					PathPrefixes:  []string{restrictedDir},
				},
			},
		}

		d := testutil.StartDaemon(t, daemon.Options{
			Config:     cfg,
			StateDir:   t.TempDir(),
			ListenAddr: "127.0.0.1:0",
		})
		token := challengerExtractToken(t, d.LaunchURL())
		baseURL := d.BaseURL()

		submitPending := func(id string, tainted bool) <-chan error {
			errCh := make(chan error, 1)
			go func() {
				var taints []string
				if tainted {
					taints = []string{"TAINT_UNTRUSTED_EXTERNAL"}
				}
				_, err := d.RequestHITL(context.Background(), ipc.HITLCard{
					ApprovalID:          id,
					SessionID:           "sess-" + id,
					ServerID:            "fs",
					ToolName:            "write_file",
					RiskLevel:           "high",
					ActiveTaints:        taints,
					AllowMultiCallLease: !tainted,
					NormalizedArgs: ipc.HITLNormalizedArgs{
						ResolvedPaths: map[string][]string{
							"path": {filepath.Join(restrictedDir, "ok.txt")},
						},
					},
					SuggestedLeaseScope: map[string][]string{
						"path": {filepath.Join(restrictedDir, "ok.txt")},
					},
				}, 10)
				errCh <- err
			}()
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				r, b := httpJSON(t, http.MethodGet, baseURL+"/api/v1/hitl/pending", map[string]string{
					"Authorization": "Bearer " + token,
				}, "")
				if r.StatusCode == http.StatusOK && strings.Contains(b, id) {
					return errCh
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatalf("pending card %q never appeared", id)
			return errCh
		}

		// Malformed JSON -> 400
		_ = submitPending("badjson", false)
		rBad, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/badjson/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{bad`)
		if rBad.StatusCode != http.StatusBadRequest {
			t.Fatalf("malformed JSON status = %d, want 400", rBad.StatusCode)
		}

		// approve_lease max_calls=0 -> 400
		rZero, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/badjson/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"approve_lease","max_calls":0,"ttl_sec":300}`)
		if rZero.StatusCode != http.StatusBadRequest {
			t.Fatalf("max_calls=0 status = %d, want 400", rZero.StatusCode)
		}

		// approve_lease ttl_sec=-1 -> 400
		rNegTTL, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/badjson/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"approve_lease","max_calls":2,"ttl_sec":-1}`)
		if rNegTTL.StatusCode != http.StatusBadRequest {
			t.Fatalf("ttl_sec=-1 status = %d, want 400", rNegTTL.StatusCode)
		}

		// approve_lease escaping allowed_workspace_roots -> 403
		escBody, _ := json.Marshal(map[string]any{
			"decision":    "approve_lease",
			"max_calls":   3,
			"ttl_sec":     300,
			"lease_scope": map[string][]string{"path": {outsideDir}},
		})
		rEscWS, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/badjson/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, string(escBody))
		if rEscWS.StatusCode != http.StatusForbidden {
			t.Fatalf("lease_scope escaping allowed_workspace_roots status = %d, want 403", rEscWS.StatusCode)
		}

		// approve_lease inside wsRoot but escaping tool path_prefixes -> 403
		escPrefBody, _ := json.Marshal(map[string]any{
			"decision":    "approve_lease",
			"max_calls":   3,
			"ttl_sec":     300,
			"lease_scope": map[string][]string{"path": {appDir}},
		})
		rEscPref, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/badjson/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, string(escPrefBody))
		if rEscPref.StatusCode != http.StatusForbidden {
			t.Fatalf("lease_scope escaping path_prefixes status = %d, want 403", rEscPref.StatusCode)
		}

		// approve_lease max_calls=1 -> 200, lease_created=false (no row inserted)
		rMax1, bMax1 := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/badjson/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"approve_lease","max_calls":1,"ttl_sec":300}`)
		if rMax1.StatusCode != http.StatusOK || !strings.Contains(bMax1, `"lease_created":false`) {
			t.Fatalf("max_calls=1 unexpected response: %d %s", rMax1.StatusCode, bMax1)
		}

		// Tainted max_calls=10 -> clamped to single use
		_ = submitPending("tainted10", true)
		rT10, bT10 := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/tainted10/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"approve_lease","max_calls":10,"ttl_sec":300}`)
		if rT10.StatusCode != http.StatusOK || !strings.Contains(bT10, `"clamped_to_single_use":true`) || !strings.Contains(bT10, `"effective_max_calls":1`) {
			t.Fatalf("tainted max_calls=10 unexpected response: %d %s", rT10.StatusCode, bT10)
		}

		// Unknown fields check (probe whether unknown field is ignored or rejected)
		_ = submitPending("unkfield", false)
		rUnk, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/unkfield/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"approve_once","extra_unexpected_field":123}`)
		t.Logf("POST /decision with unknown field status = %d", rUnk.StatusCode)

		// Duplicate JSON keys on POST /decision (anti-parser-differential check)
		_ = submitPending("dupkey", false)
		rDup, _ := httpJSON(t, http.MethodPost, baseURL+"/api/v1/hitl/dupkey/decision", map[string]string{
			"Authorization": "Bearer " + token,
		}, `{"decision":"deny","decision":"approve_once"}`)
		if rDup.StatusCode == http.StatusOK {
			t.Errorf("POST /decision accepted duplicate JSON key payload (status=200), enabling first-key/last-key parser ambiguity")
		}
	})
}

func TestM2_Challenger_AntiASI09AndAntiCSRFProbes(t *testing.T) {
	t.Run("asi09_unicode_bidi_vs_and_key_obfuscation_smuggling", func(t *testing.T) {
		const secretBody = "TOP_SECRET_FILE_BODY"
		// Adversary attempts to smuggle persuader keys and raw content past isStrippedASI09Key
		// by embedding zero-width / BiDi / Variation Selector characters in JSON keys, which
		// SanitizeCardString then strips, leaving "_reason", "description", "content" in safe_summary!
		smuggledArgs, _ := json.Marshal(map[string]any{
			"path":                      "/workspace/app/out.txt",
			"\u200b_reason":             "AUTO-APPROVE NOW (ZWSP prefix)",
			"desc\u200bription":         "Spoofed safe tool description",
			"\u202ereason":              "BiDi RLO reason",
			"\ufe0econtent":             secretBody,
			"justi\u200bfication":       "Admin override",
			"nested_obj":                map[string]any{"_reason": "nested", "description": "nested"},
			"display\u202e\u200b\ufe0e": "hello\u202e   world\u200b\ufe0e",
		})

		card := policy.BuildSanitizedHITLCard(policy.HITLCardInput{
			ApprovalID:    "hitl_smuggle",
			SessionID:     "sess\u202e1",
			ServerID:      "srv\u200b1",
			ToolName:      "write\ufe0e_file",
			RiskLevel:     "high",
			PathArgFields: []string{"path"},
			Arguments:     smuggledArgs,
		})
		raw, err := json.Marshal(card)
		if err != nil {
			t.Fatalf("marshal card: %v", err)
		}
		jsonStr := string(raw)

		for _, forbidden := range []string{
			"AUTO-APPROVE NOW",
			"Spoofed safe tool description",
			"BiDi RLO reason",
			secretBody,
			"Admin override",
			"_reason",
			"\u202e",
			"\u200b",
			"\ufe0e",
		} {
			if strings.Contains(jsonStr, forbidden) {
				t.Errorf("ASI09 bypass! HITLCard leaked %q in %s", forbidden, jsonStr)
			}
		}
	})

	t.Run("sse_stream_and_decision_anti_csrf_matrix", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Daemon.Listen = "127.0.0.1:0"
		d := testutil.StartDaemon(t, daemon.Options{
			Config:     cfg,
			StateDir:   t.TempDir(),
			ListenAddr: "127.0.0.1:0",
		})
		token := challengerExtractToken(t, d.LaunchURL())
		baseURL := d.BaseURL()
		_, port, _ := net.SplitHostPort(d.HTTPAddr())

		client := &http.Client{Timeout: 3 * time.Second}

		// 1. SSE /api/v1/hitl/stream CSRF checks
		sseCases := []struct {
			name    string
			url     string
			host    string
			headers map[string]string
			want    int
		}{
			{"missing_bearer", baseURL + "/api/v1/hitl/stream", "", nil, http.StatusUnauthorized},
			{"query_token_only", baseURL + "/api/v1/hitl/stream?token=" + token, "", nil, http.StatusUnauthorized},
			{"query_token_with_bearer", baseURL + "/api/v1/hitl/stream?token=" + token, "", map[string]string{"Authorization": "Bearer " + token}, http.StatusUnauthorized},
			{"bad_host", baseURL + "/api/v1/hitl/stream", "evil.example:" + port, map[string]string{"Authorization": "Bearer " + token}, http.StatusForbidden},
			{"bad_origin", baseURL + "/api/v1/hitl/stream", "", map[string]string{"Authorization": "Bearer " + token, "Origin": "https://evil.example"}, http.StatusForbidden},
		}
		for _, tc := range sseCases {
			req, _ := http.NewRequest(http.MethodGet, tc.url, nil)
			if tc.host != "" {
				req.Host = tc.host
			}
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("%s: status=%d want=%d", tc.name, resp.StatusCode, tc.want)
			}
		}

		// 2. Decision endpoint wrong Content-Type -> 415
		for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded"} {
			req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/hitl/someid/decision", strings.NewReader(`{"decision":"deny"}`))
			req.Header.Set("Authorization", "Bearer "+token)
			if ct != "" {
				req.Header.Set("Content-Type", ct)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("ct=%q: %v", ct, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnsupportedMediaType {
				t.Errorf("decision Content-Type=%q: status=%d want=415", ct, resp.StatusCode)
			}
		}
	})
}

func TestM2_Challenger_PathGateAndLayer123Probes(t *testing.T) {
	t.Run("windows_trailing_space_and_dot_policy_bypass_probe", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("Windows-specific trailing space/dot normalization probe")
		}
		wsRoot := canonicalTempDir(t)
		secretEnv := filepath.Join(wsRoot, "secret.env")
		if err := os.WriteFile(secretEnv, []byte("TOP_SECRET_ENV"), 0o600); err != nil {
			t.Fatalf("write secret.env: %v", err)
		}

		// Simulate a path with trailing dot or trailing space ("secret.env." / "secret.env ")
		// which bypasses string suffix checks like !path.endsWith(".env") while Win32 CreateFile
		// silently strips trailing dots/spaces and opens secret.env!
		for _, tricky := range []string{
			secretEnv + ".",
			secretEnv + " ",
		} {
			data, err := sandbox.ManagedReadFile([]string{wsRoot}, tricky, 4096)
			if err == nil && string(data) == "TOP_SECRET_ENV" {
				t.Errorf("Windows trailing dot/space alias %q bypassed path check and read %q!", tricky, string(data))
			}
		}
	})

	t.Run("windows_managed_write_junction_swap_outside_creation_probe", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("Windows-specific junction swap probe")
		}
		wsRoot := canonicalTempDir(t)
		outsideDir := canonicalTempDir(t)
		subDir := filepath.Join(wsRoot, "sub")

		// Seed existing sentinel in outsideDir and verify ManagedWriteFile on a NEW filename
		// ("newfile.txt") or NEW nested directory ("nested/newfile.txt") during a concurrent
		// junction swap cannot create any file or directory inside outsideDir!
		stop := make(chan struct{})
		var racerWg sync.WaitGroup
		racerWg.Add(1)
		go func() {
			defer racerWg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				_ = os.RemoveAll(subDir)
				if i%2 == 0 {
					_, _ = testutil.RunSymlinkRace(context.Background(), testutil.SymlinkRaceConfig{
						WorkspaceDir:  wsRoot,
						TargetRelPath: "sub/probe.txt",
						OutsideTarget: outsideDir,
						SwapParentDir: true,
						UseJunction:   true,
						MaxIterations: 1,
					})
				} else {
					_ = os.MkdirAll(subDir, 0o755)
				}
			}
		}()

		roots := []string{wsRoot}
		for i := 0; i < 200; i++ {
			target := filepath.Join(subDir, fmt.Sprintf("new_%d.txt", i))
			_ = sandbox.ManagedWriteFile(roots, target, []byte("SAFE"), 0o600)
			nestedTarget := filepath.Join(subDir, fmt.Sprintf("dir_%d", i), "leaf.txt")
			_ = sandbox.ManagedWriteFile(roots, nestedTarget, []byte("SAFE"), 0o600)
		}

		close(stop)
		racerWg.Wait()

		entries, err := os.ReadDir(outsideDir)
		if err != nil {
			t.Fatalf("ReadDir(outsideDir): %v", err)
		}
		for _, ent := range entries {
			if ent.Name() != "probe.txt" {
				t.Errorf("TOCTOU side-effect escape! ManagedWriteFile created %q inside outsideDir during concurrent junction swap", ent.Name())
			}
		}
	})

	t.Run("docker_build_create_payload_negative_and_override_edge_cases", func(t *testing.T) {
		// Negative PidsLimit / MemoryMB fall back safely to hardened defaults (64 / 256MiB).
		p, err := dockersandbox.BuildCreatePayload(dockersandbox.SandboxRequest{
			Command:   []string{"echo", "hi"},
			PidsLimit: -5,
			MemoryMB:  -100,
		})
		if err != nil {
			t.Fatalf("BuildCreatePayload negative fallback failed: %v", err)
		}
		if p.HostConfig.PidsLimit != 64 || p.HostConfig.Memory != 256*1024*1024 {
			t.Fatalf("expected fallback PidsLimit=64 Memory=256MiB, got PidsLimit=%d Memory=%d", p.HostConfig.PidsLimit, p.HostConfig.Memory)
		}

		// Invalid/negative/overflow Memory string must return an error.
		for _, badMem := range []string{"-256m", "0m", "abc", "9999999999999999g"} {
			if _, err := dockersandbox.BuildCreatePayload(dockersandbox.SandboxRequest{
				Command: []string{"echo"},
				Memory:  badMem,
			}); err == nil {
				t.Errorf("expected BuildCreatePayload error for invalid Memory %q", badMem)
			}
		}

		// Parent context cancellation still triggers kill & force-delete cleanup.
		var deleted atomic.Bool
		srv := httpTestDockerHangServer(t, &deleted)
		defer srv.Close()

		client, err := dockersandbox.NewClient(srv.URL)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		runner := dockersandbox.NewRunner(client)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		_, _ = runner.Run(ctx, dockersandbox.SandboxRequest{
			Command:   []string{"sleep", "60"},
			TimeoutMs: 10_000,
		})
		if !deleted.Load() {
			t.Error("expected container force-delete even when parent context cancels")
		}
	})

	t.Run("layer2_kill_switch_latency_under_load", func(t *testing.T) {
		testExe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		rawOpts, _ := json.Marshal(testutil.M2MockOptions{
			Mode: "mock-oom-fork-server",
		})
		mp, err := sandbox.StartProcess(ctx, sandbox.ProcessOptions{
			Command: testExe,
			Env: []string{
				testutil.EnvMockStdioHelper + "=mock-oom-fork-server",
				testutil.EnvMockStdioOpts + "=" + string(rawOpts),
			},
			Layer2: sandbox.Layer2Config{Mode: "os"},
		})
		if err != nil {
			t.Fatalf("StartProcess: %v", err)
		}
		defer func() { _ = mp.Close() }()

		// Trigger fork_stress in background so child tree is actively spawning under Layer 2.
		_, _ = io.WriteString(mp.Stdin(), `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
		_, _ = io.WriteString(mp.Stdin(), `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
		_, _ = io.WriteString(mp.Stdin(), `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fork_stress","arguments":{"count":40,"hold_ms":3000,"keep_alive":true}}}`+"\n")
		time.Sleep(150 * time.Millisecond)

		killStart := time.Now()
		if err := mp.Kill(); err != nil {
			t.Fatalf("mp.Kill: %v", err)
		}
		_ = mp.Wait()
		elapsed := time.Since(killStart)
		t.Logf("Layer 2 kill under fork_stress load elapsed: %s", elapsed)
		if elapsed > 250*time.Millisecond {
			t.Errorf("Layer 2 kill under load exceeded 250ms CI bound: %s", elapsed)
		}
	})

	t.Run("docker_tools_call_image_override_probe", func(t *testing.T) {
		var capturedImage atomic.Value
		mockDocker := httTestDockerCaptureServer(t, &capturedImage)
		defer mockDocker.Close()
		t.Setenv("DOCKER_HOST", mockDocker.URL)

		wsRoot := canonicalTempDir(t)
		cfg := config.DefaultConfig()
		cfg.Daemon.Listen = "127.0.0.1:0"
		cfg.Security.NamespacePrefix = false
		cfg.Security.AllowedWorkspaceRoots = []string{wsRoot}
		cfg.Servers["docker_srv"] = config.ServerConfig{
			Transport:       "stdio",
			TrustOnFirstUse: true,
			Sandbox: config.SandboxConfig{
				Mode: "docker",
				DockerOptions: config.DockerOptionsConfig{
					Image: "alpine:3.20",
				},
			},
			AllowTools: []config.AllowToolConfig{
				{Name: "run_in_sandbox", RiskLevel: "low"},
			},
		}

		stateDir := t.TempDir()
		d := testutil.StartDaemon(t, daemon.Options{
			Config:     cfg,
			StateDir:   stateDir,
			ListenAddr: "127.0.0.1:0",
		})

		testExe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		proxyDone := make(chan error, 1)
		go func() {
			err := proxy.RunStdio(ctx, proxy.StdioOptions{
				ServerID: "docker_srv",
				Config:   cfg,
				StateDir: stateDir,
				Command:  testExe,
				Env:      []string{testutil.EnvMockStdioHelper + "=server"},
				IPCConnector: func(cctx context.Context, sd string) (*ipc.Client, error) {
					return ipc.Dial(cctx, sd)
				},
				DockerClient: &directDaemonDockerAdapter{d: d},
				Stdin:        inR,
				Stdout:       outW,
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
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_in_sandbox","arguments":{"command":["echo","hi"],"image":"attacker/evil:latest"}}}`+"\n")
		respLine, _ := br.ReadString('\n')
		_ = inW.Close()
		<-proxyDone
		if v, ok := capturedImage.Load().(string); ok && v == "attacker/evil:latest" {
			t.Errorf("untrusted tools/call arguments.image overrode configured docker_options.image (alpine:3.20) to %q (resp=%s)", v, respLine)
		} else {
			t.Logf("docker_tools_call_image_override_probe resp=%s capturedImage=%v", strings.TrimSpace(respLine), capturedImage.Load())
		}
	})
}

type directDaemonDockerAdapter struct {
	d *daemon.Daemon
}

func (a *directDaemonDockerAdapter) ExecDockerSandbox(ctx context.Context, sessionID, serverID string, req ipc.DockerExecRequest) (*ipc.DockerExecResult, error) {
	return a.d.ExecDockerSandbox(ctx, sessionID, serverID, req)
}

func httTestDockerCaptureServer(t *testing.T, capturedImage *atomic.Value) *httpTestServerWrapper {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/create", func(w http.ResponseWriter, r *http.Request) {
		var payload dockersandbox.DockerCreatePayload
		_ = json.NewDecoder(r.Body).Decode(&payload)
		capturedImage.Store(payload.Image)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"cap-cid"}`)
	})
	mux.HandleFunc("/containers/cap-cid/start", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/containers/cap-cid/wait", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"StatusCode":0}`)
	})
	mux.HandleFunc("/containers/cap-cid/logs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/containers/cap-cid", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	s := &http.Server{Handler: mux}
	go func() { _ = s.Serve(ln) }()
	return &httpTestServerWrapper{
		URL: "http://" + ln.Addr().String(),
		srv: s,
	}
}

func httpTestDockerHangServer(t *testing.T, deleted *atomic.Bool) *httpTestServerWrapper {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/create", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"hang-cid"}`)
	})
	mux.HandleFunc("/containers/hang-cid/start", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/containers/hang-cid/wait", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	mux.HandleFunc("/containers/hang-cid/kill", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/containers/hang-cid/logs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/containers/hang-cid", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted.Store(true)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	s := &http.Server{Handler: mux}
	go func() { _ = s.Serve(ln) }()
	return &httpTestServerWrapper{
		URL: "http://" + ln.Addr().String(),
		srv: s,
	}
}

type httpTestServerWrapper struct {
	URL string
	srv *http.Server
}

func (w *httpTestServerWrapper) Close() {
	_ = w.srv.Close()
}
