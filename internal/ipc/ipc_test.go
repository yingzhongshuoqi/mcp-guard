package ipc

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const envTestHelper = "WARDCAGE_IPC_TEST_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(envTestHelper) == "1" && len(os.Args) >= 2 && os.Args[1] == "daemon" {
		os.Exit(runTestHelperDaemon(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runTestHelperDaemon(args []string) int {
	var stateDir string
	for i := 0; i < len(args); i++ {
		if args[i] == "--state-dir" && i+1 < len(args) {
			stateDir = args[i+1]
			i++
		}
	}
	if stateDir == "" {
		return 2
	}

	argsRecordPath := filepath.Join(stateDir, "helper_args.log")
	_ = os.WriteFile(argsRecordPath, []byte(strings.Join(args, "\n")+"\n"), 0o600)

	// Track how many times the helper daemon process actually started listening.
	countPath := filepath.Join(stateDir, "helper_starts.log")
	if f, err := os.OpenFile(countPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
		_ = f.Close()
	}

	ln, err := Listen(stateDir)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "helper listen failed: %v\n", err)
		return 1
	}
	defer func() { _ = ln.Close() }()

	srv := newMockIPCServer(ln)
	// Safety timer so a failed test never leaves an orphaned helper process behind.
	go func() {
		time.Sleep(15 * time.Second)
		_ = ln.Close()
	}()

	srv.serve()
	return 0
}

type mockIPCServer struct {
	ln       Listener
	mu       sync.Mutex
	killed   bool
	conns    map[Conn]struct{}
	subs     map[Conn]struct{}
	lastCred atomic.Pointer[PeerCred]
	trees    map[int]string
	wg       sync.WaitGroup
}

func newMockIPCServer(ln Listener) *mockIPCServer {
	return &mockIPCServer{
		ln:    ln,
		conns: make(map[Conn]struct{}),
		subs:  make(map[Conn]struct{}),
		trees: make(map[int]string),
	}
}

func (s *mockIPCServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		cred := conn.PeerCred()
		s.lastCred.Store(&cred)
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func(c Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func (s *mockIPCServer) close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	for sub := range s.subs {
		_ = sub.Close()
		delete(s.subs, sub)
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *mockIPCServer) handleConn(c Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		delete(s.subs, c)
		s.mu.Unlock()
		_ = c.Close()
	}()

	reader := bufio.NewReader(c)
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			return
		}
		var req Request
		if jerr := json.Unmarshal(line, &req); jerr != nil {
			_ = writeJSONLine(c, Response{ID: req.ID, OK: false, Code: CodeInvalidRequest, Error: jerr.Error()})
			continue
		}

		switch req.Op {
		case OpPing:
			s.mu.Lock()
			killed := s.killed
			s.mu.Unlock()
			_ = writeJSONLine(c, Response{
				ID:        req.ID,
				OK:        true,
				Killed:    killed,
				DaemonPID: os.Getpid(),
			})

		case OpRegisterPIDTree:
			s.mu.Lock()
			killed := s.killed
			s.trees[req.PID] = req.ServerID
			s.mu.Unlock()
			_ = writeJSONLine(c, Response{ID: req.ID, OK: true, Killed: killed})

		case OpUnregisterPIDTree:
			s.mu.Lock()
			delete(s.trees, req.PID)
			s.mu.Unlock()
			_ = writeJSONLine(c, Response{ID: req.ID, OK: true})

		case OpGetUILaunchURL:
			cred := c.PeerCred()
			s.mu.Lock()
			_, isManaged := s.trees[cred.PID]
			s.mu.Unlock()
			if isManaged {
				_ = writeJSONLine(c, Response{
					ID:    req.ID,
					OK:    false,
					Code:  CodePermissionDenied,
					Error: "managed child process cannot request token",
				})
				continue
			}
			_ = writeJSONLine(c, Response{
				ID:        req.ID,
				OK:        true,
				LaunchURL: "http://127.0.0.1:8787/#token=test-token",
			})

		case OpSubscribe:
			s.mu.Lock()
			killed := s.killed
			s.subs[c] = struct{}{}
			s.mu.Unlock()
			_ = writeJSONLine(c, Response{ID: req.ID, OK: true, Killed: killed})
			if killed {
				_ = writeJSONLine(c, Event{Type: EventTypeEvent, Event: EventKill, Reason: "already killed"})
			}
			// Keep connection open until peer closes or server closes.
			for {
				if _, rerr := reader.ReadByte(); rerr != nil {
					return
				}
			}

		case OpKillAll:
			s.mu.Lock()
			s.killed = true
			count := len(s.trees)
			subs := make([]Conn, 0, len(s.subs))
			for sub := range s.subs {
				subs = append(subs, sub)
			}
			s.mu.Unlock()

			ev := Event{Type: EventTypeEvent, Event: EventKill, Reason: "kill_all"}
			for _, sub := range subs {
				_ = writeJSONLine(sub, ev)
			}
			_ = writeJSONLine(c, Response{
				ID:              req.ID,
				OK:              true,
				Killed:          true,
				TerminatedTrees: count,
				DaemonPID:       os.Getpid(),
			})
			if os.Getenv(envTestHelper) == "1" {
				go func() {
					time.Sleep(20 * time.Millisecond)
					_ = s.ln.Close()
				}()
			}

		case OpDaemonStop:
			_ = writeJSONLine(c, Response{
				ID:        req.ID,
				OK:        true,
				DaemonPID: os.Getpid(),
			})

		case OpDaemonResume:
			s.mu.Lock()
			s.killed = false
			s.mu.Unlock()
			_ = writeJSONLine(c, Response{
				ID:     req.ID,
				OK:     true,
				Killed: false,
			})

		case OpVerifyToolPin:
			pins := make([]PinRecord, len(req.Pins))
			for i, p := range req.Pins {
				pins[i] = PinRecord{
					ServerID:       req.ServerID,
					ToolName:       p.ToolName,
					PinHash:        p.PinHash,
					SchemaSnapshot: p.SchemaSnapshot,
					Status:         "TRUSTED",
					AutoRefreshed:  req.Profile == "guarded",
				}
			}
			_ = writeJSONLine(c, Response{
				ID:         req.ID,
				OK:         true,
				PinResults: pins,
			})

		case OpRecordObservation:
			_ = writeJSONLine(c, Response{ID: req.ID, OK: true})

		case OpListObservations:
			_ = writeJSONLine(c, Response{
				ID: req.ID,
				OK: true,
				Observations: []ObservationRecord{
					{
						ServerID:     req.ServerID,
						ToolName:     "read_file",
						ArgShape:     "path",
						ServerKind:   "local_resource",
						HitCount:     3,
						LastDecision: "ALLOW",
						InferredRisk: "low",
					},
				},
			})

		default:
			_ = writeJSONLine(c, Response{
				ID:    req.ID,
				OK:    false,
				Code:  CodeInvalidRequest,
				Error: "unknown op",
			})
		}
	}
}

func writeJSONLine(c net.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writeFull(c, b)
}

func TestIPCRoundTripAndPeerCred(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := newMockIPCServer(ln)
	go srv.serve()
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := client.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if !resp.OK || resp.Killed || resp.DaemonPID != os.Getpid() {
		t.Fatalf("unexpected Ping response: %+v", resp)
	}

	cred := srv.lastCred.Load()
	if cred == nil {
		t.Fatal("expected peer cred to be recorded")
	}
	if cred.PID != os.Getpid() {
		t.Fatalf("PeerCred.PID = %d, want %d", cred.PID, os.Getpid())
	}
	if runtime.GOOS != "windows" && cred.UID != uint32(os.Getuid()) {
		t.Fatalf("PeerCred.UID = %d, want %d", cred.UID, os.Getuid())
	}

	// Register & unregister PID tree.
	if _, err := client.RegisterPIDTree(ctx, 4242, 4242, "srv-1", "sess-1"); err != nil {
		t.Fatalf("RegisterPIDTree: %v", err)
	}
	url, err := client.GetUILaunchURL(ctx)
	if err != nil {
		t.Fatalf("GetUILaunchURL: %v", err)
	}
	if !strings.HasPrefix(url, "http://127.0.0.1:8787/#token=") {
		t.Fatalf("unexpected launch url: %q", url)
	}
	if _, err := client.UnregisterPIDTree(ctx, 4242, "srv-1", "sess-1"); err != nil {
		t.Fatalf("UnregisterPIDTree: %v", err)
	}

	// Simulate managed PID denial.
	if _, err := client.RegisterPIDTree(ctx, os.Getpid(), os.Getpid(), "srv-1", "sess-1"); err != nil {
		t.Fatalf("RegisterPIDTree self: %v", err)
	}
	_, err = client.GetUILaunchURL(ctx)
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", err)
	}
}

func TestSubscribeKillAndDisconnect(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := newMockIPCServer(ln)
	go srv.serve()
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	events, errs, err := client.Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	if _, err := client.KillAll(ctx); err != nil {
		t.Fatalf("KillAll: %v", err)
	}

	select {
	case ev, ok := <-events:
		if !ok {
			t.Fatal("events channel closed before kill event")
		}
		if ev.Type != EventTypeEvent || ev.Event != EventKill {
			t.Fatalf("unexpected event: %+v", ev)
		}
	case err := <-errs:
		t.Fatalf("unexpected subscribe error: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for kill event")
	}

	// Verify late-connecting subscriber immediately sees kill event.
	events2, errs2, err := SubscribeEvents(ctx, stateDir)
	if err != nil {
		t.Fatalf("SubscribeEvents late: %v", err)
	}
	select {
	case ev := <-events2:
		if ev.Event != EventKill {
			t.Fatalf("expected immediate kill event, got %+v", ev)
		}
	case err := <-errs2:
		t.Fatalf("unexpected late subscribe error: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for late kill event")
	}

	// Verify unexpected disconnect triggers ErrUnavailable on errCh.
	srv.close()
	select {
	case derr, ok := <-errs:
		if !ok || !errors.Is(derr, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable on server close, got ok=%v err=%v", ok, derr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for disconnect error")
	}
}

func TestListenerAndConnCloseUnblock(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	acceptDone := make(chan error, 1)
	go func() {
		_, aerr := ln.Accept()
		acceptDone <- aerr
	}()

	// Give Accept goroutine time to enter blocking Accept/ConnectNamedPipe.
	time.Sleep(50 * time.Millisecond)

	if err := ln.Close(); err != nil {
		t.Fatalf("ln.Close: %v", err)
	}
	select {
	case aerr := <-acceptDone:
		if aerr == nil {
			t.Fatal("expected Accept error after Listener.Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Listener.Close deadlocked Accept()")
	}

	// Now test Conn.Close unblocking a blocked Read() / Subscribe().
	stateDir2 := t.TempDir()
	ln2, err := Listen(stateDir2)
	if err != nil {
		t.Fatalf("Listen 2: %v", err)
	}
	srv2 := newMockIPCServer(ln2)
	go srv2.serve()
	defer srv2.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c, err := Dial(ctx, stateDir2)
	if err != nil {
		t.Fatalf("Dial 2: %v", err)
	}

	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, rerr := c.Conn().Read(buf)
		readDone <- rerr
	}()

	time.Sleep(50 * time.Millisecond)
	if err := c.Close(); err != nil {
		t.Fatalf("c.Close: %v", err)
	}
	select {
	case rerr := <-readDone:
		if rerr == nil {
			t.Fatal("expected Read error after Conn.Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Conn.Close deadlocked blocked Read()")
	}
}

func TestAcquireLockMutualExclusion(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "control.lock")
	const workers = 6
	const iterations = 4

	var active atomic.Int32
	var violations atomic.Int32
	var completed atomic.Int32
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				fl, err := AcquireLock(lockPath)
				if err != nil {
					t.Errorf("AcquireLock: %v", err)
					return
				}
				cur := active.Add(1)
				if cur != 1 {
					violations.Add(1)
				}
				time.Sleep(5 * time.Millisecond)
				active.Add(-1)
				completed.Add(1)
				if err := fl.Unlock(); err != nil {
					t.Errorf("Unlock: %v", err)
					return
				}
				// Idempotent double Unlock must be safe.
				if err := fl.Unlock(); err != nil {
					t.Errorf("double Unlock: %v", err)
					return
				}
			}
		}()
	}

	wg.Wait()
	if violations.Load() != 0 {
		t.Fatalf("mutual exclusion violated %d times", violations.Load())
	}
	if completed.Load() != workers*iterations {
		t.Fatalf("completed = %d, want %d", completed.Load(), workers*iterations)
	}
}

func TestEnsureDaemonSingletonRace(t *testing.T) {
	t.Setenv(envTestHelper, "1")
	testExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	stateDir := t.TempDir()
	t.Cleanup(func() {
		if data, err := os.ReadFile(filepath.Join(stateDir, "helper_starts.log")); err == nil {
			for _, tok := range strings.Fields(string(data)) {
				if pid, err := strconv.Atoi(tok); err == nil && pid > 0 && pid != os.Getpid() {
					if p, err := os.FindProcess(pid); err == nil {
						_ = p.Kill()
					}
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	const callers = 8

	var wg sync.WaitGroup
	pids := make([]int, callers)
	errs := make([]error, callers)

	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			client, err := EnsureDaemon(ctx, EnsureOptions{
				StateDir:   stateDir,
				Executable: testExe,
				Timeout:    3 * time.Second,
			})
			if err != nil {
				errs[idx] = err
				return
			}
			defer func() { _ = client.Close() }()

			resp, err := client.Ping(ctx)
			if err != nil {
				errs[idx] = err
				return
			}
			pids[idx] = resp.DaemonPID
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d EnsureDaemon failed: %v", i, err)
		}
	}

	uniquePID := pids[0]
	if uniquePID == 0 || uniquePID == os.Getpid() {
		t.Fatalf("expected spawned helper daemon PID != 0 and != %d, got %d", os.Getpid(), uniquePID)
	}
	for i, pid := range pids {
		if pid != uniquePID {
			t.Fatalf("caller %d saw daemon PID %d, want singleton %d", i, pid, uniquePID)
		}
	}

	// Verify only 1 helper process actually bound the listener.
	startsData, err := os.ReadFile(filepath.Join(stateDir, "helper_starts.log"))
	if err != nil {
		t.Fatalf("read helper_starts.log: %v", err)
	}
	lines := strings.Fields(strings.TrimSpace(string(startsData)))
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 daemon spawn, got %d (%v)", len(lines), lines)
	}

	// Verify daemon.log was created inside stateDir.
	if _, err := os.Stat(filepath.Join(stateDir, daemonLogFileName)); err != nil {
		t.Fatalf("expected daemon.log in stateDir: %v", err)
	}
	// Verify default --idle-timeout 15m was passed to spawned daemon.
	argsData, err := os.ReadFile(filepath.Join(stateDir, "helper_args.log"))
	if err != nil {
		t.Fatalf("read helper_args.log: %v", err)
	}
	if !strings.Contains(string(argsData), "--idle-timeout\n15m\n") {
		t.Fatalf("expected --idle-timeout 15m in spawned daemon args, got:\n%s", argsData)
	}

	// Cleanly shut down the spawned helper daemon before t.TempDir() cleanup.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial for cleanup KillAll: %v", err)
	}
	_, _ = c.KillAll(ctx)
	_ = c.Close()

	// Wait briefly for the helper process to close its handles so Windows t.TempDir() removes cleanly.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		probeCtx, pCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		pc, perr := Dial(probeCtx, stateDir)
		pCancel()
		if perr != nil {
			break
		}
		_ = pc.Close()
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
}

func TestDialUnavailable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := Dial(ctx, t.TempDir())
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable for missing daemon, got %v", err)
	}
}

func TestTransportIsolationAndPermissions(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	ln1, err := Listen(dir1)
	if err != nil {
		t.Fatalf("Listen dir1: %v", err)
	}
	defer func() { _ = ln1.Close() }()

	ln2, err := Listen(dir2)
	if err != nil {
		t.Fatalf("Listen dir2: %v", err)
	}
	defer func() { _ = ln2.Close() }()

	addr1 := ln1.Addr().String()
	addr2 := ln2.Addr().String()
	if addr1 == addr2 {
		t.Fatalf("expected isolated endpoints for distinct TempDirs, both got %q", addr1)
	}

	if runtime.GOOS == "windows" {
		sum1 := sha256.Sum256([]byte(filepath.Clean(dir1)))
		wantSuffix1 := "-" + hex.EncodeToString(sum1[:4])
		if !strings.HasPrefix(addr1, `\\.\pipe\wardcage-control-`) || !strings.HasSuffix(addr1, wantSuffix1) {
			t.Fatalf("unexpected Windows pipe name %q, want prefix \\\\.\\pipe\\wardcage-control- and suffix %q", addr1, wantSuffix1)
		}

		// Verify default ~/.wardcage path omits the hash suffix (using an isolated fake home).
		fakeHome := t.TempDir()
		t.Setenv("HOME", fakeHome)
		t.Setenv("USERPROFILE", fakeHome)
		t.Setenv("WARDCAGE_STATE_DIR", "")
		defaultDir := filepath.Join(fakeHome, ".wardcage")
		lnDefault, err := Listen(defaultDir)
		if err != nil {
			t.Fatalf("Listen defaultDir: %v", err)
		}
		defAddr := lnDefault.Addr().String()
		_ = lnDefault.Close()
		if !strings.HasPrefix(defAddr, `\\.\pipe\wardcage-control-S-`) {
			t.Fatalf("expected SID-based default pipe name, got %q", defAddr)
		}
		if strings.HasSuffix(defAddr, wantSuffix1) {
			t.Fatalf("default pipe name should not contain dir1 hash: %q", defAddr)
		}
	} else {
		dirInfo, err := os.Stat(dir1)
		if err != nil {
			t.Fatalf("Stat dir1: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("state dir perm = %#o, want 0700", perm)
		}
		sockInfo, err := os.Stat(filepath.Join(dir1, "wardcage-control.sock"))
		if err != nil {
			t.Fatalf("Stat wardcage-control.sock: %v", err)
		}
		if perm := sockInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("wardcage-control.sock perm = %#o, want 0600", perm)
		}

		// Stale socket file should be cleaned up cleanly when no active listener exists.
		staleDir := t.TempDir()
		staleSock := filepath.Join(staleDir, "wardcage-control.sock")
		if err := os.WriteFile(staleSock, []byte("stale"), 0o600); err != nil {
			t.Fatalf("write stale file: %v", err)
		}
		lnStale, err := Listen(staleDir)
		if err != nil {
			t.Fatalf("Listen over stale socket: %v", err)
		}
		_ = lnStale.Close()
	}
}

func TestClientConcurrentCallsAndCancel(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := newMockIPCServer(ln)
	go srv.serve()
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Concurrent RPCs on a single shared Client under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if _, err := client.Ping(ctx); err != nil {
					t.Errorf("concurrent Ping %d.%d: %v", idx, j, err)
					return
				}
				if _, err := client.RegisterPIDTree(ctx, 1000+idx, 1000+idx, "srv", "sess"); err != nil {
					t.Errorf("concurrent RegisterPIDTree %d.%d: %v", idx, j, err)
					return
				}
			}
		}(i)
	}
	wg.Wait()

	// Context cancellation must unblock an in-flight RPC when the peer stalls.
	stallDir := t.TempDir()
	stallLn, err := Listen(stallDir)
	if err != nil {
		t.Fatalf("Listen stall: %v", err)
	}
	defer func() { _ = stallLn.Close() }()

	accepted := make(chan Conn, 1)
	go func() {
		c, aerr := stallLn.Accept()
		if aerr == nil {
			accepted <- c
		}
	}()

	c2, err := Dial(ctx, stallDir)
	if err != nil {
		t.Fatalf("Dial stall: %v", err)
	}
	defer func() { _ = c2.Close() }()

	serverConn := <-accepted
	defer func() { _ = serverConn.Close() }()

	reqCtx, reqCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer reqCancel()

	start := time.Now()
	_, err = c2.Ping(reqCtx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on stalled server, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("stalled Ping took too long to cancel: %s", elapsed)
	}
}

func TestLongStateDirTransportRoundTrip(t *testing.T) {
	// Exceeds Linux (108) and macOS (104) sockaddr_un.sun_path limits to verify safe Unix fallback.
	deepDir := filepath.Join(t.TempDir(), strings.Repeat("deep_state_segment_", 6), "node")
	ln, err := Listen(deepDir)
	if err != nil {
		t.Fatalf("Listen on long stateDir: %v", err)
	}
	srv := newMockIPCServer(ln)
	go srv.serve()
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, deepDir)
	if err != nil {
		t.Fatalf("Dial on long stateDir: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := client.Ping(ctx)
	if err != nil || !resp.OK {
		t.Fatalf("Ping on long stateDir failed: resp=%+v err=%v", resp, err)
	}
	if runtime.GOOS != "windows" {
		if len(ln.Addr().String()) > 100 {
			t.Fatalf("expected short fallback unix socket path <= 100 bytes, got %d (%q)", len(ln.Addr().String()), ln.Addr().String())
		}
	}
}

func TestClientCallCancelAfterReturnDoesNotPoisonNextRPC(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := newMockIPCServer(ln)
	go srv.serve()
	defer srv.close()

	baseCtx, baseCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer baseCancel()

	client, err := Dial(baseCtx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Repeatedly mirror EnsureDaemon's pattern: call with a short child ctx, cancel it immediately
	// upon return, and reuse the same Client connection for the next RPC.
	for i := 0; i < 200; i++ {
		callCtx, cancel := context.WithTimeout(baseCtx, 250*time.Millisecond)
		if _, err := client.Ping(callCtx); err != nil {
			cancel()
			t.Fatalf("iter %d first Ping failed: %v", i, err)
		}
		cancel()

		nextCtx, nextCancel := context.WithTimeout(baseCtx, 2*time.Second)
		_, err := client.RegisterPIDTree(nextCtx, 2000+i, 2000+i, "srv", "sess")
		nextCancel()
		if err != nil {
			t.Fatalf("iter %d subsequent RegisterPIDTree poisoned by prior canceled ctx: %v", i, err)
		}
	}
}

func TestPinIPCOpsSerializationAndClientMethods(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		r := bufio.NewReader(conn)
		for {
			line, rerr := r.ReadBytes('\n')
			if rerr != nil {
				return
			}
			var req Request
			if jerr := json.Unmarshal(line, &req); jerr != nil {
				return
			}
			switch req.Op {
			case OpVerifyToolPin:
				if req.ServerID == "" || len(req.Pins) != 1 || req.Pins[0].ToolName != "read_file" {
					_ = writeJSONLine(conn, Response{ID: req.ID, OK: false, Code: CodeInvalidRequest, Error: "bad verify payload"})
					continue
				}
				status := "PENDING_TRUST"
				if req.TrustOnFirstUse {
					status = "TRUSTED"
				}
				_ = writeJSONLine(conn, Response{
					ID: req.ID,
					OK: true,
					PinResults: []PinRecord{{
						ServerID:       req.ServerID,
						ToolName:       req.Pins[0].ToolName,
						PinHash:        req.Pins[0].PinHash,
						SchemaSnapshot: req.Pins[0].SchemaSnapshot,
						Status:         status,
						FirstSeenAt:    1000,
						UpdatedAt:      1000,
					}},
				})
			case OpTrustToolPin:
				if !req.Force {
					_ = writeJSONLine(conn, Response{ID: req.ID, OK: false, Code: CodeConflict, Error: "force required"})
					continue
				}
				_ = writeJSONLine(conn, Response{ID: req.ID, OK: true, UpdatedCount: 1})
			case OpListToolPins:
				_ = writeJSONLine(conn, Response{
					ID: req.ID,
					OK: true,
					PinResults: []PinRecord{{
						ServerID:       req.ServerID,
						ToolName:       "read_file",
						PinHash:        "abc123",
						SchemaSnapshot: "{}",
						Status:         "TRUSTED",
						FirstSeenAt:    1000,
						UpdatedAt:      2000,
					}},
				})
			default:
				_ = writeJSONLine(conn, Response{ID: req.ID, OK: false, Code: CodeInvalidRequest, Error: "unexpected op"})
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() {
		_ = client.Close()
		<-done
	}()

	pins, err := client.VerifyToolPins(ctx, "fs", false, []PinVerifyInput{{
		ToolName:       "read_file",
		PinHash:        "abc123",
		SchemaSnapshot: `{"name":"read_file"}`,
	}})
	if err != nil || len(pins) != 1 || pins[0].Status != "PENDING_TRUST" {
		t.Fatalf("VerifyToolPins failed: pins=%+v err=%v", pins, err)
	}

	_, err = client.TrustToolPin(ctx, "fs", "read_file", false)
	var remErr *RemoteError
	if !errors.As(err, &remErr) || remErr.Code != CodeConflict {
		t.Fatalf("expected RemoteError CodeConflict, got %v", err)
	}

	updated, err := client.TrustToolPin(ctx, "fs", "read_file", true)
	if err != nil || updated != 1 {
		t.Fatalf("TrustToolPin(force=true): updated=%d err=%v", updated, err)
	}

	listed, err := client.ListToolPins(ctx, "fs")
	if err != nil || len(listed) != 1 || listed[0].Status != "TRUSTED" {
		t.Fatalf("ListToolPins failed: listed=%+v err=%v", listed, err)
	}
}

func TestM2IPCDTOJSONRoundTrip(t *testing.T) {
	contentBytes := 256
	readOnly := true
	card := HITLCard{
		ApprovalID:          "apr_123",
		SessionID:           "sess_abc",
		ServerID:            "fs",
		ToolName:            "copy_file",
		RiskLevel:           "high",
		ActiveTaints:        []string{"TAINT_UNTRUSTED_EXTERNAL"},
		TaintEpoch:          3,
		TaintReason:         "external http read",
		AllowMultiCallLease: false,
		NormalizedArgs: HITLNormalizedArgs{
			ResolvedPaths: map[string][]string{
				"dst": {"/workspace/app/out.txt"},
				"src": {"/workspace/app/in.txt"},
			},
			ContentBytes:  &contentBytes,
			ContentSHA256: "deadbeef",
			SafeSummary:   map[string]string{"mode": "overwrite"},
		},
		SuggestedLeaseScope: map[string][]string{
			"src": {"/workspace/app"},
		},
		CreatedAtMs: 1700000000000,
		ExpiresAtMs: 1700000060000,
	}

	req := Request{
		ID:            "req-42",
		Op:            OpRequestHITL,
		SessionID:     "sess_abc",
		ServerID:      "fs",
		ToolName:      "copy_file",
		ArgScopeHash:  "0123456789abcdef",
		ResolvedPaths: map[string][]string{"src": {"/workspace/app/in.txt"}},
		TaintEpoch:    3,
		TaintFlags:    1,
		ActiveTaints:  []string{"TAINT_UNTRUSTED_EXTERNAL"},
		TaintReason:   "external http read",
		ClearTaint:    true,
		HITLCard:      &card,
		TimeoutSec:    45,
		DockerRequest: &DockerExecRequest{
			Image:        "alpine:3.20",
			Command:      []string{"sh", "-c", "echo ok"},
			Env:          []string{"FOO=bar"},
			WorkDir:      "/workspace",
			AllowedRoots: []string{"/workspace"},
			TimeoutMs:    7500,
			Network:      "none",
			ReadOnlyRoot: &readOnly,
			MemoryMB:     256,
			Memory:       "256m",
			PidsLimit:    64,
		},
	}

	rawReq, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Marshal Request: %v", err)
	}
	var rawReqMap map[string]any
	if err := json.Unmarshal(rawReq, &rawReqMap); err != nil {
		t.Fatalf("Unmarshal Request map: %v", err)
	}
	for _, key := range []string{
		"arg_scope_hash", "resolved_paths", "taint_epoch", "taint_flags",
		"active_taints", "taint_reason", "clear_taint", "hitl_card",
		"timeout_sec", "docker_request",
	} {
		if _, ok := rawReqMap[key]; !ok {
			t.Fatalf("expected JSON key %q in marshaled Request: %s", key, string(rawReq))
		}
	}

	var decodedReq Request
	if err := json.Unmarshal(rawReq, &decodedReq); err != nil {
		t.Fatalf("Unmarshal Request: %v", err)
	}
	if decodedReq.HITLCard == nil || decodedReq.HITLCard.ApprovalID != card.ApprovalID {
		t.Fatalf("HITLCard mismatch after roundtrip: %+v", decodedReq.HITLCard)
	}
	if decodedReq.HITLCard.NormalizedArgs.ContentBytes == nil || *decodedReq.HITLCard.NormalizedArgs.ContentBytes != 256 {
		t.Fatalf("ContentBytes mismatch: %+v", decodedReq.HITLCard.NormalizedArgs)
	}
	if decodedReq.DockerRequest == nil || decodedReq.DockerRequest.ReadOnlyRoot == nil || !*decodedReq.DockerRequest.ReadOnlyRoot {
		t.Fatalf("DockerRequest mismatch: %+v", decodedReq.DockerRequest)
	}

	resp := Response{
		ID:                "req-42",
		OK:                true,
		Consumed:          true,
		LeaseID:           "lease_xyz",
		RemainingCalls:    4,
		Approved:          true,
		Decision:          "approve_lease",
		ApprovalID:        "apr_123",
		EffectiveMaxCalls: 5,
		TaintState: &TaintState{
			SessionID:    "sess_abc",
			TaintFlags:   1,
			ActiveTaints: []string{"TAINT_UNTRUSTED_EXTERNAL"},
			TaintEpoch:   3,
			TaintReason:  "external http read",
		},
		DockerResult: &DockerExecResult{
			ExitCode:    0,
			Stdout:      "ok\n",
			Stderr:      "",
			ContainerID: "ctr_123",
			TimedOut:    false,
			DurationMs:  125,
		},
	}

	rawResp, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("Marshal Response: %v", err)
	}
	var rawRespMap map[string]any
	if err := json.Unmarshal(rawResp, &rawRespMap); err != nil {
		t.Fatalf("Unmarshal Response map: %v", err)
	}
	for _, key := range []string{
		"consumed", "lease_id", "remaining_calls", "approved", "decision",
		"approval_id", "effective_max_calls", "taint_state", "docker_result",
	} {
		if _, ok := rawRespMap[key]; !ok {
			t.Fatalf("expected JSON key %q in marshaled Response: %s", key, string(rawResp))
		}
	}

	var decodedResp Response
	if err := json.Unmarshal(rawResp, &decodedResp); err != nil {
		t.Fatalf("Unmarshal Response: %v", err)
	}
	if !decodedResp.Consumed || decodedResp.LeaseID != "lease_xyz" || decodedResp.RemainingCalls != 4 {
		t.Fatalf("lease response fields mismatch: %+v", decodedResp)
	}
	if !decodedResp.Approved || decodedResp.Decision != "approve_lease" || decodedResp.EffectiveMaxCalls != 5 {
		t.Fatalf("HITL response fields mismatch: %+v", decodedResp)
	}
	if decodedResp.TaintState == nil || decodedResp.TaintState.TaintEpoch != 3 {
		t.Fatalf("TaintState mismatch: %+v", decodedResp.TaintState)
	}
	if decodedResp.DockerResult == nil || decodedResp.DockerResult.ContainerID != "ctr_123" {
		t.Fatalf("DockerResult mismatch: %+v", decodedResp.DockerResult)
	}
}

func TestM2ClientServerRoundTrip(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var wg sync.WaitGroup
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(c Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()

				r := bufio.NewReader(c)
				for {
					line, rerr := r.ReadBytes('\n')
					if rerr != nil {
						return
					}
					var req Request
					if jerr := json.Unmarshal(line, &req); jerr != nil {
						return
					}

					switch req.Op {
					case OpConsumeScopedLease:
						if req.SessionID == "sess-hit" && req.ArgScopeHash == "hash-1" && req.TaintEpoch == 0 {
							_ = writeJSONLine(c, Response{
								ID:             req.ID,
								OK:             true,
								Consumed:       true,
								LeaseID:        "lease_001",
								RemainingCalls: 2,
							})
						} else {
							_ = writeJSONLine(c, Response{
								ID:       req.ID,
								OK:       true,
								Consumed: false,
							})
						}

					case OpGetSessionTaint:
						_ = writeJSONLine(c, Response{
							ID: req.ID,
							OK: true,
							TaintState: &TaintState{
								SessionID:    req.SessionID,
								TaintFlags:   1,
								ActiveTaints: []string{"TAINT_UNTRUSTED_EXTERNAL"},
								TaintEpoch:   2,
								TaintReason:  "fetched external resource",
							},
						})

					case OpSetSessionTaint:
						if req.ClearTaint {
							_ = writeJSONLine(c, Response{
								ID: req.ID,
								OK: true,
								TaintState: &TaintState{
									SessionID:    req.SessionID,
									TaintFlags:   0,
									ActiveTaints: nil,
									TaintEpoch:   3,
								},
							})
						} else {
							_ = writeJSONLine(c, Response{
								ID: req.ID,
								OK: true,
								TaintState: &TaintState{
									SessionID:    req.SessionID,
									TaintFlags:   req.TaintFlags,
									ActiveTaints: req.ActiveTaints,
									TaintEpoch:   2,
									TaintReason:  req.TaintReason,
								},
							})
						}

					case OpRequestHITL:
						if req.HITLCard == nil || req.TimeoutSec != 30 {
							_ = writeJSONLine(c, Response{ID: req.ID, OK: false, Code: CodeInvalidRequest, Error: "invalid hitl payload"})
							continue
						}
						approved := req.HITLCard.ToolName != "rm_rf"
						decision := "approve_once"
						maxCalls := 1
						if !approved {
							decision = "deny"
							maxCalls = 0
						}
						_ = writeJSONLine(c, Response{
							ID:                req.ID,
							OK:                true,
							Approved:          approved,
							Decision:          decision,
							ApprovalID:        req.HITLCard.ApprovalID,
							EffectiveMaxCalls: maxCalls,
						})

					case OpExecDockerSandbox:
						if req.DockerRequest == nil || len(req.DockerRequest.Command) == 0 {
							_ = writeJSONLine(c, Response{ID: req.ID, OK: false, Code: CodeInvalidRequest, Error: "missing docker command"})
							continue
						}
						if req.DockerRequest.Image == "missing-result" {
							_ = writeJSONLine(c, Response{ID: req.ID, OK: true})
							continue
						}
						_ = writeJSONLine(c, Response{
							ID: req.ID,
							OK: true,
							DockerResult: &DockerExecResult{
								ExitCode:    0,
								Stdout:      "hello sandbox\n",
								Stderr:      "",
								ContainerID: "ctr_abc",
								DurationMs:  42,
							},
						})

					default:
						_ = writeJSONLine(c, Response{ID: req.ID, OK: false, Code: CodeInvalidRequest, Error: "unexpected op"})
					}
				}
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() {
		_ = client.Close()
		_ = ln.Close()
		wg.Wait()
	}()

	consumed, leaseID, rem, err := client.ConsumeScopedLease(ctx, "sess-hit", "fs", "write_file", "hash-1", map[string][]string{"path": {"/workspace/a.txt"}}, 0)
	if err != nil || !consumed || leaseID != "lease_001" || rem != 2 {
		t.Fatalf("ConsumeScopedLease hit failed: consumed=%v leaseID=%q rem=%d err=%v", consumed, leaseID, rem, err)
	}

	consumed, leaseID, rem, err = client.ConsumeScopedLease(ctx, "sess-miss", "fs", "write_file", "hash-1", nil, 0)
	if err != nil || consumed || leaseID != "" || rem != 0 {
		t.Fatalf("ConsumeScopedLease miss failed: consumed=%v leaseID=%q rem=%d err=%v", consumed, leaseID, rem, err)
	}

	ts, err := client.SetSessionTaint(ctx, "sess-1", 1, []string{"TAINT_UNTRUSTED_EXTERNAL"}, "untrusted tool", false)
	if err != nil || ts.TaintFlags != 1 || ts.TaintEpoch != 2 || ts.TaintReason != "untrusted tool" {
		t.Fatalf("SetSessionTaint failed: ts=%+v err=%v", ts, err)
	}

	tsGet, err := client.GetSessionTaint(ctx, "sess-1")
	if err != nil || tsGet.SessionID != "sess-1" || tsGet.TaintEpoch != 2 {
		t.Fatalf("GetSessionTaint failed: ts=%+v err=%v", tsGet, err)
	}

	tsCleared, err := client.SetSessionTaint(ctx, "sess-1", 0, nil, "", true)
	if err != nil || tsCleared.TaintFlags != 0 || tsCleared.TaintEpoch != 3 {
		t.Fatalf("SetSessionTaint clear failed: ts=%+v err=%v", tsCleared, err)
	}

	hitlResp, err := client.RequestHITL(ctx, HITLCard{
		ApprovalID: "apr_1",
		SessionID:  "sess-1",
		ServerID:   "fs",
		ToolName:   "write_file",
		RiskLevel:  "high",
	}, 30)
	if err != nil || !hitlResp.Approved || hitlResp.Decision != "approve_once" || hitlResp.EffectiveMaxCalls != 1 {
		t.Fatalf("RequestHITL approve failed: resp=%+v err=%v", hitlResp, err)
	}

	denyResp, err := client.RequestHITL(ctx, HITLCard{
		ApprovalID: "apr_2",
		SessionID:  "sess-1",
		ServerID:   "fs",
		ToolName:   "rm_rf",
		RiskLevel:  "critical",
	}, 30)
	if err != nil || denyResp.Approved || denyResp.Decision != "deny" {
		t.Fatalf("RequestHITL deny failed: resp=%+v err=%v", denyResp, err)
	}

	dockerRes, err := client.ExecDockerSandbox(ctx, "sess-1", "runner", DockerExecRequest{
		Image:     "alpine:3.20",
		Command:   []string{"echo", "hello sandbox"},
		TimeoutMs: 5000,
	})
	if err != nil || dockerRes.ExitCode != 0 || dockerRes.Stdout != "hello sandbox\n" || dockerRes.ContainerID != "ctr_abc" {
		t.Fatalf("ExecDockerSandbox failed: res=%+v err=%v", dockerRes, err)
	}

	_, err = client.ExecDockerSandbox(ctx, "sess-1", "runner", DockerExecRequest{
		Image:     "missing-result",
		Command:   []string{"true"},
		TimeoutMs: 2000,
	})
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("expected ErrProtocol when docker_result missing, got %v", err)
	}
}

func TestRequestHITLAndDockerLongDeadlineBeyondDefaultTimeout(t *testing.T) {
	t.Parallel()

	t.Run("hitl_wait_exceeds_default_5s_ipc_timeout", func(t *testing.T) {
		t.Parallel()
		stateDir := t.TempDir()
		ln, err := Listen(stateDir)
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer func() { _ = ln.Close() }()

		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer func() { _ = conn.Close() }()

			r := bufio.NewReader(conn)
			line, rerr := r.ReadBytes('\n')
			if rerr != nil {
				return
			}
			var req Request
			if jerr := json.Unmarshal(line, &req); jerr != nil {
				return
			}
			// Sleep strictly longer than defaultIPCTimeout (5s), shorter than timeoutSec (6s) + margin.
			time.Sleep(5200 * time.Millisecond)
			_ = writeJSONLine(conn, Response{
				ID:                req.ID,
				OK:                true,
				Approved:          true,
				Decision:          "approve_once",
				ApprovalID:        req.HITLCard.ApprovalID,
				EffectiveMaxCalls: 1,
			})
		}()

		dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
		client, err := Dial(dialCtx, stateDir)
		dialCancel()
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer func() {
			_ = client.Close()
			<-done
		}()

		// Pass context.Background() (no outer deadline) so RequestHITL's timeoutSec + margin governs.
		resp, err := client.RequestHITL(context.Background(), HITLCard{
			ApprovalID: "apr_long",
			SessionID:  "sess-long",
			ServerID:   "fs",
			ToolName:   "write_file",
			RiskLevel:  "high",
		}, 6)
		if err != nil {
			t.Fatalf("RequestHITL unexpectedly failed after >5s wait: %v", err)
		}
		if !resp.Approved || resp.ApprovalID != "apr_long" {
			t.Fatalf("unexpected HITL response: %+v", resp)
		}
	})

	t.Run("docker_wait_exceeds_default_5s_ipc_timeout", func(t *testing.T) {
		t.Parallel()
		stateDir := t.TempDir()
		ln, err := Listen(stateDir)
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer func() { _ = ln.Close() }()

		var srvWG sync.WaitGroup
		go func() {
			for {
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				srvWG.Add(1)
				go func(c Conn) {
					defer srvWG.Done()
					defer func() { _ = c.Close() }()

					r := bufio.NewReader(c)
					line, rerr := r.ReadBytes('\n')
					if rerr != nil {
						return
					}
					var req Request
					if jerr := json.Unmarshal(line, &req); jerr != nil {
						return
					}
					time.Sleep(5200 * time.Millisecond)
					_ = writeJSONLine(c, Response{
						ID: req.ID,
						OK: true,
						DockerResult: &DockerExecResult{
							ExitCode:   0,
							Stdout:     "done",
							DurationMs: 5200,
						},
					})
				}(conn)
			}
		}()

		dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
		client, err := Dial(dialCtx, stateDir)
		dialCancel()
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer func() {
			_ = client.Close()
			_ = ln.Close()
			srvWG.Wait()
		}()

		res, err := client.ExecDockerSandbox(context.Background(), "sess-long", "runner", DockerExecRequest{
			Image:     "alpine:3.20",
			Command:   []string{"sleep", "5"},
			TimeoutMs: 6000,
		})
		if err != nil {
			t.Fatalf("ExecDockerSandbox unexpectedly failed after >5s wait: %v", err)
		}
		if res.ExitCode != 0 || res.Stdout != "done" {
			t.Fatalf("unexpected DockerExecResult: %+v", res)
		}
	})

	t.Run("hitl_respects_earlier_caller_cancellation", func(t *testing.T) {
		t.Parallel()
		stateDir := t.TempDir()
		ln, err := Listen(stateDir)
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer func() { _ = ln.Close() }()

		accepted := make(chan Conn, 1)
		go func() {
			c, aerr := ln.Accept()
			if aerr == nil {
				accepted <- c
			}
		}()

		dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
		client, err := Dial(dialCtx, stateDir)
		dialCancel()
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer func() { _ = client.Close() }()

		serverConn := <-accepted
		defer func() { _ = serverConn.Close() }()

		hitlCtx, hitlCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer hitlCancel()

		start := time.Now()
		_, err = client.RequestHITL(hitlCtx, HITLCard{
			ApprovalID: "apr_cancel",
			SessionID:  "sess-cancel",
			ServerID:   "fs",
			ToolName:   "write_file",
			RiskLevel:  "high",
		}, 60)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded when caller ctx expires early, got %v", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("RequestHITL took too long to respect caller cancellation: %s", elapsed)
		}
	})
}

func TestEnsureDaemonRefusesTestBinaryFallback(t *testing.T) {
	stateDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := EnsureDaemon(ctx, EnsureOptions{
		StateDir: stateDir,
		Timeout:  time.Second,
	})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable, got %v", err)
	}
	if !strings.Contains(err.Error(), "refusing to auto-launch daemon from Go test binary") {
		t.Fatalf("unexpected error message: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(stateDir, daemonLogFileName)); !os.IsNotExist(statErr) {
		t.Fatalf("expected daemon.log not to be created on refusal, statErr=%v", statErr)
	}
}

func TestPhase2B_RuntimeInfoAndLifecycleRPCs(t *testing.T) {
	stateDir := t.TempDir()
	info := RuntimeInfo{
		PID:         12345,
		HTTPAddr:    "127.0.0.1:8788",
		IPCAddr:     `\\.\pipe\wardcage-test`,
		Version:     "0.5.0",
		IdleTimeout: "15m",
		StartedAt:   "2026-12-30T15:00:00Z",
	}
	if err := WriteRuntimeInfo(stateDir, info); err != nil {
		t.Fatalf("WriteRuntimeInfo: %v", err)
	}
	raw, err := os.ReadFile(RuntimeInfoPath(stateDir))
	if err != nil {
		t.Fatalf("ReadFile runtime.json: %v", err)
	}
	if strings.Contains(strings.ToLower(string(raw)), "token") || strings.Contains(string(raw), "launch_url") {
		t.Fatalf("runtime.json must NEVER contain token or launch_url: %s", raw)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(RuntimeInfoPath(stateDir))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("runtime.json perm = %v (err=%v), want 0600", st.Mode().Perm(), err)
		}
	}

	gotInfo, err := ReadRuntimeInfo(stateDir)
	if err != nil {
		t.Fatalf("ReadRuntimeInfo: %v", err)
	}
	if gotInfo != info {
		t.Fatalf("ReadRuntimeInfo = %+v, want %+v", gotInfo, info)
	}

	// Mismatched expectedPID must not delete another daemon's runtime.json.
	if err := RemoveRuntimeInfo(stateDir, 99999); err != nil {
		t.Fatalf("RemoveRuntimeInfo mismatched pid: %v", err)
	}
	if _, err := os.Stat(RuntimeInfoPath(stateDir)); err != nil {
		t.Fatalf("expected runtime.json to remain on PID mismatch: %v", err)
	}
	if err := RemoveRuntimeInfo(stateDir, 12345); err != nil {
		t.Fatalf("RemoveRuntimeInfo matching pid: %v", err)
	}
	if _, err := os.Stat(RuntimeInfoPath(stateDir)); !os.IsNotExist(err) {
		t.Fatalf("expected runtime.json removed on matching PID, statErr=%v", err)
	}

	// Verify new IPC client RPCs round-trip cleanly.
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := newMockIPCServer(ln)
	go srv.serve()
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.KillAll(ctx); err != nil {
		t.Fatalf("KillAll: %v", err)
	}
	resResp, err := client.DaemonResume(ctx)
	if err != nil || resResp.Killed {
		t.Fatalf("DaemonResume: resp=%+v err=%v", resResp, err)
	}
	stopResp, err := client.DaemonStop(ctx)
	if err != nil || !stopResp.OK {
		t.Fatalf("DaemonStop: resp=%+v err=%v", stopResp, err)
	}

	pins, err := client.VerifyToolPinsWithMode(ctx, "fs", true, "guarded", []PinVerifyInput{
		{ToolName: "read_file", PinHash: "h1", SchemaSnapshot: "{}"},
	})
	if err != nil || len(pins) != 1 || !pins[0].AutoRefreshed {
		t.Fatalf("VerifyToolPinsWithMode: pins=%+v err=%v", pins, err)
	}

	if err := client.RecordObservation(ctx, ObservationInput{
		ServerID:     "fs",
		ToolName:     "read_file",
		ArgShape:     "path",
		ServerKind:   "local_resource",
		LastDecision: "ALLOW",
		InferredRisk: "low",
		ArgKeys:      []string{"path"},
		PathRoots:    []string{"/workspace"},
	}); err != nil {
		t.Fatalf("RecordObservation: %v", err)
	}
	obs, err := client.ListObservations(ctx, "fs", 0)
	if err != nil || len(obs) != 1 || obs[0].ToolName != "read_file" {
		t.Fatalf("ListObservations: obs=%+v err=%v", obs, err)
	}
}

type netPipeCredConn struct {
	net.Conn
}

func (c netPipeCredConn) PeerCred() PeerCred {
	return PeerCred{PID: os.Getpid()}
}

func serveControlPlaneTestRequests(r *bufio.Reader, w net.Conn) {
	for {
		line, rerr := r.ReadBytes('\n')
		if rerr != nil {
			return
		}
		var req Request
		if jerr := json.Unmarshal(line, &req); jerr != nil {
			return
		}
		switch req.Op {
		case OpReloadConfig:
			_ = writeJSONLine(w, Response{ID: req.ID, OK: true, Reloaded: true})
		case OpListPendingHITL:
			_ = writeJSONLine(w, Response{
				ID: req.ID,
				OK: true,
				PendingHITL: []HITLCard{{
					ApprovalID: "apr_pending_1",
					SessionID:  "sess-1",
					ServerID:   "fs",
					ToolName:   "write_file",
					RiskLevel:  "high",
				}},
			})
		case OpResolveHITL:
			_ = writeJSONLine(w, Response{
				ID:                req.ID,
				OK:                true,
				Approved:          req.Decision != "deny",
				Decision:          req.Decision,
				ApprovalID:        req.ApprovalID,
				EffectiveMaxCalls: req.MaxCalls,
			})
		case OpListTaintedSessions:
			_ = writeJSONLine(w, Response{
				ID: req.ID,
				OK: true,
				TaintedSessions: []TaintState{{
					SessionID:    "sess-tainted",
					TaintFlags:   1,
					ActiveTaints: []string{"TAINT_UNTRUSTED_EXTERNAL"},
					TaintEpoch:   4,
				}},
			})
		case OpQueryAudit:
			limit := 20
			if req.AuditFilter != nil && req.AuditFilter.Limit > 0 {
				limit = req.AuditFilter.Limit
			}
			_ = writeJSONLine(w, Response{
				ID:           req.ID,
				OK:           true,
				AuditTotal:   int64(limit),
				AuditHasMore: true,
				AuditRecords: []AuditRecord{{
					Seq:        42,
					ServerID:   "fs",
					ToolName:   "read_file",
					Decision:   "DENY",
					RiskLevel:  "high",
					ReasonCode: "RULE_PATH_BOUNDARY",
					Detail:     "outside workspace",
				}},
			})
		default:
			_ = writeJSONLine(w, Response{ID: req.ID, OK: false, Code: CodeInvalidRequest, Error: "unknown op"})
		}
	}
}

func TestControlPlaneNewOpsAndSingleConnPipeCompat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	verifyClient := func(t *testing.T, client *Client) {
		t.Helper()
		relResp, err := client.ReloadConfig(ctx)
		if err != nil || !relResp.Reloaded {
			t.Fatalf("ReloadConfig: resp=%+v err=%v", relResp, err)
		}
		cards, err := client.ListPendingHITL(ctx)
		if err != nil || len(cards) != 1 || cards[0].ApprovalID != "apr_pending_1" {
			t.Fatalf("ListPendingHITL: cards=%+v err=%v", cards, err)
		}
		resResp, err := client.ResolveHITL(ctx, "apr_pending_1", "approve_lease", 3, 120)
		if err != nil || !resResp.Approved || resResp.EffectiveMaxCalls != 3 || resResp.ApprovalID != "apr_pending_1" {
			t.Fatalf("ResolveHITL: resp=%+v err=%v", resResp, err)
		}
		tainted, err := client.ListTaintedSessions(ctx)
		if err != nil || len(tainted) != 1 || tainted[0].SessionID != "sess-tainted" {
			t.Fatalf("ListTaintedSessions: tainted=%+v err=%v", tainted, err)
		}
		qResp, err := client.QueryAudit(ctx, AuditQueryFilter{Limit: 5, ServerID: "fs", Decision: "DENY"})
		if err != nil || qResp.AuditTotal != 5 || !qResp.AuditHasMore || len(qResp.AuditRecords) != 1 {
			t.Fatalf("QueryAudit: resp=%+v err=%v", qResp, err)
		}
		if qResp.AuditRecords[0].ReasonCode != "RULE_PATH_BOUNDARY" || qResp.AuditRecords[0].Detail != "outside workspace" {
			t.Fatalf("QueryAudit record ReasonCode/Detail mismatch: %+v", qResp.AuditRecords[0])
		}
	}

	// 1. Real transport (Dial): independent connections per control-plane RPC.
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(c Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				serveControlPlaneTestRequests(bufio.NewReader(c), c)
			}(conn)
		}
	}()

	dialClient, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Run("dial_transport", func(t *testing.T) {
		verifyClient(t, dialClient)
	})
	_ = dialClient.Close()
	_ = ln.Close()
	wg.Wait()

	// 2. Single-connection net.Pipe() fallback (NewClient with empty stateDir).
	cSide, sSide := net.Pipe()
	pipeDone := make(chan struct{})
	go func() {
		defer close(pipeDone)
		defer func() { _ = sSide.Close() }()
		serveControlPlaneTestRequests(bufio.NewReader(sSide), sSide)
	}()
	pipeClient := NewClient(netPipeCredConn{Conn: cSide})
	t.Run("net_pipe_single_conn", func(t *testing.T) {
		verifyClient(t, pipeClient)
	})
	_ = pipeClient.Close()
	<-pipeDone

	// 3. EventConfigReloaded & EventPinTrusted JSON roundtrip with ServerID/ToolName.
	ev := Event{
		Type:     EventTypeEvent,
		Event:    EventPinTrusted,
		Reason:   "trust --force",
		ServerID: "fs",
		ToolName: "read_file",
	}
	rawEv, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("Marshal Event: %v", err)
	}
	var decodedEv Event
	if err := json.Unmarshal(rawEv, &decodedEv); err != nil {
		t.Fatalf("Unmarshal Event: %v", err)
	}
	if decodedEv != ev || EventConfigReloaded != "config_reloaded" || EventPinTrusted != "pin_trusted" {
		t.Fatalf("unexpected decoded Event or constants: %+v", decodedEv)
	}
}

func TestClientSlowOpsDoNotBlockConcurrentFastRPCs(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	slowStarted := make(chan struct{})
	var slowOnce sync.Once
	releaseSlow := make(chan struct{})
	var wg sync.WaitGroup

	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(c Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				for {
					line, rerr := r.ReadBytes('\n')
					if rerr != nil {
						return
					}
					var req Request
					if jerr := json.Unmarshal(line, &req); jerr != nil {
						return
					}
					switch req.Op {
					case OpExecDockerSandbox:
						slowOnce.Do(func() { close(slowStarted) })
						<-releaseSlow
						_ = writeJSONLine(c, Response{
							ID: req.ID,
							OK: true,
							DockerResult: &DockerExecResult{
								ExitCode: 0,
								Stdout:   "slow-ok",
							},
						})
					case OpGetSessionTaint:
						_ = writeJSONLine(c, Response{
							ID: req.ID,
							OK: true,
							TaintState: &TaintState{
								SessionID:  req.SessionID,
								TaintEpoch: 1,
							},
						})
					case OpVerifyToolPin:
						_ = writeJSONLine(c, Response{
							ID: req.ID,
							OK: true,
							PinResults: []PinRecord{{
								ServerID: req.ServerID,
								ToolName: "echo",
								Status:   "TRUSTED",
							}},
						})
					default:
						_ = writeJSONLine(c, Response{ID: req.ID, OK: true})
					}
				}
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() {
		_ = client.Close()
		_ = ln.Close()
		wg.Wait()
	}()

	slowErrCh := make(chan error, 1)
	go func() {
		res, derr := client.ExecDockerSandbox(ctx, "sess-slow", "runner", DockerExecRequest{
			Image:     "alpine:3.20",
			Command:   []string{"sleep", "1"},
			TimeoutMs: 2000,
		})
		if derr != nil {
			slowErrCh <- derr
			return
		}
		if res.Stdout != "slow-ok" {
			slowErrCh <- fmt.Errorf("unexpected stdout %q", res.Stdout)
			return
		}
		slowErrCh <- nil
	}()

	// 确保慢操作已在服务端阻塞，再并发发起 GetSessionTaint / VerifyToolPins。
	select {
	case <-slowStarted:
	case <-time.After(2 * time.Second):
		close(releaseSlow)
		t.Fatal("timed out waiting for slow ExecDockerSandbox to reach server")
	}

	fastStart := time.Now()
	var fastWG sync.WaitGroup
	fastErrs := make(chan error, 20)
	for i := 0; i < 10; i++ {
		fastWG.Add(2)
		go func(idx int) {
			defer fastWG.Done()
			if _, gerr := client.GetSessionTaint(ctx, fmt.Sprintf("sess-%d", idx)); gerr != nil {
				fastErrs <- fmt.Errorf("GetSessionTaint %d: %w", idx, gerr)
			}
		}(i)
		go func(idx int) {
			defer fastWG.Done()
			if _, verr := client.VerifyToolPins(ctx, "fs", true, []PinVerifyInput{{
				ToolName:       "echo",
				PinHash:        "h1",
				SchemaSnapshot: "{}",
			}}); verr != nil {
				fastErrs <- fmt.Errorf("VerifyToolPins %d: %w", idx, verr)
			}
		}(i)
	}
	fastWG.Wait()
	close(fastErrs)
	fastElapsed := time.Since(fastStart)

	// 此时 ExecDockerSandbox 仍被 releaseSlow 阻塞，所有快操作应已完成且未受 c.mu 队头阻塞。
	close(releaseSlow)

	for ferr := range fastErrs {
		t.Fatalf("concurrent fast RPC failed while slow op blocked: %v", ferr)
	}
	if fastElapsed > time.Second {
		t.Fatalf("fast RPCs took too long (%v) while slow op blocked", fastElapsed)
	}
	if serr := <-slowErrCh; serr != nil {
		t.Fatalf("slow ExecDockerSandbox failed: %v", serr)
	}
}
