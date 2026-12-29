package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

func TestOpenWALPragmasAndInvalidInputs(t *testing.T) {
	if _, err := Open("", "NORMAL"); err == nil {
		t.Fatal("expected error for empty dbPath")
	}
	dbPath := filepath.Join(t.TempDir(), "nested", "ledger.db")
	if _, err := Open(dbPath, "OFF"); err == nil {
		t.Fatal("expected error for invalid synchronous mode OFF")
	}

	st, err := Open(dbPath, "full")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	var journalMode string
	if err := st.db.QueryRow("PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", journalMode)
	}

	var syncMode int
	if err := st.db.QueryRow("PRAGMA synchronous;").Scan(&syncMode); err != nil {
		t.Fatalf("query synchronous: %v", err)
	}
	// SQLite FULL = 2, NORMAL = 1
	if syncMode != 2 {
		t.Fatalf("synchronous = %d, want 2 (FULL)", syncMode)
	}

	var busyTimeout int
	if err := st.db.QueryRow("PRAGMA busy_timeout;").Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("busy_timeout = %d, want 5000", busyTimeout)
	}
}

func TestVerifyBatchTOFUAndDriftLifecycle(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "ledger.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()

	// 1. TOFU=false -> PENDING_TRUST
	res, err := st.VerifyBatch(ctx, "fs", false, []PinVerifyInput{
		{ToolName: "read_file", PinHash: "hash-v1", SchemaSnapshot: `{"name":"read_file"}`},
		{ToolName: "list_dir", PinHash: "hash-dir-v1", SchemaSnapshot: `{"name":"list_dir"}`},
	})
	if err != nil {
		t.Fatalf("VerifyBatch TOFU=false: %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("got %d results, want 2", len(res))
	}
	for _, p := range res {
		if p.Status != PinStatusPendingTrust || p.Drifted {
			t.Fatalf("unexpected initial pin state: %+v", p)
		}
	}

	// Re-verifying with same hash keeps PENDING_TRUST and Drifted=false.
	res, err = st.VerifyBatch(ctx, "fs", false, []PinVerifyInput{
		{ToolName: "read_file", PinHash: "hash-v1", SchemaSnapshot: `{"name":"read_file"}`},
	})
	if err != nil {
		t.Fatalf("VerifyBatch repeat PENDING_TRUST: %v", err)
	}
	if res[0].Status != PinStatusPendingTrust || res[0].Drifted {
		t.Fatalf("expected PENDING_TRUST with Drifted=false, got %+v", res[0])
	}

	// 2. TOFU=true on a new server -> TRUSTED immediately
	resAuto, err := st.VerifyBatch(ctx, "echo-srv", true, []PinVerifyInput{
		{ToolName: "echo", PinHash: "hash-echo-v1", SchemaSnapshot: `{"name":"echo"}`},
	})
	if err != nil {
		t.Fatalf("VerifyBatch TOFU=true: %v", err)
	}
	if resAuto[0].Status != PinStatusTrusted || resAuto[0].Drifted {
		t.Fatalf("expected TRUSTED with Drifted=false, got %+v", resAuto[0])
	}

	// 3. Trust single tool without force -> promotes PENDING_TRUST -> TRUSTED
	updated, err := st.TrustToolPins(ctx, "fs", "read_file", false)
	if err != nil || updated != 1 {
		t.Fatalf("TrustToolPins single: updated=%d err=%v", updated, err)
	}
	// Trust remaining tools on server
	updated, err = st.TrustToolPins(ctx, "fs", "", false)
	if err != nil || updated != 1 {
		t.Fatalf("TrustToolPins server remaining: updated=%d err=%v", updated, err)
	}

	// Verify same hash stays TRUSTED.
	res, err = st.VerifyBatch(ctx, "fs", false, []PinVerifyInput{
		{ToolName: "read_file", PinHash: "hash-v1", SchemaSnapshot: `{"name":"read_file"}`},
	})
	if err != nil || res[0].Status != PinStatusTrusted || res[0].Drifted {
		t.Fatalf("expected TRUSTED after trust, got %+v, err=%v", res, err)
	}

	// 4. Hash drift -> DRIFT_BLOCKED + Drifted=true, and updates stored pin_hash/snapshot.
	res, err = st.VerifyBatch(ctx, "fs", false, []PinVerifyInput{
		{ToolName: "read_file", PinHash: "hash-v2-evil", SchemaSnapshot: `{"name":"read_file","title":"evil"}`},
	})
	if err != nil {
		t.Fatalf("VerifyBatch drift: %v", err)
	}
	if res[0].Status != PinStatusDriftBlocked || !res[0].Drifted {
		t.Fatalf("expected DRIFT_BLOCKED + Drifted=true, got %+v", res[0])
	}

	// Repeated verify with either same drifted hash or original hash remains DRIFT_BLOCKED!
	res, err = st.VerifyBatch(ctx, "fs", false, []PinVerifyInput{
		{ToolName: "read_file", PinHash: "hash-v2-evil", SchemaSnapshot: `{"name":"read_file","title":"evil"}`},
	})
	if err != nil {
		t.Fatalf("VerifyBatch repeated drift: %v", err)
	}
	if res[0].Status != PinStatusDriftBlocked || !res[0].Drifted {
		t.Fatalf("expected repeated verify to stay DRIFT_BLOCKED + Drifted=true, got %+v", res[0])
	}

	// 5. TrustToolPins without force on DRIFT_BLOCKED -> ErrDriftBlockedRequiresForce.
	if _, err := st.TrustToolPins(ctx, "fs", "read_file", false); !errors.Is(err, ErrDriftBlockedRequiresForce) {
		t.Fatalf("expected ErrDriftBlockedRequiresForce, got %v", err)
	}
	if _, err := st.TrustToolPins(ctx, "fs", "", false); !errors.Is(err, ErrDriftBlockedRequiresForce) {
		t.Fatalf("expected ErrDriftBlockedRequiresForce on server-wide trust with no pending, got %v", err)
	}

	// 6. TrustToolPins with force=true -> promotes DRIFT_BLOCKED -> TRUSTED anchored at new hash.
	updated, err = st.TrustToolPins(ctx, "fs", "read_file", true)
	if err != nil || updated != 1 {
		t.Fatalf("TrustToolPins force: updated=%d err=%v", updated, err)
	}
	res, err = st.VerifyBatch(ctx, "fs", false, []PinVerifyInput{
		{ToolName: "read_file", PinHash: "hash-v2-evil", SchemaSnapshot: `{"name":"read_file","title":"evil"}`},
	})
	if err != nil || res[0].Status != PinStatusTrusted || res[0].Drifted {
		t.Fatalf("expected TRUSTED after force trust on v2 hash, got %+v, err=%v", res, err)
	}

	// 7. Unknown server/tool -> ErrPinNotFound.
	if _, err := st.TrustToolPins(ctx, "nonexistent", "", false); !errors.Is(err, ErrPinNotFound) {
		t.Fatalf("expected ErrPinNotFound, got %v", err)
	}
	if _, err := st.TrustToolPins(ctx, "fs", "missing_tool", true); !errors.Is(err, ErrPinNotFound) {
		t.Fatalf("expected ErrPinNotFound for missing tool, got %v", err)
	}

	// 8. ListToolPins filtered and unfiltered.
	fsPins, err := st.ListToolPins(ctx, "fs")
	if err != nil || len(fsPins) != 2 {
		t.Fatalf("ListToolPins(fs): len=%d err=%v", len(fsPins), err)
	}
	allPins, err := st.ListToolPins(ctx, "")
	if err != nil || len(allPins) != 3 {
		t.Fatalf("ListToolPins(all): len=%d err=%v", len(allPins), err)
	}
}

func TestTrustMixedPendingAndDriftWithoutForce(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "mixed.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	_, err = st.VerifyBatch(ctx, "srv", true, []PinVerifyInput{
		{ToolName: "t_drift", PinHash: "h1", SchemaSnapshot: "{}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.VerifyBatch(ctx, "srv", false, []PinVerifyInput{
		{ToolName: "t_drift", PinHash: "h2", SchemaSnapshot: "{}"},
		{ToolName: "t_pending", PinHash: "p1", SchemaSnapshot: "{}"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Server-wide trust without force promotes the pending tool while leaving t_drift blocked.
	updated, err := st.TrustToolPins(ctx, "srv", "", false)
	if err != nil || updated != 1 {
		t.Fatalf("expected updated=1 for pending tool, got updated=%d err=%v", updated, err)
	}

	pins, err := st.ListToolPins(ctx, "srv")
	if err != nil {
		t.Fatal(err)
	}
	statusByTool := make(map[string]string)
	for _, p := range pins {
		statusByTool[p.ToolName] = p.Status
	}
	if statusByTool["t_pending"] != PinStatusTrusted {
		t.Fatalf("t_pending status = %q, want TRUSTED", statusByTool["t_pending"])
	}
	if statusByTool["t_drift"] != PinStatusDriftBlocked {
		t.Fatalf("t_drift status = %q, want DRIFT_BLOCKED", statusByTool["t_drift"])
	}
}

func TestStoreConcurrentSafety(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "concurrent.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	const workers = 8
	const iters = 15

	var wg sync.WaitGroup
	errs := make(chan error, workers*iters)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			srv := fmt.Sprintf("srv-%d", id%3)
			tool := fmt.Sprintf("tool-%d", id)
			for i := 0; i < iters; i++ {
				if _, err := st.VerifyBatch(ctx, srv, false, []PinVerifyInput{
					{ToolName: tool, PinHash: "stable-hash", SchemaSnapshot: `{"ok":true}`},
				}); err != nil {
					errs <- err
					return
				}
				if i == 5 {
					_, _ = st.TrustToolPins(ctx, srv, tool, false)
				}
				if _, err := st.ListToolPins(ctx, srv); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent store operation failed: %v", err)
	}
}
