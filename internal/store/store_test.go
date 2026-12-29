package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

func TestScopedLeasesLifecycleAndValidation(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "leases.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Verify table and index exist.
	var idxName string
	if err := st.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name='idx_leases_lookup'`).Scan(&idxName); err != nil {
		t.Fatalf("expected idx_leases_lookup index: %v", err)
	}

	ctx := context.Background()
	now := time.Now().UnixMilli()

	// Invalid lease creations must fail.
	invalid := []ScopedLease{
		{ServerID: "s", ToolName: "t", ArgScopeHash: "h", ScopeDescJSON: "{}", RemainingCalls: 1, ExpiresAt: now + 1000},
		{SessionID: "sess", ToolName: "t", ArgScopeHash: "h", ScopeDescJSON: "{}", RemainingCalls: 1, ExpiresAt: now + 1000},
		{SessionID: "sess", ServerID: "s", ArgScopeHash: "h", ScopeDescJSON: "{}", RemainingCalls: 1, ExpiresAt: now + 1000},
		{SessionID: "sess", ServerID: "s", ToolName: "t", ScopeDescJSON: "{}", RemainingCalls: 1, ExpiresAt: now + 1000},
		{SessionID: "sess", ServerID: "s", ToolName: "t", ArgScopeHash: "h", RemainingCalls: 1, ExpiresAt: now + 1000},
		{SessionID: "sess", ServerID: "s", ToolName: "t", ArgScopeHash: "h", ScopeDescJSON: "{}", RemainingCalls: 0, ExpiresAt: now + 1000},
		{SessionID: "sess", ServerID: "s", ToolName: "t", ArgScopeHash: "h", ScopeDescJSON: "{}", RemainingCalls: 1, TaintEpochAtIssue: -1, ExpiresAt: now + 1000},
		{SessionID: "sess", ServerID: "s", ToolName: "t", ArgScopeHash: "h", ScopeDescJSON: "{}", RemainingCalls: 1, CreatedAt: now, ExpiresAt: now},
	}
	for i, bad := range invalid {
		if _, err := st.CreateScopedLease(ctx, bad); err == nil {
			t.Fatalf("invalid lease case %d unexpectedly succeeded", i)
		}
	}

	// Create valid lease at taint_epoch = 0, remaining_calls = 2.
	created, err := st.CreateScopedLease(ctx, ScopedLease{
		SessionID:         "sess-1",
		ServerID:          "fs",
		ToolName:          "write_file",
		ArgScopeHash:      "hash-abc",
		ScopeDescJSON:     `{"fields":{"path":["/workspace/app"]}}`,
		TaintEpochAtIssue: 0,
		RemainingCalls:    2,
		CreatedAt:         now,
		ExpiresAt:         now + 60_000,
	})
	if err != nil {
		t.Fatalf("CreateScopedLease: %v", err)
	}
	if created.LeaseID == "" {
		t.Fatal("expected generated LeaseID")
	}

	// Taint epoch mismatch must NOT consume.
	rem, consumed, err := st.ConsumeScopedLeaseByID(ctx, created.LeaseID, now+100, 1)
	if err != nil || consumed || rem != 0 {
		t.Fatalf("expected taint epoch mismatch not to consume: rem=%d consumed=%v err=%v", rem, consumed, err)
	}

	// Expired timestamp must NOT consume.
	rem, consumed, err = st.ConsumeScopedLeaseByID(ctx, created.LeaseID, now+60_000, 0)
	if err != nil || consumed || rem != 0 {
		t.Fatalf("expected expired nowMs not to consume: rem=%d consumed=%v err=%v", rem, consumed, err)
	}

	// FindActiveLeasesForTool returns active lease when epoch/time match, empty otherwise.
	active, err := st.FindActiveLeasesForTool(ctx, "sess-1", "fs", "write_file", now+100, 0)
	if err != nil || len(active) != 1 || active[0].LeaseID != created.LeaseID {
		t.Fatalf("FindActiveLeasesForTool mismatch: active=%+v err=%v", active, err)
	}
	activeMismatch, err := st.FindActiveLeasesForTool(ctx, "sess-1", "fs", "write_file", now+100, 1)
	if err != nil || len(activeMismatch) != 0 {
		t.Fatalf("FindActiveLeasesForTool with mismatched taint epoch = %+v, err=%v", activeMismatch, err)
	}

	// Consume 1st via ConsumeScopedLease (subquery) and 2nd via ConsumeScopedLeaseByID.
	lid, rem, consumed, err := st.ConsumeScopedLease(ctx, "sess-1", "fs", "write_file", "hash-abc", now+100, 0)
	if err != nil || !consumed || lid != created.LeaseID || rem != 1 {
		t.Fatalf("1st ConsumeScopedLease: lid=%q rem=%d consumed=%v err=%v", lid, rem, consumed, err)
	}
	rem, consumed, err = st.ConsumeScopedLeaseByID(ctx, created.LeaseID, now+200, 0)
	if err != nil || !consumed || rem != 0 {
		t.Fatalf("2nd ConsumeScopedLeaseByID: rem=%d consumed=%v err=%v", rem, consumed, err)
	}
	// 3rd attempt fails cleanly.
	rem, consumed, err = st.ConsumeScopedLeaseByID(ctx, created.LeaseID, now+300, 0)
	if err != nil || consumed || rem != 0 {
		t.Fatalf("3rd ConsumeScopedLeaseByID should not consume: rem=%d consumed=%v err=%v", rem, consumed, err)
	}

	// Create leases across two sessions, test RevokeSessionLeases, ListScopedLeases, CleanupExpiredLeases.
	_, err = st.CreateScopedLease(ctx, ScopedLease{
		LeaseID:           "lease-sess1-active",
		SessionID:         "sess-1",
		ServerID:          "fs",
		ToolName:          "read_file",
		ArgScopeHash:      "h1",
		ScopeDescJSON:     `{"fields":{"path":["/workspace/app"]}}`,
		TaintEpochAtIssue: 0,
		RemainingCalls:    3,
		CreatedAt:         now,
		ExpiresAt:         now + 120_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.CreateScopedLease(ctx, ScopedLease{
		LeaseID:           "lease-sess2-expiring",
		SessionID:         "sess-2",
		ServerID:          "fs",
		ToolName:          "read_file",
		ArgScopeHash:      "h2",
		ScopeDescJSON:     `{"fields":{"path":["/workspace/app"]}}`,
		TaintEpochAtIssue: 0,
		RemainingCalls:    3,
		CreatedAt:         now,
		ExpiresAt:         now + 1_000,
	})
	if err != nil {
		t.Fatal(err)
	}

	revoked, err := st.RevokeSessionLeases(ctx, "sess-1")
	if err != nil || revoked != 1 {
		t.Fatalf("RevokeSessionLeases(sess-1): revoked=%d err=%v", revoked, err)
	}
	if _, consumed, err := st.ConsumeScopedLeaseByID(ctx, "lease-sess1-active", now+100, 0); err != nil || consumed {
		t.Fatalf("revoked lease should not be consumable: consumed=%v err=%v", consumed, err)
	}

	allLeases, err := st.ListScopedLeases(ctx, "")
	if err != nil || len(allLeases) != 3 {
		t.Fatalf("ListScopedLeases(all): len=%d err=%v", len(allLeases), err)
	}
	sess2Leases, err := st.ListScopedLeases(ctx, "sess-2")
	if err != nil || len(sess2Leases) != 1 {
		t.Fatalf("ListScopedLeases(sess-2): len=%d err=%v", len(sess2Leases), err)
	}

	// Cleanup at now + 1_000 removes: created (remaining=0), lease-sess1-active (remaining=0), lease-sess2-expiring (expires_at <= now+1000).
	cleaned, err := st.CleanupExpiredLeases(ctx, now+1_000)
	if err != nil || cleaned != 3 {
		t.Fatalf("CleanupExpiredLeases: cleaned=%d err=%v", cleaned, err)
	}
	remainingLeases, err := st.ListScopedLeases(ctx, "")
	if err != nil || len(remainingLeases) != 0 {
		t.Fatalf("expected 0 leases after cleanup, got %d (err=%v)", len(remainingLeases), err)
	}
}

func TestScopedLeaseConcurrent100GoroutinesExact5(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "lease-race.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	now := time.Now().UnixMilli()
	lease, err := st.CreateScopedLease(ctx, ScopedLease{
		SessionID:         "sess-race",
		ServerID:          "fs",
		ToolName:          "write_file",
		ArgScopeHash:      "scope-hash-100",
		ScopeDescJSON:     `{"fields":{"path":["/workspace/app"]}}`,
		TaintEpochAtIssue: 2,
		RemainingCalls:    5,
		CreatedAt:         now,
		ExpiresAt:         now + 300_000,
	})
	if err != nil {
		t.Fatalf("CreateScopedLease: %v", err)
	}

	const workers = 100
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	var successCount atomic.Int64
	errs := make(chan error, workers)
	remainingSeen := make(chan int, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			var (
				rem      int
				consumed bool
				callErr  error
			)
			if idx%2 == 0 {
				rem, consumed, callErr = st.ConsumeScopedLeaseByID(ctx, lease.LeaseID, now+100, 2)
			} else {
				_, rem, consumed, callErr = st.ConsumeScopedLease(ctx, "sess-race", "fs", "write_file", "scope-hash-100", now+100, 2)
			}
			if callErr != nil {
				errs <- callErr
				return
			}
			if consumed {
				successCount.Add(1)
				remainingSeen <- rem
			}
		}(i)
	}

	close(startCh)
	wg.Wait()
	close(errs)
	close(remainingSeen)

	for err := range errs {
		t.Fatalf("concurrent ConsumeScopedLease failed: %v", err)
	}
	if got := successCount.Load(); got != 5 {
		t.Fatalf("concurrent passes = %d, want exact 5 (zero over-consumption)", got)
	}

	seenMap := make(map[int]bool)
	for rem := range remainingSeen {
		if rem < 0 {
			t.Fatalf("negative remaining_calls observed: %d", rem)
		}
		seenMap[rem] = true
	}
	for expected := 0; expected < 5; expected++ {
		if !seenMap[expected] {
			t.Fatalf("expected remaining_calls=%d among decrements, got %v", expected, seenMap)
		}
	}

	// Verify final DB row has remaining_calls == 0 (never negative).
	var dbRem int
	if err := st.db.QueryRow(`SELECT remaining_calls FROM scoped_leases WHERE lease_id = ?`, lease.LeaseID).Scan(&dbRem); err != nil {
		t.Fatalf("query final remaining_calls: %v", err)
	}
	if dbRem != 0 {
		t.Fatalf("final DB remaining_calls = %d, want 0", dbRem)
	}
}
