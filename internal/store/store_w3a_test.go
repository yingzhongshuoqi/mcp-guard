package store

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
)

func TestStoreSessionTaintSchemaAndRoundtrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "taint_w3a.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	var tableName string
	if err := st.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='session_taint'`).Scan(&tableName); err != nil {
		t.Fatalf("session_taint table missing: %v", err)
	}
	var idxName string
	if err := st.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name='idx_session_taint_expires'`).Scan(&idxName); err != nil {
		t.Fatalf("idx_session_taint_expires index missing: %v", err)
	}

	ctx := context.Background()

	// Validation errors.
	if err := st.SaveSessionTaint(ctx, SessionTaintRecord{SessionID: "  "}); err == nil {
		t.Fatal("expected error for empty session_id")
	}
	if err := st.SaveSessionTaint(ctx, SessionTaintRecord{SessionID: "s1", TaintEpoch: -1}); err == nil {
		t.Fatal("expected error for negative taint_epoch")
	}
	if err := st.SaveSessionTaint(ctx, SessionTaintRecord{SessionID: "s1", ExpiresAt: -1}); err == nil {
		t.Fatal("expected error for negative expires_at")
	}

	// Save active tainted session with TTL and a permanent cleared session.
	if err := st.SaveSessionTaint(ctx, SessionTaintRecord{
		SessionID:   "sess-ttl",
		TaintLevel:  3,
		TaintEpoch:  2,
		Sources:     []string{"TAINT_SENSITIVE_READ", "TAINT_UNTRUSTED_EXTERNAL"},
		TaintReason: "external fetch",
		UpdatedAt:   1000,
		ExpiresAt:   5000,
	}); err != nil {
		t.Fatalf("SaveSessionTaint sess-ttl: %v", err)
	}

	// Epoch regression must be ignored.
	if err := st.SaveSessionTaint(ctx, SessionTaintRecord{
		SessionID:   "sess-ttl",
		TaintLevel:  0,
		TaintEpoch:  1,
		Sources:     []string{},
		TaintReason: "stale",
		UpdatedAt:   1500,
		ExpiresAt:   0,
	}); err != nil {
		t.Fatalf("SaveSessionTaint stale epoch: %v", err)
	}

	got, ok, err := st.GetSessionTaint(ctx, "sess-ttl", 2000)
	if err != nil || !ok {
		t.Fatalf("GetSessionTaint(2000): ok=%v err=%v", ok, err)
	}
	if got.TaintEpoch != 2 || got.TaintLevel != 3 || got.ExpiresAt != 5000 || got.TaintReason != "external fetch" {
		t.Fatalf("unexpected GetSessionTaint record: %+v", got)
	}
	if !slices.Equal(got.Sources, []string{"TAINT_SENSITIVE_READ", "TAINT_UNTRUSTED_EXTERNAL"}) {
		t.Fatalf("unexpected Sources: %v", got.Sources)
	}

	// Save permanent cleared session (expires_at = 0).
	if err := st.SaveSessionTaint(ctx, SessionTaintRecord{
		SessionID:   "sess-cleared",
		TaintLevel:  0,
		TaintEpoch:  4,
		Sources:     nil,
		TaintReason: "operator cleared",
		UpdatedAt:   2100,
		ExpiresAt:   0,
	}); err != nil {
		t.Fatalf("SaveSessionTaint sess-cleared: %v", err)
	}

	// Before expiry (nowMs=4999): LoadActiveSessionTaints returns only active tainted sess-ttl;
	// LoadAllSessionTaintsForRestore returns both sess-cleared and sess-ttl.
	active, err := st.LoadActiveSessionTaints(ctx, 4999)
	if err != nil {
		t.Fatalf("LoadActiveSessionTaints(4999): %v", err)
	}
	if len(active) != 1 || active[0].SessionID != "sess-ttl" {
		t.Fatalf("unexpected active taints at 4999: %+v", active)
	}
	allBefore, err := st.LoadAllSessionTaintsForRestore(ctx, 4999)
	if err != nil {
		t.Fatalf("LoadAllSessionTaintsForRestore(4999): %v", err)
	}
	if len(allBefore) != 2 || allBefore[0].SessionID != "sess-cleared" || allBefore[1].SessionID != "sess-ttl" {
		t.Fatalf("unexpected restore taints at 4999: %+v", allBefore)
	}

	// At/after expiry (nowMs=5000): sess-ttl is expired; LoadAllSessionTaintsForRestore normalizes it
	// to untainted while preserving taint_epoch=2.
	if _, ok, err := st.GetSessionTaint(ctx, "sess-ttl", 5000); err != nil || ok {
		t.Fatalf("expected sess-ttl expired at 5000: ok=%v err=%v", ok, err)
	}
	activeAt5000, err := st.LoadActiveSessionTaints(ctx, 5000)
	if err != nil {
		t.Fatalf("LoadActiveSessionTaints(5000): %v", err)
	}
	if len(activeAt5000) != 0 {
		t.Fatalf("expected 0 active taints at 5000, got %+v", activeAt5000)
	}
	restoreAt5000, err := st.LoadAllSessionTaintsForRestore(ctx, 5000)
	if err != nil {
		t.Fatalf("LoadAllSessionTaintsForRestore(5000): %v", err)
	}
	if len(restoreAt5000) != 2 || restoreAt5000[1].SessionID != "sess-ttl" || restoreAt5000[1].TaintLevel != 0 || restoreAt5000[1].TaintEpoch != 2 || restoreAt5000[1].ExpiresAt != 0 {
		t.Fatalf("unexpected restoreAt5000: %+v", restoreAt5000)
	}

	// CleanupExpiredSessionTaints resets sess-ttl in-place while preserving taint_epoch=2.
	updated, err := st.CleanupExpiredSessionTaints(ctx, 5000)
	if err != nil {
		t.Fatalf("CleanupExpiredSessionTaints: %v", err)
	}
	if updated != 1 {
		t.Fatalf("updated = %d, want 1", updated)
	}
	updatedAgain, err := st.CleanupExpiredSessionTaints(ctx, 5000)
	if err != nil || updatedAgain != 0 {
		t.Fatalf("second CleanupExpiredSessionTaints = (%d, %v), want (0, nil)", updatedAgain, err)
	}
	gotTTLReset, ok, err := st.GetSessionTaint(ctx, "sess-ttl", 999999)
	if err != nil || !ok || gotTTLReset.TaintLevel != 0 || gotTTLReset.TaintEpoch != 2 || gotTTLReset.ExpiresAt != 0 || len(gotTTLReset.Sources) != 0 {
		t.Fatalf("sess-ttl should preserve taint_epoch=2 after cleanup: ok=%v got=%+v err=%v", ok, gotTTLReset, err)
	}
	gotCleared, ok, err := st.GetSessionTaint(ctx, "sess-cleared", 999999)
	if err != nil || !ok || gotCleared.TaintEpoch != 4 {
		t.Fatalf("sess-cleared should survive cleanup: ok=%v got=%+v err=%v", ok, gotCleared, err)
	}
}

func TestStoreSessionTaintPersistenceAcrossReopen(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "reopen_taint.db")
	st1, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	ctx := context.Background()
	if err := st1.SaveSessionTaint(ctx, SessionTaintRecord{
		SessionID:   "sess-reopen",
		TaintLevel:  1,
		TaintEpoch:  7,
		Sources:     []string{"TAINT_UNTRUSTED_EXTERNAL"},
		TaintReason: "web scrape",
		UpdatedAt:   1000,
		ExpiresAt:   10000,
	}); err != nil {
		_ = st1.Close()
		t.Fatalf("SaveSessionTaint: %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	st2, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	defer func() { _ = st2.Close() }()

	recs, err := st2.LoadActiveSessionTaints(ctx, 2000)
	if err != nil {
		t.Fatalf("LoadActiveSessionTaints after reopen: %v", err)
	}
	if len(recs) != 1 || recs[0].SessionID != "sess-reopen" || recs[0].TaintEpoch != 7 || recs[0].TaintLevel != 1 {
		t.Fatalf("unexpected reopened taint records: %+v", recs)
	}
}
