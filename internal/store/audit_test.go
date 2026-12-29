package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func makeTestAuditEntry(idx int, decision, risk string) AuditEntry {
	return AuditEntry{
		TimestampUTC: fmt.Sprintf("2026-12-29T14:00:%02d.%06dZ", idx%60, idx),
		TraceID:      fmt.Sprintf("%032x", idx+1),
		SpanID:       fmt.Sprintf("%016x", idx+1),
		SessionID:    "sess-audit-test",
		ServerID:     "fs",
		ToolName:     fmt.Sprintf("tool_%d", idx%5),
		ArgsSHA256:   fmt.Sprintf("%064x", idx+100),
		Decision:     decision,
		ErrorCode:    0,
		RiskLevel:    risk,
		TaintFlags:   uint32(idx % 4),
		LatencyUs:    int64(100 + idx),
	}
}

func TestAuditConstantsAndSyncRouting(t *testing.T) {
	if len(AuditGenesisHash) != 64 || strings.Trim(AuditGenesisHash, "0") != "" {
		t.Fatalf("AuditGenesisHash = %q, want 64 zero chars", AuditGenesisHash)
	}

	syncDecisions := []string{
		DecisionDeny,
		DecisionHITLApprove,
		DecisionHITLDeny,
		DecisionKill,
		DecisionTaintCleared,
		DecisionSecretLeakAttempt,
	}
	for _, d := range syncDecisions {
		if !IsAuditSyncRequired(AuditEntry{Decision: d, RiskLevel: "low"}, false) {
			t.Fatalf("decision %q should require sync", d)
		}
	}

	asyncDecisions := []string{DecisionAllow, DecisionRedacted, DecisionClassifierTimeout}
	for _, d := range asyncDecisions {
		if IsAuditSyncRequired(AuditEntry{Decision: d, RiskLevel: "low"}, false) {
			t.Fatalf("low-risk decision %q should be async", d)
		}
		if IsAuditSyncRequired(AuditEntry{Decision: d, RiskLevel: ""}, false) {
			t.Fatalf("empty-risk decision %q should be async", d)
		}
		if !IsAuditSyncRequired(AuditEntry{Decision: d, RiskLevel: "low"}, true) {
			t.Fatalf("forceSync=true should require sync for %q", d)
		}
		for _, risk := range []string{"medium", "high", "critical", "HIGH"} {
			if !IsAuditSyncRequired(AuditEntry{Decision: d, RiskLevel: risk}, false) {
				t.Fatalf("risk=%q decision=%q should require sync", risk, d)
			}
		}
	}
}

func TestAuditLedgerCheckConstraintAll9Decisions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "decisions.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	w, err := NewAuditWriter(st, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter: %v", err)
	}

	allDecisions := []string{
		DecisionAllow,
		DecisionDeny,
		DecisionHITLApprove,
		DecisionHITLDeny,
		DecisionKill,
		DecisionTaintCleared,
		DecisionRedacted,
		DecisionClassifierTimeout,
		DecisionSecretLeakAttempt,
	}
	ctx := context.Background()
	for i, d := range allDecisions {
		rec, err := w.Record(ctx, makeTestAuditEntry(i, d, "low"), true)
		if err != nil {
			t.Fatalf("Record(%s): %v", d, err)
		}
		if rec.Seq != int64(i+1) {
			t.Fatalf("Seq = %d, want %d", rec.Seq, i+1)
		}
	}

	// Direct SQL insert violating CHECK constraint must fail.
	if _, err := st.db.Exec(
		`INSERT INTO audit_ledger (
			timestamp_utc, trace_id, span_id, session_id, server_id, tool_name,
			args_sha256, decision, error_code, risk_level, taint_flags, latency_us,
			prev_hash, entry_hash
		) VALUES ('t', 'tr', 'sp', 's', 'srv', 'tool', 'args', 'BOGUS_DECISION', 0, 'low', 0, 10, 'p', 'e')`,
	); err == nil {
		t.Fatal("expected SQLite CHECK constraint failure for BOGUS_DECISION")
	}

	if err := w.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	res, err := VerifyAuditDB(ctx, st)
	if err != nil || !res.Valid || res.Count != 9 || res.TailSeq != 9 {
		t.Fatalf("VerifyAuditDB: res=%+v err=%v", res, err)
	}
}

func TestAuditWriterConcurrentGroupCommitAnd1000Async(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "group_commit.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	w, err := NewAuditWriter(st, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter: %v", err)
	}

	ctx := context.Background()
	const syncWorkers = 24
	const asyncCount = 1000

	startCh := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, syncWorkers+asyncCount)

	for i := 0; i < syncWorkers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-startCh
			e := makeTestAuditEntry(id, DecisionAllow, "high")
			rec, err := w.Record(ctx, e, false)
			if err != nil {
				errs <- fmt.Errorf("sync worker %d: %w", id, err)
				return
			}
			if rec.Seq <= 0 || rec.EntryHash == "" {
				errs <- fmt.Errorf("sync worker %d invalid record: %+v", id, rec)
			}
		}(i)
	}

	// Also launch 1,000 concurrent low-risk async entries across 20 goroutines.
	const asyncWorkers = 20
	const perAsyncWorker = asyncCount / asyncWorkers
	for g := 0; g < asyncWorkers; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			<-startCh
			for j := 0; j < perAsyncWorker; j++ {
				idx := syncWorkers + gid*perAsyncWorker + j
				if _, err := w.Record(ctx, makeTestAuditEntry(idx, DecisionAllow, "low"), false); err != nil {
					errs <- fmt.Errorf("async worker %d/%d: %w", gid, j, err)
					return
				}
			}
		}(g)
	}

	close(startCh)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent audit write failed: %v", err)
	}

	if err := w.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Subsequent writes after Close must return ErrAuditWriterClosed.
	if _, err := w.Record(ctx, makeTestAuditEntry(9999, DecisionAllow, "low"), false); !errors.Is(err, ErrAuditWriterClosed) {
		t.Fatalf("expected ErrAuditWriterClosed after Close, got %v", err)
	}

	wantTotal := int64(syncWorkers + asyncCount)
	res, err := VerifyAuditDB(ctx, st)
	if err != nil {
		t.Fatalf("VerifyAuditDB failed: %v", err)
	}
	if !res.Valid || res.Count != wantTotal || res.TailSeq != wantTotal {
		t.Fatalf("VerifyAuditDB got %+v, want count=%d tail_seq=%d", res, wantTotal, wantTotal)
	}
}

func TestAuditRestartHashContinuity(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "restart.db")
	ctx := context.Background()

	// Phase 1: write 10 entries and close.
	st1, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	w1, err := NewAuditWriter(st1, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter 1: %v", err)
	}
	var tail1 AuditRecord
	for i := 0; i < 10; i++ {
		tail1, err = w1.Record(ctx, makeTestAuditEntry(i, DecisionAllow, "medium"), false)
		if err != nil {
			t.Fatalf("Record 1.%d: %v", i, err)
		}
	}
	if err := w1.Close(ctx); err != nil {
		t.Fatalf("Close w1: %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("Close st1: %v", err)
	}

	// Phase 2: reopen and write 5 more entries; verify prev_hash links to tail1.EntryHash.
	st2, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	defer func() { _ = st2.Close() }()

	w2, err := NewAuditWriter(st2, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter 2: %v", err)
	}
	firstAfterRestart, err := w2.Record(ctx, makeTestAuditEntry(10, DecisionDeny, "low"), false)
	if err != nil {
		t.Fatalf("Record after restart: %v", err)
	}
	if firstAfterRestart.Seq != 11 {
		t.Fatalf("firstAfterRestart.Seq = %d, want 11", firstAfterRestart.Seq)
	}
	if firstAfterRestart.PrevHash != tail1.EntryHash {
		t.Fatalf("firstAfterRestart.PrevHash = %q, want %q", firstAfterRestart.PrevHash, tail1.EntryHash)
	}
	for i := 11; i < 15; i++ {
		if _, err := w2.Record(ctx, makeTestAuditEntry(i, DecisionAllow, "high"), false); err != nil {
			t.Fatalf("Record 2.%d: %v", i, err)
		}
	}
	if err := w2.Close(ctx); err != nil {
		t.Fatalf("Close w2: %v", err)
	}

	res, err := VerifyAuditDB(ctx, st2)
	if err != nil {
		t.Fatalf("VerifyAuditDB after restart: %v", err)
	}
	if !res.Valid || res.Count != 15 || res.TailSeq != 15 {
		t.Fatalf("VerifyAuditDB = %+v, want count=15", res)
	}
}

func TestAuditTamperDetectionDBAndJSONL(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tamper.db")
	ctx := context.Background()

	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	w, err := NewAuditWriter(st, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter: %v", err)
	}
	for i := 0; i < 20; i++ {
		if _, err := w.Record(ctx, makeTestAuditEntry(i, DecisionAllow, "medium"), false); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}
	if err := w.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Export valid JSONL and verify integer latency_us + chain verification.
	var exported bytes.Buffer
	expRes, err := ExportAuditJSONL(ctx, st, &exported)
	if err != nil {
		t.Fatalf("ExportAuditJSONL: %v", err)
	}
	if !expRes.Valid || expRes.Count != 20 || expRes.TailSeq != 20 {
		t.Fatalf("ExportAuditJSONL result = %+v", expRes)
	}

	jsonlStr := exported.String()
	lines := strings.Split(strings.TrimSpace(jsonlStr), "\n")
	if len(lines) != 20 {
		t.Fatalf("exported %d JSONL lines, want 20", len(lines))
	}
	if strings.Contains(lines[0], `"latency_us":100.`) {
		t.Fatalf("expected integer latency_us without decimals: %s", lines[0])
	}

	verRes, err := VerifyAuditJSONL(strings.NewReader(jsonlStr))
	if err != nil || !verRes.Valid || verRes.Count != 20 || verRes.TailHash != expRes.TailHash {
		t.Fatalf("VerifyAuditJSONL valid stream failed: res=%+v err=%v", verRes, err)
	}

	// 1. JSONL deletion at line 8 (seq=8) -> pinpoint seq=8.
	deletedLine8 := append(append([]string{}, lines[:7]...), lines[8:]...)
	if _, err := VerifyAuditJSONL(strings.NewReader(strings.Join(deletedLine8, "\n"))); err == nil {
		t.Fatal("expected VerifyAuditJSONL to fail on deleted line 8")
	} else {
		var ve *AuditVerifyError
		if !errors.As(err, &ve) || ve.Seq != 8 {
			t.Fatalf("deleted line 8 error = %v, want *AuditVerifyError with Seq=8", err)
		}
	}

	// 2. JSONL mutation at line 15 (seq=15) -> pinpoint seq=15.
	mutatedLines := append([]string{}, lines...)
	var rec15 AuditRecord
	if err := json.Unmarshal([]byte(mutatedLines[14]), &rec15); err != nil {
		t.Fatalf("unmarshal line 15: %v", err)
	}
	rec15.ToolName = "tampered_tool"
	mutatedBytes, err := json.Marshal(rec15)
	if err != nil {
		t.Fatal(err)
	}
	mutatedLines[14] = string(mutatedBytes)
	if _, err := VerifyAuditJSONL(strings.NewReader(strings.Join(mutatedLines, "\n"))); err == nil {
		t.Fatal("expected VerifyAuditJSONL to fail on mutated line 15")
	} else {
		var ve *AuditVerifyError
		if !errors.As(err, &ve) || ve.Seq != 15 {
			t.Fatalf("mutated line 15 error = %v, want *AuditVerifyError with Seq=15", err)
		}
	}

	// 3. Reject float latency_us in JSONL (e.g., 100.0 or 100.5 or "100").
	for _, badToken := range []string{"100.0", "100.5", `"100"`, "1e2"} {
		badLines := append([]string{}, lines...)
		badLines[0] = strings.Replace(badLines[0], `"latency_us":100`, `"latency_us":`+badToken, 1)
		if _, err := VerifyAuditJSONL(strings.NewReader(strings.Join(badLines, "\n"))); err == nil {
			t.Fatalf("expected VerifyAuditJSONL to reject non-integer latency_us=%s", badToken)
		} else {
			var ve *AuditVerifyError
			if !errors.As(err, &ve) || ve.Seq != 1 {
				t.Fatalf("latency_us=%s error = %v, want *AuditVerifyError with Seq=1", badToken, err)
			}
		}
	}

	// 4. SQLite tamper at seq=13 -> pinpoint seq=13.
	if _, err := st.db.Exec(`UPDATE audit_ledger SET latency_us = latency_us + 1 WHERE seq = 13`); err != nil {
		t.Fatalf("tamper SQLite seq=13: %v", err)
	}
	if _, err := VerifyAuditDB(ctx, st); err == nil {
		t.Fatal("expected VerifyAuditDB to fail on tampered seq=13")
	} else {
		var ve *AuditVerifyError
		if !errors.As(err, &ve) || ve.Seq != 13 {
			t.Fatalf("SQLite tamper seq=13 error = %v, want *AuditVerifyError with Seq=13", err)
		}
	}
}

func TestAuditFaultHookAndOpenReadOnlyFailure(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "fault.db")
	ctx := context.Background()

	// OpenReadOnly on missing file must fail.
	if _, err := OpenReadOnly(filepath.Join(dir, "does_not_exist.db")); err == nil {
		t.Fatal("expected OpenReadOnly on missing file to fail")
	}

	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	w, err := NewAuditWriter(st, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter: %v", err)
	}

	// Write seq=1 cleanly.
	rec1, err := w.Record(ctx, makeTestAuditEntry(0, DecisionAllow, "high"), false)
	if err != nil || rec1.Seq != 1 {
		t.Fatalf("initial Record: rec=%+v err=%v", rec1, err)
	}

	// Inject fault via SetFaultHook -> sync write fails, lastSeq/lastHash unchanged.
	injectedErr := errors.New("simulated disk full")
	w.SetFaultHook(func(batch []AuditEntry) error {
		return injectedErr
	})
	if _, err := w.Record(ctx, makeTestAuditEntry(1, DecisionDeny, "high"), true); !errors.Is(err, injectedErr) {
		t.Fatalf("expected injectedErr, got %v", err)
	}

	// Clear fault hook -> next record MUST still get seq=2 and prev_hash=rec1.EntryHash.
	w.SetFaultHook(nil)
	rec2, err := w.Record(ctx, makeTestAuditEntry(2, DecisionAllow, "high"), true)
	if err != nil {
		t.Fatalf("Record after fault cleared: %v", err)
	}
	if rec2.Seq != 2 || rec2.PrevHash != rec1.EntryHash {
		t.Fatalf("after fault recovery got seq=%d prev=%q, want seq=2 prev=%q", rec2.Seq, rec2.PrevHash, rec1.EntryHash)
	}

	// Verify OpenReadOnly sees live WAL frames while st is still open!
	roLive, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly live WAL: %v", err)
	}
	liveRes, err := VerifyAuditDB(ctx, roLive)
	if err != nil || !liveRes.Valid || liveRes.Count != 2 {
		t.Fatalf("VerifyAuditDB over live WAL OpenReadOnly: res=%+v err=%v", liveRes, err)
	}
	_ = roLive.Close()

	if err := w.Close(ctx); err != nil {
		t.Fatalf("Close w: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close st: %v", err)
	}

	// Real OS 0444 read-only file test: OpenReadOnly succeeds, and writing via AuditWriter fails cleanly.
	if err := os.Chmod(dbPath, 0o444); err != nil {
		t.Fatalf("chmod 0444: %v", err)
	}
	defer func() { _ = os.Chmod(dbPath, 0o600) }()

	roSt, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly on 0444 DB: %v", err)
	}
	defer func() { _ = roSt.Close() }()

	roRes, err := VerifyAuditDB(ctx, roSt)
	if err != nil || !roRes.Valid || roRes.Count != 2 {
		t.Fatalf("VerifyAuditDB on 0444 DB: res=%+v err=%v", roRes, err)
	}

	roWriter, err := NewAuditWriter(roSt, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter on 0444 DB: %v", err)
	}
	if _, err := roWriter.Record(ctx, makeTestAuditEntry(3, DecisionAllow, "high"), true); err == nil {
		t.Fatal("expected Record on 0444 read-only DB to fail")
	}
	if err := roWriter.Close(ctx); err != nil {
		t.Fatalf("Close roWriter: %v", err)
	}
	// Verify DB still has exact 2 valid rows.
	afterFailRes, err := VerifyAuditDB(ctx, roSt)
	if err != nil || !afterFailRes.Valid || afterFailRes.Count != 2 {
		t.Fatalf("VerifyAuditDB after failed write: res=%+v err=%v", afterFailRes, err)
	}
}

func TestAuditCloseDrainPendingEntries(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "drain.db")
	ctx := context.Background()

	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Large flush interval (500ms) ensures entries are still buffered unless Close drains them immediately.
	w, err := NewAuditWriter(st, 500)
	if err != nil {
		t.Fatalf("NewAuditWriter: %v", err)
	}

	const count = 40
	for i := 0; i < count; i++ {
		if _, err := w.Record(ctx, makeTestAuditEntry(i, DecisionAllow, "low"), false); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	closeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	if err := w.Close(closeCtx); err != nil {
		t.Fatalf("Close drain: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("Close took %v, expected immediate drain without waiting for 500ms ticker", elapsed)
	}

	res, err := VerifyAuditDB(ctx, st)
	if err != nil || !res.Valid || res.Count != count {
		t.Fatalf("VerifyAuditDB after Close drain: res=%+v err=%v", res, err)
	}
}
