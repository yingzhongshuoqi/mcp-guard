package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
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

func TestAuditReasonCodeDetailTruncationAndHashChain(t *testing.T) {
	ctx := context.Background()

	// 1. 当 ReasonCode 与 Detail 均为空时，严格保持既有 13 字段 canonical 拼接。
	recEmpty := AuditRecord{
		Seq:          1,
		TimestampUTC: "2026-12-29T14:00:00Z",
		TraceID:      "tr1",
		SpanID:       "sp1",
		SessionID:    "sess1",
		ServerID:     "fs",
		ToolName:     "read_file",
		ArgsSHA256:   "args1",
		Decision:     DecisionAllow,
		ErrorCode:    0,
		RiskLevel:    "low",
		TaintFlags:   0,
		LatencyUs:    42,
	}
	canonical13 := "1|2026-12-29T14:00:00Z|tr1|sp1|sess1|fs|read_file|args1|ALLOW|0|low|0|42"
	sum13 := sha256.Sum256([]byte(AuditGenesisHash + "|" + canonical13))
	want13 := hex.EncodeToString(sum13[:])
	if got := ComputeAuditEntryHash(AuditGenesisHash, recEmpty); got != want13 {
		t.Fatalf("empty ReasonCode/Detail hash = %q, want 13-field %q", got, want13)
	}

	// 非空 ReasonCode/Detail 时追加 "|reason_code|detail"。
	recExt := recEmpty
	recExt.ReasonCode = "RULE_PATH_BOUNDARY"
	recExt.Detail = "denied outside root"
	sum15 := sha256.Sum256([]byte(AuditGenesisHash + "|" + canonical13 + "|RULE_PATH_BOUNDARY|denied outside root"))
	want15 := hex.EncodeToString(sum15[:])
	if got := ComputeAuditEntryHash(AuditGenesisHash, recExt); got != want15 {
		t.Fatalf("extended ReasonCode/Detail hash = %q, want %q", got, want15)
	}

	// 2. 写入含 UTF-8 超长 Detail（>512 字节）与仅 Detail/仅 ReasonCode 的记录并验真。
	dbPath := filepath.Join(t.TempDir(), "reason_detail.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	w, err := NewAuditWriter(st, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter: %v", err)
	}

	longUTF8 := strings.Repeat("安全越界拦截明细", 40) // 8*3*40 = 960 bytes
	entries := []AuditEntry{
		makeTestAuditEntry(0, DecisionAllow, "low"),
		{
			TimestampUTC: "2026-12-29T14:00:01Z",
			TraceID:      "tr2",
			SpanID:       "sp2",
			SessionID:    "sess-r",
			ServerID:     "fs",
			ToolName:     "write_file",
			ArgsSHA256:   "args2",
			Decision:     DecisionDeny,
			ErrorCode:    -32013,
			RiskLevel:    "high",
			TaintFlags:   1,
			LatencyUs:    150,
			ReasonCode:   "RULE_PATH_BOUNDARY",
			Detail:       "path /etc/passwd outside workspace",
		},
		{
			TimestampUTC: "2026-12-29T14:00:02Z",
			TraceID:      "tr3",
			SpanID:       "sp3",
			SessionID:    "sess-r",
			ServerID:     "sh",
			ToolName:     "run_cmd",
			ArgsSHA256:   "args3",
			Decision:     DecisionDeny,
			ErrorCode:    -32014,
			RiskLevel:    "critical",
			TaintFlags:   2,
			LatencyUs:    260,
			ReasonCode:   "RULE_CLASSIFIER_DENY",
			Detail:       longUTF8,
		},
		{
			TimestampUTC: "2026-12-29T14:00:03Z",
			TraceID:      "tr4",
			SpanID:       "sp4",
			SessionID:    "sess-r",
			ServerID:     "fs",
			ToolName:     "stat_file",
			ArgsSHA256:   "args4",
			Decision:     DecisionRedacted,
			ErrorCode:    0,
			RiskLevel:    "medium",
			TaintFlags:   0,
			LatencyUs:    88,
			Detail:       "redacted token suffix",
		},
	}

	written := make([]AuditRecord, 0, len(entries))
	for i, e := range entries {
		rec, rerr := w.Record(ctx, e, true)
		if rerr != nil {
			t.Fatalf("Record %d: %v", i, rerr)
		}
		written = append(written, rec)
	}
	if len(written[2].Detail) > maxAuditDetailBytes {
		t.Fatalf("Detail length = %d, want <= %d", len(written[2].Detail), maxAuditDetailBytes)
	}
	if !utf8.ValidString(written[2].Detail) {
		t.Fatalf("truncated Detail is not valid UTF-8: %q", written[2].Detail)
	}
	if err := w.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	verRes, err := VerifyAuditDB(ctx, st)
	if err != nil || !verRes.Valid || verRes.Count != 4 {
		t.Fatalf("VerifyAuditDB: res=%+v err=%v", verRes, err)
	}

	qRes, err := QueryAudit(ctx, st, AuditQueryFilter{Limit: 10})
	if err != nil || qRes.Total != 4 || len(qRes.Records) != 4 {
		t.Fatalf("QueryAudit: res=%+v err=%v", qRes, err)
	}
	if qRes.Records[1].ReasonCode != "RULE_PATH_BOUNDARY" || qRes.Records[1].Detail != "path /etc/passwd outside workspace" {
		t.Fatalf("unexpected queried record[1]: %+v", qRes.Records[1])
	}
	if qRes.Records[2].Detail != written[2].Detail {
		t.Fatalf("queried truncated Detail mismatch")
	}

	var jsonlBuf bytes.Buffer
	expRes, err := ExportAuditJSONL(ctx, st, &jsonlBuf)
	if err != nil || !expRes.Valid || expRes.Count != 4 {
		t.Fatalf("ExportAuditJSONL: res=%+v err=%v", expRes, err)
	}
	verJSONL, err := VerifyAuditJSONL(bytes.NewReader(jsonlBuf.Bytes()))
	if err != nil || !verJSONL.Valid || verJSONL.Count != 4 || verJSONL.TailHash != verRes.TailHash {
		t.Fatalf("VerifyAuditJSONL: res=%+v err=%v", verJSONL, err)
	}

	var csvBuf bytes.Buffer
	if err := ExportAuditCSV(ctx, st, &csvBuf, AuditQueryFilter{}); err != nil {
		t.Fatalf("ExportAuditCSV: %v", err)
	}
	csvRows, err := csv.NewReader(bytes.NewReader(csvBuf.Bytes())).ReadAll()
	if err != nil || len(csvRows) != 5 || len(csvRows[0]) != 17 || csvRows[2][15] != "RULE_PATH_BOUNDARY" {
		t.Fatalf("unexpected CSV output: rows=%d err=%v", len(csvRows), err)
	}

	// JSONL 篡改 reason_code 应精确检出 seq=2。
	lines := strings.Split(strings.TrimSpace(jsonlBuf.String()), "\n")
	lines[1] = strings.Replace(lines[1], `"RULE_PATH_BOUNDARY"`, `"RULE_TAMPERED"`, 1)
	if _, err := VerifyAuditJSONL(strings.NewReader(strings.Join(lines, "\n"))); err == nil {
		t.Fatal("expected VerifyAuditJSONL to detect tampered reason_code")
	} else {
		var ve *AuditVerifyError
		if !errors.As(err, &ve) || ve.Seq != 2 {
			t.Fatalf("JSONL tamper reason_code err = %v, want seq=2", err)
		}
	}

	// SQLite 篡改 detail 应精确检出 seq=2。
	if _, err := st.db.Exec(`UPDATE audit_ledger SET detail = 'tampered' WHERE seq = 2`); err != nil {
		t.Fatalf("tamper SQLite detail: %v", err)
	}
	if _, err := VerifyAuditDB(ctx, st); err == nil {
		t.Fatal("expected VerifyAuditDB to detect tampered detail")
	} else {
		var ve *AuditVerifyError
		if !errors.As(err, &ve) || ve.Seq != 2 {
			t.Fatalf("SQLite tamper detail err = %v, want seq=2", err)
		}
	}
}

func TestAuditLegacy15ColDBMigrationAndVerify(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy_15col.db")
	ctx := context.Background()

	const legacy15ColDDL = `
CREATE TABLE IF NOT EXISTS audit_ledger (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    trace_id      TEXT NOT NULL,
    span_id       TEXT NOT NULL,
    session_id    TEXT NOT NULL,
    server_id     TEXT NOT NULL,
    tool_name     TEXT NOT NULL,
    args_sha256   TEXT NOT NULL,
    decision      TEXT NOT NULL CHECK (decision IN (
                      'ALLOW', 'DENY', 'HITL_APPROVE', 'HITL_DENY',
                      'KILL', 'TAINT_CLEARED', 'REDACTED',
                      'CLASSIFIER_TIMEOUT', 'SECRET_LEAK_ATTEMPT'
                  )),
    error_code    INTEGER NOT NULL DEFAULT 0,
    risk_level    TEXT NOT NULL,
    taint_flags   INTEGER NOT NULL DEFAULT 0,
    latency_us    INTEGER NOT NULL,
    prev_hash     TEXT NOT NULL,
    entry_hash    TEXT NOT NULL
);`
	const legacy15InsertSQL = `INSERT INTO audit_ledger (
		seq, timestamp_utc, trace_id, span_id, session_id, server_id, tool_name,
		args_sha256, decision, error_code, risk_level, taint_flags, latency_us,
		prev_hash, entry_hash
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open legacy: %v", err)
	}
	if _, err := rawDB.Exec("PRAGMA journal_mode = WAL;" + legacy15ColDDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("init legacy 15-col table: %v", err)
	}

	prevHash := AuditGenesisHash
	for i := 1; i <= 5; i++ {
		e := makeTestAuditEntry(i, DecisionAllow, "low")
		rec := AuditRecord{
			Seq:          int64(i),
			TimestampUTC: e.TimestampUTC,
			TraceID:      e.TraceID,
			SpanID:       e.SpanID,
			SessionID:    e.SessionID,
			ServerID:     e.ServerID,
			ToolName:     e.ToolName,
			ArgsSHA256:   e.ArgsSHA256,
			Decision:     e.Decision,
			ErrorCode:    e.ErrorCode,
			RiskLevel:    e.RiskLevel,
			TaintFlags:   e.TaintFlags,
			LatencyUs:    e.LatencyUs,
			PrevHash:     prevHash,
		}
		rec.EntryHash = ComputeAuditEntryHash(prevHash, rec)
		prevHash = rec.EntryHash
		if _, err := rawDB.Exec(
			legacy15InsertSQL,
			rec.Seq, rec.TimestampUTC, rec.TraceID, rec.SpanID, rec.SessionID, rec.ServerID, rec.ToolName,
			rec.ArgsSHA256, rec.Decision, rec.ErrorCode, rec.RiskLevel, rec.TaintFlags, rec.LatencyUs,
			rec.PrevHash, rec.EntryHash,
		); err != nil {
			_ = rawDB.Close()
			t.Fatalf("seed legacy row %d: %v", i, err)
		}
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close legacy rawDB: %v", err)
	}

	// 1. 未迁移的 15 列老库以 OpenReadOnly 打开时，查询/导出/验真必须直接兼容。
	roLegacy, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly legacy: %v", err)
	}
	roVer, err := VerifyAuditDB(ctx, roLegacy)
	if err != nil || !roVer.Valid || roVer.Count != 5 {
		_ = roLegacy.Close()
		t.Fatalf("VerifyAuditDB unmigrated 15-col: res=%+v err=%v", roVer, err)
	}
	roQuery, err := QueryAudit(ctx, roLegacy, AuditQueryFilter{Limit: 10})
	if err != nil || roQuery.Total != 5 || len(roQuery.Records) != 5 {
		_ = roLegacy.Close()
		t.Fatalf("QueryAudit unmigrated 15-col: res=%+v err=%v", roQuery, err)
	}
	_ = roLegacy.Close()

	// 2. 通过 Open() 打开应幂等迁移至 17 列，并能继续追加含 ReasonCode/Detail 的记录。
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open migration: %v", err)
	}
	has17, err := auditLedgerHasReasonColumns(ctx, st.db)
	if err != nil || !has17 {
		_ = st.Close()
		t.Fatalf("expected migrated 17 columns, has17=%v err=%v", has17, err)
	}

	w, err := NewAuditWriter(st, 5)
	if err != nil {
		_ = st.Close()
		t.Fatalf("NewAuditWriter after migration: %v", err)
	}
	for i := 6; i <= 8; i++ {
		e := makeTestAuditEntry(i, DecisionDeny, "high")
		e.ReasonCode = "RULE_UNMAPPED_TOOL"
		e.Detail = fmt.Sprintf("migrated detail %d", i)
		rec, rerr := w.Record(ctx, e, true)
		if rerr != nil {
			t.Fatalf("Record %d: %v", i, rerr)
		}
		if rec.Seq != int64(i) {
			t.Fatalf("seq = %d, want %d", rec.Seq, i)
		}
	}
	if err := w.Close(ctx); err != nil {
		t.Fatalf("Close writer: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close st: %v", err)
	}

	// 3. 再次 Open() 验证迁移幂等性及混合老/新行验真、导出、查询。
	st2, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open idempotent reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()

	verRes, err := VerifyAuditDB(ctx, st2)
	if err != nil || !verRes.Valid || verRes.Count != 8 || verRes.TailSeq != 8 {
		t.Fatalf("VerifyAuditDB after migration: res=%+v err=%v", verRes, err)
	}
	var jsonlBuf bytes.Buffer
	expRes, err := ExportAuditJSONL(ctx, st2, &jsonlBuf)
	if err != nil || !expRes.Valid || expRes.Count != 8 {
		t.Fatalf("ExportAuditJSONL after migration: res=%+v err=%v", expRes, err)
	}
	verJSONL, err := VerifyAuditJSONL(bytes.NewReader(jsonlBuf.Bytes()))
	if err != nil || !verJSONL.Valid || verJSONL.Count != 8 || verJSONL.TailHash != verRes.TailHash {
		t.Fatalf("VerifyAuditJSONL after migration: res=%+v err=%v", verJSONL, err)
	}
}
