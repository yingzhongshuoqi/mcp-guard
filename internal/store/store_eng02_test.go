package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func boolPtr(v bool) *bool {
	return &v
}

func TestENG02_ReadOnlyPoolAndURIs(t *testing.T) {
	ctx := context.Background()

	// 1. In-memory DBs must not create rodb; readDB() falls back to db.
	for _, dsn := range []string{":memory:", "file:eng02mem?mode=memory&cache=shared"} {
		st, err := Open(dsn, "NORMAL")
		if err != nil {
			t.Fatalf("Open(%q): %v", dsn, err)
		}
		if st.rodb != nil {
			_ = st.Close()
			t.Fatalf("expected nil rodb for in-memory dsn %q", dsn)
		}
		if st.readDB() != st.db {
			_ = st.Close()
			t.Fatalf("expected readDB() == db for in-memory dsn %q", dsn)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close(%q): %v", dsn, err)
		}
	}

	// 2. File URI must not be mangled via filepath.Abs and must open rodb with mode=ro.
	uriFilePath := filepath.Join(t.TempDir(), "uri_store.db")
	slashed := filepath.ToSlash(uriFilePath)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	fileURI := (&url.URL{
		Scheme:   "file",
		Path:     slashed,
		RawQuery: "cache=shared",
	}).String()

	uriStore, err := Open(fileURI, "NORMAL")
	if err != nil {
		t.Fatalf("Open(%q): %v", fileURI, err)
	}
	if uriStore.rodb == nil || uriStore.readDB() != uriStore.rodb {
		_ = uriStore.Close()
		t.Fatalf("expected non-nil rodb for file URI %q", fileURI)
	}
	var queryOnly int
	if err := uriStore.rodb.QueryRowContext(ctx, "PRAGMA query_only;").Scan(&queryOnly); err != nil {
		_ = uriStore.Close()
		t.Fatalf("query PRAGMA query_only on rodb: %v", err)
	}
	if queryOnly != 1 {
		_ = uriStore.Close()
		t.Fatalf("rodb PRAGMA query_only = %d, want 1", queryOnly)
	}
	if _, err := uriStore.rodb.ExecContext(ctx, `DELETE FROM tool_pins`); err == nil {
		_ = uriStore.Close()
		t.Fatal("expected write on rodb to fail")
	}
	if err := uriStore.Close(); err != nil {
		t.Fatalf("Close uriStore: %v", err)
	}

	// 3. File-backed DB concurrent reads (via rodb) alongside writes (via db).
	dbPath := filepath.Join(t.TempDir(), "concurrent_rodb.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	if st.rodb == nil || st.readDB() != st.rodb {
		t.Fatal("expected non-nil rodb for file-backed store")
	}

	aw, err := NewAuditWriter(st, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter: %v", err)
	}

	const writers = 4
	const readers = 4
	const iters = 20

	var wg sync.WaitGroup
	errs := make(chan error, (writers+readers)*iters)

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if _, err := st.VerifyBatch(ctx, fmt.Sprintf("srv-%d", id), true, []PinVerifyInput{
					{ToolName: fmt.Sprintf("tool-%d-%d", id, i), PinHash: fmt.Sprintf("h-%d-%d", id, i), SchemaSnapshot: `{}`},
				}); err != nil {
					errs <- fmt.Errorf("VerifyBatch: %w", err)
					return
				}
				if _, err := aw.Record(ctx, makeTestAuditEntry(id*iters+i, DecisionAllow, "medium"), false); err != nil {
					errs <- fmt.Errorf("AuditWriter.Record: %w", err)
					return
				}
			}
		}(w)
	}

	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if _, err := st.ListToolPins(ctx, ""); err != nil {
					errs <- fmt.Errorf("ListToolPins: %w", err)
					return
				}
				if _, err := st.ListScopedLeases(ctx, ""); err != nil {
					errs <- fmt.Errorf("ListScopedLeases: %w", err)
					return
				}
				if _, err := QueryAudit(ctx, st, AuditQueryFilter{Limit: 10}); err != nil {
					errs <- fmt.Errorf("QueryAudit: %w", err)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent rodb read/write failed: %v", err)
	}
	if err := aw.Close(ctx); err != nil {
		t.Fatalf("aw.Close: %v", err)
	}

	verRes, err := VerifyAuditDB(ctx, st)
	if err != nil || !verRes.Valid || verRes.Count != writers*iters {
		t.Fatalf("VerifyAuditDB: res=%+v err=%v", verRes, err)
	}
}

func TestENG02_RevokeAllActiveLeases(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "revoke_all.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	now := time.Now().UnixMilli()

	// Seed 3 active leases across 2 sessions.
	for i, sess := range []string{"sess-a", "sess-b", "sess-b"} {
		_, err := st.CreateScopedLease(ctx, ScopedLease{
			LeaseID:        fmt.Sprintf("lease-%d", i),
			SessionID:      sess,
			ServerID:       "fs",
			ToolName:       "write_file",
			ArgScopeHash:   fmt.Sprintf("hash-%d", i),
			ScopeDescJSON:  `{"fields":{"path":["/tmp"]}}`,
			RemainingCalls: i + 2,
			CreatedAt:      now,
			ExpiresAt:      now + 60_000,
		})
		if err != nil {
			t.Fatalf("CreateScopedLease %d: %v", i, err)
		}
	}

	// Exhaust lease-0 so only 2 remain active.
	for i := 0; i < 2; i++ {
		if _, consumed, err := st.ConsumeScopedLeaseByID(ctx, "lease-0", now+10, 0); err != nil || !consumed {
			t.Fatalf("exhaust lease-0 step %d: consumed=%v err=%v", i, consumed, err)
		}
	}

	revoked, err := st.RevokeAllActiveLeases(ctx)
	if err != nil {
		t.Fatalf("RevokeAllActiveLeases: %v", err)
	}
	if revoked != 2 {
		t.Fatalf("revoked = %d, want 2", revoked)
	}

	// Second call is a no-op returning 0.
	revokedAgain, err := st.RevokeAllActiveLeases(ctx)
	if err != nil || revokedAgain != 0 {
		t.Fatalf("second RevokeAllActiveLeases = (%d, %v), want (0, nil)", revokedAgain, err)
	}

	// None of the leases can be consumed or listed as active.
	for _, id := range []string{"lease-0", "lease-1", "lease-2"} {
		if _, consumed, err := st.ConsumeScopedLeaseByID(ctx, id, now+20, 0); err != nil || consumed {
			t.Fatalf("lease %s should not be consumable after RevokeAllActiveLeases: consumed=%v err=%v", id, consumed, err)
		}
	}
	active, err := st.FindActiveLeasesForTool(ctx, "sess-b", "fs", "write_file", now+20, 0)
	if err != nil || len(active) != 0 {
		t.Fatalf("expected 0 active leases for sess-b, got %+v (err=%v)", active, err)
	}
}

func TestENG02_AuditRotationContinuityQueryExportAndTamper(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ledger.db")
	ctx := context.Background()

	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	aw, err := NewAuditWriter(st, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter: %v", err)
	}

	// Write 12 entries (seq 1..12) with varied servers, sessions, decisions, risks, and CSV special chars.
	decisions := []string{DecisionAllow, DecisionDeny, DecisionHITLApprove, DecisionRedacted}
	risks := []string{"low", "medium", "high", "critical"}
	for i := 0; i < 12; i++ {
		e := makeTestAuditEntry(i, decisions[i%len(decisions)], risks[i%len(risks)])
		e.ServerID = fmt.Sprintf("srv-%d", i%2)
		e.SessionID = fmt.Sprintf("sess-%d", i%3)
		if i == 3 {
			e.ToolName = `read,"quoted"` + "\nline"
		}
		if _, err := aw.Record(ctx, e, true); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	// Rotation 1: keep 4 active rows (9..12), rotate 1..8 into ledger.seg-1-8.db.
	seg1, err := aw.Rotate(ctx, 4)
	if err != nil {
		t.Fatalf("Rotate 1: %v", err)
	}
	if seg1 == nil || seg1.StartSeq != 1 || seg1.EndSeq != 8 || seg1.RowCount != 8 {
		t.Fatalf("unexpected seg1: %+v", seg1)
	}
	if seg1.FilePath != "ledger.seg-1-8.db" {
		t.Fatalf("seg1.FilePath = %q, want relative basename ledger.seg-1-8.db", seg1.FilePath)
	}
	if seg1.HeadPrevHash != AuditGenesisHash {
		t.Fatalf("seg1.HeadPrevHash = %q, want genesis", seg1.HeadPrevHash)
	}
	seg1FullPath := filepath.Join(dir, seg1.FilePath)
	info1, err := os.Stat(seg1FullPath)
	if err != nil {
		t.Fatalf("stat seg1 file: %v", err)
	}
	if runtime.GOOS != "windows" && info1.Mode().Perm() != 0o600 {
		t.Fatalf("seg1 file mode = %o, want 0600", info1.Mode().Perm())
	}

	// Write 4 more entries (13..16) while rotated.
	for i := 12; i < 16; i++ {
		e := makeTestAuditEntry(i, decisions[i%len(decisions)], risks[i%len(risks)])
		e.ServerID = fmt.Sprintf("srv-%d", i%2)
		e.SessionID = fmt.Sprintf("sess-%d", i%3)
		if _, err := aw.Record(ctx, e, true); err != nil {
			t.Fatalf("Record after rotate 1 (%d): %v", i, err)
		}
	}

	// Rotation 2 with keepRows=0: rotate remaining 9..16 into ledger.seg-9-16.db.
	seg2, err := aw.Rotate(ctx, 0)
	if err != nil {
		t.Fatalf("Rotate 2: %v", err)
	}
	if seg2 == nil || seg2.StartSeq != 9 || seg2.EndSeq != 16 || seg2.RowCount != 8 {
		t.Fatalf("unexpected seg2: %+v", seg2)
	}
	if seg2.HeadPrevHash != seg1.TailEntryHash {
		t.Fatalf("seg2.HeadPrevHash = %q, want seg1.TailEntryHash %q", seg2.HeadPrevHash, seg1.TailEntryHash)
	}

	// Rotation with no active rows returns (nil, nil).
	segEmpty, err := aw.Rotate(ctx, 0)
	if err != nil || segEmpty != nil {
		t.Fatalf("empty Rotate = (%+v, %v), want (nil, nil)", segEmpty, err)
	}

	if err := aw.Close(ctx); err != nil {
		t.Fatalf("aw.Close: %v", err)
	}

	// Reopen Store and NewAuditWriter when active audit_ledger is empty!
	// Sequence and prev_hash MUST continue from seg2 (seq=17, prev_hash=seg2.TailEntryHash).
	if err := st.Close(); err != nil {
		t.Fatalf("st.Close: %v", err)
	}
	st2, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open st2: %v", err)
	}
	defer func() { _ = st2.Close() }()

	aw2, err := NewAuditWriter(st2, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter st2: %v", err)
	}
	for i := 16; i < 20; i++ {
		e := makeTestAuditEntry(i, decisions[i%len(decisions)], risks[i%len(risks)])
		e.ServerID = fmt.Sprintf("srv-%d", i%2)
		e.SessionID = fmt.Sprintf("sess-%d", i%3)
		rec, err := aw2.Record(ctx, e, true)
		if err != nil {
			t.Fatalf("Record after reopen (%d): %v", i, err)
		}
		if i == 16 && (rec.Seq != 17 || rec.PrevHash != seg2.TailEntryHash) {
			t.Fatalf("reopened first record = (seq=%d, prev=%q), want (17, %q)", rec.Seq, rec.PrevHash, seg2.TailEntryHash)
		}
	}
	if err := aw2.Close(ctx); err != nil {
		t.Fatalf("aw2.Close: %v", err)
	}

	// VerifyAuditDB via st2 and via OpenReadOnly across seg1 + seg2 + active audit_ledger.
	verRes, err := VerifyAuditDB(ctx, st2)
	if err != nil || !verRes.Valid || verRes.Count != 20 || verRes.TailSeq != 20 {
		t.Fatalf("VerifyAuditDB: res=%+v err=%v", verRes, err)
	}
	roSt, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	roVer, err := VerifyAuditDB(ctx, roSt)
	_ = roSt.Close()
	if err != nil || !roVer.Valid || roVer.Count != 20 || roVer.TailHash != verRes.TailHash {
		t.Fatalf("OpenReadOnly VerifyAuditDB: res=%+v err=%v", roVer, err)
	}

	// ExportAuditJSONL unifies all 20 rows and passes VerifyAuditJSONL.
	var jsonlBuf bytes.Buffer
	expRes, err := ExportAuditJSONL(ctx, st2, &jsonlBuf)
	if err != nil || !expRes.Valid || expRes.Count != 20 || expRes.TailSeq != 20 || expRes.TailHash != verRes.TailHash {
		t.Fatalf("ExportAuditJSONL: res=%+v err=%v", expRes, err)
	}
	verJSONL, err := VerifyAuditJSONL(bytes.NewReader(jsonlBuf.Bytes()))
	if err != nil || !verJSONL.Valid || verJSONL.Count != 20 || verJSONL.TailHash != verRes.TailHash {
		t.Fatalf("VerifyAuditJSONL: res=%+v err=%v", verJSONL, err)
	}

	// QueryAudit pagination across segments + active ledger.
	page1, err := QueryAudit(ctx, st2, AuditQueryFilter{Limit: 7, Offset: 5})
	if err != nil {
		t.Fatalf("QueryAudit page1: %v", err)
	}
	if page1.Total != 20 || len(page1.Records) != 7 || !page1.HasMore {
		t.Fatalf("unexpected page1 metadata: total=%d len=%d hasMore=%v", page1.Total, len(page1.Records), page1.HasMore)
	}
	if page1.Records[0].Seq != 6 || page1.Records[6].Seq != 12 {
		t.Fatalf("page1 seq range = %d..%d, want 6..12", page1.Records[0].Seq, page1.Records[6].Seq)
	}

	pageLast, err := QueryAudit(ctx, st2, AuditQueryFilter{Limit: 10, Offset: 15})
	if err != nil {
		t.Fatalf("QueryAudit pageLast: %v", err)
	}
	if pageLast.Total != 20 || len(pageLast.Records) != 5 || pageLast.HasMore {
		t.Fatalf("unexpected pageLast: total=%d len=%d hasMore=%v", pageLast.Total, len(pageLast.Records), pageLast.HasMore)
	}
	if pageLast.Records[0].Seq != 16 || pageLast.Records[4].Seq != 20 {
		t.Fatalf("pageLast seq range = %d..%d, want 16..20", pageLast.Records[0].Seq, pageLast.Records[4].Seq)
	}

	// QueryAudit with IncludeSegments=false only sees active audit_ledger (17..20).
	activeOnly, err := QueryAudit(ctx, st2, AuditQueryFilter{IncludeSegments: boolPtr(false)})
	if err != nil || activeOnly.Total != 4 || len(activeOnly.Records) != 4 || activeOnly.Records[0].Seq != 17 {
		t.Fatalf("IncludeSegments=false: res=%+v err=%v", activeOnly, err)
	}

	// QueryAudit filters (AfterSeq, BeforeSeq, ServerID, SessionID, Decision, RiskLevel, SinceUTC, UntilUTC).
	filtered, err := QueryAudit(ctx, st2, AuditQueryFilter{
		AfterSeq:  2,
		BeforeSeq: 19,
		ServerID:  "srv-0",
		Decision:  DecisionAllow,
		RiskLevel: "LOW",
		SinceUTC:  "2026-12-29T14:00:00Z",
		UntilUTC:  "2026-12-29T14:00:59Z",
	})
	if err != nil {
		t.Fatalf("QueryAudit filtered: %v", err)
	}
	if filtered.Total == 0 || len(filtered.Records) == 0 {
		t.Fatalf("expected non-empty filtered query results")
	}
	for _, rec := range filtered.Records {
		if rec.Seq <= 2 || rec.Seq >= 19 || rec.ServerID != "srv-0" || rec.Decision != DecisionAllow || !strings.EqualFold(rec.RiskLevel, "low") {
			t.Fatalf("filtered record violated filter: %+v", rec)
		}
	}

	// ExportAuditCSV across segments + active ledger with RFC 4180 escaping for seq=4.
	var csvBuf bytes.Buffer
	if err := ExportAuditCSV(ctx, st2, &csvBuf, AuditQueryFilter{}); err != nil {
		t.Fatalf("ExportAuditCSV: %v", err)
	}
	csvRows, err := csv.NewReader(bytes.NewReader(csvBuf.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse ExportAuditCSV output: %v", err)
	}
	if len(csvRows) != 21 {
		t.Fatalf("CSV rows = %d, want 21 (1 header + 20 records)", len(csvRows))
	}
	if csvRows[0][0] != "seq" || csvRows[4][0] != "4" || csvRows[4][6] != `read,"quoted"`+"\nline" {
		t.Fatalf("unexpected CSV header or escaped row 4: header=%v row4=%v", csvRows[0], csvRows[4])
	}

	// Tamper detection inside a sealed segment (seq=5 inside seg1).
	seg1DB, err := sql.Open("sqlite", seg1FullPath)
	if err != nil {
		t.Fatalf("open seg1 for tamper test: %v", err)
	}
	if _, err := seg1DB.Exec(`UPDATE audit_ledger SET tool_name = 'tampered' WHERE seq = 5`); err != nil {
		_ = seg1DB.Close()
		t.Fatalf("tamper seg1 seq=5: %v", err)
	}
	_ = seg1DB.Close()

	if _, err := VerifyAuditDB(ctx, st2); err == nil {
		t.Fatal("expected VerifyAuditDB to fail on tampered sealed segment")
	} else {
		var ve *AuditVerifyError
		if !errors.As(err, &ve) || ve.Seq != 5 {
			t.Fatalf("tampered seg1 error = %v, want *AuditVerifyError with Seq=5", err)
		}
	}
}

func TestENG02_PreV040ReadOnlyCompatibilityWithoutSegmentsTables(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "pre_v040.db")
	ctx := context.Background()

	// Create a pre-v0.4.0 DB containing ONLY audit_ledger (no audit_segments, no audit_chain_meta).
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open pre-v0.4.0: %v", err)
	}
	if _, err := rawDB.Exec("PRAGMA journal_mode = WAL;"); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(auditLedgerDDL); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}

	prevHash := AuditGenesisHash
	for i := 1; i <= 3; i++ {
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
			auditInsertSingleSQL,
			rec.Seq, rec.TimestampUTC, rec.TraceID, rec.SpanID, rec.SessionID, rec.ServerID, rec.ToolName,
			rec.ArgsSHA256, rec.Decision, rec.ErrorCode, rec.RiskLevel, rec.TaintFlags, rec.LatencyUs,
			rec.PrevHash, rec.EntryHash, rec.ReasonCode, rec.Detail,
		); err != nil {
			_ = rawDB.Close()
			t.Fatalf("seed pre-v0.4.0 row %d: %v", i, err)
		}
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close pre-v0.4.0 DB: %v", err)
	}

	if err := os.Chmod(dbPath, 0o444); err != nil {
		t.Fatalf("chmod 0444: %v", err)
	}
	defer func() { _ = os.Chmod(dbPath, 0o600) }()

	roSt, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly pre-v0.4.0: %v", err)
	}
	defer func() { _ = roSt.Close() }()

	verRes, err := VerifyAuditDB(ctx, roSt)
	if err != nil || !verRes.Valid || verRes.Count != 3 || verRes.TailSeq != 3 {
		t.Fatalf("VerifyAuditDB pre-v0.4.0: res=%+v err=%v", verRes, err)
	}

	var jsonlBuf bytes.Buffer
	expRes, err := ExportAuditJSONL(ctx, roSt, &jsonlBuf)
	if err != nil || !expRes.Valid || expRes.Count != 3 {
		t.Fatalf("ExportAuditJSONL pre-v0.4.0: res=%+v err=%v", expRes, err)
	}

	qRes, err := QueryAudit(ctx, roSt, AuditQueryFilter{})
	if err != nil || qRes.Total != 3 || len(qRes.Records) != 3 {
		t.Fatalf("QueryAudit pre-v0.4.0: res=%+v err=%v", qRes, err)
	}

	var csvBuf bytes.Buffer
	if err := ExportAuditCSV(ctx, roSt, &csvBuf, AuditQueryFilter{}); err != nil {
		t.Fatalf("ExportAuditCSV pre-v0.4.0: %v", err)
	}
	csvRows, err := csv.NewReader(bytes.NewReader(csvBuf.Bytes())).ReadAll()
	if err != nil || len(csvRows) != 4 {
		t.Fatalf("ExportAuditCSV pre-v0.4.0 rows=%d err=%v", len(csvRows), err)
	}

	// NewAuditWriter on pre-v0.4.0 DB with empty audit_ledger must also succeed without no such table.
	emptyDBPath := filepath.Join(t.TempDir(), "pre_v040_empty.db")
	rawEmpty, err := sql.Open("sqlite", emptyDBPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawEmpty.Exec("PRAGMA journal_mode = WAL;" + auditLedgerDDL); err != nil {
		_ = rawEmpty.Close()
		t.Fatal(err)
	}
	_ = rawEmpty.Close()

	roEmpty, err := OpenReadOnly(emptyDBPath)
	if err != nil {
		t.Fatalf("OpenReadOnly empty pre-v0.4.0: %v", err)
	}
	defer func() { _ = roEmpty.Close() }()

	awEmpty, err := NewAuditWriter(roEmpty, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter empty pre-v0.4.0: %v", err)
	}
	if err := awEmpty.Close(ctx); err != nil {
		t.Fatalf("Close empty pre-v0.4.0 AuditWriter: %v", err)
	}
}

func TestENG02_MixedLegacy15ColSegmentAnd17ColSegmentCompat(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "mixed_ledger.db")
	seg1Name := "mixed_ledger.seg-1-4.db"
	seg1Path := filepath.Join(dir, seg1Name)
	ctx := context.Background()

	// 1. 构造存量 15 列老段文件 (.seg-1-4.db)，使用 13 字段哈希链。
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

	seg1DB, err := sql.Open("sqlite", seg1Path)
	if err != nil {
		t.Fatalf("open legacy seg1: %v", err)
	}
	if _, err := seg1DB.Exec("PRAGMA journal_mode = DELETE;" + legacy15ColDDL); err != nil {
		_ = seg1DB.Close()
		t.Fatalf("create legacy seg1 DDL: %v", err)
	}
	prevHash := AuditGenesisHash
	for i := 1; i <= 4; i++ {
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
		if _, err := seg1DB.Exec(
			legacy15InsertSQL,
			rec.Seq, rec.TimestampUTC, rec.TraceID, rec.SpanID, rec.SessionID, rec.ServerID, rec.ToolName,
			rec.ArgsSHA256, rec.Decision, rec.ErrorCode, rec.RiskLevel, rec.TaintFlags, rec.LatencyUs,
			rec.PrevHash, rec.EntryHash,
		); err != nil {
			_ = seg1DB.Close()
			t.Fatalf("seed legacy seg1 row %d: %v", i, err)
		}
	}
	_ = seg1DB.Close()

	// 将老段文件设为只读 0444 验证只读段兼容。
	if runtime.GOOS != "windows" {
		if err := os.Chmod(seg1Path, 0o444); err != nil {
			t.Fatalf("chmod seg1 0444: %v", err)
		}
		defer func() { _ = os.Chmod(seg1Path, 0o600) }()
	}

	// 2. 打开主库并注册老段元数据，随后写入 seq 5..12（含 ReasonCode/Detail）并轮转出 17 列新段。
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open main db: %v", err)
	}
	defer func() { _ = st.Close() }()

	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO audit_segments (file_path, start_seq, end_seq, head_prev_hash, tail_entry_hash, row_count, created_at_utc)
		 VALUES (?, 1, 4, ?, ?, 4, '2026-12-29T14:00:00Z')`,
		seg1Name, AuditGenesisHash, prevHash,
	); err != nil {
		t.Fatalf("register seg1: %v", err)
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO audit_chain_meta (id, last_seq, last_hash) VALUES (1, 4, ?)`,
		prevHash,
	); err != nil {
		t.Fatalf("seed audit_chain_meta: %v", err)
	}

	aw, err := NewAuditWriter(st, 5)
	if err != nil {
		t.Fatalf("NewAuditWriter: %v", err)
	}
	for i := 5; i <= 12; i++ {
		e := makeTestAuditEntry(i, DecisionDeny, "high")
		e.ReasonCode = "RULE_TAINT_BLOCKED"
		e.Detail = fmt.Sprintf("tainted call seq=%d", i)
		if _, err := aw.Record(ctx, e, true); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	// 保留 4 行活跃 (9..12)，轮转 5..8 到新 17 列段库 mixed_ledger.seg-5-8.db。
	seg2, err := aw.Rotate(ctx, 4)
	if err != nil {
		t.Fatalf("Rotate seg2: %v", err)
	}
	if seg2 == nil || seg2.StartSeq != 5 || seg2.EndSeq != 8 || seg2.RowCount != 4 {
		t.Fatalf("unexpected seg2: %+v", seg2)
	}
	if err := aw.Close(ctx); err != nil {
		t.Fatalf("aw.Close: %v", err)
	}

	// 核验新段确实使用 17 列 DDL。
	seg2DB, err := openSegmentReadOnly(ctx, filepath.Join(dir, seg2.FilePath))
	if err != nil {
		t.Fatalf("openSegmentReadOnly seg2: %v", err)
	}
	seg2Has17, err := auditLedgerHasReasonColumns(ctx, seg2DB)
	_ = seg2DB.Close()
	if err != nil || !seg2Has17 {
		t.Fatalf("expected seg2 to have 17 columns, has17=%v err=%v", seg2Has17, err)
	}

	// 3. 混合（15 列老段 + 17 列新段 + 17 列活跃表）联合验真、查询、导出 JSONL/CSV。
	verRes, err := VerifyAuditDB(ctx, st)
	if err != nil || !verRes.Valid || verRes.Count != 12 || verRes.TailSeq != 12 {
		t.Fatalf("VerifyAuditDB mixed: res=%+v err=%v", verRes, err)
	}
	roSt, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly mixed: %v", err)
	}
	roVer, err := VerifyAuditDB(ctx, roSt)
	_ = roSt.Close()
	if err != nil || !roVer.Valid || roVer.Count != 12 || roVer.TailHash != verRes.TailHash {
		t.Fatalf("OpenReadOnly VerifyAuditDB mixed: res=%+v err=%v", roVer, err)
	}

	qRes, err := QueryAudit(ctx, st, AuditQueryFilter{Limit: 20})
	if err != nil || qRes.Total != 12 || len(qRes.Records) != 12 {
		t.Fatalf("QueryAudit mixed: res=%+v err=%v", qRes, err)
	}
	for i := 0; i < 4; i++ {
		if qRes.Records[i].ReasonCode != "" || qRes.Records[i].Detail != "" {
			t.Fatalf("legacy segment record %d should have empty ReasonCode/Detail, got %+v", i+1, qRes.Records[i])
		}
	}
	for i := 4; i < 12; i++ {
		if qRes.Records[i].ReasonCode != "RULE_TAINT_BLOCKED" || qRes.Records[i].Detail != fmt.Sprintf("tainted call seq=%d", i+1) {
			t.Fatalf("new record %d missing ReasonCode/Detail: %+v", i+1, qRes.Records[i])
		}
	}

	var jsonlBuf bytes.Buffer
	expRes, err := ExportAuditJSONL(ctx, st, &jsonlBuf)
	if err != nil || !expRes.Valid || expRes.Count != 12 || expRes.TailHash != verRes.TailHash {
		t.Fatalf("ExportAuditJSONL mixed: res=%+v err=%v", expRes, err)
	}
	verJSONL, err := VerifyAuditJSONL(bytes.NewReader(jsonlBuf.Bytes()))
	if err != nil || !verJSONL.Valid || verJSONL.Count != 12 || verJSONL.TailHash != verRes.TailHash {
		t.Fatalf("VerifyAuditJSONL mixed: res=%+v err=%v", verJSONL, err)
	}

	var csvBuf bytes.Buffer
	if err := ExportAuditCSV(ctx, st, &csvBuf, AuditQueryFilter{}); err != nil {
		t.Fatalf("ExportAuditCSV mixed: %v", err)
	}
	csvRows, err := csv.NewReader(bytes.NewReader(csvBuf.Bytes())).ReadAll()
	if err != nil || len(csvRows) != 13 || len(csvRows[0]) != 17 {
		t.Fatalf("ExportAuditCSV mixed rows=%d err=%v", len(csvRows), err)
	}
	if csvRows[1][15] != "" || csvRows[6][15] != "RULE_TAINT_BLOCKED" {
		t.Fatalf("unexpected mixed CSV reason_code values: row1=%q row6=%q", csvRows[1][15], csvRows[6][15])
	}
}
