package store

import (
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const auditSegmentsDDL = `
CREATE TABLE IF NOT EXISTS audit_segments (
    segment_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path       TEXT NOT NULL,
    start_seq       INTEGER NOT NULL,
    end_seq         INTEGER NOT NULL,
    head_prev_hash  TEXT NOT NULL,
    tail_entry_hash TEXT NOT NULL,
    row_count       INTEGER NOT NULL,
    created_at_utc  TEXT NOT NULL
);`

const auditChainMetaDDL = `
CREATE TABLE IF NOT EXISTS audit_chain_meta (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    last_seq        INTEGER NOT NULL,
    last_hash       TEXT NOT NULL
);`

const (
	auditSelectColumns15 = `seq, timestamp_utc, trace_id, span_id, session_id, server_id, tool_name,
		args_sha256, decision, error_code, risk_level, taint_flags, latency_us,
		prev_hash, entry_hash`
	auditSelectColumns = `seq, timestamp_utc, trace_id, span_id, session_id, server_id, tool_name,
		args_sha256, decision, error_code, risk_level, taint_flags, latency_us,
		prev_hash, entry_hash, reason_code, detail`
	auditSelectAllOrderBySeqSQL = `SELECT ` + auditSelectColumns + ` FROM audit_ledger ORDER BY seq ASC`

	defaultAuditQueryLimit = 50
	maxAuditQueryLimit     = 1000
)

// AuditSegment describes a sealed read-only SQLite segment file rotated from audit_ledger.
type AuditSegment struct {
	SegmentID     int64  `json:"segment_id"`
	FilePath      string `json:"file_path"`
	StartSeq      int64  `json:"start_seq"`
	EndSeq        int64  `json:"end_seq"`
	HeadPrevHash  string `json:"head_prev_hash"`
	TailEntryHash string `json:"tail_entry_hash"`
	RowCount      int64  `json:"row_count"`
	CreatedAtUTC  string `json:"created_at_utc"`
}

// AuditQueryFilter defines filtering and pagination options for QueryAudit and ExportAuditCSV.
type AuditQueryFilter struct {
	Limit           int
	Offset          int
	AfterSeq        int64
	BeforeSeq       int64
	ServerID        string
	SessionID       string
	Decision        string
	RiskLevel       string
	SinceUTC        string
	UntilUTC        string
	IncludeSegments *bool
}

// AuditQueryResult is the paginated response returned by QueryAudit.
type AuditQueryResult struct {
	Records []AuditRecord `json:"records"`
	Total   int64         `json:"total"`
	Limit   int           `json:"limit"`
	Offset  int           `json:"offset"`
	HasMore bool          `json:"has_more"`
}

type rotateAuditResult struct {
	seg *AuditSegment
	err error
}

type rotateAuditRequest struct {
	keepRows int
	done     chan rotateAuditResult
}

func auditSelectColumnsForDB(ctx context.Context, db *sql.DB) (string, bool, error) {
	has17Cols, err := auditLedgerHasReasonColumns(ctx, db)
	if err != nil {
		return "", false, err
	}
	if has17Cols {
		return auditSelectColumns, true, nil
	}
	return auditSelectColumns15, false, nil
}

func auditSelectAllSQLForDB(ctx context.Context, db *sql.DB) (string, bool, error) {
	cols, has17Cols, err := auditSelectColumnsForDB(ctx, db)
	if err != nil {
		return "", false, err
	}
	return `SELECT ` + cols + ` FROM audit_ledger ORDER BY seq ASC`, has17Cols, nil
}

func scanAuditRecord(rows *sql.Rows, rec *AuditRecord) error {
	return scanAuditRecordWithCols(rows, rec, true)
}

func scanAuditRecordWithCols(rows *sql.Rows, rec *AuditRecord, has17Cols bool) error {
	if has17Cols {
		return rows.Scan(
			&rec.Seq, &rec.TimestampUTC, &rec.TraceID, &rec.SpanID, &rec.SessionID,
			&rec.ServerID, &rec.ToolName, &rec.ArgsSHA256, &rec.Decision,
			&rec.ErrorCode, &rec.RiskLevel, &rec.TaintFlags, &rec.LatencyUs,
			&rec.PrevHash, &rec.EntryHash, &rec.ReasonCode, &rec.Detail,
		)
	}
	rec.ReasonCode = ""
	rec.Detail = ""
	return rows.Scan(
		&rec.Seq, &rec.TimestampUTC, &rec.TraceID, &rec.SpanID, &rec.SessionID,
		&rec.ServerID, &rec.ToolName, &rec.ArgsSHA256, &rec.Decision,
		&rec.ErrorCode, &rec.RiskLevel, &rec.TaintFlags, &rec.LatencyUs,
		&rec.PrevHash, &rec.EntryHash,
	)
}

// Rotate flushes all pending entries inside writerLoop and rotates older active audit_ledger
// rows into a sealed segment file while keeping the newest keepRows rows active.
func (w *AuditWriter) Rotate(ctx context.Context, keepRows int) (*AuditSegment, error) {
	if w == nil {
		return nil, errors.New("store: nil audit writer")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if keepRows < 0 {
		return nil, fmt.Errorf("store: keepRows must be >= 0, got %d", keepRows)
	}

	req := rotateAuditRequest{
		keepRows: keepRows,
		done:     make(chan rotateAuditResult, 1),
	}

	w.mu.Lock()
	if w.closing || w.closed {
		w.mu.Unlock()
		return nil, ErrAuditWriterClosed
	}
	w.rotatePending = append(w.rotatePending, req)
	w.mu.Unlock()
	w.signalWriter()

	select {
	case res := <-req.done:
		return res.seg, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (w *AuditWriter) processPendingRotations() {
	for {
		w.mu.Lock()
		if len(w.rotatePending) == 0 {
			w.mu.Unlock()
			return
		}
		req := w.rotatePending[0]
		w.rotatePending = w.rotatePending[1:]
		w.mu.Unlock()

		// Flush any sync/async entries that arrived before popping this rotation.
		w.flushAllPending()

		seg, err := w.execRotate(req.keepRows)
		req.done <- rotateAuditResult{seg: seg, err: err}
	}
}

func (w *AuditWriter) execRotate(keepRows int) (*AuditSegment, error) {
	if w.store == nil || w.store.db == nil {
		return nil, errors.New("store: nil store")
	}
	var cutoffSeq int64
	err := w.store.db.QueryRow(
		`SELECT seq FROM audit_ledger ORDER BY seq DESC LIMIT 1 OFFSET ?`,
		keepRows,
	).Scan(&cutoffSeq)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: determine rotation cutoff seq: %w", err)
	}
	return w.store.RotateAuditSegment(context.Background(), cutoffSeq)
}

// RotateAuditSegment moves active audit_ledger rows with seq <= cutoffSeq into a sealed
// SQLite segment file in the same directory as the primary database, records metadata in
// audit_segments, updates audit_chain_meta, and deletes migrated rows in an immediate tx.
func (s *Store) RotateAuditSegment(ctx context.Context, cutoffSeq int64) (*AuditSegment, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(s.dbPath) == "" {
		return nil, errors.New("store: cannot rotate audit segments on in-memory database")
	}
	if cutoffSeq <= 0 {
		return nil, nil
	}

	var (
		createdSeg     *AuditSegment
		createdSegPath string
	)

	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		rows, err := conn.QueryContext(
			ctx,
			`SELECT `+auditSelectColumns+`
			 FROM audit_ledger
			 WHERE seq <= ?
			 ORDER BY seq ASC`,
			cutoffSeq,
		)
		if err != nil {
			return fmt.Errorf("store: query audit_ledger for rotation: %w", err)
		}

		records := make([]AuditRecord, 0)
		for rows.Next() {
			var rec AuditRecord
			if serr := scanAuditRecord(rows, &rec); serr != nil {
				_ = rows.Close()
				return fmt.Errorf("store: scan audit_ledger row for rotation: %w", serr)
			}
			records = append(records, rec)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: iterate audit_ledger for rotation: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("store: close audit_ledger rotation rows: %w", err)
		}

		if len(records) == 0 {
			return nil
		}

		startSeq := records[0].Seq
		endSeq := records[len(records)-1].Seq
		for i := range records {
			if records[i].Seq != startSeq+int64(i) {
				return fmt.Errorf("store: non-contiguous audit_ledger sequence at index %d: got seq=%d, want %d", i, records[i].Seq, startSeq+int64(i))
			}
		}

		dir := filepath.Dir(s.dbPath)
		baseFile := filepath.Base(s.dbPath)
		base := strings.TrimSuffix(baseFile, filepath.Ext(baseFile))
		if base == "" {
			base = baseFile
		}
		segName := fmt.Sprintf("%s.seg-%d-%d.db", base, startSeq, endSeq)
		segPath := filepath.Join(dir, segName)

		if _, statErr := os.Stat(segPath); statErr == nil {
			return fmt.Errorf("store: segment file %q already exists", segName)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("store: stat segment file %q: %w", segName, statErr)
		}

		if err := writeSealedSegmentFile(ctx, dir, segPath, records); err != nil {
			return err
		}
		createdSegPath = segPath

		headPrevHash := records[0].PrevHash
		tailEntryHash := records[len(records)-1].EntryHash
		rowCount := int64(len(records))
		createdAtUTC := time.Now().UTC().Format(time.RFC3339Nano)

		res, err := conn.ExecContext(
			ctx,
			`INSERT INTO audit_segments (
			     file_path, start_seq, end_seq, head_prev_hash, tail_entry_hash, row_count, created_at_utc
			 ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			segName, startSeq, endSeq, headPrevHash, tailEntryHash, rowCount, createdAtUTC,
		)
		if err != nil {
			return fmt.Errorf("store: insert audit_segments row: %w", err)
		}
		segID, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("store: read audit_segments id: %w", err)
		}

		if _, err := conn.ExecContext(ctx, `DELETE FROM audit_ledger WHERE seq <= ?`, cutoffSeq); err != nil {
			return fmt.Errorf("store: delete rotated audit_ledger rows: %w", err)
		}

		metaSeq := endSeq
		metaHash := tailEntryHash
		var remSeq int64
		var remHash string
		tailErr := conn.QueryRowContext(
			ctx,
			`SELECT seq, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1`,
		).Scan(&remSeq, &remHash)
		if tailErr == nil && remSeq > metaSeq {
			metaSeq = remSeq
			metaHash = remHash
		} else if tailErr != nil && !errors.Is(tailErr, sql.ErrNoRows) {
			return fmt.Errorf("store: query remaining audit_ledger tail: %w", tailErr)
		}

		if _, err := conn.ExecContext(
			ctx,
			`INSERT INTO audit_chain_meta (id, last_seq, last_hash) VALUES (1, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET
			     last_seq = excluded.last_seq,
			     last_hash = excluded.last_hash`,
			metaSeq, metaHash,
		); err != nil {
			return fmt.Errorf("store: update audit_chain_meta: %w", err)
		}

		createdSeg = &AuditSegment{
			SegmentID:     segID,
			FilePath:      segName,
			StartSeq:      startSeq,
			EndSeq:        endSeq,
			HeadPrevHash:  headPrevHash,
			TailEntryHash: tailEntryHash,
			RowCount:      rowCount,
			CreatedAtUTC:  createdAtUTC,
		}
		return nil
	})
	if err != nil {
		if createdSegPath != "" {
			_ = os.Remove(createdSegPath)
		}
		return nil, err
	}
	return createdSeg, nil
}

func writeSealedSegmentFile(ctx context.Context, dir, segPath string, records []AuditRecord) error {
	tmpFile, err := os.CreateTemp(dir, ".audit-seg-*.db.tmp")
	if err != nil {
		return fmt.Errorf("store: create temp segment file: %w", err)
	}
	tmpPath := tmpFile.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("store: chmod temp segment file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("store: close temp segment handle: %w", err)
	}

	segDB, err := sql.Open("sqlite", tmpPath)
	if err != nil {
		return fmt.Errorf("store: open temp segment sqlite: %w", err)
	}
	segDB.SetMaxOpenConns(1)
	segDB.SetMaxIdleConns(1)

	closeSegDB := func() error {
		if segDB == nil {
			return nil
		}
		err := segDB.Close()
		segDB = nil
		return err
	}
	defer func() { _ = closeSegDB() }()

	if _, err := segDB.ExecContext(ctx, "PRAGMA journal_mode = DELETE;"); err != nil {
		return fmt.Errorf("store: segment journal_mode=DELETE: %w", err)
	}
	if _, err := segDB.ExecContext(ctx, "PRAGMA synchronous = FULL;"); err != nil {
		return fmt.Errorf("store: segment synchronous=FULL: %w", err)
	}
	if _, err := segDB.ExecContext(ctx, auditLedgerDDL); err != nil {
		return fmt.Errorf("store: create segment audit_ledger table: %w", err)
	}

	tx, err := segDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin segment insert tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	for start := 0; start < len(records); start += auditInsertMaxChunkRows {
		end := start + auditInsertMaxChunkRows
		if end > len(records) {
			end = len(records)
		}
		chunk := records[start:end]

		var b strings.Builder
		b.Grow(len(auditInsertPrefix) + len(chunk)*(len(auditInsertTuple)+2))
		b.WriteString(auditInsertPrefix)
		args := make([]any, 0, len(chunk)*17)
		for i := range chunk {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(auditInsertTuple)
			r := &chunk[i]
			args = append(args,
				r.Seq, r.TimestampUTC, r.TraceID, r.SpanID, r.SessionID, r.ServerID, r.ToolName,
				r.ArgsSHA256, r.Decision, r.ErrorCode, r.RiskLevel, r.TaintFlags, r.LatencyUs,
				r.PrevHash, r.EntryHash, r.ReasonCode, r.Detail,
			)
		}

		if _, err := tx.ExecContext(ctx, b.String(), args...); err != nil {
			return fmt.Errorf("store: insert segment audit rows seq=%d..%d: %w", chunk[0].Seq, chunk[len(chunk)-1].Seq, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit segment insert tx: %w", err)
	}
	committed = true

	if err := closeSegDB(); err != nil {
		return fmt.Errorf("store: close temp segment sqlite: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return fmt.Errorf("store: chmod sealed segment temp file: %w", err)
	}
	if err := os.Rename(tmpPath, segPath); err != nil {
		return fmt.Errorf("store: rename sealed segment file: %w", err)
	}
	renamed = true
	if err := os.Chmod(segPath, 0o600); err != nil {
		return fmt.Errorf("store: chmod sealed segment file: %w", err)
	}
	return nil
}

// ListAuditSegments returns all recorded sealed audit segments ordered by segment_id ASC.
// For pre-v0.4.0 databases without audit_segments, it returns an empty slice without error.
func (s *Store) ListAuditSegments(ctx context.Context) ([]AuditSegment, error) {
	return s.listAuditSegments(ctx)
}

func (s *Store) listAuditSegments(ctx context.Context) ([]AuditSegment, error) {
	rdb := s.readDB()
	if rdb == nil {
		return nil, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	exists, err := s.hasTable(ctx, "audit_segments")
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}

	rows, err := rdb.QueryContext(
		ctx,
		`SELECT segment_id, file_path, start_seq, end_seq, head_prev_hash, tail_entry_hash, row_count, created_at_utc
		 FROM audit_segments
		 ORDER BY segment_id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list audit_segments: %w", err)
	}
	defer func() { _ = rows.Close() }()

	segments := make([]AuditSegment, 0)
	for rows.Next() {
		var seg AuditSegment
		if err := rows.Scan(
			&seg.SegmentID, &seg.FilePath, &seg.StartSeq, &seg.EndSeq,
			&seg.HeadPrevHash, &seg.TailEntryHash, &seg.RowCount, &seg.CreatedAtUTC,
		); err != nil {
			return nil, fmt.Errorf("store: scan audit_segment: %w", err)
		}
		segments = append(segments, seg)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate audit_segments: %w", err)
	}
	return segments, nil
}

func (s *Store) resolveSegmentPath(filePath string) (string, error) {
	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" {
		return "", errors.New("store: empty segment file_path")
	}
	if filepath.IsAbs(trimmed) || strings.ContainsAny(trimmed, "/\\") || trimmed == "." || trimmed == ".." {
		return "", fmt.Errorf("store: invalid segment relative basename %q", filePath)
	}
	if strings.TrimSpace(s.dbPath) == "" {
		return "", errors.New("store: cannot resolve segment path without filesystem dbPath")
	}
	return filepath.Join(filepath.Dir(s.dbPath), trimmed), nil
}

func (s *Store) withSegmentReadOnly(ctx context.Context, seg AuditSegment, fn func(segDB *sql.DB) error) error {
	segPath, err := s.resolveSegmentPath(seg.FilePath)
	if err != nil {
		return &AuditVerifyError{
			Seq:    seg.StartSeq,
			Reason: fmt.Sprintf("resolve segment %d (%s): %v", seg.SegmentID, seg.FilePath, err),
		}
	}
	if _, err := os.Stat(segPath); err != nil {
		return &AuditVerifyError{
			Seq:    seg.StartSeq,
			Reason: fmt.Sprintf("stat segment %d (%s): %v", seg.SegmentID, seg.FilePath, err),
		}
	}
	segDB, err := openSegmentReadOnly(ctx, segPath)
	if err != nil {
		return &AuditVerifyError{
			Seq:    seg.StartSeq,
			Reason: fmt.Sprintf("open segment %d (%s): %v", seg.SegmentID, seg.FilePath, err),
		}
	}
	defer func() { _ = segDB.Close() }()
	return fn(segDB)
}

func openSegmentReadOnly(ctx context.Context, segPath string) (*sql.DB, error) {
	absPath, err := filepath.Abs(segPath)
	if err != nil {
		return nil, fmt.Errorf("resolve absolute segment path %q: %w", segPath, err)
	}
	slashed := filepath.ToSlash(absPath)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	dsnURL := url.URL{
		Scheme:   "file",
		Path:     slashed,
		RawQuery: "mode=ro",
	}
	db, err := sql.Open("sqlite", dsnURL.String())
	if err != nil {
		return nil, fmt.Errorf("open read-only segment %q: %w", segPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if _, err := db.ExecContext(ctx, "PRAGMA busy_timeout = 5000;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set segment busy_timeout: %w", err)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA query_only = ON;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set segment query_only: %w", err)
	}
	return db, nil
}

func buildAuditWhereClause(filter AuditQueryFilter) (string, []any) {
	var clauses []string
	var args []any

	if filter.AfterSeq > 0 {
		clauses = append(clauses, "seq > ?")
		args = append(args, filter.AfterSeq)
	}
	if filter.BeforeSeq > 0 {
		clauses = append(clauses, "seq < ?")
		args = append(args, filter.BeforeSeq)
	}
	if sid := strings.TrimSpace(filter.ServerID); sid != "" {
		clauses = append(clauses, "server_id = ?")
		args = append(args, sid)
	}
	if sess := strings.TrimSpace(filter.SessionID); sess != "" {
		clauses = append(clauses, "session_id = ?")
		args = append(args, sess)
	}
	if dec := strings.ToUpper(strings.TrimSpace(filter.Decision)); dec != "" {
		clauses = append(clauses, "decision = ?")
		args = append(args, dec)
	}
	if risk := strings.TrimSpace(filter.RiskLevel); risk != "" {
		clauses = append(clauses, "LOWER(risk_level) = LOWER(?)")
		args = append(args, risk)
	}
	if since := strings.TrimSpace(filter.SinceUTC); since != "" {
		clauses = append(clauses, "timestamp_utc >= ?")
		args = append(args, since)
	}
	if until := strings.TrimSpace(filter.UntilUTC); until != "" {
		clauses = append(clauses, "timestamp_utc <= ?")
		args = append(args, until)
	}

	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func segmentOverlapsSeqFilter(seg AuditSegment, filter AuditQueryFilter) bool {
	if filter.AfterSeq > 0 && seg.EndSeq <= filter.AfterSeq {
		return false
	}
	if filter.BeforeSeq > 0 && seg.StartSeq >= filter.BeforeSeq {
		return false
	}
	return true
}

func queryAuditSource(ctx context.Context, db *sql.DB, whereSQL string, whereArgs []any, offset, limit int, countOnly bool) (int64, []AuditRecord, error) {
	var total int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_ledger`+whereSQL, whereArgs...).Scan(&total); err != nil {
		return 0, nil, err
	}
	if countOnly || total == 0 || limit <= 0 {
		return total, nil, nil
	}
	if int64(offset) >= total {
		return total, nil, nil
	}

	cols, has17Cols, err := auditSelectColumnsForDB(ctx, db)
	if err != nil {
		return 0, nil, err
	}
	querySQL := `SELECT ` + cols + ` FROM audit_ledger` + whereSQL + ` ORDER BY seq ASC LIMIT ? OFFSET ?`
	queryArgs := make([]any, 0, len(whereArgs)+2)
	queryArgs = append(queryArgs, whereArgs...)
	queryArgs = append(queryArgs, limit, offset)

	rows, err := db.QueryContext(ctx, querySQL, queryArgs...)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]AuditRecord, 0)
	for rows.Next() {
		var rec AuditRecord
		if err := scanAuditRecordWithCols(rows, &rec, has17Cols); err != nil {
			return 0, nil, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	return total, out, nil
}

// QueryAudit returns paginated audit records matching filter in contiguous seq ASC order,
// seamlessly spanning sealed audit_segments (when IncludeSegments is nil or true) and active audit_ledger.
func QueryAudit(ctx context.Context, st *Store, filter AuditQueryFilter) (AuditQueryResult, error) {
	rdb := st.readDB()
	if rdb == nil {
		return AuditQueryResult{}, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = defaultAuditQueryLimit
	}
	if limit > maxAuditQueryLimit {
		limit = maxAuditQueryLimit
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	includeSegments := filter.IncludeSegments == nil || *filter.IncludeSegments

	var segments []AuditSegment
	if includeSegments {
		var err error
		segments, err = st.listAuditSegments(ctx)
		if err != nil {
			return AuditQueryResult{}, err
		}
	}

	whereSQL, whereArgs := buildAuditWhereClause(filter)
	records := make([]AuditRecord, 0)
	var total int64

	queryOne := func(db *sql.DB) error {
		var localLimit int
		var localOffset int
		needRows := len(records) < limit
		if needRows {
			localLimit = limit - len(records)
			if int64(offset) > total {
				localOffset = int(int64(offset) - total)
			}
		}

		// Always count total; fetch rows only if we still need items and localOffset could be within source.
		srcTotal, srcRows, err := queryAuditSource(ctx, db, whereSQL, whereArgs, localOffset, localLimit, !needRows)
		if err != nil {
			return err
		}
		total += srcTotal
		records = append(records, srcRows...)
		return nil
	}

	for _, seg := range segments {
		if !segmentOverlapsSeqFilter(seg, filter) {
			continue
		}
		if err := st.withSegmentReadOnly(ctx, seg, func(segDB *sql.DB) error {
			return queryOne(segDB)
		}); err != nil {
			return AuditQueryResult{}, fmt.Errorf("store: query audit segment %d: %w", seg.SegmentID, err)
		}
	}

	if err := queryOne(rdb); err != nil {
		return AuditQueryResult{}, fmt.Errorf("store: query active audit_ledger: %w", err)
	}

	return AuditQueryResult{
		Records: records,
		Total:   total,
		Limit:   limit,
		Offset:  offset,
		HasMore: int64(offset)+int64(len(records)) < total,
	}, nil
}

// ExportAuditCSV streams audit records matching filter in contiguous seq ASC order
// using RFC 4180 CSV formatting with a header row.
func ExportAuditCSV(ctx context.Context, st *Store, w io.Writer, filter AuditQueryFilter) error {
	rdb := st.readDB()
	if rdb == nil {
		return errors.New("store: nil store")
	}
	if w == nil {
		return errors.New("store: nil writer")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	includeSegments := filter.IncludeSegments == nil || *filter.IncludeSegments
	var segments []AuditSegment
	if includeSegments {
		var err error
		segments, err = st.listAuditSegments(ctx)
		if err != nil {
			return err
		}
	}

	cw := csv.NewWriter(w)
	header := []string{
		"seq", "timestamp_utc", "trace_id", "span_id", "session_id",
		"server_id", "tool_name", "args_sha256", "decision", "error_code",
		"risk_level", "taint_flags", "latency_us", "prev_hash", "entry_hash",
		"reason_code", "detail",
	}
	if err := cw.Write(header); err != nil {
		return fmt.Errorf("store: write audit CSV header: %w", err)
	}

	whereSQL, whereArgs := buildAuditWhereClause(filter)
	offsetRemaining := filter.Offset
	if offsetRemaining < 0 {
		offsetRemaining = 0
	}
	hasLimit := filter.Limit > 0
	written := 0

	streamDB := func(db *sql.DB) error {
		if hasLimit && written >= filter.Limit {
			return nil
		}
		if offsetRemaining > 0 {
			var srcTotal int64
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_ledger`+whereSQL, whereArgs...).Scan(&srcTotal); err != nil {
				return err
			}
			if int64(offsetRemaining) >= srcTotal {
				offsetRemaining -= int(srcTotal)
				return nil
			}
		}

		cols, has17Cols, err := auditSelectColumnsForDB(ctx, db)
		if err != nil {
			return err
		}
		querySQL := `SELECT ` + cols + ` FROM audit_ledger` + whereSQL + ` ORDER BY seq ASC`
		queryArgs := make([]any, 0, len(whereArgs)+2)
		queryArgs = append(queryArgs, whereArgs...)

		if hasLimit {
			remaining := filter.Limit - written
			querySQL += ` LIMIT ? OFFSET ?`
			queryArgs = append(queryArgs, remaining, offsetRemaining)
		} else if offsetRemaining > 0 {
			querySQL += ` LIMIT -1 OFFSET ?`
			queryArgs = append(queryArgs, offsetRemaining)
		}
		offsetRemaining = 0

		rows, err := db.QueryContext(ctx, querySQL, queryArgs...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var rec AuditRecord
			if err := scanAuditRecordWithCols(rows, &rec, has17Cols); err != nil {
				return err
			}
			row := []string{
				strconv.FormatInt(rec.Seq, 10),
				rec.TimestampUTC,
				rec.TraceID,
				rec.SpanID,
				rec.SessionID,
				rec.ServerID,
				rec.ToolName,
				rec.ArgsSHA256,
				rec.Decision,
				strconv.Itoa(rec.ErrorCode),
				rec.RiskLevel,
				strconv.FormatUint(uint64(rec.TaintFlags), 10),
				strconv.FormatInt(rec.LatencyUs, 10),
				rec.PrevHash,
				rec.EntryHash,
				rec.ReasonCode,
				rec.Detail,
			}
			if err := cw.Write(row); err != nil {
				return err
			}
			written++
		}
		return rows.Err()
	}

	for _, seg := range segments {
		if hasLimit && written >= filter.Limit {
			break
		}
		if !segmentOverlapsSeqFilter(seg, filter) {
			continue
		}
		if err := st.withSegmentReadOnly(ctx, seg, func(segDB *sql.DB) error {
			return streamDB(segDB)
		}); err != nil {
			return fmt.Errorf("store: export audit CSV segment %d: %w", seg.SegmentID, err)
		}
	}

	if !hasLimit || written < filter.Limit {
		if err := streamDB(rdb); err != nil {
			return fmt.Errorf("store: export active audit_ledger CSV: %w", err)
		}
	}

	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("store: flush audit CSV: %w", err)
	}
	return nil
}
