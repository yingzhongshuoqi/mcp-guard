package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// AuditGenesisHash is the 64-character zero prev_hash for seq=1.
	AuditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

	DecisionAllow             = "ALLOW"
	DecisionDeny              = "DENY"
	DecisionHITLApprove       = "HITL_APPROVE"
	DecisionHITLDeny          = "HITL_DENY"
	DecisionKill              = "KILL"
	DecisionTaintCleared      = "TAINT_CLEARED"
	DecisionRedacted          = "REDACTED"
	DecisionClassifierTimeout = "CLASSIFIER_TIMEOUT"
	DecisionSecretLeakAttempt = "SECRET_LEAK_ATTEMPT"
)

const (
	defaultLowRiskFlushMs   = 10
	syncCoalesceWindow      = 250 * time.Microsecond
	syncCoalesceFastBatch   = 8
	syncCoalesceMaxBatch    = 128
	asyncMaxBatch           = 64
	auditInsertMaxChunkRows = 64
	maxJSONLLineBytes       = 4 * 1024 * 1024
	maxAuditDetailBytes     = 512
)

const (
	auditInsertPrefix = `INSERT INTO audit_ledger (
		seq, timestamp_utc, trace_id, span_id, session_id, server_id, tool_name,
		args_sha256, decision, error_code, risk_level, taint_flags, latency_us,
		prev_hash, entry_hash, reason_code, detail
	) VALUES `
	auditInsertTuple     = `(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	auditInsertSingleSQL = auditInsertPrefix + auditInsertTuple
)

var ErrAuditWriterClosed = errors.New("store: audit writer is closed")

// AuditEntry is the caller-provided payload written to audit_ledger.
type AuditEntry struct {
	TimestampUTC string
	TraceID      string
	SpanID       string
	SessionID    string
	ServerID     string
	ToolName     string
	ArgsSHA256   string
	Decision     string
	ErrorCode    int
	RiskLevel    string
	TaintFlags   uint32
	LatencyUs    int64
	ReasonCode   string
	Detail       string
}

// AuditRecord is a persisted row in audit_ledger with its hash chain fields.
type AuditRecord struct {
	Seq          int64  `json:"seq"`
	TimestampUTC string `json:"timestamp_utc"`
	TraceID      string `json:"trace_id"`
	SpanID       string `json:"span_id"`
	SessionID    string `json:"session_id"`
	ServerID     string `json:"server_id"`
	ToolName     string `json:"tool_name"`
	ArgsSHA256   string `json:"args_sha256"`
	Decision     string `json:"decision"`
	ErrorCode    int    `json:"error_code"`
	RiskLevel    string `json:"risk_level"`
	TaintFlags   uint32 `json:"taint_flags"`
	LatencyUs    int64  `json:"latency_us"`
	PrevHash     string `json:"prev_hash"`
	EntryHash    string `json:"entry_hash"`
	ReasonCode   string `json:"reason_code,omitempty"`
	Detail       string `json:"detail,omitempty"`
}

// AuditVerifyResult summarizes an audit ledger export or integrity verification.
type AuditVerifyResult struct {
	Valid    bool   `json:"valid"`
	Count    int64  `json:"count"`
	TailSeq  int64  `json:"tail_seq"`
	TailHash string `json:"tail_hash"`
}

// AuditVerifyError identifies the first corrupted sequence number and failure reason.
type AuditVerifyError struct {
	Seq    int64
	Reason string
}

func (e *AuditVerifyError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("seq=%d: %s", e.Seq, e.Reason)
}

func isValidAuditDecision(decision string) bool {
	switch decision {
	case DecisionAllow,
		DecisionDeny,
		DecisionHITLApprove,
		DecisionHITLDeny,
		DecisionKill,
		DecisionTaintCleared,
		DecisionRedacted,
		DecisionClassifierTimeout,
		DecisionSecretLeakAttempt:
		return true
	default:
		return false
	}
}

// IsAuditSyncRequired reports whether an audit entry must block for synchronous WAL commit.
func IsAuditSyncRequired(entry AuditEntry, forceSync bool) bool {
	if forceSync {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(entry.RiskLevel)) {
	case "medium", "high", "critical":
		return true
	}
	switch strings.TrimSpace(entry.Decision) {
	case DecisionDeny,
		DecisionHITLApprove,
		DecisionHITLDeny,
		DecisionKill,
		DecisionTaintCleared,
		DecisionSecretLeakAttempt:
		return true
	}
	return false
}

// truncateAuditDetail 将审计明细安全截断至 <= 512 字节且不破坏 UTF-8 字符边界。
func truncateAuditDetail(s string) string {
	if len(s) <= maxAuditDetailBytes {
		return s
	}
	n := maxAuditDetailBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// ComputeAuditEntryHash computes the SHA-256 hash chain entry using integer latency_us.
// 当 ReasonCode 与 Detail 均为空时严格保持既有 13 字段 canonical 拼接；否则追加扩展字段。
func ComputeAuditEntryHash(prevHash string, rec AuditRecord) string {
	canonical := fmt.Sprintf(
		"%d|%s|%s|%s|%s|%s|%s|%s|%s|%d|%s|%d|%d",
		rec.Seq, rec.TimestampUTC, rec.TraceID, rec.SpanID,
		rec.SessionID, rec.ServerID, rec.ToolName, rec.ArgsSHA256,
		rec.Decision, rec.ErrorCode, rec.RiskLevel, rec.TaintFlags, rec.LatencyUs,
	)
	if rec.ReasonCode != "" || rec.Detail != "" {
		canonical += "|" + rec.ReasonCode + "|" + rec.Detail
	}
	sum := sha256.Sum256([]byte(prevHash + "|" + canonical))
	return hex.EncodeToString(sum[:])
}

type syncAuditResult struct {
	rec AuditRecord
	err error
}

type syncAuditRequest struct {
	entry AuditEntry
	done  chan syncAuditResult
}

// AuditWriter serializes all writes to audit_ledger in a single goroutine with shared WAL group-commit.
type AuditWriter struct {
	store                *Store
	lowRiskFlushInterval time.Duration

	mu            sync.Mutex
	closing       bool
	closed        bool
	asyncPending  []AuditEntry
	syncPending   []syncAuditRequest
	rotatePending []rotateAuditRequest

	notifyCh chan struct{}
	doneCh   chan struct{}

	// Owned exclusively by writerLoop after initialization.
	lastSeq  int64
	lastHash string

	faultMu   sync.RWMutex
	faultHook func(batch []AuditEntry) error
}

// NewAuditWriter initializes an AuditWriter from the current audit_ledger tail and starts its writer goroutine.
func NewAuditWriter(st *Store, lowRiskFlushMs int) (*AuditWriter, error) {
	if st == nil || st.db == nil {
		return nil, errors.New("store: nil store")
	}
	if lowRiskFlushMs <= 0 {
		lowRiskFlushMs = defaultLowRiskFlushMs
	}

	var tailSeq int64
	var tailHash string
	err := st.db.QueryRow(`SELECT seq, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1`).Scan(&tailSeq, &tailHash)
	if errors.Is(err, sql.ErrNoRows) {
		ctx := context.Background()
		loaded := false
		if hasMeta, merr := st.hasTable(ctx, "audit_chain_meta"); merr != nil {
			return nil, merr
		} else if hasMeta {
			err = st.db.QueryRow(`SELECT last_seq, last_hash FROM audit_chain_meta WHERE id = 1`).Scan(&tailSeq, &tailHash)
			if err == nil {
				loaded = true
			} else if !errors.Is(err, sql.ErrNoRows) {
				return nil, fmt.Errorf("store: load audit_chain_meta tail: %w", err)
			}
		}
		if !loaded {
			if hasSegs, serr := st.hasTable(ctx, "audit_segments"); serr != nil {
				return nil, serr
			} else if hasSegs {
				err = st.db.QueryRow(`SELECT end_seq, tail_entry_hash FROM audit_segments ORDER BY segment_id DESC LIMIT 1`).Scan(&tailSeq, &tailHash)
				if err == nil {
					loaded = true
				} else if !errors.Is(err, sql.ErrNoRows) {
					return nil, fmt.Errorf("store: load audit_segments tail: %w", err)
				}
			}
		}
		if !loaded {
			tailSeq = 0
			tailHash = AuditGenesisHash
		}
	} else if err != nil {
		return nil, fmt.Errorf("store: load audit_ledger tail: %w", err)
	}

	w := &AuditWriter{
		store:                st,
		lowRiskFlushInterval: time.Duration(lowRiskFlushMs) * time.Millisecond,
		notifyCh:             make(chan struct{}, 1),
		doneCh:               make(chan struct{}),
		lastSeq:              tailSeq,
		lastHash:             tailHash,
	}
	go w.writerLoop()
	return w, nil
}

// SetFaultHook installs a test fault-injection hook invoked before committing each batch.
func (w *AuditWriter) SetFaultHook(fn func(batch []AuditEntry) error) {
	if w == nil {
		return
	}
	w.faultMu.Lock()
	w.faultHook = fn
	w.faultMu.Unlock()
}

func (w *AuditWriter) getFaultHook() func(batch []AuditEntry) error {
	w.faultMu.RLock()
	fn := w.faultHook
	w.faultMu.RUnlock()
	return fn
}

func (w *AuditWriter) signalWriter() {
	select {
	case w.notifyCh <- struct{}{}:
	default:
	}
}

// Record enqueues an audit entry, blocking for shared WAL group-commit when sync is required.
func (w *AuditWriter) Record(ctx context.Context, entry AuditEntry, forceSync bool) (AuditRecord, error) {
	if w == nil {
		return AuditRecord{}, errors.New("store: nil audit writer")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return AuditRecord{}, err
	}

	entry.Decision = strings.TrimSpace(entry.Decision)
	if !isValidAuditDecision(entry.Decision) {
		return AuditRecord{}, fmt.Errorf("store: invalid audit decision %q", entry.Decision)
	}
	if strings.TrimSpace(entry.TimestampUTC) == "" {
		entry.TimestampUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}
	entry.ReasonCode = strings.TrimSpace(entry.ReasonCode)
	entry.Detail = truncateAuditDetail(entry.Detail)

	isSync := IsAuditSyncRequired(entry, forceSync)

	w.mu.Lock()
	if w.closing || w.closed {
		w.mu.Unlock()
		return AuditRecord{}, ErrAuditWriterClosed
	}
	if !isSync {
		w.asyncPending = append(w.asyncPending, entry)
		w.mu.Unlock()
		w.signalWriter()
		return AuditRecord{}, nil
	}

	req := syncAuditRequest{
		entry: entry,
		done:  make(chan syncAuditResult, 1),
	}
	w.syncPending = append(w.syncPending, req)
	w.mu.Unlock()
	w.signalWriter()

	select {
	case res := <-req.done:
		return res.rec, res.err
	case <-ctx.Done():
		return AuditRecord{}, ctx.Err()
	}
}

// Close stops accepting new entries, drains and flushes all pending entries, and stops the writer goroutine.
func (w *AuditWriter) Close(ctx context.Context) error {
	if w == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closing = true
	w.mu.Unlock()
	w.signalWriter()

	select {
	case <-w.doneCh:
		w.mu.Lock()
		w.closed = true
		w.mu.Unlock()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *AuditWriter) writerLoop() {
	defer close(w.doneCh)

	var asyncTimer *time.Timer
	var asyncTimerC <-chan time.Time
	stopAsyncTimer := func() {
		if asyncTimer != nil {
			if !asyncTimer.Stop() {
				select {
				case <-asyncTimer.C:
				default:
				}
			}
			asyncTimer = nil
			asyncTimerC = nil
		}
	}
	defer stopAsyncTimer()

	for {
		w.mu.Lock()
		hasSync := len(w.syncPending) > 0
		asyncCount := len(w.asyncPending)
		hasRotate := len(w.rotatePending) > 0
		closing := w.closing
		w.mu.Unlock()

		if hasSync {
			stopAsyncTimer()
			if !closing {
				w.waitCoalesceWindow()
			}
			w.flushAllPending()
			continue
		}

		if hasRotate {
			stopAsyncTimer()
			w.flushAllPending()
			w.processPendingRotations()
			continue
		}

		if asyncCount > 0 {
			if closing || asyncCount >= asyncMaxBatch {
				stopAsyncTimer()
				w.flushAllPending()
				continue
			}
			if asyncTimer == nil {
				asyncTimer = time.NewTimer(w.lowRiskFlushInterval)
				asyncTimerC = asyncTimer.C
			}
			select {
			case <-w.notifyCh:
			case <-asyncTimerC:
				asyncTimer = nil
				asyncTimerC = nil
				w.flushAllPending()
			}
			continue
		}

		stopAsyncTimer()
		if closing {
			return
		}
		<-w.notifyCh
	}
}

func (w *AuditWriter) waitCoalesceWindow() {
	w.mu.Lock()
	ready := w.closing || len(w.syncPending) >= syncCoalesceFastBatch || len(w.syncPending)+len(w.asyncPending) >= syncCoalesceMaxBatch
	w.mu.Unlock()
	if ready {
		return
	}

	timer := time.NewTimer(syncCoalesceWindow)
	defer timer.Stop()

	for {
		select {
		case <-timer.C:
			return
		case <-w.notifyCh:
		}

		w.mu.Lock()
		ready = w.closing || len(w.syncPending) >= syncCoalesceFastBatch || len(w.syncPending)+len(w.asyncPending) >= syncCoalesceMaxBatch
		w.mu.Unlock()
		if ready {
			return
		}
	}
}

func (w *AuditWriter) flushAllPending() {
	w.mu.Lock()
	asyncBatch := w.asyncPending
	syncBatch := w.syncPending
	w.asyncPending = nil
	w.syncPending = nil
	w.mu.Unlock()

	total := len(asyncBatch) + len(syncBatch)
	if total == 0 {
		return
	}

	entries := make([]AuditEntry, 0, total)
	entries = append(entries, asyncBatch...)
	for i := range syncBatch {
		entries = append(entries, syncBatch[i].entry)
	}

	records := make([]AuditRecord, total)
	curSeq := w.lastSeq
	curHash := w.lastHash
	for i, e := range entries {
		curSeq++
		rec := AuditRecord{
			Seq:          curSeq,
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
			PrevHash:     curHash,
			ReasonCode:   strings.TrimSpace(e.ReasonCode),
			Detail:       truncateAuditDetail(e.Detail),
		}
		rec.EntryHash = ComputeAuditEntryHash(curHash, rec)
		records[i] = rec
		curHash = rec.EntryHash
	}

	if hook := w.getFaultHook(); hook != nil {
		if err := hook(entries); err != nil {
			failSyncWaiters(syncBatch, err)
			return
		}
	}

	txErr := w.store.withImmediateTx(context.Background(), func(conn *sql.Conn) error {
		if len(records) == 1 {
			r := &records[0]
			if _, err := conn.ExecContext(
				context.Background(),
				auditInsertSingleSQL,
				r.Seq, r.TimestampUTC, r.TraceID, r.SpanID, r.SessionID, r.ServerID, r.ToolName,
				r.ArgsSHA256, r.Decision, r.ErrorCode, r.RiskLevel, r.TaintFlags, r.LatencyUs,
				r.PrevHash, r.EntryHash, r.ReasonCode, r.Detail,
			); err != nil {
				return fmt.Errorf("store: insert audit seq=%d: %w", r.Seq, err)
			}
			return nil
		}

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

			if _, err := conn.ExecContext(context.Background(), b.String(), args...); err != nil {
				return fmt.Errorf("store: insert audit seq=%d..%d: %w", chunk[0].Seq, chunk[len(chunk)-1].Seq, err)
			}
		}
		return nil
	})
	if txErr != nil {
		failSyncWaiters(syncBatch, txErr)
		return
	}

	w.lastSeq = curSeq
	w.lastHash = curHash

	syncOffset := len(asyncBatch)
	for i := range syncBatch {
		syncBatch[i].done <- syncAuditResult{rec: records[syncOffset+i], err: nil}
	}
}

func failSyncWaiters(syncBatch []syncAuditRequest, err error) {
	for i := range syncBatch {
		syncBatch[i].done <- syncAuditResult{err: err}
	}
}

// ExportAuditJSONL streams sealed audit_segments (segment_id ASC) followed by active
// audit_ledger ordered by seq ASC as compact JSONL with integer latency_us.
func ExportAuditJSONL(ctx context.Context, st *Store, w io.Writer) (AuditVerifyResult, error) {
	rdb := st.readDB()
	if rdb == nil {
		return AuditVerifyResult{}, errors.New("store: nil store")
	}
	if w == nil {
		return AuditVerifyResult{}, errors.New("store: nil writer")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	segments, err := st.listAuditSegments(ctx)
	if err != nil {
		return AuditVerifyResult{}, err
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	res := AuditVerifyResult{
		Valid:    true,
		TailHash: AuditGenesisHash,
	}
	expectedSeq := int64(1)
	expectedPrevHash := AuditGenesisHash

	processRows := func(rows *sql.Rows, has17Cols bool) error {
		for rows.Next() {
			var rec AuditRecord
			if err := scanAuditRecordWithCols(rows, &rec, has17Cols); err != nil {
				return fmt.Errorf("store: scan audit_ledger row: %w", err)
			}

			if err := enc.Encode(&rec); err != nil {
				return fmt.Errorf("store: encode audit JSONL seq=%d: %w", rec.Seq, err)
			}

			if res.Valid {
				if rec.Seq != expectedSeq || rec.PrevHash != expectedPrevHash || rec.EntryHash != ComputeAuditEntryHash(expectedPrevHash, rec) {
					res.Valid = false
				} else {
					expectedSeq++
					expectedPrevHash = rec.EntryHash
				}
			}

			res.Count++
			res.TailSeq = rec.Seq
			res.TailHash = rec.EntryHash
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("store: iterate audit_ledger export: %w", err)
		}
		return nil
	}

	for _, seg := range segments {
		if err := st.withSegmentReadOnly(ctx, seg, func(segDB *sql.DB) error {
			selectSQL, has17Cols, serr := auditSelectAllSQLForDB(ctx, segDB)
			if serr != nil {
				return fmt.Errorf("store: inspect audit segment %d (%s) columns: %w", seg.SegmentID, seg.FilePath, serr)
			}
			rows, qerr := segDB.QueryContext(ctx, selectSQL)
			if qerr != nil {
				return fmt.Errorf("store: query audit segment %d (%s) for export: %w", seg.SegmentID, seg.FilePath, qerr)
			}
			defer func() { _ = rows.Close() }()
			return processRows(rows, has17Cols)
		}); err != nil {
			return AuditVerifyResult{}, err
		}
	}

	selectSQL, has17Cols, err := auditSelectAllSQLForDB(ctx, rdb)
	if err != nil {
		return AuditVerifyResult{}, fmt.Errorf("store: inspect audit_ledger columns for export: %w", err)
	}
	rows, err := rdb.QueryContext(ctx, selectSQL)
	if err != nil {
		return AuditVerifyResult{}, fmt.Errorf("store: query audit_ledger for export: %w", err)
	}
	defer func() { _ = rows.Close() }()

	if err := processRows(rows, has17Cols); err != nil {
		return AuditVerifyResult{}, err
	}

	return res, nil
}

// VerifyAuditDB verifies sequence contiguity, genesis/linked prev_hash, and entry_hash
// across all sealed audit_segments (segment_id ASC) and the active audit_ledger.
func VerifyAuditDB(ctx context.Context, st *Store) (AuditVerifyResult, error) {
	rdb := st.readDB()
	if rdb == nil {
		return AuditVerifyResult{}, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	segments, err := st.listAuditSegments(ctx)
	if err != nil {
		return AuditVerifyResult{}, err
	}

	res := AuditVerifyResult{
		Valid:    true,
		TailHash: AuditGenesisHash,
	}
	expectedSeq := int64(1)
	expectedPrevHash := AuditGenesisHash

	for _, seg := range segments {
		if seg.StartSeq != expectedSeq {
			return AuditVerifyResult{}, &AuditVerifyError{
				Seq:    expectedSeq,
				Reason: fmt.Sprintf("segment %d start_seq mismatch: got %d, want %d", seg.SegmentID, seg.StartSeq, expectedSeq),
			}
		}
		if seg.HeadPrevHash != expectedPrevHash {
			return AuditVerifyResult{}, &AuditVerifyError{
				Seq:    expectedSeq,
				Reason: fmt.Sprintf("segment %d head_prev_hash mismatch: got %q, want %q", seg.SegmentID, seg.HeadPrevHash, expectedPrevHash),
			}
		}
		if seg.EndSeq < seg.StartSeq || seg.RowCount != seg.EndSeq-seg.StartSeq+1 {
			return AuditVerifyResult{}, &AuditVerifyError{
				Seq:    expectedSeq,
				Reason: fmt.Sprintf("segment %d invalid range/count: start=%d end=%d row_count=%d", seg.SegmentID, seg.StartSeq, seg.EndSeq, seg.RowCount),
			}
		}

		var segCount int64
		if err := st.withSegmentReadOnly(ctx, seg, func(segDB *sql.DB) error {
			selectSQL, has17Cols, serr := auditSelectAllSQLForDB(ctx, segDB)
			if serr != nil {
				return &AuditVerifyError{
					Seq:    expectedSeq,
					Reason: fmt.Sprintf("inspect segment %d (%s) columns: %v", seg.SegmentID, seg.FilePath, serr),
				}
			}
			rows, qerr := segDB.QueryContext(ctx, selectSQL)
			if qerr != nil {
				return &AuditVerifyError{
					Seq:    expectedSeq,
					Reason: fmt.Sprintf("query segment %d (%s): %v", seg.SegmentID, seg.FilePath, qerr),
				}
			}
			defer func() { _ = rows.Close() }()

			for rows.Next() {
				var rec AuditRecord
				if err := scanAuditRecordWithCols(rows, &rec, has17Cols); err != nil {
					return fmt.Errorf("store: scan audit segment %d row: %w", seg.SegmentID, err)
				}
				if err := verifyAuditChainStep(rec, expectedSeq, expectedPrevHash); err != nil {
					return err
				}
				expectedSeq++
				expectedPrevHash = rec.EntryHash
				segCount++
				res.Count++
				res.TailSeq = rec.Seq
				res.TailHash = rec.EntryHash
			}
			if err := rows.Err(); err != nil {
				return fmt.Errorf("store: iterate audit segment %d verify: %w", seg.SegmentID, err)
			}
			return nil
		}); err != nil {
			return AuditVerifyResult{}, err
		}

		if segCount != seg.RowCount {
			return AuditVerifyResult{}, &AuditVerifyError{
				Seq:    expectedSeq,
				Reason: fmt.Sprintf("segment %d row_count mismatch: got %d rows, metadata says %d", seg.SegmentID, segCount, seg.RowCount),
			}
		}
		if res.TailSeq != seg.EndSeq {
			return AuditVerifyResult{}, &AuditVerifyError{
				Seq:    expectedSeq,
				Reason: fmt.Sprintf("segment %d end_seq mismatch: got %d, metadata says %d", seg.SegmentID, res.TailSeq, seg.EndSeq),
			}
		}
		if expectedPrevHash != seg.TailEntryHash {
			return AuditVerifyResult{}, &AuditVerifyError{
				Seq:    seg.EndSeq,
				Reason: fmt.Sprintf("segment %d tail_entry_hash mismatch: got %q, metadata says %q", seg.SegmentID, expectedPrevHash, seg.TailEntryHash),
			}
		}
	}

	selectSQL, has17Cols, err := auditSelectAllSQLForDB(ctx, rdb)
	if err != nil {
		return AuditVerifyResult{}, fmt.Errorf("store: inspect audit_ledger columns for verify: %w", err)
	}
	rows, err := rdb.QueryContext(ctx, selectSQL)
	if err != nil {
		return AuditVerifyResult{}, fmt.Errorf("store: query audit_ledger for verify: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var rec AuditRecord
		if err := scanAuditRecordWithCols(rows, &rec, has17Cols); err != nil {
			return AuditVerifyResult{}, fmt.Errorf("store: scan audit_ledger row: %w", err)
		}

		if err := verifyAuditChainStep(rec, expectedSeq, expectedPrevHash); err != nil {
			return AuditVerifyResult{}, err
		}

		expectedSeq++
		expectedPrevHash = rec.EntryHash
		res.Count++
		res.TailSeq = rec.Seq
		res.TailHash = rec.EntryHash
	}
	if err := rows.Err(); err != nil {
		return AuditVerifyResult{}, fmt.Errorf("store: iterate audit_ledger verify: %w", err)
	}

	return res, nil
}

// VerifyAuditJSONL verifies an exported JSONL audit stream including strict integer latency_us tokens.
func VerifyAuditJSONL(r io.Reader) (AuditVerifyResult, error) {
	if r == nil {
		return AuditVerifyResult{}, errors.New("store: nil reader")
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxJSONLLineBytes)

	res := AuditVerifyResult{
		Valid:    true,
		TailHash: AuditGenesisHash,
	}
	expectedSeq := int64(1)
	expectedPrevHash := AuditGenesisHash

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		rec, err := parseStrictAuditJSONLLine(line, expectedSeq)
		if err != nil {
			return AuditVerifyResult{}, err
		}

		if err := verifyAuditChainStep(rec, expectedSeq, expectedPrevHash); err != nil {
			return AuditVerifyResult{}, err
		}

		expectedSeq++
		expectedPrevHash = rec.EntryHash
		res.Count++
		res.TailSeq = rec.Seq
		res.TailHash = rec.EntryHash
	}
	if err := scanner.Err(); err != nil {
		return AuditVerifyResult{}, fmt.Errorf("store: scan audit JSONL: %w", err)
	}

	return res, nil
}

func verifyAuditChainStep(rec AuditRecord, expectedSeq int64, expectedPrevHash string) error {
	if rec.Seq != expectedSeq {
		return &AuditVerifyError{
			Seq:    expectedSeq,
			Reason: fmt.Sprintf("missing or out-of-order seq=%d (got seq=%d)", expectedSeq, rec.Seq),
		}
	}
	if rec.PrevHash != expectedPrevHash {
		return &AuditVerifyError{
			Seq:    rec.Seq,
			Reason: fmt.Sprintf("prev_hash mismatch: got %q, want %q", rec.PrevHash, expectedPrevHash),
		}
	}
	wantHash := ComputeAuditEntryHash(expectedPrevHash, rec)
	if rec.EntryHash != wantHash {
		return &AuditVerifyError{
			Seq:    rec.Seq,
			Reason: fmt.Sprintf("entry_hash mismatch: got %q, want %q", rec.EntryHash, wantHash),
		}
	}
	return nil
}

func parseStrictAuditJSONLLine(line []byte, expectedSeq int64) (AuditRecord, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	var rawFields map[string]json.RawMessage
	if err := dec.Decode(&rawFields); err != nil {
		return AuditRecord{}, &AuditVerifyError{
			Seq:    expectedSeq,
			Reason: fmt.Sprintf("malformed JSON line: %v", err),
		}
	}
	if rawFields == nil {
		return AuditRecord{}, &AuditVerifyError{
			Seq:    expectedSeq,
			Reason: "malformed JSON line: expected object",
		}
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return AuditRecord{}, &AuditVerifyError{
			Seq:    expectedSeq,
			Reason: "unexpected trailing JSON token on line",
		}
	}

	errSeq := expectedSeq
	if rawSeq, ok := rawFields["seq"]; ok {
		if parsedSeq, ok := parseStrictInt64Token(rawSeq); ok && parsedSeq > 0 {
			errSeq = parsedSeq
		}
	}

	rawLatency, ok := rawFields["latency_us"]
	if !ok {
		return AuditRecord{}, &AuditVerifyError{
			Seq:    errSeq,
			Reason: "missing integer latency_us",
		}
	}
	if _, ok := parseStrictInt64Token(rawLatency); !ok {
		return AuditRecord{}, &AuditVerifyError{
			Seq:    errSeq,
			Reason: fmt.Sprintf("latency_us must be an integer JSON token, got %s", strings.TrimSpace(string(rawLatency))),
		}
	}

	if rawSeq, ok := rawFields["seq"]; !ok {
		return AuditRecord{}, &AuditVerifyError{Seq: expectedSeq, Reason: "missing integer seq"}
	} else if _, ok := parseStrictInt64Token(rawSeq); !ok {
		return AuditRecord{}, &AuditVerifyError{Seq: expectedSeq, Reason: fmt.Sprintf("seq must be an integer JSON token, got %s", strings.TrimSpace(string(rawSeq)))}
	}

	var rec AuditRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		return AuditRecord{}, &AuditVerifyError{
			Seq:    errSeq,
			Reason: fmt.Sprintf("unmarshal audit record: %v", err),
		}
	}
	return rec, nil
}

func parseStrictInt64Token(raw json.RawMessage) (int64, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 && c == '-' {
			if len(s) == 1 {
				return 0, false
			}
			continue
		}
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
