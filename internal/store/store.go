package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	PinStatusPendingTrust = "PENDING_TRUST"
	PinStatusTrusted      = "TRUSTED"
	PinStatusDriftBlocked = "DRIFT_BLOCKED"
)

var (
	ErrDriftBlockedRequiresForce = errors.New("store: tool pin is DRIFT_BLOCKED; --force required")
	ErrPinNotFound               = errors.New("store: tool pin not found")
)

// ToolPin represents a persisted tool pin record in SQLite.
type ToolPin struct {
	ServerID           string `json:"server_id"`
	ToolName           string `json:"tool_name"`
	PinHash            string `json:"pin_hash"`
	SchemaSnapshot     string `json:"schema_snapshot"`
	PrevPinHash        string `json:"prev_pin_hash,omitempty"`
	PrevSchemaSnapshot string `json:"prev_schema_snapshot,omitempty"`
	Status             string `json:"status"`
	FirstSeenAt        int64  `json:"first_seen_at"`
	UpdatedAt          int64  `json:"updated_at"`
	Drifted            bool   `json:"drifted,omitempty"`
	AutoRefreshed      bool   `json:"auto_refreshed,omitempty"`
}

// PinVerifyInput represents a single tool definition hash to verify/persist.
type PinVerifyInput struct {
	ToolName       string `json:"tool_name"`
	PinHash        string `json:"pin_hash"`
	SchemaSnapshot string `json:"schema_snapshot"`
	DriftAction    string `json:"drift_action,omitempty"` // "" | "auto_refresh" | "pending_trust"
}

// ScopedLease represents a persisted scoped HITL approval lease in SQLite.
type ScopedLease struct {
	LeaseID           string `json:"lease_id"`
	SessionID         string `json:"session_id"`
	ServerID          string `json:"server_id"`
	ToolName          string `json:"tool_name"`
	ArgScopeHash      string `json:"arg_scope_hash"`
	ScopeDescJSON     string `json:"scope_desc_json"`
	TaintEpochAtIssue int64  `json:"taint_epoch_at_issue"`
	RemainingCalls    int    `json:"remaining_calls"`
	ExpiresAt         int64  `json:"expires_at"`
	CreatedAt         int64  `json:"created_at"`
}

// Store provides Daemon-exclusive single-writer WAL SQLite persistence and a
// concurrent read-only WAL connection pool for non-blocking queries.
type Store struct {
	db     *sql.DB
	rodb   *sql.DB
	dbPath string
}

const toolPinsDDL = `
CREATE TABLE IF NOT EXISTS tool_pins (
    server_id            TEXT NOT NULL,
    tool_name            TEXT NOT NULL,
    pin_hash             TEXT NOT NULL,
    schema_snapshot      TEXT NOT NULL,
    prev_pin_hash        TEXT NOT NULL DEFAULT '',
    prev_schema_snapshot TEXT NOT NULL DEFAULT '',
    status               TEXT NOT NULL CHECK (status IN ('PENDING_TRUST', 'TRUSTED', 'DRIFT_BLOCKED')),
    first_seen_at        INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL,
    PRIMARY KEY (server_id, tool_name)
);`

const scopedLeasesDDL = `
CREATE TABLE IF NOT EXISTS scoped_leases (
    lease_id             TEXT PRIMARY KEY,
    session_id           TEXT NOT NULL,
    server_id            TEXT NOT NULL,
    tool_name            TEXT NOT NULL,
    arg_scope_hash       TEXT NOT NULL,
    scope_desc_json      TEXT NOT NULL,
    taint_epoch_at_issue INTEGER NOT NULL DEFAULT 0,
    remaining_calls      INTEGER NOT NULL CHECK (remaining_calls >= 0),
    expires_at           INTEGER NOT NULL,
    created_at           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_leases_lookup ON scoped_leases(session_id, server_id, tool_name, arg_scope_hash);`

const auditLedgerDDL = `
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
    entry_hash    TEXT NOT NULL,
    reason_code   TEXT NOT NULL DEFAULT '',
    detail        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_session_seq ON audit_ledger(session_id, seq);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_ledger(timestamp_utc);`

// Open initializes the SQLite WAL database at dbPath with single-writer serialization.
func Open(dbPath string, synchronous string) (*Store, error) {
	trimmedPath := strings.TrimSpace(dbPath)
	if trimmedPath == "" {
		return nil, errors.New("store: dbPath cannot be empty")
	}

	syncMode := strings.ToUpper(strings.TrimSpace(synchronous))
	if syncMode == "" {
		syncMode = "NORMAL"
	}
	if syncMode != "NORMAL" && syncMode != "FULL" {
		return nil, fmt.Errorf("store: invalid synchronous mode %q (expected NORMAL or FULL)", synchronous)
	}

	isMemory := trimmedPath == ":memory:" || strings.Contains(trimmedPath, ":memory:") || strings.Contains(trimmedPath, "mode=memory")
	dsn := trimmedPath
	if !isMemory && !strings.HasPrefix(trimmedPath, "file:") {
		dsn = filepath.Clean(trimmedPath)
		if err := os.MkdirAll(filepath.Dir(dsn), 0o700); err != nil {
			return nil, fmt.Errorf("store: create database directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite %q: %w", dsn, err)
	}

	// Single-writer connection pool serialization.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	var journalMode string
	if err := db.QueryRow("PRAGMA journal_mode = WAL;").Scan(&journalMode); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: set journal_mode=WAL: %w", err)
	}
	if !isMemory && !strings.EqualFold(journalMode, "wal") {
		_ = db.Close()
		return nil, fmt.Errorf("store: expected journal_mode=wal, got %q", journalMode)
	}

	if _, err := db.Exec(fmt.Sprintf("PRAGMA synchronous = %s;", syncMode)); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: set synchronous=%s: %w", syncMode, err)
	}
	if _, err := db.Exec("PRAGMA busy_timeout = 5000;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: set busy_timeout=5000: %w", err)
	}
	if _, err := db.Exec(toolPinsDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: create tool_pins table: %w", err)
	}
	if err := migrateToolPinsTable(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(scopedLeasesDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: create scoped_leases table: %w", err)
	}
	if _, err := db.Exec(auditLedgerDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: create audit_ledger table: %w", err)
	}
	if err := migrateAuditLedgerTable(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(auditSegmentsDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: create audit_segments table: %w", err)
	}
	if _, err := db.Exec(auditChainMetaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: create audit_chain_meta table: %w", err)
	}
	if _, err := db.Exec(policyObservationsDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: create policy_observations table: %w", err)
	}
	if _, err := db.Exec(sessionTaintDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: create session_taint table: %w", err)
	}

	var (
		rodb       *sql.DB
		storedPath string
	)
	if !isMemory {
		roDSN, resolvedPath, err := buildReadOnlyDSN(trimmedPath)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		storedPath = resolvedPath

		rodb, err = sql.Open("sqlite", roDSN)
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: open read-only pool %q: %w", roDSN, err)
		}
		rodb.SetMaxOpenConns(4)
		rodb.SetMaxIdleConns(4)
		if _, err := rodb.Exec("PRAGMA busy_timeout = 5000;"); err != nil {
			_ = rodb.Close()
			_ = db.Close()
			return nil, fmt.Errorf("store: set rodb busy_timeout=5000: %w", err)
		}
		if _, err := rodb.Exec("PRAGMA query_only = ON;"); err != nil {
			_ = rodb.Close()
			_ = db.Close()
			return nil, fmt.Errorf("store: set rodb query_only=ON: %w", err)
		}
		if err := rodb.Ping(); err != nil {
			_ = rodb.Close()
			_ = db.Close()
			return nil, fmt.Errorf("store: ping read-only pool %q: %w", roDSN, err)
		}
	}

	return &Store{db: db, rodb: rodb, dbPath: storedPath}, nil
}

func buildReadOnlyDSN(trimmedPath string) (roDSN string, dbPath string, err error) {
	if strings.HasPrefix(trimmedPath, "file:") {
		u, perr := url.Parse(trimmedPath)
		if perr != nil {
			return "", "", fmt.Errorf("store: parse sqlite URI %q: %w", trimmedPath, perr)
		}
		q := u.Query()
		q.Set("mode", "ro")
		u.RawQuery = q.Encode()

		rawPath := u.Path
		if rawPath == "" {
			rawPath = u.Opaque
		}
		if rawPath != "" {
			if len(rawPath) >= 3 && rawPath[0] == '/' && rawPath[2] == ':' {
				rawPath = rawPath[1:]
			}
			osPath := filepath.FromSlash(rawPath)
			if abs, aerr := filepath.Abs(osPath); aerr == nil {
				dbPath = abs
			} else {
				dbPath = osPath
			}
		}
		return u.String(), dbPath, nil
	}

	absPath, aerr := filepath.Abs(filepath.Clean(trimmedPath))
	if aerr != nil {
		return "", "", fmt.Errorf("store: resolve absolute path %q: %w", trimmedPath, aerr)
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
	return dsnURL.String(), absPath, nil
}

// OpenReadOnly opens an existing SQLite database in read-only mode (mode=ro, without immutable=1
// so live WAL frames remain visible) and skips WAL/DDL mutations so 0444 files succeed cleanly.
func OpenReadOnly(dbPath string) (*Store, error) {
	trimmedPath := strings.TrimSpace(dbPath)
	if trimmedPath == "" {
		return nil, errors.New("store: dbPath cannot be empty")
	}

	info, err := os.Stat(trimmedPath)
	if err != nil {
		return nil, fmt.Errorf("store: stat database %q: %w", trimmedPath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("store: database path %q is a directory", trimmedPath)
	}

	absPath, err := filepath.Abs(trimmedPath)
	if err != nil {
		return nil, fmt.Errorf("store: resolve absolute path %q: %w", trimmedPath, err)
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
		return nil, fmt.Errorf("store: open read-only sqlite %q: %w", dsnURL.String(), err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if _, err := db.Exec("PRAGMA busy_timeout = 5000;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: set read-only busy_timeout=5000: %w", err)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: ping read-only database %q: %w", trimmedPath, err)
	}

	return &Store{db: db, dbPath: absPath}, nil
}

func (s *Store) readDB() *sql.DB {
	if s == nil {
		return nil
	}
	if s.rodb != nil {
		return s.rodb
	}
	return s.db
}

func (s *Store) hasTable(ctx context.Context, tableName string) (bool, error) {
	rdb := s.readDB()
	if rdb == nil {
		return false, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var name string
	err := rdb.QueryRowContext(
		ctx,
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`,
		tableName,
	).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: check %s table: %w", tableName, err)
	}
	return name == tableName, nil
}

// Close closes the underlying SQLite read-only pool and writer database handle.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.rodb != nil {
		if err := s.rodb.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Store) withImmediateTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	if s == nil || s.db == nil {
		return errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("store: acquire sqlite connection: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("store: begin immediate: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	if err := fn(conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("store: commit: %w", err)
	}
	committed = true
	return nil
}

// VerifyBatch atomically verifies and records a batch of tool pins inside a single
// BEGIN IMMEDIATE transaction.
func (s *Store) VerifyBatch(ctx context.Context, serverID string, trustOnFirstUse bool, items []PinVerifyInput) ([]ToolPin, error) {
	serverID = strings.TrimSpace(serverID)
	if serverID == "" {
		return nil, errors.New("store: serverID cannot be empty")
	}
	if len(items) == 0 {
		return []ToolPin{}, nil
	}
	for i, item := range items {
		if strings.TrimSpace(item.ToolName) == "" {
			return nil, fmt.Errorf("store: items[%d].tool_name cannot be empty", i)
		}
		if strings.TrimSpace(item.PinHash) == "" {
			return nil, fmt.Errorf("store: items[%d].pin_hash cannot be empty", i)
		}
	}

	results := make([]ToolPin, 0, len(items))
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		now := time.Now().UnixMilli()

		for _, item := range items {
			var existingHash, existingSnapshot, existingPrevHash, existingPrevSnap, existingStatus string
			var firstSeenAt, updatedAt int64

			row := conn.QueryRowContext(
				ctx,
				`SELECT pin_hash, schema_snapshot, prev_pin_hash, prev_schema_snapshot, status, first_seen_at, updated_at
				 FROM tool_pins
				 WHERE server_id = ? AND tool_name = ?`,
				serverID, item.ToolName,
			)
			scanErr := row.Scan(&existingHash, &existingSnapshot, &existingPrevHash, &existingPrevSnap, &existingStatus, &firstSeenAt, &updatedAt)
			if errors.Is(scanErr, sql.ErrNoRows) {
				status := PinStatusPendingTrust
				if trustOnFirstUse {
					status = PinStatusTrusted
				}
				if _, err := conn.ExecContext(
					ctx,
					`INSERT INTO tool_pins (server_id, tool_name, pin_hash, schema_snapshot, prev_pin_hash, prev_schema_snapshot, status, first_seen_at, updated_at)
					 VALUES (?, ?, ?, ?, '', '', ?, ?, ?)`,
					serverID, item.ToolName, item.PinHash, item.SchemaSnapshot, status, now, now,
				); err != nil {
					return fmt.Errorf("store: insert tool_pin (%s/%s): %w", serverID, item.ToolName, err)
				}
				results = append(results, ToolPin{
					ServerID:       serverID,
					ToolName:       item.ToolName,
					PinHash:        item.PinHash,
					SchemaSnapshot: item.SchemaSnapshot,
					Status:         status,
					FirstSeenAt:    now,
					UpdatedAt:      now,
					Drifted:        false,
				})
				continue
			}
			if scanErr != nil {
				return fmt.Errorf("store: query tool_pin (%s/%s): %w", serverID, item.ToolName, scanErr)
			}

			if existingHash == item.PinHash {
				results = append(results, ToolPin{
					ServerID:           serverID,
					ToolName:           item.ToolName,
					PinHash:            existingHash,
					SchemaSnapshot:     existingSnapshot,
					PrevPinHash:        existingPrevHash,
					PrevSchemaSnapshot: existingPrevSnap,
					Status:             existingStatus,
					FirstSeenAt:        firstSeenAt,
					UpdatedAt:          updatedAt,
					Drifted:            existingStatus == PinStatusDriftBlocked,
				})
				continue
			}

			// Hash mismatch handling: auto_refresh (Level 0), pending_trust (Level 1), or DRIFT_BLOCKED (Level 2 / strict).
			driftAction := strings.ToLower(strings.TrimSpace(item.DriftAction))
			if driftAction == "auto_refresh" && existingStatus != PinStatusDriftBlocked {
				if _, err := conn.ExecContext(
					ctx,
					`UPDATE tool_pins
					 SET pin_hash = ?, schema_snapshot = ?, prev_pin_hash = '', prev_schema_snapshot = '', updated_at = ?
					 WHERE server_id = ? AND tool_name = ?`,
					item.PinHash, item.SchemaSnapshot, now, serverID, item.ToolName,
				); err != nil {
					return fmt.Errorf("store: auto-refresh tool_pin (%s/%s): %w", serverID, item.ToolName, err)
				}
				results = append(results, ToolPin{
					ServerID:       serverID,
					ToolName:       item.ToolName,
					PinHash:        item.PinHash,
					SchemaSnapshot: item.SchemaSnapshot,
					Status:         existingStatus,
					FirstSeenAt:    firstSeenAt,
					UpdatedAt:      now,
					Drifted:        false,
					AutoRefreshed:  true,
				})
				continue
			}

			if driftAction == "pending_trust" && existingStatus != PinStatusDriftBlocked {
				prevHash := existingHash
				prevSnap := existingSnapshot
				if existingStatus == PinStatusPendingTrust && existingPrevHash != "" {
					prevHash = existingPrevHash
					prevSnap = existingPrevSnap
				}
				if _, err := conn.ExecContext(
					ctx,
					`UPDATE tool_pins
					 SET pin_hash = ?, schema_snapshot = ?, prev_pin_hash = ?, prev_schema_snapshot = ?, status = ?, updated_at = ?
					 WHERE server_id = ? AND tool_name = ?`,
					item.PinHash, item.SchemaSnapshot, prevHash, prevSnap, PinStatusPendingTrust, now, serverID, item.ToolName,
				); err != nil {
					return fmt.Errorf("store: isolate pending_trust tool_pin (%s/%s): %w", serverID, item.ToolName, err)
				}
				results = append(results, ToolPin{
					ServerID:           serverID,
					ToolName:           item.ToolName,
					PinHash:            item.PinHash,
					SchemaSnapshot:     item.SchemaSnapshot,
					PrevPinHash:        prevHash,
					PrevSchemaSnapshot: prevSnap,
					Status:             PinStatusPendingTrust,
					FirstSeenAt:        firstSeenAt,
					UpdatedAt:          now,
					Drifted:            false,
				})
				continue
			}

			// Default / Level 2 -> DRIFT_BLOCKED; preserve last TRUSTED / pre-drift baseline across repeated drifts.
			prevHash := existingHash
			prevSnap := existingSnapshot
			if existingStatus == PinStatusDriftBlocked && existingPrevHash != "" {
				prevHash = existingPrevHash
				prevSnap = existingPrevSnap
			}
			if _, err := conn.ExecContext(
				ctx,
				`UPDATE tool_pins
				 SET pin_hash = ?, schema_snapshot = ?, prev_pin_hash = ?, prev_schema_snapshot = ?, status = ?, updated_at = ?
				 WHERE server_id = ? AND tool_name = ?`,
				item.PinHash, item.SchemaSnapshot, prevHash, prevSnap, PinStatusDriftBlocked, now, serverID, item.ToolName,
			); err != nil {
				return fmt.Errorf("store: update drift tool_pin (%s/%s): %w", serverID, item.ToolName, err)
			}
			results = append(results, ToolPin{
				ServerID:           serverID,
				ToolName:           item.ToolName,
				PinHash:            item.PinHash,
				SchemaSnapshot:     item.SchemaSnapshot,
				PrevPinHash:        prevHash,
				PrevSchemaSnapshot: prevSnap,
				Status:             PinStatusDriftBlocked,
				FirstSeenAt:        firstSeenAt,
				UpdatedAt:          now,
				Drifted:            true,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

// TrustToolPins promotes matching tool pins to TRUSTED inside a BEGIN IMMEDIATE transaction.
// When toolName is empty, it targets all tools belonging to serverID.
func (s *Store) TrustToolPins(ctx context.Context, serverID, toolName string, force bool) (int, error) {
	serverID = strings.TrimSpace(serverID)
	toolName = strings.TrimSpace(toolName)
	if serverID == "" {
		return 0, errors.New("store: serverID cannot be empty")
	}

	var updated int
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var (
			rows *sql.Rows
			err  error
		)
		if toolName == "" {
			rows, err = conn.QueryContext(ctx, `SELECT status FROM tool_pins WHERE server_id = ?`, serverID)
		} else {
			rows, err = conn.QueryContext(ctx, `SELECT status FROM tool_pins WHERE server_id = ? AND tool_name = ?`, serverID, toolName)
		}
		if err != nil {
			return fmt.Errorf("store: query pins for trust: %w", err)
		}

		var total, pendingCount, driftCount int
		for rows.Next() {
			var status string
			if err := rows.Scan(&status); err != nil {
				_ = rows.Close()
				return fmt.Errorf("store: scan pin status: %w", err)
			}
			total++
			switch status {
			case PinStatusPendingTrust:
				pendingCount++
			case PinStatusDriftBlocked:
				driftCount++
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: iterate pin statuses: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("store: close pin status rows: %w", err)
		}

		if total == 0 {
			return ErrPinNotFound
		}

		if !force {
			if toolName != "" && driftCount > 0 {
				return ErrDriftBlockedRequiresForce
			}
			if pendingCount == 0 && driftCount > 0 {
				return ErrDriftBlockedRequiresForce
			}
		}

		now := time.Now().UnixMilli()
		var res sql.Result
		if force {
			if toolName == "" {
				res, err = conn.ExecContext(
					ctx,
					`UPDATE tool_pins SET status = ?, prev_pin_hash = '', prev_schema_snapshot = '', updated_at = ?
					 WHERE server_id = ? AND status IN (?, ?)`,
					PinStatusTrusted, now, serverID, PinStatusPendingTrust, PinStatusDriftBlocked,
				)
			} else {
				res, err = conn.ExecContext(
					ctx,
					`UPDATE tool_pins SET status = ?, prev_pin_hash = '', prev_schema_snapshot = '', updated_at = ?
					 WHERE server_id = ? AND tool_name = ? AND status IN (?, ?)`,
					PinStatusTrusted, now, serverID, toolName, PinStatusPendingTrust, PinStatusDriftBlocked,
				)
			}
		} else {
			if toolName == "" {
				res, err = conn.ExecContext(
					ctx,
					`UPDATE tool_pins SET status = ?, prev_pin_hash = '', prev_schema_snapshot = '', updated_at = ?
					 WHERE server_id = ? AND status = ?`,
					PinStatusTrusted, now, serverID, PinStatusPendingTrust,
				)
			} else {
				res, err = conn.ExecContext(
					ctx,
					`UPDATE tool_pins SET status = ?, prev_pin_hash = '', prev_schema_snapshot = '', updated_at = ?
					 WHERE server_id = ? AND tool_name = ? AND status = ?`,
					PinStatusTrusted, now, serverID, toolName, PinStatusPendingTrust,
				)
			}
		}
		if err != nil {
			return fmt.Errorf("store: update trust status: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("store: rows affected: %w", err)
		}
		updated = int(affected)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return updated, nil
}

// ListToolPins returns persisted tool pins filtered by serverID (or all servers if serverID is empty).
func (s *Store) ListToolPins(ctx context.Context, serverID string) ([]ToolPin, error) {
	rdb := s.readDB()
	if rdb == nil {
		return nil, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	hasPrevCols, err := s.toolPinsHasPrevColumns(ctx)
	if err != nil {
		return nil, err
	}

	serverID = strings.TrimSpace(serverID)
	var rows *sql.Rows
	if hasPrevCols {
		if serverID == "" {
			rows, err = rdb.QueryContext(
				ctx,
				`SELECT server_id, tool_name, pin_hash, schema_snapshot, prev_pin_hash, prev_schema_snapshot, status, first_seen_at, updated_at
				 FROM tool_pins
				 ORDER BY server_id ASC, tool_name ASC`,
			)
		} else {
			rows, err = rdb.QueryContext(
				ctx,
				`SELECT server_id, tool_name, pin_hash, schema_snapshot, prev_pin_hash, prev_schema_snapshot, status, first_seen_at, updated_at
				 FROM tool_pins
				 WHERE server_id = ?
				 ORDER BY tool_name ASC`,
				serverID,
			)
		}
	} else {
		if serverID == "" {
			rows, err = rdb.QueryContext(
				ctx,
				`SELECT server_id, tool_name, pin_hash, schema_snapshot, status, first_seen_at, updated_at
				 FROM tool_pins
				 ORDER BY server_id ASC, tool_name ASC`,
			)
		} else {
			rows, err = rdb.QueryContext(
				ctx,
				`SELECT server_id, tool_name, pin_hash, schema_snapshot, status, first_seen_at, updated_at
				 FROM tool_pins
				 WHERE server_id = ?
				 ORDER BY tool_name ASC`,
				serverID,
			)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("store: list tool_pins: %w", err)
	}
	defer func() { _ = rows.Close() }()

	pins := make([]ToolPin, 0)
	for rows.Next() {
		var p ToolPin
		if hasPrevCols {
			if err := rows.Scan(&p.ServerID, &p.ToolName, &p.PinHash, &p.SchemaSnapshot, &p.PrevPinHash, &p.PrevSchemaSnapshot, &p.Status, &p.FirstSeenAt, &p.UpdatedAt); err != nil {
				return nil, fmt.Errorf("store: scan tool_pin: %w", err)
			}
		} else {
			if err := rows.Scan(&p.ServerID, &p.ToolName, &p.PinHash, &p.SchemaSnapshot, &p.Status, &p.FirstSeenAt, &p.UpdatedAt); err != nil {
				return nil, fmt.Errorf("store: scan tool_pin: %w", err)
			}
		}
		p.Drifted = p.Status == PinStatusDriftBlocked
		pins = append(pins, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate tool_pins: %w", err)
	}
	return pins, nil
}

func migrateToolPinsTable(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(tool_pins);")
	if err != nil {
		return fmt.Errorf("store: inspect tool_pins schema: %w", err)
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: scan tool_pins column info: %w", err)
		}
		cols[strings.ToLower(strings.TrimSpace(name))] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("store: iterate tool_pins column info: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("store: close tool_pins column info: %w", err)
	}

	if !cols["prev_pin_hash"] {
		if _, err := db.Exec(`ALTER TABLE tool_pins ADD COLUMN prev_pin_hash TEXT NOT NULL DEFAULT '';`); err != nil {
			return fmt.Errorf("store: add prev_pin_hash column: %w", err)
		}
	}
	if !cols["prev_schema_snapshot"] {
		if _, err := db.Exec(`ALTER TABLE tool_pins ADD COLUMN prev_schema_snapshot TEXT NOT NULL DEFAULT '';`); err != nil {
			return fmt.Errorf("store: add prev_schema_snapshot column: %w", err)
		}
	}
	return nil
}

func (s *Store) toolPinsHasPrevColumns(ctx context.Context) (bool, error) {
	rows, err := s.readDB().QueryContext(ctx, "PRAGMA table_info(tool_pins);")
	if err != nil {
		return false, fmt.Errorf("store: inspect tool_pins columns: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var hasPrevHash, hasPrevSnap bool
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			return false, fmt.Errorf("store: scan tool_pins column: %w", err)
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "prev_pin_hash":
			hasPrevHash = true
		case "prev_schema_snapshot":
			hasPrevSnap = true
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("store: iterate tool_pins columns: %w", err)
	}
	return hasPrevHash && hasPrevSnap, nil
}

// migrateAuditLedgerTable 幂等补齐旧版 15 列 audit_ledger 缺失的 reason_code 与 detail 列。
func migrateAuditLedgerTable(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(audit_ledger);")
	if err != nil {
		return fmt.Errorf("store: inspect audit_ledger schema: %w", err)
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: scan audit_ledger column info: %w", err)
		}
		cols[strings.ToLower(strings.TrimSpace(name))] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("store: iterate audit_ledger column info: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("store: close audit_ledger column info: %w", err)
	}

	if !cols["reason_code"] {
		if _, err := db.Exec(`ALTER TABLE audit_ledger ADD COLUMN reason_code TEXT NOT NULL DEFAULT '';`); err != nil {
			return fmt.Errorf("store: add reason_code column: %w", err)
		}
	}
	if !cols["detail"] {
		if _, err := db.Exec(`ALTER TABLE audit_ledger ADD COLUMN detail TEXT NOT NULL DEFAULT '';`); err != nil {
			return fmt.Errorf("store: add detail column: %w", err)
		}
	}
	return nil
}

// auditLedgerHasReasonColumns 检测当前数据库连接中的 audit_ledger 是否已包含 17 列扩展字段。
func auditLedgerHasReasonColumns(ctx context.Context, db *sql.DB) (bool, error) {
	if db == nil {
		return false, errors.New("store: nil db")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(audit_ledger);")
	if err != nil {
		return false, fmt.Errorf("store: inspect audit_ledger columns: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var hasReasonCode, hasDetail bool
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			return false, fmt.Errorf("store: scan audit_ledger column: %w", err)
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "reason_code":
			hasReasonCode = true
		case "detail":
			hasDetail = true
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("store: iterate audit_ledger columns: %w", err)
	}
	return hasReasonCode && hasDetail, nil
}

func generateLeaseID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("store: generate lease_id: %w", err)
	}
	return "lease_" + hex.EncodeToString(raw[:]), nil
}

// CreateScopedLease validates and inserts a new scoped lease inside a BEGIN IMMEDIATE transaction.
func (s *Store) CreateScopedLease(ctx context.Context, lease ScopedLease) (ScopedLease, error) {
	if s == nil || s.db == nil {
		return ScopedLease{}, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	lease.LeaseID = strings.TrimSpace(lease.LeaseID)
	lease.SessionID = strings.TrimSpace(lease.SessionID)
	lease.ServerID = strings.TrimSpace(lease.ServerID)
	lease.ToolName = strings.TrimSpace(lease.ToolName)
	lease.ArgScopeHash = strings.TrimSpace(lease.ArgScopeHash)
	lease.ScopeDescJSON = strings.TrimSpace(lease.ScopeDescJSON)

	if lease.SessionID == "" {
		return ScopedLease{}, errors.New("store: session_id cannot be empty")
	}
	if lease.ServerID == "" {
		return ScopedLease{}, errors.New("store: server_id cannot be empty")
	}
	if lease.ToolName == "" {
		return ScopedLease{}, errors.New("store: tool_name cannot be empty")
	}
	if lease.ArgScopeHash == "" {
		return ScopedLease{}, errors.New("store: arg_scope_hash cannot be empty")
	}
	if lease.ScopeDescJSON == "" {
		return ScopedLease{}, errors.New("store: scope_desc_json cannot be empty")
	}
	if lease.RemainingCalls < 1 {
		return ScopedLease{}, fmt.Errorf("store: remaining_calls must be >= 1, got %d", lease.RemainingCalls)
	}
	if lease.TaintEpochAtIssue < 0 {
		return ScopedLease{}, fmt.Errorf("store: taint_epoch_at_issue must be >= 0, got %d", lease.TaintEpochAtIssue)
	}

	if lease.LeaseID == "" {
		id, err := generateLeaseID()
		if err != nil {
			return ScopedLease{}, err
		}
		lease.LeaseID = id
	}
	if lease.CreatedAt == 0 {
		lease.CreatedAt = time.Now().UnixMilli()
	}
	if lease.ExpiresAt <= lease.CreatedAt {
		return ScopedLease{}, fmt.Errorf("store: expires_at (%d) must be > created_at (%d)", lease.ExpiresAt, lease.CreatedAt)
	}

	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(
			ctx,
			`INSERT INTO scoped_leases (
			     lease_id, session_id, server_id, tool_name, arg_scope_hash,
			     scope_desc_json, taint_epoch_at_issue, remaining_calls, expires_at, created_at
			 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			lease.LeaseID,
			lease.SessionID,
			lease.ServerID,
			lease.ToolName,
			lease.ArgScopeHash,
			lease.ScopeDescJSON,
			lease.TaintEpochAtIssue,
			lease.RemainingCalls,
			lease.ExpiresAt,
			lease.CreatedAt,
		); err != nil {
			return fmt.Errorf("store: insert scoped_lease %q: %w", lease.LeaseID, err)
		}
		return nil
	})
	if err != nil {
		return ScopedLease{}, err
	}
	return lease, nil
}

// ConsumeScopedLeaseByID atomically decrements remaining_calls by 1 for a specific lease_id
// using a single-statement UPDATE ... RETURNING query.
func (s *Store) ConsumeScopedLeaseByID(ctx context.Context, leaseID string, nowMs int64, currentTaintEpoch int64) (remainingCalls int, consumed bool, err error) {
	if s == nil || s.db == nil {
		return 0, false, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	leaseID = strings.TrimSpace(leaseID)
	if leaseID == "" {
		return 0, false, errors.New("store: lease_id cannot be empty")
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}

	var returnedID string
	err = s.db.QueryRowContext(
		ctx,
		`UPDATE scoped_leases
		 SET remaining_calls = remaining_calls - 1
		 WHERE lease_id = ?
		   AND remaining_calls > 0
		   AND expires_at > ?
		   AND taint_epoch_at_issue = ?
		 RETURNING lease_id, remaining_calls;`,
		leaseID, nowMs, currentTaintEpoch,
	).Scan(&returnedID, &remainingCalls)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("store: consume scoped_lease %q: %w", leaseID, err)
	}
	return remainingCalls, true, nil
}

// ConsumeScopedLease atomically finds and decrements an exact-scope matching lease
// in a single SQL statement using idx_leases_lookup.
func (s *Store) ConsumeScopedLease(ctx context.Context, sessionID, serverID, toolName, argScopeHash string, nowMs int64, currentTaintEpoch int64) (leaseID string, remainingCalls int, consumed bool, err error) {
	if s == nil || s.db == nil {
		return "", 0, false, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sessionID = strings.TrimSpace(sessionID)
	serverID = strings.TrimSpace(serverID)
	toolName = strings.TrimSpace(toolName)
	argScopeHash = strings.TrimSpace(argScopeHash)
	if sessionID == "" || serverID == "" || toolName == "" || argScopeHash == "" {
		return "", 0, false, errors.New("store: session_id, server_id, tool_name, and arg_scope_hash are required")
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}

	err = s.db.QueryRowContext(
		ctx,
		`UPDATE scoped_leases
		 SET remaining_calls = remaining_calls - 1
		 WHERE lease_id = (
		     SELECT lease_id FROM scoped_leases
		     WHERE session_id = ?
		       AND server_id = ?
		       AND tool_name = ?
		       AND arg_scope_hash = ?
		       AND remaining_calls > 0
		       AND expires_at > ?
		       AND taint_epoch_at_issue = ?
		     ORDER BY created_at ASC, lease_id ASC
		     LIMIT 1
		 )
		   AND remaining_calls > 0
		   AND expires_at > ?
		   AND taint_epoch_at_issue = ?
		 RETURNING lease_id, remaining_calls;`,
		sessionID, serverID, toolName, argScopeHash, nowMs, currentTaintEpoch,
		nowMs, currentTaintEpoch,
	).Scan(&leaseID, &remainingCalls)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, fmt.Errorf("store: consume scoped_lease (%s/%s/%s): %w", sessionID, serverID, toolName, err)
	}
	return leaseID, remainingCalls, true, nil
}

// FindActiveLeasesForTool returns active candidate leases matching (sessionID, serverID, toolName)
// at nowMs and currentTaintEpoch, ordered deterministically by created_at ASC, lease_id ASC.
func (s *Store) FindActiveLeasesForTool(ctx context.Context, sessionID, serverID, toolName string, nowMs int64, currentTaintEpoch int64) ([]ScopedLease, error) {
	rdb := s.readDB()
	if rdb == nil {
		return nil, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sessionID = strings.TrimSpace(sessionID)
	serverID = strings.TrimSpace(serverID)
	toolName = strings.TrimSpace(toolName)
	if sessionID == "" || serverID == "" || toolName == "" {
		return nil, errors.New("store: session_id, server_id, and tool_name are required")
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}

	rows, err := rdb.QueryContext(
		ctx,
		`SELECT lease_id, session_id, server_id, tool_name, arg_scope_hash,
		        scope_desc_json, taint_epoch_at_issue, remaining_calls, expires_at, created_at
		 FROM scoped_leases
		 WHERE session_id = ?
		   AND server_id = ?
		   AND tool_name = ?
		   AND remaining_calls > 0
		   AND expires_at > ?
		   AND taint_epoch_at_issue = ?
		 ORDER BY created_at ASC, lease_id ASC`,
		sessionID, serverID, toolName, nowMs, currentTaintEpoch,
	)
	if err != nil {
		return nil, fmt.Errorf("store: find active leases: %w", err)
	}
	defer func() { _ = rows.Close() }()

	leases := make([]ScopedLease, 0)
	for rows.Next() {
		var l ScopedLease
		if err := rows.Scan(
			&l.LeaseID, &l.SessionID, &l.ServerID, &l.ToolName, &l.ArgScopeHash,
			&l.ScopeDescJSON, &l.TaintEpochAtIssue, &l.RemainingCalls, &l.ExpiresAt, &l.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan scoped_lease: %w", err)
		}
		leases = append(leases, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate active leases: %w", err)
	}
	return leases, nil
}

// RevokeSessionLeases sets remaining_calls = 0 for all active leases belonging to sessionID.
func (s *Store) RevokeSessionLeases(ctx context.Context, sessionID string) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return 0, errors.New("store: session_id cannot be empty")
	}

	var affected int64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(
			ctx,
			`UPDATE scoped_leases SET remaining_calls = 0 WHERE session_id = ? AND remaining_calls > 0`,
			sessionID,
		)
		if err != nil {
			return fmt.Errorf("store: revoke session leases: %w", err)
		}
		affected, err = res.RowsAffected()
		if err != nil {
			return fmt.Errorf("store: revoke rows affected: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return int(affected), nil
}

// RevokeAllActiveLeases atomically sets remaining_calls = 0 for all active leases
// across all sessions in a single UPDATE statement inside an immediate transaction.
func (s *Store) RevokeAllActiveLeases(ctx context.Context) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var affected int64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(
			ctx,
			`UPDATE scoped_leases SET remaining_calls = 0 WHERE remaining_calls > 0`,
		)
		if err != nil {
			return fmt.Errorf("store: revoke all active leases: %w", err)
		}
		affected, err = res.RowsAffected()
		if err != nil {
			return fmt.Errorf("store: revoke all rows affected: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return int(affected), nil
}

// CleanupExpiredLeases deletes leases that have expired (expires_at <= nowMs) or are exhausted (remaining_calls <= 0).
func (s *Store) CleanupExpiredLeases(ctx context.Context, nowMs int64) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}

	var affected int64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(
			ctx,
			`DELETE FROM scoped_leases WHERE expires_at <= ? OR remaining_calls <= 0`,
			nowMs,
		)
		if err != nil {
			return fmt.Errorf("store: cleanup expired leases: %w", err)
		}
		affected, err = res.RowsAffected()
		if err != nil {
			return fmt.Errorf("store: cleanup rows affected: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return int(affected), nil
}

// ListScopedLeases returns persisted scoped leases filtered by sessionID (or all sessions if empty).
func (s *Store) ListScopedLeases(ctx context.Context, sessionID string) ([]ScopedLease, error) {
	rdb := s.readDB()
	if rdb == nil {
		return nil, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sessionID = strings.TrimSpace(sessionID)

	var (
		rows *sql.Rows
		err  error
	)
	if sessionID == "" {
		rows, err = rdb.QueryContext(
			ctx,
			`SELECT lease_id, session_id, server_id, tool_name, arg_scope_hash,
			        scope_desc_json, taint_epoch_at_issue, remaining_calls, expires_at, created_at
			 FROM scoped_leases
			 ORDER BY created_at ASC, lease_id ASC`,
		)
	} else {
		rows, err = rdb.QueryContext(
			ctx,
			`SELECT lease_id, session_id, server_id, tool_name, arg_scope_hash,
			        scope_desc_json, taint_epoch_at_issue, remaining_calls, expires_at, created_at
			 FROM scoped_leases
			 WHERE session_id = ?
			 ORDER BY created_at ASC, lease_id ASC`,
			sessionID,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("store: list scoped_leases: %w", err)
	}
	defer func() { _ = rows.Close() }()

	leases := make([]ScopedLease, 0)
	for rows.Next() {
		var l ScopedLease
		if err := rows.Scan(
			&l.LeaseID, &l.SessionID, &l.ServerID, &l.ToolName, &l.ArgScopeHash,
			&l.ScopeDescJSON, &l.TaintEpochAtIssue, &l.RemainingCalls, &l.ExpiresAt, &l.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan scoped_lease: %w", err)
		}
		leases = append(leases, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate scoped_leases: %w", err)
	}
	return leases, nil
}
