package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const sessionTaintDDL = `
CREATE TABLE IF NOT EXISTS session_taint (
    session_id   TEXT PRIMARY KEY,
    taint_level  INTEGER NOT NULL DEFAULT 0,
    taint_epoch  INTEGER NOT NULL DEFAULT 0,
    sources_json TEXT NOT NULL DEFAULT '[]',
    taint_reason TEXT NOT NULL DEFAULT '',
    updated_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_session_taint_expires ON session_taint(expires_at);`

// SessionTaintRecord represents a persisted session taint state row in SQLite.
type SessionTaintRecord struct {
	SessionID   string   `json:"session_id"`
	TaintLevel  uint32   `json:"taint_level"`
	TaintEpoch  int64    `json:"taint_epoch"`
	Sources     []string `json:"sources"`
	TaintReason string   `json:"taint_reason"`
	UpdatedAt   int64    `json:"updated_at"`
	ExpiresAt   int64    `json:"expires_at"`
}

func (s *Store) hasSessionTaintTable(ctx context.Context) (bool, error) {
	rdb := s.readDB()
	if rdb == nil {
		return false, errors.New("store: nil store")
	}
	var name string
	err := rdb.QueryRowContext(
		ctx,
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'session_taint'`,
	).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: check session_taint table: %w", err)
	}
	return name == "session_taint", nil
}

// SaveSessionTaint atomically persists or updates a session's taint record inside a
// BEGIN IMMEDIATE transaction without allowing TaintEpoch regression.
func (s *Store) SaveSessionTaint(ctx context.Context, rec SessionTaintRecord) error {
	if s == nil || s.db == nil {
		return errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	rec.SessionID = strings.TrimSpace(rec.SessionID)
	if rec.SessionID == "" {
		return errors.New("store: session_id cannot be empty")
	}
	if rec.TaintEpoch < 0 {
		return fmt.Errorf("store: taint_epoch must be >= 0, got %d", rec.TaintEpoch)
	}
	if rec.ExpiresAt < 0 {
		return fmt.Errorf("store: expires_at must be >= 0, got %d", rec.ExpiresAt)
	}
	if rec.UpdatedAt <= 0 {
		rec.UpdatedAt = time.Now().UnixMilli()
	}

	sourcesJSON := marshalStringSliceJSON(rec.Sources)

	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(
			ctx,
			`INSERT INTO session_taint (
			     session_id, taint_level, taint_epoch, sources_json, taint_reason, updated_at, expires_at
			 ) VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(session_id) DO UPDATE SET
			     taint_level  = excluded.taint_level,
			     taint_epoch  = excluded.taint_epoch,
			     sources_json = excluded.sources_json,
			     taint_reason = excluded.taint_reason,
			     updated_at   = excluded.updated_at,
			     expires_at   = excluded.expires_at
			 WHERE excluded.taint_epoch >= session_taint.taint_epoch`,
			rec.SessionID,
			int64(rec.TaintLevel),
			rec.TaintEpoch,
			sourcesJSON,
			rec.TaintReason,
			rec.UpdatedAt,
			rec.ExpiresAt,
		); err != nil {
			return fmt.Errorf("store: save session_taint (%s): %w", rec.SessionID, err)
		}
		return nil
	})
}

// LoadActiveSessionTaints returns currently active, non-expired tainted rows at nowMs.
func (s *Store) LoadActiveSessionTaints(ctx context.Context, nowMs int64) ([]SessionTaintRecord, error) {
	rdb := s.readDB()
	if rdb == nil {
		return nil, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	exists, err := s.hasSessionTaintTable(ctx)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []SessionTaintRecord{}, nil
	}

	rows, err := rdb.QueryContext(
		ctx,
		`SELECT session_id, taint_level, taint_epoch, sources_json, taint_reason, updated_at, expires_at
		 FROM session_taint
		 WHERE (taint_level > 0 OR sources_json != '[]') AND (expires_at = 0 OR expires_at > ?)
		 ORDER BY session_id ASC`,
		nowMs,
	)
	if err != nil {
		return nil, fmt.Errorf("store: load active session_taint: %w", err)
	}
	defer func() { _ = rows.Close() }()

	return scanSessionTaintRows(rows)
}

// LoadAllSessionTaintsForRestore returns all session_taint rows so the daemon can restore
// monotonic taint_epoch across restarts even for cleared or TTL-expired rows.
// Any row whose expires_at has elapsed at nowMs is normalized to untainted while preserving taint_epoch.
func (s *Store) LoadAllSessionTaintsForRestore(ctx context.Context, nowMs int64) ([]SessionTaintRecord, error) {
	rdb := s.readDB()
	if rdb == nil {
		return nil, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	exists, err := s.hasSessionTaintTable(ctx)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []SessionTaintRecord{}, nil
	}

	rows, err := rdb.QueryContext(
		ctx,
		`SELECT session_id, taint_level, taint_epoch, sources_json, taint_reason, updated_at, expires_at
		 FROM session_taint
		 ORDER BY session_id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: load session_taint for restore: %w", err)
	}
	defer func() { _ = rows.Close() }()

	recs, err := scanSessionTaintRows(rows)
	if err != nil {
		return nil, err
	}
	for i := range recs {
		if recs[i].ExpiresAt > 0 && nowMs >= recs[i].ExpiresAt {
			recs[i].TaintLevel = 0
			recs[i].Sources = []string{}
			recs[i].TaintReason = ""
			recs[i].ExpiresAt = 0
		}
	}
	return recs, nil
}

func scanSessionTaintRows(rows *sql.Rows) ([]SessionTaintRecord, error) {
	out := make([]SessionTaintRecord, 0)
	for rows.Next() {
		var (
			rec         SessionTaintRecord
			taintLevel  int64
			sourcesJSON string
		)
		if err := rows.Scan(
			&rec.SessionID,
			&taintLevel,
			&rec.TaintEpoch,
			&sourcesJSON,
			&rec.TaintReason,
			&rec.UpdatedAt,
			&rec.ExpiresAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan session_taint: %w", err)
		}
		if taintLevel < 0 {
			taintLevel = 0
		}
		rec.TaintLevel = uint32(taintLevel)
		rec.Sources = unmarshalStringSliceJSON(sourcesJSON)
		if rec.Sources == nil {
			rec.Sources = []string{}
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate session_taint: %w", err)
	}
	return out, nil
}

// GetSessionTaint retrieves a single non-expired session_taint row at nowMs.
func (s *Store) GetSessionTaint(ctx context.Context, sessionID string, nowMs int64) (SessionTaintRecord, bool, error) {
	rdb := s.readDB()
	if rdb == nil {
		return SessionTaintRecord{}, false, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return SessionTaintRecord{}, false, errors.New("store: session_id cannot be empty")
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	exists, err := s.hasSessionTaintTable(ctx)
	if err != nil {
		return SessionTaintRecord{}, false, err
	}
	if !exists {
		return SessionTaintRecord{}, false, nil
	}

	var (
		rec         SessionTaintRecord
		taintLevel  int64
		sourcesJSON string
	)
	err = rdb.QueryRowContext(
		ctx,
		`SELECT session_id, taint_level, taint_epoch, sources_json, taint_reason, updated_at, expires_at
		 FROM session_taint
		 WHERE session_id = ? AND (expires_at = 0 OR expires_at > ?)`,
		sessionID, nowMs,
	).Scan(
		&rec.SessionID,
		&taintLevel,
		&rec.TaintEpoch,
		&sourcesJSON,
		&rec.TaintReason,
		&rec.UpdatedAt,
		&rec.ExpiresAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionTaintRecord{}, false, nil
	}
	if err != nil {
		return SessionTaintRecord{}, false, fmt.Errorf("store: get session_taint (%s): %w", sessionID, err)
	}
	if taintLevel < 0 {
		taintLevel = 0
	}
	rec.TaintLevel = uint32(taintLevel)
	rec.Sources = unmarshalStringSliceJSON(sourcesJSON)
	if rec.Sources == nil {
		rec.Sources = []string{}
	}
	return rec, true, nil
}

// CleanupExpiredSessionTaints resets session_taint rows whose TTL has elapsed
// (expires_at > 0 && expires_at <= nowMs) while preserving monotonic taint_epoch.
func (s *Store) CleanupExpiredSessionTaints(ctx context.Context, nowMs int64) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	exists, err := s.hasSessionTaintTable(ctx)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}

	var affected int64
	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, execErr := conn.ExecContext(
			ctx,
			`UPDATE session_taint
			 SET taint_level = 0,
			     sources_json = '[]',
			     taint_reason = '',
			     expires_at = 0,
			     updated_at = ?
			 WHERE expires_at > 0 AND expires_at <= ?`,
			nowMs, nowMs,
		)
		if execErr != nil {
			return fmt.Errorf("store: cleanup expired session_taint: %w", execErr)
		}
		affected, execErr = res.RowsAffected()
		if execErr != nil {
			return fmt.Errorf("store: cleanup session_taint rows affected: %w", execErr)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return int(affected), nil
}
