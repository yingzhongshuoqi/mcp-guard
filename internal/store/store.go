package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	ServerID       string `json:"server_id"`
	ToolName       string `json:"tool_name"`
	PinHash        string `json:"pin_hash"`
	SchemaSnapshot string `json:"schema_snapshot"`
	Status         string `json:"status"`
	FirstSeenAt    int64  `json:"first_seen_at"`
	UpdatedAt      int64  `json:"updated_at"`
	Drifted        bool   `json:"drifted,omitempty"`
}

// PinVerifyInput represents a single tool definition hash to verify/persist.
type PinVerifyInput struct {
	ToolName       string `json:"tool_name"`
	PinHash        string `json:"pin_hash"`
	SchemaSnapshot string `json:"schema_snapshot"`
}

// Store provides Daemon-exclusive single-writer WAL SQLite persistence for tool_pins.
type Store struct {
	db *sql.DB
}

const toolPinsDDL = `
CREATE TABLE IF NOT EXISTS tool_pins (
    server_id       TEXT NOT NULL,
    tool_name       TEXT NOT NULL,
    pin_hash        TEXT NOT NULL,
    schema_snapshot TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('PENDING_TRUST', 'TRUSTED', 'DRIFT_BLOCKED')),
    first_seen_at   INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    PRIMARY KEY (server_id, tool_name)
);`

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

	isMemory := trimmedPath == ":memory:" || strings.Contains(trimmedPath, "mode=memory")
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

	return &Store{db: db}, nil
}

// Close closes the underlying SQLite database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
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
			var existingHash, existingSnapshot, existingStatus string
			var firstSeenAt, updatedAt int64

			row := conn.QueryRowContext(
				ctx,
				`SELECT pin_hash, schema_snapshot, status, first_seen_at, updated_at
				 FROM tool_pins
				 WHERE server_id = ? AND tool_name = ?`,
				serverID, item.ToolName,
			)
			scanErr := row.Scan(&existingHash, &existingSnapshot, &existingStatus, &firstSeenAt, &updatedAt)
			if errors.Is(scanErr, sql.ErrNoRows) {
				status := PinStatusPendingTrust
				if trustOnFirstUse {
					status = PinStatusTrusted
				}
				if _, err := conn.ExecContext(
					ctx,
					`INSERT INTO tool_pins (server_id, tool_name, pin_hash, schema_snapshot, status, first_seen_at, updated_at)
					 VALUES (?, ?, ?, ?, ?, ?, ?)`,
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
					ServerID:       serverID,
					ToolName:       item.ToolName,
					PinHash:        existingHash,
					SchemaSnapshot: existingSnapshot,
					Status:         existingStatus,
					FirstSeenAt:    firstSeenAt,
					UpdatedAt:      updatedAt,
					Drifted:        existingStatus == PinStatusDriftBlocked,
				})
				continue
			}

			// Hash mismatch -> DRIFT_BLOCKED; store latest hash/snapshot so --force can re-anchor after inspection.
			if _, err := conn.ExecContext(
				ctx,
				`UPDATE tool_pins
				 SET pin_hash = ?, schema_snapshot = ?, status = ?, updated_at = ?
				 WHERE server_id = ? AND tool_name = ?`,
				item.PinHash, item.SchemaSnapshot, PinStatusDriftBlocked, now, serverID, item.ToolName,
			); err != nil {
				return fmt.Errorf("store: update drift tool_pin (%s/%s): %w", serverID, item.ToolName, err)
			}
			results = append(results, ToolPin{
				ServerID:       serverID,
				ToolName:       item.ToolName,
				PinHash:        item.PinHash,
				SchemaSnapshot: item.SchemaSnapshot,
				Status:         PinStatusDriftBlocked,
				FirstSeenAt:    firstSeenAt,
				UpdatedAt:      now,
				Drifted:        true,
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
					`UPDATE tool_pins SET status = ?, updated_at = ?
					 WHERE server_id = ? AND status IN (?, ?)`,
					PinStatusTrusted, now, serverID, PinStatusPendingTrust, PinStatusDriftBlocked,
				)
			} else {
				res, err = conn.ExecContext(
					ctx,
					`UPDATE tool_pins SET status = ?, updated_at = ?
					 WHERE server_id = ? AND tool_name = ? AND status IN (?, ?)`,
					PinStatusTrusted, now, serverID, toolName, PinStatusPendingTrust, PinStatusDriftBlocked,
				)
			}
		} else {
			if toolName == "" {
				res, err = conn.ExecContext(
					ctx,
					`UPDATE tool_pins SET status = ?, updated_at = ?
					 WHERE server_id = ? AND status = ?`,
					PinStatusTrusted, now, serverID, PinStatusPendingTrust,
				)
			} else {
				res, err = conn.ExecContext(
					ctx,
					`UPDATE tool_pins SET status = ?, updated_at = ?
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
	if s == nil || s.db == nil {
		return nil, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	serverID = strings.TrimSpace(serverID)
	var (
		rows *sql.Rows
		err  error
	)
	if serverID == "" {
		rows, err = s.db.QueryContext(
			ctx,
			`SELECT server_id, tool_name, pin_hash, schema_snapshot, status, first_seen_at, updated_at
			 FROM tool_pins
			 ORDER BY server_id ASC, tool_name ASC`,
		)
	} else {
		rows, err = s.db.QueryContext(
			ctx,
			`SELECT server_id, tool_name, pin_hash, schema_snapshot, status, first_seen_at, updated_at
			 FROM tool_pins
			 WHERE server_id = ?
			 ORDER BY tool_name ASC`,
			serverID,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("store: list tool_pins: %w", err)
	}
	defer func() { _ = rows.Close() }()

	pins := make([]ToolPin, 0)
	for rows.Next() {
		var p ToolPin
		if err := rows.Scan(&p.ServerID, &p.ToolName, &p.PinHash, &p.SchemaSnapshot, &p.Status, &p.FirstSeenAt, &p.UpdatedAt); err != nil {
			return nil, fmt.Errorf("store: scan tool_pin: %w", err)
		}
		p.Drifted = p.Status == PinStatusDriftBlocked
		pins = append(pins, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate tool_pins: %w", err)
	}
	return pins, nil
}
