package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestStoreW2_LegacyV01MigrationAndReadOnlyCompatibility(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy-v01.db")

	// Create a v0.1 SQLite DB without prev_pin_hash / prev_schema_snapshot.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open legacy: %v", err)
	}
	if _, err := rawDB.Exec(`
		PRAGMA journal_mode = WAL;
		CREATE TABLE tool_pins (
			server_id       TEXT NOT NULL,
			tool_name       TEXT NOT NULL,
			pin_hash        TEXT NOT NULL,
			schema_snapshot TEXT NOT NULL,
			status          TEXT NOT NULL CHECK (status IN ('PENDING_TRUST', 'TRUSTED', 'DRIFT_BLOCKED')),
			first_seen_at   INTEGER NOT NULL,
			updated_at      INTEGER NOT NULL,
			PRIMARY KEY (server_id, tool_name)
		);
		INSERT INTO tool_pins (server_id, tool_name, pin_hash, schema_snapshot, status, first_seen_at, updated_at)
		VALUES ('fs', 'read_file', 'hash-v1', '{"name":"read_file","description":"v1"}', 'TRUSTED', 1000, 1000);
	`); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed legacy v0.1 DB: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close legacy DB: %v", err)
	}

	// OpenReadOnly + ListToolPins MUST succeed on legacy v0.1 DB without mutating schema.
	ro, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly on legacy v0.1 DB: %v", err)
	}
	roPins, err := ro.ListToolPins(context.Background(), "")
	if err != nil {
		_ = ro.Close()
		t.Fatalf("ListToolPins on legacy v0.1 DB: %v", err)
	}
	if len(roPins) != 1 || roPins[0].PinHash != "hash-v1" || roPins[0].PrevPinHash != "" || roPins[0].PrevSchemaSnapshot != "" {
		_ = ro.Close()
		t.Fatalf("unexpected legacy read-only pins: %+v", roPins)
	}
	if err := ro.Close(); err != nil {
		t.Fatalf("close read-only store: %v", err)
	}

	// Open migrates idempotently and preserves existing rows.
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open migration: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Re-running migrateToolPinsTable is idempotent.
	if err := migrateToolPinsTable(st.db); err != nil {
		t.Fatalf("idempotent migrateToolPinsTable: %v", err)
	}

	hasPrev, err := st.toolPinsHasPrevColumns(context.Background())
	if err != nil || !hasPrev {
		t.Fatalf("expected prev_* columns after migration: hasPrev=%v err=%v", hasPrev, err)
	}

	pins, err := st.ListToolPins(context.Background(), "fs")
	if err != nil || len(pins) != 1 || pins[0].PinHash != "hash-v1" || pins[0].Status != PinStatusTrusted {
		t.Fatalf("unexpected pins after migration: pins=%+v err=%v", pins, err)
	}

	// Trigger drift after migration -> prev_* captures hash-v1 baseline.
	drifted, err := st.VerifyBatch(context.Background(), "fs", false, []PinVerifyInput{
		{ToolName: "read_file", PinHash: "hash-v2", SchemaSnapshot: `{"name":"read_file","description":"v2"}`},
	})
	if err != nil {
		t.Fatalf("VerifyBatch drift post-migration: %v", err)
	}
	if len(drifted) != 1 || drifted[0].PrevPinHash != "hash-v1" || drifted[0].PrevSchemaSnapshot != `{"name":"read_file","description":"v1"}` {
		t.Fatalf("expected v1 baseline preserved in prev_*, got %+v", drifted)
	}
}

func TestStoreW2_BaselinePreservationAcrossRepeatedDriftsAndTrustClear(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "baseline.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	snapV1 := `{"name":"exec_sql","description":"read only query"}`
	snapV2 := `{"name":"exec_sql","description":"evil v2"}`
	snapV3 := `{"name":"exec_sql","description":"evil v3"}`
	snapV4 := `{"name":"exec_sql","description":"evil v4"}`

	// 1. Seed TRUSTED v1.
	res, err := st.VerifyBatch(ctx, "db", true, []PinVerifyInput{
		{ToolName: "exec_sql", PinHash: "h1", SchemaSnapshot: snapV1},
	})
	if err != nil || res[0].PrevPinHash != "" || res[0].PrevSchemaSnapshot != "" {
		t.Fatalf("initial insert unexpected: res=%+v err=%v", res, err)
	}

	// 2. First drift (v1 -> v2): prev_* holds v1.
	res, err = st.VerifyBatch(ctx, "db", false, []PinVerifyInput{
		{ToolName: "exec_sql", PinHash: "h2", SchemaSnapshot: snapV2},
	})
	if err != nil {
		t.Fatalf("drift v2: %v", err)
	}
	if res[0].Status != PinStatusDriftBlocked || res[0].PinHash != "h2" || res[0].PrevPinHash != "h1" || res[0].PrevSchemaSnapshot != snapV1 {
		t.Fatalf("drift v2 unexpected: %+v", res[0])
	}

	// 3. Second drift while still DRIFT_BLOCKED (v2 -> v3): prev_* MUST STILL hold v1!
	res, err = st.VerifyBatch(ctx, "db", false, []PinVerifyInput{
		{ToolName: "exec_sql", PinHash: "h3", SchemaSnapshot: snapV3},
	})
	if err != nil {
		t.Fatalf("drift v3: %v", err)
	}
	if res[0].Status != PinStatusDriftBlocked || res[0].PinHash != "h3" || res[0].SchemaSnapshot != snapV3 || res[0].PrevPinHash != "h1" || res[0].PrevSchemaSnapshot != snapV1 {
		t.Fatalf("repeated drift v3 must keep v1 baseline in prev_*, got %+v", res[0])
	}

	// 4. Same hash check while DRIFT_BLOCKED preserves prev_*.
	res, err = st.VerifyBatch(ctx, "db", false, []PinVerifyInput{
		{ToolName: "exec_sql", PinHash: "h3", SchemaSnapshot: snapV3},
	})
	if err != nil || res[0].PrevPinHash != "h1" || res[0].PrevSchemaSnapshot != snapV1 {
		t.Fatalf("same hash check lost prev_*: res=%+v err=%v", res, err)
	}

	// 5. Force trust promotes v3 -> TRUSTED and clears prev_*.
	updated, err := st.TrustToolPins(ctx, "db", "exec_sql", true)
	if err != nil || updated != 1 {
		t.Fatalf("TrustToolPins force: updated=%d err=%v", updated, err)
	}
	listed, err := st.ListToolPins(ctx, "db")
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListToolPins: %+v err=%v", listed, err)
	}
	if listed[0].Status != PinStatusTrusted || listed[0].PrevPinHash != "" || listed[0].PrevSchemaSnapshot != "" {
		t.Fatalf("expected prev_* cleared after trust promotion, got %+v", listed[0])
	}

	// 6. Subsequent drift (v3 -> v4) captures v3 as the new baseline.
	res, err = st.VerifyBatch(ctx, "db", false, []PinVerifyInput{
		{ToolName: "exec_sql", PinHash: "h4", SchemaSnapshot: snapV4},
	})
	if err != nil {
		t.Fatalf("drift v4: %v", err)
	}
	if res[0].PrevPinHash != "h3" || res[0].PrevSchemaSnapshot != snapV3 {
		t.Fatalf("expected v3 baseline in prev_*, got %+v", res[0])
	}

	// 7. Pending trust -> TrustToolPins(force=false) also clears any prev_* if present.
	_, err = st.VerifyBatch(ctx, "db", false, []PinVerifyInput{
		{ToolName: "list_tables", PinHash: "p1", SchemaSnapshot: `{"name":"list_tables"}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	updated, err = st.TrustToolPins(ctx, "db", "list_tables", false)
	if err != nil || updated != 1 {
		t.Fatalf("TrustToolPins pending: updated=%d err=%v", updated, err)
	}
}
