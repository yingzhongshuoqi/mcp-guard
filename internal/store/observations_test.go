package store

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestPhase2B_VerifyBatchDriftActions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "drift_actions.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()

	// Seed two TRUSTED tools.
	_, err = st.VerifyBatch(ctx, "fs", true, []PinVerifyInput{
		{ToolName: "read_file", PinHash: "h1", SchemaSnapshot: `{"name":"read_file","v":1}`},
		{ToolName: "write_file", PinHash: "w1", SchemaSnapshot: `{"name":"write_file","v":1}`},
		{ToolName: "delete_file", PinHash: "d1", SchemaSnapshot: `{"name":"delete_file","v":1}`},
	})
	if err != nil {
		t.Fatalf("seed VerifyBatch: %v", err)
	}

	// Level 0 auto_refresh keeps TRUSTED and marks AutoRefreshed=true.
	res, err := st.VerifyBatch(ctx, "fs", false, []PinVerifyInput{
		{ToolName: "read_file", PinHash: "h1b", SchemaSnapshot: `{"name":"read_file","v":1,"title":"Read"}`, DriftAction: "auto_refresh"},
		{ToolName: "write_file", PinHash: "w2", SchemaSnapshot: `{"name":"write_file","v":2,"extra":"opt"}`, DriftAction: "pending_trust"},
		{ToolName: "delete_file", PinHash: "d1", SchemaSnapshot: `{"name":"delete_file","v":1}`},
	})
	if err != nil {
		t.Fatalf("VerifyBatch Level 0/1: %v", err)
	}
	if len(res) != 3 {
		t.Fatalf("expected 3 results, got %d", len(res))
	}

	if res[0].Status != PinStatusTrusted || !res[0].AutoRefreshed || res[0].Drifted || res[0].PinHash != "h1b" {
		t.Fatalf("Level 0 auto_refresh unexpected: %+v", res[0])
	}
	if res[1].Status != PinStatusPendingTrust || res[1].Drifted || res[1].PrevPinHash != "w1" || res[1].PrevSchemaSnapshot != `{"name":"write_file","v":1}` {
		t.Fatalf("Level 1 pending_trust unexpected: %+v", res[1])
	}
	if res[2].Status != PinStatusTrusted || res[2].Drifted || res[2].AutoRefreshed {
		t.Fatalf("unchanged tool unexpected: %+v", res[2])
	}

	// Subsequent Level 1 drift while already PENDING_TRUST preserves original w1 baseline.
	res2, err := st.VerifyBatch(ctx, "fs", false, []PinVerifyInput{
		{ToolName: "write_file", PinHash: "w3", SchemaSnapshot: `{"name":"write_file","v":3}`, DriftAction: "pending_trust"},
	})
	if err != nil {
		t.Fatalf("repeated Level 1 VerifyBatch: %v", err)
	}
	if res2[0].Status != PinStatusPendingTrust || res2[0].PrevPinHash != "w1" || res2[0].PinHash != "w3" {
		t.Fatalf("repeated Level 1 lost baseline: %+v", res2[0])
	}

	// Level 2 / default drift -> DRIFT_BLOCKED, and auto_refresh/pending_trust CANNOT clear DRIFT_BLOCKED.
	res3, err := st.VerifyBatch(ctx, "fs", false, []PinVerifyInput{
		{ToolName: "delete_file", PinHash: "d2", SchemaSnapshot: `{"name":"delete_file","evil":true}`},
	})
	if err != nil {
		t.Fatalf("Level 2 VerifyBatch: %v", err)
	}
	if res3[0].Status != PinStatusDriftBlocked || !res3[0].Drifted || res3[0].PrevPinHash != "d1" {
		t.Fatalf("Level 2 drift unexpected: %+v", res3[0])
	}

	res4, err := st.VerifyBatch(ctx, "fs", false, []PinVerifyInput{
		{ToolName: "delete_file", PinHash: "d3", SchemaSnapshot: `{"name":"delete_file","v":3}`, DriftAction: "auto_refresh"},
	})
	if err != nil {
		t.Fatalf("auto_refresh on DRIFT_BLOCKED: %v", err)
	}
	if res4[0].Status != PinStatusDriftBlocked || !res4[0].Drifted || res4[0].AutoRefreshed || res4[0].PrevPinHash != "d1" {
		t.Fatalf("DRIFT_BLOCKED must not be cleared by auto_refresh: %+v", res4[0])
	}
}

func TestPhase2B_ObservationsAndPolicySuggest(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "observations.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()

	// Upsert local_resource observations across multiple arg_shapes and hits.
	if err := st.RecordObservation(ctx, ObservationInput{
		ServerID:        "filesystem",
		ToolName:        "read_file",
		ArgShape:        "path",
		ServerKind:      ServerKindLocalResource,
		LastDecision:    "ALLOW",
		InferredRisk:    "low",
		InferredTags:    []string{"read_fs"},
		ArgKeys:         []string{"path"},
		PathRoots:       []string{"/workspace/app"},
		AnnotationsJSON: `{"readOnlyHint":true}`,
	}); err != nil {
		t.Fatalf("RecordObservation 1: %v", err)
	}
	if err := st.RecordObservation(ctx, ObservationInput{
		ServerID:     "filesystem",
		ToolName:     "read_file",
		ArgShape:     "path",
		ServerKind:   ServerKindLocalResource,
		LastDecision: "ALLOW",
		InferredRisk: "medium",
		InferredTags: []string{"sensitive_read"},
		ArgKeys:      []string{"path", "encoding"},
		PathRoots:    []string{"/workspace/docs"},
	}); err != nil {
		t.Fatalf("RecordObservation 2: %v", err)
	}

	// Remote API server observation with a "path" arg MUST NEVER emit path_arg_fields/path_prefixes!
	if err := st.RecordObservation(ctx, ObservationInput{
		ServerID:        "github",
		ToolName:        "get_file_contents",
		ArgShape:        "owner,path,repo",
		ServerKind:      ServerKindRemoteAPI,
		LastDecision:    "ALLOW",
		InferredRisk:    "low",
		InferredTags:    []string{"network_read"},
		ArgKeys:         []string{"owner", "path", "repo"},
		PathRoots:       []string{"README.md"},
		AnnotationsJSON: `{"destructiveHint":false}`,
	}); err != nil {
		t.Fatalf("RecordObservation github: %v", err)
	}
	if err := st.RecordObservation(ctx, ObservationInput{
		ServerID:        "github",
		ToolName:        "delete_branch",
		ArgShape:        "branch,repo",
		ServerKind:      ServerKindRemoteAPI,
		LastDecision:    "HITL_APPROVE",
		InferredRisk:    "medium",
		InferredTags:    []string{"git_write"},
		ArgKeys:         []string{"branch", "repo"},
		AnnotationsJSON: `{"destructiveHint":true}`,
	}); err != nil {
		t.Fatalf("RecordObservation github delete_branch: %v", err)
	}

	obsAll, err := st.ListObservations(ctx, "", 0)
	if err != nil {
		t.Fatalf("ListObservations all: %v", err)
	}
	if len(obsAll) != 3 {
		t.Fatalf("expected 3 observation rows, got %d", len(obsAll))
	}

	obsFS, err := st.ListObservations(ctx, "filesystem", 0)
	if err != nil || len(obsFS) != 1 {
		t.Fatalf("ListObservations filesystem: obs=%+v err=%v", obsFS, err)
	}
	if obsFS[0].HitCount != 2 || obsFS[0].InferredRisk != "medium" {
		t.Fatalf("expected aggregated hit_count=2 and risk=medium, got %+v", obsFS[0])
	}
	if !slices.Equal(obsFS[0].ArgKeys, []string{"encoding", "path"}) {
		t.Fatalf("unexpected merged arg_keys: %v", obsFS[0].ArgKeys)
	}
	if !slices.Equal(obsFS[0].PathRoots, []string{"/workspace/app", "/workspace/docs"}) {
		t.Fatalf("unexpected merged path_roots: %v", obsFS[0].PathRoots)
	}

	// Future sinceUnixMs returns empty.
	obsFuture, err := st.ListObservations(ctx, "", time.Now().Add(time.Hour).UnixMilli())
	if err != nil || len(obsFuture) != 0 {
		t.Fatalf("expected 0 observations for future sinceUnixMs, got %d (err=%v)", len(obsFuture), err)
	}

	suggestions, err := st.SuggestServerPolicies(ctx, "", 0)
	if err != nil {
		t.Fatalf("SuggestServerPolicies: %v", err)
	}
	if len(suggestions) != 2 {
		t.Fatalf("expected 2 server suggestions, got %d", len(suggestions))
	}

	// filesystem (index 0)
	fsSug := suggestions[0]
	if fsSug.ServerID != "filesystem" || fsSug.ServerKind != ServerKindLocalResource || len(fsSug.Tools) != 1 {
		t.Fatalf("unexpected filesystem suggestion: %+v", fsSug)
	}
	if !slices.Equal(fsSug.Tools[0].PathArgFields, []string{"path"}) || !slices.Equal(fsSug.Tools[0].PathPrefixes, []string{"/workspace/app", "/workspace/docs"}) {
		t.Fatalf("expected local_resource path fields/prefixes, got %+v", fsSug.Tools[0])
	}

	// github (index 1)
	ghSug := suggestions[1]
	if ghSug.ServerID != "github" || ghSug.ServerKind != ServerKindRemoteAPI || len(ghSug.Tools) != 2 {
		t.Fatalf("unexpected github suggestion: %+v", ghSug)
	}
	for _, tool := range ghSug.Tools {
		if tool.Name == "*" {
			t.Fatal("suggestion must never generate wildcard * tool")
		}
		if len(tool.PathArgFields) != 0 || len(tool.PathPrefixes) != 0 {
			t.Fatalf("remote_api tool %q must never suggest local path_arg_fields/path_prefixes: %+v", tool.Name, tool)
		}
		if tool.Name == "delete_branch" && !tool.RequireHitl {
			t.Fatalf("destructiveHint tool delete_branch must suggest require_hitl=true: %+v", tool)
		}
	}
}
