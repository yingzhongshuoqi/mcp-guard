package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/scanner"
	"github.com/yingzhongshuoqi/mcp-guard/internal/store"
)

func TestDaemonW2_PinsDiffSummaryAcrossRepeatedDriftsAndForceTrust(t *testing.T) {
	stateDir := t.TempDir()
	d := startTestDaemon(t, Options{StateDir: stateDir})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	baseURL := d.BaseURL()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ps := d.PinStore()
	snapV1 := `{"server_id":"srv-w2","name":"write_file","title":"Write File","description":"Write inside workspace","canonical_input_schema":{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}}`
	snapV2 := `{"server_id":"srv-w2","name":"write_file","title":"Write Any File","description":"Write inside workspace\u200B","canonical_input_schema":{"type":"object","required":["path","mode"],"properties":{"path":{"type":"string"},"mode":{"type":"string"}}}}`
	snapV3 := `{"server_id":"srv-w2","name":"write_file","title":"Write Any File v3","description":"Write inside workspace\u200B","canonical_input_schema":{"type":"object","required":["path","mode"],"properties":{"path":{"type":"string"},"mode":{"type":"string"}}},"annotations":{"destructiveHint":true}}`

	// 1. Seed TRUSTED v1.
	res, err := ps.VerifyBatch(ctx, "srv-w2", true, []scanner.PinVerifyInput{
		{ToolName: "write_file", PinHash: "hash-v1", SchemaSnapshot: snapV1},
	})
	if err != nil || len(res) != 1 || res[0].Status != scanner.PinStatusTrusted {
		t.Fatalf("seed v1 failed: res=%+v err=%v", res, err)
	}

	// 2. First drift v1 -> v2.
	if _, err := ps.VerifyBatch(ctx, "srv-w2", false, []scanner.PinVerifyInput{
		{ToolName: "write_file", PinHash: "hash-v2", SchemaSnapshot: snapV2},
	}); err != nil {
		t.Fatalf("drift v2: %v", err)
	}

	// 3. Second drift v2 -> v3 preserves v1 baseline.
	if _, err := ps.VerifyBatch(ctx, "srv-w2", false, []scanner.PinVerifyInput{
		{ToolName: "write_file", PinHash: "hash-v3", SchemaSnapshot: snapV3},
	}); err != nil {
		t.Fatalf("drift v3: %v", err)
	}

	// 4. Verify GET /api/v1/pins returns prev_pin_hash=hash-v1, prev_schema_snapshot=snapV1, and diff_summary.
	httpClient := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/pins?server_id=srv-w2", nil)
	if err != nil {
		t.Fatalf("NewRequest GET pins: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/pins: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/pins status=%d body=%s", resp.StatusCode, string(body))
	}

	var listResp struct {
		Pins []ipc.PinRecord `json:"pins"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("unmarshal /api/v1/pins: %v (%s)", err, string(body))
	}
	if len(listResp.Pins) != 1 {
		t.Fatalf("expected 1 pin, got %d (%s)", len(listResp.Pins), string(body))
	}
	p := listResp.Pins[0]
	if p.Status != store.PinStatusDriftBlocked || !p.Drifted {
		t.Fatalf("expected DRIFT_BLOCKED + Drifted=true, got %+v", p)
	}
	if p.PinHash != "hash-v3" || p.PrevPinHash != "hash-v1" || p.PrevSchemaSnapshot != snapV1 {
		t.Fatalf("expected v1 baseline preserved, got %+v", p)
	}
	joinedDiff := strings.Join(p.DiffSummary, "\n")
	for _, want := range []string{
		`title changed:`,
		`\u200B`,
		`inputSchema: required added [mode]`,
		`inputSchema: property added "mode"`,
		`annotations.destructiveHint changed:`,
	} {
		if !strings.Contains(joinedDiff, want) {
			t.Errorf("GET /api/v1/pins diff_summary missing %q:\n%s", want, joinedDiff)
		}
	}

	// 5. Verify IPC ListToolPins returns the same enriched PinRecord.
	ipcClient, err := ipc.Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("ipc.Dial: %v", err)
	}
	defer func() { _ = ipcClient.Close() }()

	ipcPins, err := ipcClient.ListToolPins(ctx, "srv-w2")
	if err != nil || len(ipcPins) != 1 {
		t.Fatalf("ipc ListToolPins: pins=%+v err=%v", ipcPins, err)
	}
	if ipcPins[0].PrevPinHash != "hash-v1" || len(ipcPins[0].DiffSummary) == 0 {
		t.Fatalf("expected IPC PinRecord to carry PrevPinHash & DiffSummary, got %+v", ipcPins[0])
	}

	// 6. Force trust via HTTP clears prev_* and diff_summary.
	trustReq, err := http.NewRequest(http.MethodPost, baseURL+"/api/v1/pins/srv-w2/write_file/trust", strings.NewReader(`{"force":true}`))
	if err != nil {
		t.Fatalf("NewRequest POST trust: %v", err)
	}
	trustReq.Header.Set("Authorization", "Bearer "+token)
	trustReq.Header.Set("Content-Type", "application/json")
	trustResp, err := httpClient.Do(trustReq)
	if err != nil {
		t.Fatalf("POST trust: %v", err)
	}
	_ = trustResp.Body.Close()
	if trustResp.StatusCode != http.StatusOK {
		t.Fatalf("POST trust status=%d, want 200", trustResp.StatusCode)
	}

	req2, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/pins?server_id=srv-w2", nil)
	req2.Header.Set("Authorization", "Bearer "+token)
	resp2, err := httpClient.Do(req2)
	if err != nil {
		t.Fatalf("GET /api/v1/pins after trust: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	var afterResp struct {
		Pins []ipc.PinRecord `json:"pins"`
	}
	if err := json.Unmarshal(body2, &afterResp); err != nil || len(afterResp.Pins) != 1 {
		t.Fatalf("unmarshal post-trust pins: %v (%s)", err, string(body2))
	}
	after := afterResp.Pins[0]
	if after.Status != store.PinStatusTrusted || after.PrevPinHash != "" || after.PrevSchemaSnapshot != "" || len(after.DiffSummary) != 0 {
		t.Fatalf("expected prev_* and diff_summary cleared after force trust, got %+v", after)
	}
}
