package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

var _ scanner.ProfilePinStore = (*storePinAdapter)(nil)

type storePinAdapter struct {
	daemon *Daemon
	store  *store.Store
}

func (a *storePinAdapter) resolveStore() (*store.Store, error) {
	if a == nil {
		return nil, errors.New("daemon: nil pin store adapter")
	}
	if a.store != nil {
		return a.store, nil
	}
	if a.daemon != nil {
		if st := a.daemon.getStore(); st != nil {
			return st, nil
		}
	}
	return nil, errors.New("daemon: pin store not initialized")
}

func (a *storePinAdapter) VerifyBatch(ctx context.Context, serverID string, trustOnFirstUse bool, items []scanner.PinVerifyInput) ([]scanner.PinVerifyResult, error) {
	return a.VerifyBatchWithMode(ctx, serverID, trustOnFirstUse, "", items)
}

func (a *storePinAdapter) VerifyBatchWithMode(ctx context.Context, serverID string, trustOnFirstUse bool, profile string, items []scanner.PinVerifyInput) ([]scanner.PinVerifyResult, error) {
	st, err := a.resolveStore()
	if err != nil {
		return nil, err
	}
	ipcItems := make([]ipc.PinVerifyInput, len(items))
	for i, item := range items {
		ipcItems[i] = ipc.PinVerifyInput{
			ToolName:       item.ToolName,
			PinHash:        item.PinHash,
			SchemaSnapshot: item.SchemaSnapshot,
		}
	}
	recs, err := VerifyToolPinsWithMode(ctx, st, serverID, trustOnFirstUse, profile, ipcItems)
	if err != nil {
		return nil, mapStoreError(err)
	}
	return scanner.FromIPCPinRecords(recs), nil
}

// VerifyToolPinsWithMode performs profile-aware tool pin verification (JCS Level 0/1/2 drift
// classification in guarded/observe profiles) backed by the SQLite store.
func VerifyToolPinsWithMode(ctx context.Context, st *store.Store, serverID string, trustOnFirstUse bool, profile string, items []ipc.PinVerifyInput) ([]ipc.PinRecord, error) {
	if st == nil {
		return nil, errors.New("daemon: pin store not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	storeItems := make([]store.PinVerifyInput, len(items))
	for i, item := range items {
		storeItems[i] = store.PinVerifyInput{
			ToolName:       item.ToolName,
			PinHash:        item.PinHash,
			SchemaSnapshot: item.SchemaSnapshot,
		}
	}

	normProfile := strings.ToLower(strings.TrimSpace(profile))
	allowTieredDrift := normProfile == "guarded" || normProfile == "observe"
	if allowTieredDrift && len(items) > 0 && strings.TrimSpace(serverID) != "" {
		existing, err := st.ListToolPins(ctx, serverID)
		if err == nil && len(existing) > 0 {
			existingByTool := make(map[string]store.ToolPin, len(existing))
			for _, p := range existing {
				existingByTool[p.ToolName] = p
			}
			for i, item := range items {
				ex, ok := existingByTool[item.ToolName]
				if !ok || ex.PinHash == item.PinHash || ex.Status == store.PinStatusDriftBlocked {
					continue
				}
				poisonFindings := scanSnapshotForPoison(serverID, item.SchemaSnapshot)
				switch scanner.ClassifyDriftLevel(ex.SchemaSnapshot, item.SchemaSnapshot, poisonFindings) {
				case 0:
					storeItems[i].DriftAction = "auto_refresh"
				case 1:
					storeItems[i].DriftAction = "pending_trust"
				default:
					storeItems[i].DriftAction = ""
				}
			}
		}
	}

	pins, err := st.VerifyBatch(ctx, serverID, trustOnFirstUse, storeItems)
	if err != nil {
		return nil, err
	}
	return toIPCPinRecords(pins), nil
}

func extractSnapshotFields(obj map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		if v, ok := obj[k]; ok && v != nil {
			out[k] = v
		}
	}
	return out
}

func scanSnapshotForPoison(serverID, snap string) []scanner.ScanFinding {
	trimmed := strings.TrimSpace(snap)
	if trimmed == "" {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil
	}

	kind, _ := obj["kind"].(string)
	switch strings.TrimSpace(kind) {
	case "resource":
		item := extractSnapshotFields(obj, "uri", "name", "title", "description", "mimeType", "annotations", "_meta")
		raw, err := json.Marshal(map[string]any{"resources": []any{item}})
		if err != nil {
			return nil
		}
		return scanner.ScanResourcesList(serverID, raw)

	case "resourceTemplate":
		item := extractSnapshotFields(obj, "uriTemplate", "name", "title", "description", "mimeType", "annotations", "_meta")
		raw, err := json.Marshal(map[string]any{"resourceTemplates": []any{item}})
		if err != nil {
			return nil
		}
		return scanner.ScanResourcesList(serverID, raw)

	case "prompt":
		item := extractSnapshotFields(obj, "name", "title", "description", "arguments", "_meta")
		raw, err := json.Marshal(map[string]any{"prompts": []any{item}})
		if err != nil {
			return nil
		}
		return scanner.ScanPromptsList(serverID, raw)
	}

	name, _ := obj["name"].(string)
	if strings.TrimSpace(name) == "" {
		if _, hasURI := obj["uri"]; hasURI {
			item := extractSnapshotFields(obj, "uri", "name", "title", "description", "mimeType", "annotations", "_meta")
			raw, err := json.Marshal(map[string]any{"resources": []any{item}})
			if err != nil {
				return nil
			}
			return scanner.ScanResourcesList(serverID, raw)
		}
		if _, hasTmpl := obj["uriTemplate"]; hasTmpl {
			item := extractSnapshotFields(obj, "uriTemplate", "name", "title", "description", "mimeType", "annotations", "_meta")
			raw, err := json.Marshal(map[string]any{"resourceTemplates": []any{item}})
			if err != nil {
				return nil
			}
			return scanner.ScanResourcesList(serverID, raw)
		}
		return nil
	}
	tool := map[string]any{
		"name": name,
	}
	if v, ok := obj["title"]; ok && v != nil {
		tool["title"] = v
	}
	if v, ok := obj["description"]; ok && v != nil {
		tool["description"] = v
	}
	if v, ok := obj["canonical_input_schema"]; ok && v != nil {
		tool["inputSchema"] = v
	} else if v, ok := obj["inputSchema"]; ok && v != nil {
		tool["inputSchema"] = v
	}
	if v, ok := obj["outputSchema"]; ok && v != nil {
		tool["outputSchema"] = v
	}
	if v, ok := obj["execution"]; ok && v != nil {
		tool["execution"] = v
	}
	if v, ok := obj["annotations"]; ok && v != nil {
		tool["annotations"] = v
	}
	if v, ok := obj["_meta"]; ok && v != nil {
		tool["_meta"] = v
	}
	raw, err := json.Marshal(map[string]any{"tools": []any{tool}})
	if err != nil {
		return nil
	}
	return scanner.ScanToolsList(serverID, raw)
}

func (a *storePinAdapter) Trust(ctx context.Context, serverID, toolName string, force bool) (int, error) {
	st, err := a.resolveStore()
	if err != nil {
		return 0, err
	}
	updated, err := st.TrustToolPins(ctx, serverID, toolName, force)
	if err != nil {
		return 0, mapStoreError(err)
	}
	if updated > 0 && a.daemon != nil {
		a.daemon.NotifyPinTrusted(serverID, toolName)
	}
	return updated, nil
}

func (a *storePinAdapter) List(ctx context.Context, serverID string) ([]scanner.PinVerifyResult, error) {
	st, err := a.resolveStore()
	if err != nil {
		return nil, err
	}
	pins, err := st.ListToolPins(ctx, serverID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	return toScannerPinResults(pins), nil
}

func mapStoreError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, store.ErrPinNotFound) {
		return fmt.Errorf("%w: %s", scanner.ErrPinNotFound, err.Error())
	}
	if errors.Is(err, store.ErrDriftBlockedRequiresForce) {
		return fmt.Errorf("%w: %s", scanner.ErrDriftBlockedRequiresForce, err.Error())
	}
	return err
}

func toScannerPinResults(pins []store.ToolPin) []scanner.PinVerifyResult {
	out := make([]scanner.PinVerifyResult, len(pins))
	for i, p := range pins {
		var diffSummary []string
		if (p.Status == store.PinStatusDriftBlocked || p.Status == store.PinStatusPendingTrust) && p.PrevSchemaSnapshot != "" {
			diffSummary = scanner.DiffToolSnapshots(p.PrevSchemaSnapshot, p.SchemaSnapshot).Summary
		}
		out[i] = scanner.PinVerifyResult{
			ServerID:           p.ServerID,
			ToolName:           p.ToolName,
			PinHash:            p.PinHash,
			SchemaSnapshot:     p.SchemaSnapshot,
			PrevPinHash:        p.PrevPinHash,
			PrevSchemaSnapshot: p.PrevSchemaSnapshot,
			DiffSummary:        diffSummary,
			Status:             p.Status,
			FirstSeenAt:        p.FirstSeenAt,
			UpdatedAt:          p.UpdatedAt,
			Drifted:            p.Drifted || p.Status == store.PinStatusDriftBlocked,
			AutoRefreshed:      p.AutoRefreshed,
		}
	}
	return out
}
