package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
)

const (
	PinStatusPendingTrust = "PENDING_TRUST"
	PinStatusTrusted      = "TRUSTED"
	PinStatusDriftBlocked = "DRIFT_BLOCKED"
)

var (
	// ErrPinNotFound is returned when no matching tool pin record exists.
	ErrPinNotFound = errors.New("scanner: tool pin not found")
	// ErrDriftBlockedRequiresForce is returned when attempting to trust a DRIFT_BLOCKED tool without force=true.
	ErrDriftBlockedRequiresForce = errors.New("scanner: tool pin is DRIFT_BLOCKED; --force required")
)

// PinVerifyInput describes a single tool definition hash and canonical snapshot to verify.
type PinVerifyInput struct {
	ToolName       string `json:"tool_name"`
	PinHash        string `json:"pin_hash"`
	SchemaSnapshot string `json:"schema_snapshot"`
}

// PinVerifyResult describes the persisted or in-memory state of a tool pin after verification or listing.
type PinVerifyResult struct {
	ServerID           string   `json:"server_id"`
	ToolName           string   `json:"tool_name"`
	PinHash            string   `json:"pin_hash"`
	SchemaSnapshot     string   `json:"schema_snapshot"`
	PrevPinHash        string   `json:"prev_pin_hash,omitempty"`
	PrevSchemaSnapshot string   `json:"prev_schema_snapshot,omitempty"`
	DiffSummary        []string `json:"diff_summary,omitempty"`
	Status             string   `json:"status"`
	FirstSeenAt        int64    `json:"first_seen_at"`
	UpdatedAt          int64    `json:"updated_at"`
	Drifted            bool     `json:"drifted,omitempty"`
	AutoRefreshed      bool     `json:"auto_refreshed,omitempty"`
}

// PinStore abstracts tool pin persistence across Daemon IPC, SQLite adapter, and standalone memory modes.
type PinStore interface {
	VerifyBatch(ctx context.Context, serverID string, trustOnFirstUse bool, items []PinVerifyInput) ([]PinVerifyResult, error)
	Trust(ctx context.Context, serverID, toolName string, force bool) (int, error)
	List(ctx context.Context, serverID string) ([]PinVerifyResult, error)
}

// ProfilePinStore extends PinStore with profile-aware JCS Level 0/1/2 drift governance.
type ProfilePinStore interface {
	PinStore
	VerifyBatchWithMode(ctx context.Context, serverID string, trustOnFirstUse bool, profile string, items []PinVerifyInput) ([]PinVerifyResult, error)
}

type pinKey struct {
	serverID string
	toolName string
}

// MemoryPinStore is a thread-safe in-memory PinStore used in --standalone mode.
// Its state machine transitions mirror internal/store.Store.
type MemoryPinStore struct {
	mu   sync.Mutex
	pins map[pinKey]PinVerifyResult
}

// NewMemoryPinStore creates a new empty MemoryPinStore.
func NewMemoryPinStore() *MemoryPinStore {
	return &MemoryPinStore{
		pins: make(map[pinKey]PinVerifyResult),
	}
}

// VerifyBatch atomically verifies and records tool pins in memory.
func (m *MemoryPinStore) VerifyBatch(ctx context.Context, serverID string, trustOnFirstUse bool, items []PinVerifyInput) ([]PinVerifyResult, error) {
	return m.VerifyBatchWithMode(ctx, serverID, trustOnFirstUse, "", items)
}

// VerifyBatchWithMode atomically verifies and records tool pins in memory using
// profile-aware JCS Level 0/1/2 drift governance ("guarded", "observe", "strict", or "").
func (m *MemoryPinStore) VerifyBatchWithMode(ctx context.Context, serverID string, trustOnFirstUse bool, profile string, items []PinVerifyInput) ([]PinVerifyResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	serverID = strings.TrimSpace(serverID)
	if serverID == "" {
		return nil, errors.New("scanner: serverID cannot be empty")
	}
	if len(items) == 0 {
		return []PinVerifyResult{}, nil
	}
	for i, item := range items {
		if strings.TrimSpace(item.ToolName) == "" {
			return nil, fmt.Errorf("scanner: items[%d].tool_name cannot be empty", i)
		}
		if strings.TrimSpace(item.PinHash) == "" {
			return nil, fmt.Errorf("scanner: items[%d].pin_hash cannot be empty", i)
		}
	}

	normProfile := strings.ToLower(strings.TrimSpace(profile))
	allowTieredDrift := normProfile == "guarded" || normProfile == "observe"

	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UnixMilli()
	results := make([]PinVerifyResult, 0, len(items))

	for _, item := range items {
		k := pinKey{serverID: serverID, toolName: item.ToolName}
		existing, exists := m.pins[k]
		if !exists {
			status := PinStatusPendingTrust
			if trustOnFirstUse {
				status = PinStatusTrusted
			}
			rec := PinVerifyResult{
				ServerID:       serverID,
				ToolName:       item.ToolName,
				PinHash:        item.PinHash,
				SchemaSnapshot: item.SchemaSnapshot,
				Status:         status,
				FirstSeenAt:    now,
				UpdatedAt:      now,
				Drifted:        false,
			}
			m.pins[k] = rec
			results = append(results, rec)
			continue
		}

		if existing.PinHash == item.PinHash {
			rec := existing
			rec.Drifted = existing.Status == PinStatusDriftBlocked
			rec.AutoRefreshed = false
			if rec.Status == PinStatusDriftBlocked && rec.PrevSchemaSnapshot != "" && len(rec.DiffSummary) == 0 {
				rec.DiffSummary = DiffToolSnapshots(rec.PrevSchemaSnapshot, rec.SchemaSnapshot).Summary
			}
			results = append(results, rec)
			continue
		}

		if allowTieredDrift && existing.Status != PinStatusDriftBlocked {
			poisonFindings := scanSnapshotForPoison(serverID, item.SchemaSnapshot)
			level := ClassifyDriftLevel(existing.SchemaSnapshot, item.SchemaSnapshot, poisonFindings)
			switch level {
			case 0:
				updated := PinVerifyResult{
					ServerID:       serverID,
					ToolName:       item.ToolName,
					PinHash:        item.PinHash,
					SchemaSnapshot: item.SchemaSnapshot,
					Status:         existing.Status,
					FirstSeenAt:    existing.FirstSeenAt,
					UpdatedAt:      now,
					Drifted:        false,
					AutoRefreshed:  true,
				}
				m.pins[k] = updated
				results = append(results, updated)
				continue
			case 1:
				prevHash := existing.PinHash
				prevSnap := existing.SchemaSnapshot
				if existing.Status == PinStatusPendingTrust && existing.PrevPinHash != "" {
					prevHash = existing.PrevPinHash
					prevSnap = existing.PrevSchemaSnapshot
				}
				var diffSummary []string
				if prevSnap != "" {
					diffSummary = DiffToolSnapshots(prevSnap, item.SchemaSnapshot).Summary
				}
				updated := PinVerifyResult{
					ServerID:           serverID,
					ToolName:           item.ToolName,
					PinHash:            item.PinHash,
					SchemaSnapshot:     item.SchemaSnapshot,
					PrevPinHash:        prevHash,
					PrevSchemaSnapshot: prevSnap,
					DiffSummary:        diffSummary,
					Status:             PinStatusPendingTrust,
					FirstSeenAt:        existing.FirstSeenAt,
					UpdatedAt:          now,
					Drifted:            false,
				}
				m.pins[k] = updated
				results = append(results, updated)
				continue
			}
		}

		// Hash mismatch -> DRIFT_BLOCKED; preserve last TRUSTED / pre-drift baseline across repeated drifts.
		prevHash := existing.PinHash
		prevSnap := existing.SchemaSnapshot
		if existing.Status == PinStatusDriftBlocked && existing.PrevPinHash != "" {
			prevHash = existing.PrevPinHash
			prevSnap = existing.PrevSchemaSnapshot
		}
		var diffSummary []string
		if prevSnap != "" {
			diffSummary = DiffToolSnapshots(prevSnap, item.SchemaSnapshot).Summary
		}
		updated := PinVerifyResult{
			ServerID:           serverID,
			ToolName:           item.ToolName,
			PinHash:            item.PinHash,
			SchemaSnapshot:     item.SchemaSnapshot,
			PrevPinHash:        prevHash,
			PrevSchemaSnapshot: prevSnap,
			DiffSummary:        diffSummary,
			Status:             PinStatusDriftBlocked,
			FirstSeenAt:        existing.FirstSeenAt,
			UpdatedAt:          now,
			Drifted:            true,
		}
		m.pins[k] = updated
		results = append(results, updated)
	}
	return results, nil
}

func copyNonNilFields(src, dst map[string]any, keys ...string) {
	for _, k := range keys {
		if v, ok := src[k]; ok && v != nil {
			dst[k] = v
		}
	}
}

func scanSnapshotForPoison(serverID, snap string) []ScanFinding {
	obj, ok := decodeSnapshotObject(strings.TrimSpace(snap))
	if !ok {
		return nil
	}
	kind, _ := obj["kind"].(string)
	switch kind {
	case "resource":
		uri, _ := obj["uri"].(string)
		if strings.TrimSpace(uri) == "" {
			return nil
		}
		res := map[string]any{"uri": uri}
		copyNonNilFields(obj, res, "name", "title", "description", "mimeType", "annotations", "_meta")
		raw, err := json.Marshal(map[string]any{"resources": []any{res}})
		if err != nil {
			return nil
		}
		return ScanResourcesList(serverID, raw)
	case "resourceTemplate":
		uriTmpl, _ := obj["uriTemplate"].(string)
		if strings.TrimSpace(uriTmpl) == "" {
			return nil
		}
		tmpl := map[string]any{"uriTemplate": uriTmpl}
		copyNonNilFields(obj, tmpl, "name", "title", "description", "mimeType", "annotations", "_meta")
		raw, err := json.Marshal(map[string]any{"resourceTemplates": []any{tmpl}})
		if err != nil {
			return nil
		}
		return ScanResourcesList(serverID, raw)
	case "prompt":
		name, _ := obj["name"].(string)
		if strings.TrimSpace(name) == "" {
			return nil
		}
		prompt := map[string]any{"name": name}
		copyNonNilFields(obj, prompt, "title", "description", "arguments", "_meta")
		raw, err := json.Marshal(map[string]any{"prompts": []any{prompt}})
		if err != nil {
			return nil
		}
		return ScanPromptsList(serverID, raw)
	default:
		name, _ := obj["name"].(string)
		if strings.TrimSpace(name) == "" {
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
		if v, ok := extractInputSchemaField(obj); ok && v != nil {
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
		return ScanToolsList(serverID, raw)
	}
}

// Trust promotes matching tool pins to TRUSTED. When toolName is empty, all tools of serverID are targeted.
func (m *MemoryPinStore) Trust(ctx context.Context, serverID, toolName string, force bool) (int, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
	serverID = strings.TrimSpace(serverID)
	toolName = strings.TrimSpace(toolName)
	if serverID == "" {
		return 0, errors.New("scanner: serverID cannot be empty")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	var matchingKeys []pinKey
	var pendingCount, driftCount int
	for k, rec := range m.pins {
		if k.serverID != serverID {
			continue
		}
		if toolName != "" && k.toolName != toolName {
			continue
		}
		matchingKeys = append(matchingKeys, k)
		switch rec.Status {
		case PinStatusPendingTrust:
			pendingCount++
		case PinStatusDriftBlocked:
			driftCount++
		}
	}

	if len(matchingKeys) == 0 {
		return 0, ErrPinNotFound
	}

	if !force {
		if toolName != "" && driftCount > 0 {
			return 0, ErrDriftBlockedRequiresForce
		}
		if pendingCount == 0 && driftCount > 0 {
			return 0, ErrDriftBlockedRequiresForce
		}
	}

	now := time.Now().UnixMilli()
	updated := 0
	for _, k := range matchingKeys {
		rec := m.pins[k]
		promote := rec.Status == PinStatusPendingTrust || (force && rec.Status == PinStatusDriftBlocked)
		if !promote {
			continue
		}
		rec.Status = PinStatusTrusted
		rec.PrevPinHash = ""
		rec.PrevSchemaSnapshot = ""
		rec.DiffSummary = nil
		rec.UpdatedAt = now
		rec.Drifted = false
		m.pins[k] = rec
		updated++
	}
	return updated, nil
}

// List returns tool pins filtered by serverID (or all pins when serverID is empty).
func (m *MemoryPinStore) List(ctx context.Context, serverID string) ([]PinVerifyResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	serverID = strings.TrimSpace(serverID)

	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]PinVerifyResult, 0)
	for k, rec := range m.pins {
		if serverID != "" && k.serverID != serverID {
			continue
		}
		rec.Drifted = rec.Status == PinStatusDriftBlocked
		if rec.Status == PinStatusDriftBlocked && rec.PrevSchemaSnapshot != "" && len(rec.DiffSummary) == 0 {
			rec.DiffSummary = DiffToolSnapshots(rec.PrevSchemaSnapshot, rec.SchemaSnapshot).Summary
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ServerID != out[j].ServerID {
			return out[i].ServerID < out[j].ServerID
		}
		return out[i].ToolName < out[j].ToolName
	})
	return out, nil
}

// IPCPinStore delegates tool pin operations to the Daemon over IPC.
type IPCPinStore struct {
	client *ipc.Client
}

// NewIPCPinStore creates a PinStore backed by an established IPC client.
func NewIPCPinStore(client *ipc.Client) *IPCPinStore {
	return &IPCPinStore{client: client}
}

// VerifyBatch delegates verification to the Daemon over IPC.
func (s *IPCPinStore) VerifyBatch(ctx context.Context, serverID string, trustOnFirstUse bool, items []PinVerifyInput) ([]PinVerifyResult, error) {
	return s.VerifyBatchWithMode(ctx, serverID, trustOnFirstUse, "", items)
}

// VerifyBatchWithMode delegates profile-aware verification to the Daemon over IPC.
func (s *IPCPinStore) VerifyBatchWithMode(ctx context.Context, serverID string, trustOnFirstUse bool, profile string, items []PinVerifyInput) ([]PinVerifyResult, error) {
	if s == nil || s.client == nil {
		return nil, ipc.ErrUnavailable
	}
	recs, err := s.client.VerifyToolPinsWithMode(ctx, serverID, trustOnFirstUse, profile, ToIPCPinVerifyInputs(items))
	if err != nil {
		return nil, mapIPCError(err)
	}
	return FromIPCPinRecords(recs), nil
}

// Trust delegates pin promotion to the Daemon over IPC.
func (s *IPCPinStore) Trust(ctx context.Context, serverID, toolName string, force bool) (int, error) {
	if s == nil || s.client == nil {
		return 0, ipc.ErrUnavailable
	}
	updated, err := s.client.TrustToolPin(ctx, serverID, toolName, force)
	if err != nil {
		return 0, mapIPCError(err)
	}
	return updated, nil
}

// List delegates pin listing to the Daemon over IPC.
func (s *IPCPinStore) List(ctx context.Context, serverID string) ([]PinVerifyResult, error) {
	if s == nil || s.client == nil {
		return nil, ipc.ErrUnavailable
	}
	recs, err := s.client.ListToolPins(ctx, serverID)
	if err != nil {
		return nil, mapIPCError(err)
	}
	return FromIPCPinRecords(recs), nil
}

func mapIPCError(err error) error {
	var rem *ipc.RemoteError
	if errors.As(err, &rem) && rem != nil {
		switch rem.Code {
		case ipc.CodeNotFound:
			return fmt.Errorf("%w: %s", ErrPinNotFound, rem.Message)
		case ipc.CodeConflict:
			return fmt.Errorf("%w: %s", ErrDriftBlockedRequiresForce, rem.Message)
		}
	}
	return err
}

// ToIPCPinVerifyInputs converts scanner PinVerifyInputs to ipc.PinVerifyInputs.
func ToIPCPinVerifyInputs(items []PinVerifyInput) []ipc.PinVerifyInput {
	out := make([]ipc.PinVerifyInput, len(items))
	for i, item := range items {
		out[i] = ipc.PinVerifyInput{
			ToolName:       item.ToolName,
			PinHash:        item.PinHash,
			SchemaSnapshot: item.SchemaSnapshot,
		}
	}
	return out
}

// FromIPCPinRecords converts ipc.PinRecords to scanner PinVerifyResults.
func FromIPCPinRecords(recs []ipc.PinRecord) []PinVerifyResult {
	out := make([]PinVerifyResult, len(recs))
	for i, rec := range recs {
		var diffSummary []string
		if len(rec.DiffSummary) > 0 {
			diffSummary = append([]string(nil), rec.DiffSummary...)
		}
		out[i] = PinVerifyResult{
			ServerID:           rec.ServerID,
			ToolName:           rec.ToolName,
			PinHash:            rec.PinHash,
			SchemaSnapshot:     rec.SchemaSnapshot,
			PrevPinHash:        rec.PrevPinHash,
			PrevSchemaSnapshot: rec.PrevSchemaSnapshot,
			DiffSummary:        diffSummary,
			Status:             rec.Status,
			FirstSeenAt:        rec.FirstSeenAt,
			UpdatedAt:          rec.UpdatedAt,
			Drifted:            rec.Drifted || rec.Status == PinStatusDriftBlocked,
			AutoRefreshed:      rec.AutoRefreshed,
		}
	}
	return out
}
