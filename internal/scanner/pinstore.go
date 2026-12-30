package scanner

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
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
}

// PinStore abstracts tool pin persistence across Daemon IPC, SQLite adapter, and standalone memory modes.
type PinStore interface {
	VerifyBatch(ctx context.Context, serverID string, trustOnFirstUse bool, items []PinVerifyInput) ([]PinVerifyResult, error)
	Trust(ctx context.Context, serverID, toolName string, force bool) (int, error)
	List(ctx context.Context, serverID string) ([]PinVerifyResult, error)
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
			if rec.Status == PinStatusDriftBlocked && rec.PrevSchemaSnapshot != "" && len(rec.DiffSummary) == 0 {
				rec.DiffSummary = DiffToolSnapshots(rec.PrevSchemaSnapshot, rec.SchemaSnapshot).Summary
			}
			results = append(results, rec)
			continue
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
	if s == nil || s.client == nil {
		return nil, ipc.ErrUnavailable
	}
	recs, err := s.client.VerifyToolPins(ctx, serverID, trustOnFirstUse, ToIPCPinVerifyInputs(items))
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
		}
	}
	return out
}
