package daemon

import (
	"context"
	"errors"
	"fmt"

	"github.com/yingzhongshuoqi/mcp-guard/internal/scanner"
	"github.com/yingzhongshuoqi/mcp-guard/internal/store"
)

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
	st, err := a.resolveStore()
	if err != nil {
		return nil, err
	}
	storeItems := make([]store.PinVerifyInput, len(items))
	for i, item := range items {
		storeItems[i] = store.PinVerifyInput{
			ToolName:       item.ToolName,
			PinHash:        item.PinHash,
			SchemaSnapshot: item.SchemaSnapshot,
		}
	}
	pins, err := st.VerifyBatch(ctx, serverID, trustOnFirstUse, storeItems)
	if err != nil {
		return nil, mapStoreError(err)
	}
	return toScannerPinResults(pins), nil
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
		if p.Status == store.PinStatusDriftBlocked && p.PrevSchemaSnapshot != "" {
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
		}
	}
	return out
}
