package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

// ReorderTrustArgsWithDiff separates flags (including --diff) and positional <server_id>
// regardless of argument ordering on the command line.
func ReorderTrustArgsWithDiff(args []string) (flagArgs []string, positional []string) {
	valueFlags := map[string]bool{
		"--tool":      true,
		"-tool":       true,
		"--state-dir": true,
		"-state-dir":  true,
		"--config":    true,
		"-config":     true,
		"--lang":      true,
		"-lang":       true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if valueFlags[a] {
			flagArgs = append(flagArgs, a)
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			continue
		}
		positional = append(positional, a)
	}
	return flagArgs, positional
}

// ListToolPinsForTrust retrieves tool pins for serverID via live daemon IPC, falling back to
// control.lock-guarded read-only SQLite access when no daemon is running.
func ListToolPinsForTrust(ctx context.Context, cfg *config.Config, stateDir, serverID string) ([]scanner.PinVerifyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if pins, err := listPinsViaIPC(ctx, stateDir, serverID); err == nil {
		return pins, nil
	} else if !errors.Is(err, ipc.ErrUnavailable) {
		return nil, err
	}

	lockPath := filepath.Join(stateDir, "control.lock")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	fl, err := ipc.AcquireLock(lockPath)
	if err != nil {
		return nil, fmt.Errorf("acquire control.lock: %w", err)
	}
	defer func() { _ = fl.Unlock() }()

	if pins, err := listPinsViaIPC(ctx, stateDir, serverID); err == nil {
		return pins, nil
	} else if !errors.Is(err, ipc.ErrUnavailable) {
		return nil, err
	}

	dbPath, err := config.ResolveSQLitePath(cfg, stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve sqlite path: %w", err)
	}
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, store.ErrPinNotFound
		}
		return nil, fmt.Errorf("open sqlite store read-only: %w", err)
	}
	defer func() { _ = st.Close() }()

	storePins, err := st.ListToolPins(ctx, serverID)
	if err != nil {
		return nil, err
	}

	out := make([]scanner.PinVerifyResult, len(storePins))
	for i, p := range storePins {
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
	return out, nil
}

func listPinsViaIPC(ctx context.Context, stateDir, serverID string) ([]scanner.PinVerifyResult, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	client, err := ipc.Dial(dialCtx, stateDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = client.Close() }()

	recs, err := client.ListToolPins(dialCtx, serverID)
	if err != nil {
		return nil, err
	}
	return scanner.FromIPCPinRecords(recs), nil
}

// RenderTrustDiffReport formats a bilingual semantic diff and status preview report for matching pins.
func RenderTrustDiffReport(lang i18n.Lang, serverID string, pins []scanner.PinVerifyResult) string {
	var b strings.Builder
	if lang == i18n.ZH {
		fmt.Fprintf(&b, "=== 工具指纹差异报告 (server=%s, tools=%d) ===\n", serverID, len(pins))
	} else {
		fmt.Fprintf(&b, "=== Tool Pin Diff Report (server=%s, tools=%d) ===\n", serverID, len(pins))
	}

	for _, p := range pins {
		fmt.Fprintf(&b, "\n[%s] status=%s\n", p.ToolName, p.Status)
		if p.PrevPinHash != "" {
			if lang == i18n.ZH {
				fmt.Fprintf(&b, "  原指纹 (prev_pin_hash): %s\n", p.PrevPinHash)
				fmt.Fprintf(&b, "  新指纹 (pin_hash):      %s\n", p.PinHash)
			} else {
				fmt.Fprintf(&b, "  prev_pin_hash: %s\n", p.PrevPinHash)
				fmt.Fprintf(&b, "  pin_hash:      %s\n", p.PinHash)
			}
		} else {
			if lang == i18n.ZH {
				fmt.Fprintf(&b, "  当前指纹 (pin_hash): %s\n", p.PinHash)
			} else {
				fmt.Fprintf(&b, "  pin_hash: %s\n", p.PinHash)
			}
		}

		switch p.Status {
		case scanner.PinStatusDriftBlocked:
			summary := p.DiffSummary
			if len(summary) == 0 && p.PrevSchemaSnapshot != "" {
				summary = scanner.DiffToolSnapshots(p.PrevSchemaSnapshot, p.SchemaSnapshot).Summary
			}
			if len(summary) > 0 {
				if lang == i18n.ZH {
					b.WriteString("  语义差异 (Semantic Diff):\n")
				} else {
					b.WriteString("  Semantic Diff:\n")
				}
				for _, line := range summary {
					fmt.Fprintf(&b, "    - %s\n", line)
				}
			} else if p.PrevSchemaSnapshot == "" {
				if lang == i18n.ZH {
					b.WriteString("  语义差异: 无历史基线快照（该漂移记录于升级前产生）。\n")
				} else {
					b.WriteString("  Semantic Diff: no previous baseline snapshot available.\n")
				}
			} else {
				if lang == i18n.ZH {
					b.WriteString("  语义差异: 快照内容未检测到字段级变更（可能为规范化或哈希差异）。\n")
				} else {
					b.WriteString("  Semantic Diff: no field-level changes detected.\n")
				}
			}

		case scanner.PinStatusPendingTrust:
			if lang == i18n.ZH {
				b.WriteString("  说明: 首次发现待信任（PENDING_TRUST），尚未建立历史基线。\n")
			} else {
				b.WriteString("  Note: pending initial trust approval (PENDING_TRUST).\n")
			}

		case scanner.PinStatusTrusted:
			if lang == i18n.ZH {
				b.WriteString("  说明: 当前已信任（TRUSTED），无漂移差异。\n")
			} else {
				b.WriteString("  Note: currently trusted (TRUSTED), no drift.\n")
			}
		}
	}

	return b.String()
}

// RunTrustDiffCommand executes `wardcage trust --diff` preview (when force=false)
// or prints the diff report and executes trust promotion (when force=true).
func RunTrustDiffCommand(
	ctx context.Context,
	cfg *config.Config,
	stateDir, serverID, toolName string,
	force bool,
	lang i18n.Lang,
	stdout, stderr io.Writer,
) int {
	return RunTrustDiffCommandWithJSON(ctx, cfg, stateDir, serverID, toolName, force, false, lang, stdout, stderr)
}

// RunTrustDiffCommandWithJSON executes `wardcage trust --diff` with optional `--json`
// standard agentEnvelope output while keeping non-`--json` output unchanged.
func RunTrustDiffCommandWithJSON(
	ctx context.Context,
	cfg *config.Config,
	stateDir, serverID, toolName string,
	force, jsonFlag bool,
	lang i18n.Lang,
	stdout, stderr io.Writer,
) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	serverID = strings.TrimSpace(serverID)
	toolName = strings.TrimSpace(toolName)

	pins, err := ListToolPinsForTrust(ctx, cfg, stateDir, serverID)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage trust: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "trust",
				OK:       false,
				ExitCode: 1,
				Daemon:   collectDaemonStatus(ctx, stateDir),
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	var matched []scanner.PinVerifyResult
	for _, p := range pins {
		if toolName != "" && p.ToolName != toolName {
			continue
		}
		matched = append(matched, p)
	}
	if len(matched) == 0 {
		fmt.Fprintf(stderr, "wardcage trust: %v\n", store.ErrPinNotFound)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "trust",
				OK:       false,
				ExitCode: 1,
				Daemon:   collectDaemonStatus(ctx, stateDir),
				Errors:   []string{store.ErrPinNotFound.Error()},
			})
		}
		return 1
	}

	reportText := RenderTrustDiffReport(lang, serverID, matched)
	if !jsonFlag {
		fmt.Fprint(stdout, reportText)
	}

	if !force {
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "trust",
				OK:       true,
				ExitCode: 0,
				Daemon:   collectDaemonStatus(ctx, stateDir),
				Data: map[string]any{
					"status":      "diff_preview",
					"server_id":   serverID,
					"tool_name":   toolName,
					"tools_count": len(matched),
					"pins":        matched,
					"report":      reportText,
				},
			})
		}
		return 0
	}

	updated, err := trustViaIPC(ctx, stateDir, serverID, toolName, true)
	if err != nil {
		if !errors.Is(err, ipc.ErrUnavailable) {
			fmt.Fprintf(stderr, "wardcage trust: %v\n", err)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "trust",
					OK:       false,
					ExitCode: 1,
					Daemon:   collectDaemonStatus(ctx, stateDir),
					Errors:   []string{err.Error()},
				})
			}
			return 1
		}
		updated, err = trustWithLockAndOfflineFallback(ctx, cfg, stateDir, serverID, toolName, true)
		if err != nil {
			fmt.Fprintf(stderr, "wardcage trust: %v\n", err)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "trust",
					OK:       false,
					ExitCode: 1,
					Daemon:   collectDaemonStatus(ctx, stateDir),
					Errors:   []string{err.Error()},
				})
			}
			return 1
		}
	}

	if jsonFlag {
		_ = writeAgentEnvelope(stdout, agentEnvelope{
			Command:  "trust",
			OK:       true,
			ExitCode: 0,
			Daemon:   collectDaemonStatus(ctx, stateDir),
			Data: map[string]any{
				"status":      "trusted",
				"server_id":   serverID,
				"tool_name":   toolName,
				"updated":     updated,
				"tools_count": len(matched),
				"pins":        matched,
				"report":      reportText,
			},
		})
		return 0
	}

	out, err := json.Marshal(struct {
		Status   string `json:"status"`
		ServerID string `json:"server_id"`
		ToolName string `json:"tool_name"`
		Updated  int    `json:"updated"`
	}{
		Status:   "trusted",
		ServerID: serverID,
		ToolName: toolName,
		Updated:  updated,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage trust: marshal output: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}
