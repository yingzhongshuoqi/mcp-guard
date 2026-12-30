package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/initgen"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/oobe"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
)

const agentSchemaVersion = "1"

var controlTokenFragmentRe = regexp.MustCompile(`(?i)#token=[^\s"'<>]+`)

type agentDaemonStatus struct {
	Running   bool   `json:"running"`
	PID       int    `json:"pid,omitempty"`
	HTTPAddr  string `json:"http_addr,omitempty"`
	UIURLHint string `json:"ui_url_hint,omitempty"`
	Killed    bool   `json:"killed,omitempty"`
}

type agentScanSummary struct {
	FilesScanned            int      `json:"files_scanned"`
	ClientsDetected         []string `json:"clients_detected,omitempty"`
	ServersCount            int      `json:"servers_count"`
	RiskScore               int      `json:"risk_score"`
	RiskLevel               string   `json:"risk_level,omitempty"`
	TotalFindings           int      `json:"total_findings"`
	Critical                int      `json:"critical"`
	High                    int      `json:"high"`
	Medium                  int      `json:"medium"`
	Low                     int      `json:"low"`
	LethalTrifecta          bool     `json:"lethal_trifecta"`
	PlaintextSecretWarnings int      `json:"plaintext_secret_warnings"`
}

type agentEnvelope struct {
	SchemaVersion   string             `json:"schema_version"`
	Command         string             `json:"command"`
	OK              bool               `json:"ok"`
	ExitCode        int                `json:"exit_code"`
	Profile         string             `json:"profile,omitempty"`
	TxID            string             `json:"tx_id,omitempty"`
	Daemon          *agentDaemonStatus `json:"daemon,omitempty"`
	ScanSummary     *agentScanSummary  `json:"scan_summary,omitempty"`
	Changes         any                `json:"changes,omitempty"`
	Checks          any                `json:"checks,omitempty"`
	Warnings        []any              `json:"warnings,omitempty"`
	Errors          []string           `json:"errors,omitempty"`
	RollbackCommand string             `json:"rollback_command,omitempty"`
	NextSteps       []string           `json:"next_steps,omitempty"`
	Data            any                `json:"data,omitempty"`
}

func scrubControlToken(s string) string {
	return controlTokenFragmentRe.ReplaceAllString(s, "")
}

func writeAgentEnvelope(stdout io.Writer, env agentEnvelope) error {
	if env.SchemaVersion == "" {
		env.SchemaVersion = agentSchemaVersion
	}
	if env.Daemon != nil {
		env.Daemon.UIURLHint = scrubControlToken(env.Daemon.UIURLHint)
		env.Daemon.HTTPAddr = scrubControlToken(env.Daemon.HTTPAddr)
	}
	for i := range env.Errors {
		env.Errors[i] = scrubControlToken(env.Errors[i])
	}
	for i := range env.NextSteps {
		env.NextSteps[i] = scrubControlToken(env.NextSteps[i])
	}
	env.RollbackCommand = scrubControlToken(env.RollbackCommand)

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(env); err != nil {
		return err
	}
	out := scrubControlToken(buf.String())
	_, err := io.WriteString(stdout, out)
	return err
}

func argsWantJSON(args []string) bool {
	for _, a := range args {
		trimmed := strings.TrimSpace(a)
		if trimmed == "--json" || trimmed == "-json" || trimmed == "--json=true" || trimmed == "-json=true" {
			return true
		}
	}
	return false
}

func resolveSetupStateDir(stateDirFlag, homeDir string, tracker *compatNoticeTracker) (string, error) {
	if strings.TrimSpace(stateDirFlag) != "" {
		return tracker.resolveStateDir(stateDirFlag)
	}
	if strings.TrimSpace(homeDir) != "" {
		if envDir, ok := os.LookupEnv(config.EnvStateDir); ok && strings.TrimSpace(envDir) != "" {
			return tracker.resolveStateDir(envDir)
		}
		if envDir, ok := os.LookupEnv(config.LegacyEnvStateDir); ok && strings.TrimSpace(envDir) != "" {
			return tracker.resolveStateDir("")
		}
		return filepath.Clean(filepath.Join(homeDir, ".wardcage")), nil
	}
	return tracker.resolveStateDir("")
}

func collectDaemonStatus(ctx context.Context, stateDir string) *agentDaemonStatus {
	status := &agentDaemonStatus{
		UIURLHint: "run 'wardcage ui --open'",
	}
	if strings.TrimSpace(stateDir) == "" {
		return status
	}
	if info, err := ipc.ReadRuntimeInfo(stateDir); err == nil {
		status.PID = info.PID
		status.HTTPAddr = info.HTTPAddr
		if strings.TrimSpace(info.HTTPAddr) != "" {
			status.UIURLHint = fmt.Sprintf("http://%s/ (authenticate via 'wardcage ui --open')", info.HTTPAddr)
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	client, err := ipc.Dial(dialCtx, stateDir)
	if err != nil {
		return status
	}
	defer func() { _ = client.Close() }()
	resp, perr := client.Ping(dialCtx)
	if perr != nil {
		return status
	}
	status.Running = true
	if resp != nil {
		if resp.DaemonPID > 0 {
			status.PID = resp.DaemonPID
		}
		status.Killed = resp.Killed
	}
	return status
}

func overviewToAgentScanSummary(ov *oobe.OverviewResult) *agentScanSummary {
	if ov == nil {
		return nil
	}
	s := &agentScanSummary{
		FilesScanned:            len(ov.ScannedFiles),
		ClientsDetected:         append([]string(nil), ov.ClientsDetected...),
		ServersCount:            len(ov.Servers),
		RiskScore:               ov.RiskScore,
		RiskLevel:               ov.RiskLevel,
		TotalFindings:           len(ov.Warnings),
		LethalTrifecta:          ov.LethalTrifecta,
		PlaintextSecretWarnings: ov.PlaintextSecretWarnings,
	}
	for _, w := range ov.Warnings {
		switch strings.ToUpper(strings.TrimSpace(w.Severity)) {
		case scanner.SeverityCritical:
			s.Critical++
		case scanner.SeverityHigh:
			s.High++
		case scanner.SeverityMedium:
			s.Medium++
		case "LOW":
			s.Low++
		}
	}
	return s
}

func scanReportToAgentScanSummary(r *scanner.ConfigScanReport) *agentScanSummary {
	if r == nil {
		return nil
	}
	var plaintext int
	for _, f := range r.Findings {
		if f.RuleID == scanner.ConfigRulePlaintextSecret {
			plaintext++
		}
	}
	return &agentScanSummary{
		FilesScanned:            r.Summary.FilesScanned,
		RiskScore:               r.RiskScore,
		RiskLevel:               r.RiskLevel,
		TotalFindings:           r.Summary.TotalFindings,
		Critical:                r.Summary.Critical,
		High:                    r.Summary.High,
		Medium:                  r.Summary.Medium,
		Low:                     r.Summary.Low,
		LethalTrifecta:          r.LethalTrifecta != nil && r.LethalTrifecta.Detected,
		PlaintextSecretWarnings: plaintext,
	}
}

func warningItemsToAny(items []oobe.WarningItem) []any {
	if len(items) == 0 {
		return nil
	}
	out := make([]any, 0, len(items))
	for _, it := range items {
		out = append(out, it)
	}
	return out
}

func parseClientsFlagList(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, part := range strings.Split(trimmed, ",") {
		norm, err := scanner.NormalizeConfigClient(part)
		if err != nil {
			return nil, err
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

func runSetupCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage setup [flags]"
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	var (
		clientFlag     string
		profileFlag    string
		modeFlag       string
		agentFlag      string
		workspaceFlag  string
		configPath     string
		stateDirFlag   string
		homeDirFlag    string
		binaryPathFlag string
		yesFlag        bool
		nonInteractive bool
		dryRun         bool
		includeDiff    bool
		skipDaemon     bool
		skipProbe      bool
		jsonFlag       bool
	)
	fs.StringVar(&clientFlag, "client", "all", "Target client(s): claude, cursor, vscode, windsurf, codex, opencode, antigravity, hermes, or all")
	fs.StringVar(&profileFlag, "profile", oobe.DefaultProfile, "Security posture profile: guarded, observe, or strict")
	fs.StringVar(&modeFlag, "mode", oobe.DefaultMode, "Protection mode: auto, wrap, hook, or hybrid")
	fs.StringVar(&agentFlag, "agent", "", "Calling agent identifier (informational metadata)")
	fs.StringVar(&workspaceFlag, "workspace", "", "Workspace root path (default: current working directory)")
	fs.StringVar(&configPath, "config", "", "Explicit wardcage.yaml path (defaults to <state-dir>/managed.yaml)")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&homeDirFlag, "home", "", "Override home directory used for client config discovery")
	fs.StringVar(&binaryPathFlag, "binary-path", "", "Override wardcage binary path written into configs")
	fs.BoolVar(&yesFlag, "yes", false, "Confirm configuration changes without interactive prompt")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview changes without modifying files on disk")
	fs.BoolVar(&includeDiff, "include-diff", false, "Include unified diffs in output")
	fs.BoolVar(&skipDaemon, "skip-daemon", false, "Skip auto-starting the background daemon")
	fs.BoolVar(&skipProbe, "skip-probe", false, "Skip bounded live MCP handshake probes")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "setup",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage setup"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage setup: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "setup",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	normProfile, err := initgen.NormalizeProfile(profileFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage setup: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "setup",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{err.Error()},
			})
		}
		return 2
	}
	normMode, err := oobe.NormalizeMode(modeFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage setup: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "setup",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{err.Error()},
			})
		}
		return 2
	}
	clients, err := parseClientsFlagList(clientFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage setup: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "setup",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{err.Error()},
			})
		}
		return 2
	}

	tracker := newCompatNoticeTracker(stderr)
	stateDir, err := resolveSetupStateDir(stateDirFlag, homeDirFlag, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage setup: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "setup",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	_ = yesFlag
	_ = nonInteractive
	_ = agentFlag

	setupOpts := oobe.SetupOptions{
		HomeDir:       homeDirFlag,
		StateDir:      stateDir,
		ConfigPath:    configPath,
		BinaryPath:    binaryPathFlag,
		WorkspaceRoot: workspaceFlag,
		Clients:       clients,
		Profile:       normProfile,
		Mode:          normMode,
		Agent:         agentFlag,
		DryRun:        dryRun,
		IncludeDiff:   includeDiff || dryRun,
		SkipDaemon:    skipDaemon,
		SkipProbe:     skipProbe,
		Confirm:       true,
	}

	res, err := oobe.Apply(ctx, setupOpts)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage setup: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "setup",
				OK:       false,
				ExitCode: 1,
				Profile:  normProfile,
				Daemon:   collectDaemonStatus(ctx, stateDir),
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	var scanSummary *agentScanSummary
	if ov, ovErr := oobe.Overview(ctx, oobe.SetupOptions{
		HomeDir:       homeDirFlag,
		StateDir:      stateDir,
		WorkspaceRoot: workspaceFlag,
		Clients:       clients,
	}); ovErr == nil {
		scanSummary = overviewToAgentScanSummary(ov)
	}

	exitCode := res.ExitCode
	if exitCode == 0 && !res.OK {
		exitCode = 1
	}

	nextSteps := []string{
		"Run 'wardcage doctor --json' to verify runtime health",
		"Run 'wardcage ui --open' if HITL approval is needed for high-risk tools",
	}
	if res.TxID != "" {
		nextSteps = append(nextSteps, fmt.Sprintf("Use '%s' to undo all changes atomically", res.RollbackCommand))
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:         "setup",
			OK:              res.OK,
			ExitCode:        exitCode,
			Profile:         res.Profile,
			TxID:            res.TxID,
			Daemon:          collectDaemonStatus(ctx, stateDir),
			ScanSummary:     scanSummary,
			Changes:         res.Changes,
			Warnings:        warningItemsToAny(res.Warnings),
			Errors:          res.Errors,
			RollbackCommand: res.RollbackCommand,
			NextSteps:       nextSteps,
			Data: map[string]any{
				"managed_config_path": res.ManagedConfigPath,
				"changed":             res.Changed,
				"dry_run":             dryRun,
				"mode":                normMode,
				"probe_results":       res.ProbeResults,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage setup: encode json: %v\n", err)
			return 1
		}
		return exitCode
	}

	prefix := ""
	if dryRun {
		prefix = "[DRY-RUN] "
	}
	fmt.Fprintf(stdout, "%sWardCage setup completed (profile=%s, mode=%s, changed=%v",
		prefix, res.Profile, normMode, res.Changed)
	if res.TxID != "" {
		fmt.Fprintf(stdout, ", tx_id=%s", res.TxID)
	}
	fmt.Fprintln(stdout, ")")
	fmt.Fprintf(stdout, "Managed policy: %s\n", res.ManagedConfigPath)
	for _, ch := range res.Changes {
		fmt.Fprintf(stdout, "  - [%s] %s (%s): status=%s wrapped=%v skipped=%v\n",
			ch.Client, ch.FilePath, ch.Mode, ch.Status, ch.WrappedServers, ch.SkippedServers)
		if ch.UnifiedDiff != "" && (includeDiff || dryRun) {
			fmt.Fprint(stdout, ch.UnifiedDiff)
		}
	}
	for _, pr := range res.ProbeResults {
		if pr.OK {
			fmt.Fprintf(stdout, "  [probe OK] %s (%s): tools=%d (%dms)\n", pr.ServerID, pr.Transport, pr.ToolsCount, pr.LatencyMs)
		} else {
			fmt.Fprintf(stdout, "  [probe WARN] %s (%s): %s\n", pr.ServerID, pr.Transport, pr.Error)
		}
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(stderr, "wardcage setup: WARNING [%s] %s\n", w.Code, w.Message)
	}
	if res.RollbackCommand != "" {
		fmt.Fprintf(stdout, "Rollback: %s\n", res.RollbackCommand)
	}
	return exitCode
}

func runRollbackCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage rollback [flags]"
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	var (
		txID           string
		listFlag       bool
		dryRun         bool
		force          bool
		stateDirFlag   string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&txID, "tx", "", "Transaction ID to roll back (defaults to latest committed transaction)")
	fs.BoolVar(&listFlag, "list", false, "List recorded configuration transactions")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview rollback actions without modifying disk")
	fs.BoolVar(&force, "force", false, "Force rollback even if files were modified after the transaction")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "rollback",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage rollback"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage rollback: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "rollback",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	_ = nonInteractive

	tracker := newCompatNoticeTracker(stderr)
	stateDir, err := tracker.resolveStateDir(stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage rollback: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "rollback",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	if listFlag {
		manifests, lerr := scanner.ListTransactions(stateDir)
		if lerr != nil {
			fmt.Fprintf(stderr, "wardcage rollback: %v\n", lerr)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "rollback",
					OK:       false,
					ExitCode: 1,
					Errors:   []string{lerr.Error()},
				})
			}
			return 1
		}
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "rollback",
				OK:       true,
				ExitCode: 0,
				Data: map[string]any{
					"transactions": manifests,
				},
			})
			return 0
		}
		if len(manifests) == 0 {
			fmt.Fprintln(stdout, "No recorded configuration transactions.")
			return 0
		}
		for _, m := range manifests {
			fmt.Fprintf(stdout, "%s  status=%s  op=%s  entries=%d  created=%s\n",
				m.TxID, m.Status, m.Operation, len(m.Entries), m.CreatedAtUTC)
		}
		return 0
	}

	res, err := oobe.Rollback(ctx, stateDir, txID, dryRun, force)
	if err != nil {
		exitCode := 1
		switch {
		case errors.Is(err, scanner.ErrTxConflict):
			exitCode = 4
		case strings.Contains(strings.ToLower(err.Error()), "invalid tx_id"):
			exitCode = 2
		}
		fmt.Fprintf(stderr, "wardcage rollback: %v\n", err)
		if jsonFlag {
			var next []string
			if exitCode == 4 {
				next = []string{"Inspect modified files or pass --force to restore the snapshot"}
			}
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:   "rollback",
				OK:        false,
				ExitCode:  exitCode,
				TxID:      strings.TrimSpace(txID),
				Errors:    []string{err.Error()},
				NextSteps: next,
			})
		}
		return exitCode
	}

	if jsonFlag {
		_ = writeAgentEnvelope(stdout, agentEnvelope{
			Command:  "rollback",
			OK:       true,
			ExitCode: 0,
			TxID:     res.TxID,
			Changes:  res.Files,
			Data: map[string]any{
				"dry_run": res.DryRun,
				"force":   res.Force,
				"status":  res.Status,
			},
		})
		return 0
	}

	prefix := ""
	if res.DryRun {
		prefix = "[DRY-RUN] "
	}
	fmt.Fprintf(stdout, "%sRollback tx=%s status=%s\n", prefix, res.TxID, res.Status)
	for _, f := range res.Files {
		fmt.Fprintf(stdout, "  - %s: %s\n", f.Path, f.Action)
	}
	return 0
}

func runDisableCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage disable [flags]"
	fs := flag.NewFlagSet("disable", flag.ContinueOnError)
	var (
		clientFlag     string
		stateDirFlag   string
		homeDirFlag    string
		workspaceFlag  string
		dryRun         bool
		includeDiff    bool
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&clientFlag, "client", "all", "Target client(s): claude, cursor, vscode, windsurf, codex, opencode, antigravity, hermes, or all")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&homeDirFlag, "home", "", "Override home directory used for client config discovery")
	fs.StringVar(&workspaceFlag, "workspace", "", "Override workspace directory used for project-local configs")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview changes without modifying files on disk")
	fs.BoolVar(&includeDiff, "include-diff", false, "Include unified diffs in output")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "disable",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage disable"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage disable: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "disable",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	_ = nonInteractive

	clients, err := parseClientsFlagList(clientFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage disable: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "disable",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{err.Error()},
			})
		}
		return 2
	}

	tracker := newCompatNoticeTracker(stderr)
	stateDir, err := resolveSetupStateDir(stateDirFlag, homeDirFlag, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage disable: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "disable",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	res, err := oobe.Disable(ctx, oobe.SetupOptions{
		HomeDir:       homeDirFlag,
		StateDir:      stateDir,
		WorkspaceRoot: workspaceFlag,
		Clients:       clients,
		DryRun:        dryRun,
		IncludeDiff:   includeDiff || dryRun,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage disable: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "disable",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:         "disable",
			OK:              res.OK,
			ExitCode:        res.ExitCode,
			TxID:            res.TxID,
			Daemon:          collectDaemonStatus(ctx, stateDir),
			Changes:         res.Changes,
			Warnings:        warningItemsToAny(res.Warnings),
			Errors:          res.Errors,
			RollbackCommand: res.RollbackCommand,
			Data: map[string]any{
				"changed":             res.Changed,
				"dry_run":             dryRun,
				"managed_config_path": res.ManagedConfigPath,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage disable: encode json: %v\n", err)
			return 1
		}
		return res.ExitCode
	}

	prefix := ""
	if dryRun {
		prefix = "[DRY-RUN] "
	}
	fmt.Fprintf(stdout, "%sWardCage disable completed (changed=%v", prefix, res.Changed)
	if res.TxID != "" {
		fmt.Fprintf(stdout, ", tx_id=%s", res.TxID)
	}
	fmt.Fprintln(stdout, ")")
	for _, ch := range res.Changes {
		fmt.Fprintf(stdout, "  - [%s] %s (%s): status=%s unwrapped=%v\n",
			ch.Client, ch.FilePath, ch.Mode, ch.Status, ch.UnwrappedServers)
		if ch.UnifiedDiff != "" && (includeDiff || dryRun) {
			fmt.Fprint(stdout, ch.UnifiedDiff)
		}
	}
	if res.RollbackCommand != "" {
		fmt.Fprintf(stdout, "Rollback: %s\n", res.RollbackCommand)
	}
	return res.ExitCode
}
