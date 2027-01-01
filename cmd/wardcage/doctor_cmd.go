package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/oobe"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

type doctorCheckResult struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"` // "pass" | "warn" | "fail" | "skip"
	Message string   `json:"message"`
	Fixed   bool     `json:"fixed,omitempty"`
	Details []string `json:"details,omitempty"`
}

func runDoctorCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runDoctorCommandWithContext(ctx, args, stdout, stderr)
}

func runDoctorCommandWithContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage doctor [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	var (
		fixFlag        bool
		probeFlag      bool
		configPath     string
		stateDirFlag   string
		homeDirFlag    string
		workspaceFlag  string
		langFlag       string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.BoolVar(&fixFlag, "fix", false, "Repair stale wrapped binary paths and safe directory permissions")
	fs.BoolVar(&probeFlag, "probe", false, "Run bounded 5s live MCP initialize + tools/list handshake probes")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&homeDirFlag, "home", "", "Override home directory used for client config discovery")
	fs.StringVar(&workspaceFlag, "workspace", "", "Override workspace directory used for project-local configs")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "doctor",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage doctor"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage doctor: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "doctor",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage doctor: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "doctor",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	homeDir := strings.TrimSpace(homeDirFlag)
	if homeDir == "" {
		if h, herr := os.UserHomeDir(); herr == nil {
			homeDir = filepath.Clean(h)
		}
	} else {
		homeDir = absCleanPathCLI(homeDir)
	}

	stateDir, err := resolveSetupStateDir(stateDirFlag, homeDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage doctor: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "doctor",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if strings.TrimSpace(homeDirFlag) != "" {
		localAppData = filepath.Join(homeDir, "AppData", "Local")
	}

	wsDir := strings.TrimSpace(workspaceFlag)
	if wsDir == "" {
		if wd, werr := os.Getwd(); werr == nil {
			wsDir = wd
		} else {
			wsDir = homeDir
		}
	} else {
		wsDir = absCleanPathCLI(wsDir)
	}

	scanOpts := scanner.ConfigScanOptions{
		HomeDir:      homeDir,
		LocalAppData: localAppData,
		WorkspaceDir: wsDir,
	}

	targets, discoverErr := scanner.DiscoverClientConfigs(scanOpts, "all")

	// Resolve active config for policy_config and audit_ledger checks.
	// Only fall back to <stateDir>/managed.yaml when no config file was found (cfgErr == nil && resolvedCfgPath == "");
	// never mask a broken/malformed local or explicit config error.
	cfg, resolvedCfgPath, cfgErr := loadConfigOrDefault(configPath, stateDir)
	if cfgErr == nil && strings.TrimSpace(configPath) == "" && resolvedCfgPath == "" {
		managedCand := filepath.Join(stateDir, "managed.yaml")
		if fi, serr := os.Stat(managedCand); serr == nil && fi.Mode().IsRegular() {
			if c2, lerr := config.Load(managedCand); lerr == nil {
				cfg = c2
				resolvedCfgPath = managedCand
			} else {
				cfg = nil
				cfgErr = lerr
			}
		}
	}

	var (
		checks    []doctorCheckResult
		warnings  []any
		errorsOut []string
		nextSteps []string
		txID      string
		exitCode  int
	)

	raiseExit := func(code int) {
		switch code {
		case 1:
			exitCode = 1
		case 4:
			if exitCode != 1 {
				exitCode = 4
			}
		case 3:
			if exitCode == 0 {
				exitCode = 3
			}
		}
	}

	// 1. binary_path check (and optional --fix for stale wrapped binary paths).
	binCheck, repairedTxID, fixWarnings, fixErr := runDoctorBinaryPathCheck(targets, discoverErr, fixFlag, stateDir, resolvedCfgPath)
	checks = append(checks, binCheck)
	if repairedTxID != "" {
		txID = repairedTxID
		// Re-discover after repair so subsequent checks inspect updated files.
		targets, discoverErr = scanner.DiscoverClientConfigs(scanOpts, "all")
	}
	for _, w := range fixWarnings {
		warnings = append(warnings, oobe.WarningItem{Code: "DOCTOR_FIX_WARNING", Severity: "MEDIUM", Message: w})
	}
	if fixErr != nil {
		errorsOut = append(errorsOut, fixErr.Error())
		raiseExit(1)
	} else if binCheck.Status == "fail" {
		raiseExit(4)
		nextSteps = append(nextSteps, "Run 'wardcage doctor --fix' to repair stale wrapped binary paths")
	} else if binCheck.Status == "warn" {
		raiseExit(3)
	}

	// 2. daemon_health check.
	daemonCheck, daemonStatus, daemonActionCode := runDoctorDaemonHealthCheck(ctx, stateDir, fixFlag)
	checks = append(checks, daemonCheck)
	if daemonActionCode != 0 {
		raiseExit(daemonActionCode)
		if daemonStatus.Killed {
			nextSteps = append(nextSteps, "Run 'wardcage daemon resume' after inspecting why the kill switch was triggered")
		} else if !daemonStatus.Running {
			nextSteps = append(nextSteps, "Run 'wardcage daemon' or 'wardcage ui --open' to start the control-plane daemon")
		}
	}

	// 3. policy_config check.
	policyCheck, activeProfile := runDoctorPolicyConfigCheck(cfg, resolvedCfgPath, cfgErr)
	checks = append(checks, policyCheck)
	if policyCheck.Status == "fail" {
		raiseExit(4)
		nextSteps = append(nextSteps, "Fix configuration errors in wardcage.yaml or re-run 'wardcage setup'")
	} else if policyCheck.Status == "warn" {
		raiseExit(3)
	}

	// 4. client_configs check.
	clientCheck, parsedServers, clientCode := runDoctorClientConfigsCheck(scanOpts, targets, discoverErr)
	checks = append(checks, clientCheck)
	if clientCode != 0 {
		raiseExit(clientCode)
		if clientCode == 4 {
			nextSteps = append(nextSteps, "Fix malformed MCP client configuration syntax reported above")
		} else {
			nextSteps = append(nextSteps, "Run 'wardcage setup' to protect unwrapped or exposed MCP servers")
		}
	}

	// 5. windows_compat check.
	winCheck, winCode := runDoctorWindowsCompatCheck(parsedServers, localAppData)
	checks = append(checks, winCheck)
	if winCode != 0 {
		raiseExit(winCode)
	}

	// 6. live_probe check.
	probeCheck, probeCode := runDoctorLiveProbeCheck(ctx, parsedServers, probeFlag, lang)
	checks = append(checks, probeCheck)
	if probeCode != 0 {
		raiseExit(probeCode)
	}

	// 7. audit_ledger check.
	auditCheck, auditCode := runDoctorAuditLedgerCheck(ctx, cfg, stateDir, cfgErr == nil)
	checks = append(checks, auditCheck)
	if auditCode != 0 {
		raiseExit(auditCode)
		if auditCode == 1 {
			errorsOut = append(errorsOut, auditCheck.Message)
		}
	}

	// 8. env_reachability check (env:VAR_NAME reachability without ever printing values).
	envCheck, envCode := runDoctorEnvReachabilityCheck(cfg, resolvedCfgPath, cfgErr, lang)
	checks = append(checks, envCheck)
	if envCode != 0 {
		raiseExit(envCode)
		if envCheck.Status == "warn" {
			if lang == i18n.ZH {
				nextSteps = append(nextSteps, "补全缺失的 env:VAR_NAME 环境变量，或从已导出变量的终端启动 GUI IDE（如 Cursor/Claude Desktop/VS Code）")
			} else {
				nextSteps = append(nextSteps, "Export missing env:VAR_NAME variables in your GUI IDE environment or launch the IDE from a shell where they are set")
			}
		}
	}

	for _, c := range checks {
		if c.Status == "warn" {
			warnings = append(warnings, oobe.WarningItem{
				Code:     "DOCTOR_" + strings.ToUpper(c.Name),
				Severity: "MEDIUM",
				Message:  c.Message,
			})
		} else if c.Status == "fail" && exitCode != 1 {
			warnings = append(warnings, oobe.WarningItem{
				Code:     "DOCTOR_" + strings.ToUpper(c.Name),
				Severity: "HIGH",
				Message:  c.Message,
			})
		}
	}

	var scanSummary *agentScanSummary
	if rep, serr := scanner.ScanConfig(scanOpts); serr == nil {
		scanSummary = scanReportToAgentScanSummary(rep)
	}

	okResult := exitCode == 0
	var rollbackCmd string
	if txID != "" {
		rollbackCmd = fmt.Sprintf("wardcage rollback --tx %s", txID)
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:         "doctor",
			OK:              okResult,
			ExitCode:        exitCode,
			Profile:         activeProfile,
			TxID:            txID,
			Daemon:          daemonStatus,
			ScanSummary:     scanSummary,
			Checks:          checks,
			Warnings:        warnings,
			Errors:          errorsOut,
			RollbackCommand: rollbackCmd,
			NextSteps:       nextSteps,
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage doctor: encode json: %v\n", err)
			return 1
		}
		return exitCode
	}

	fmt.Fprintf(stdout, "WardCage Doctor (exit_code=%d, state_dir=%s)\n", exitCode, stateDir)
	for _, c := range checks {
		tag := strings.ToUpper(c.Status)
		if c.Fixed {
			tag += "+FIXED"
		}
		fmt.Fprintf(stdout, "  [%-9s] %-16s %s\n", tag, c.Name, c.Message)
		for _, d := range c.Details {
			fmt.Fprintf(stdout, "      %s\n", d)
		}
	}
	if rollbackCmd != "" {
		fmt.Fprintf(stdout, "Repair transaction: %s (rollback: %s)\n", txID, rollbackCmd)
	}
	if len(nextSteps) > 0 {
		fmt.Fprintln(stdout, "Next steps:")
		for _, ns := range nextSteps {
			fmt.Fprintf(stdout, "  - %s\n", ns)
		}
	}
	return exitCode
}

func resolveCurrentDoctorBinary() (string, bool) {
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		lower := strings.ToLower(exe)
		if !strings.HasSuffix(lower, ".test") && !strings.HasSuffix(lower, ".test.exe") {
			return filepath.Clean(exe), true
		}
	}
	if lp, err := exec.LookPath("wardcage"); err == nil && strings.TrimSpace(lp) != "" {
		return filepath.Clean(lp), true
	}
	return "wardcage", false
}

func isCommandPathExecutable(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	if strings.ContainsAny(trimmed, `/\`) || filepath.IsAbs(trimmed) {
		fi, err := os.Stat(trimmed)
		return err == nil && !fi.IsDir()
	}
	_, err := exec.LookPath(trimmed)
	return err == nil
}

func extractWrappedConfigArg(args []string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		if args[i] == "--config" && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(args[i], "--config=") {
			return strings.TrimPrefix(args[i], "--config=")
		}
	}
	return ""
}

func runDoctorBinaryPathCheck(
	targets []scanner.DiscoveredConfigTarget,
	discoverErr error,
	fix bool,
	stateDir string,
	resolvedCfgPath string,
) (doctorCheckResult, string, []string, error) {
	curBin, inPathOrExe := resolveCurrentDoctorBinary()
	var details []string
	var staleFiles []scanner.DiscoveredConfigTarget

	if discoverErr == nil {
		for _, t := range targets {
			srvs, _, perr := scanner.ParseClientConfigFile(t.FilePath)
			if perr != nil {
				continue
			}
			hasStale := false
			for _, s := range srvs {
				if s.Wrapped && !isCommandPathExecutable(s.Command) {
					hasStale = true
					details = append(details, fmt.Sprintf("stale wrapper command %q in %s (server=%s)", s.Command, t.FilePath, s.Name))
				}
			}
			if hasStale {
				staleFiles = append(staleFiles, t)
			}
		}
	}

	if len(staleFiles) > 0 && fix {
		var writes []scanner.TxWriteFile
		var fixWarnings []string
		for _, t := range staleFiles {
			origData, rerr := os.ReadFile(t.FilePath)
			if rerr != nil {
				return doctorCheckResult{Name: "binary_path", Status: "fail", Message: fmt.Sprintf("failed reading %s: %v", t.FilePath, rerr)}, "", fixWarnings, rerr
			}
			srvs, _, _ := scanner.ParseClientConfigFile(t.FilePath)
			cfgArg := resolvedCfgPath
			for _, s := range srvs {
				if s.Wrapped {
					if c := extractWrappedConfigArg(s.Args); c != "" {
						cfgArg = c
						break
					}
				}
			}
			if cfgArg != "" {
				cfgArg = scanner.ResolveWrapConfigPath(cfgArg)
			}

			unwrapped, _, uerr := scanner.TransformConfigBytes(t.FilePath, t.Format, origData, false, "", "")
			if uerr != nil {
				fixWarnings = append(fixWarnings, fmt.Sprintf("could not unwrap %s during --fix: %v", t.FilePath, uerr))
				continue
			}
			rewrapped, res, werr := scanner.TransformConfigBytes(t.FilePath, t.Format, unwrapped, true, curBin, cfgArg)
			if werr != nil {
				fixWarnings = append(fixWarnings, fmt.Sprintf("could not re-wrap %s during --fix: %v", t.FilePath, werr))
				continue
			}
			if res.Changed {
				perm := os.FileMode(0o600)
				if st, serr := os.Stat(t.FilePath); serr == nil && st.Mode().Perm() != 0 {
					perm = st.Mode().Perm()
				}
				writes = append(writes, scanner.TxWriteFile{
					Path:    t.FilePath,
					NewData: rewrapped,
					Perm:    perm,
					Mode:    "doctor-fix",
				})
			}
		}
		if len(writes) > 0 {
			manifest, txErr := scanner.ExecuteFileTransaction(stateDir, "doctor-fix", "", writes)
			if txErr != nil {
				return doctorCheckResult{
					Name:    "binary_path",
					Status:  "fail",
					Message: fmt.Sprintf("failed repairing stale wrapper paths: %v", txErr),
					Details: details,
				}, "", fixWarnings, txErr
			}
			return doctorCheckResult{
				Name:    "binary_path",
				Status:  "pass",
				Fixed:   true,
				Message: fmt.Sprintf("repaired %d file(s) with binary %q (tx_id=%s)", len(writes), curBin, manifest.TxID),
				Details: details,
			}, manifest.TxID, fixWarnings, nil
		}
	}

	if len(staleFiles) > 0 {
		return doctorCheckResult{
			Name:    "binary_path",
			Status:  "fail",
			Message: fmt.Sprintf("detected %d config file(s) with stale wardcage binary paths", len(staleFiles)),
			Details: details,
		}, "", nil, nil
	}

	if !inPathOrExe {
		return doctorCheckResult{
			Name:    "binary_path",
			Status:  "warn",
			Message: "wardcage binary was not found on PATH; using bare command name",
		}, "", nil, nil
	}

	return doctorCheckResult{
		Name:    "binary_path",
		Status:  "pass",
		Message: fmt.Sprintf("resolved binary %s", curBin),
	}, "", nil, nil
}

func runDoctorDaemonHealthCheck(ctx context.Context, stateDir string, fix bool) (doctorCheckResult, *agentDaemonStatus, int) {
	status := collectDaemonStatus(ctx, stateDir)
	var details []string
	fixed := false

	if fi, err := os.Stat(stateDir); err == nil && runtime.GOOS != "windows" {
		if fi.Mode().Perm()&0o077 != 0 {
			if fix && os.Chmod(stateDir, 0o700) == nil {
				fixed = true
				details = append(details, fmt.Sprintf("tightened permissions on %s to 0700", stateDir))
			} else {
				details = append(details, fmt.Sprintf("state_dir %s has permissive mode %o (expected 0700)", stateDir, fi.Mode().Perm()))
			}
		}
	}

	rtPath := ipc.RuntimeInfoPath(stateDir)
	if rawRT, err := os.ReadFile(rtPath); err == nil {
		if strings.Contains(strings.ToLower(string(rawRT)), "token") {
			return doctorCheckResult{
				Name:    "daemon_health",
				Status:  "fail",
				Message: "security invariant violated: runtime.json contains token material",
				Details: details,
			}, status, 4
		}
		if fi, serr := os.Stat(rtPath); serr == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			if fix && os.Chmod(rtPath, 0o600) == nil {
				fixed = true
			} else {
				details = append(details, fmt.Sprintf("runtime.json has permissive mode %o (expected 0600)", fi.Mode().Perm()))
			}
		}
	}

	if status.Running {
		if status.Killed {
			return doctorCheckResult{
				Name:    "daemon_health",
				Status:  "fail",
				Fixed:   fixed,
				Message: fmt.Sprintf("daemon pid=%d is in KILLED lock state (run 'wardcage daemon resume')", status.PID),
				Details: details,
			}, status, 4
		}
		msg := fmt.Sprintf("daemon running (pid=%d, http=%s)", status.PID, status.HTTPAddr)
		if len(details) > 0 {
			return doctorCheckResult{Name: "daemon_health", Status: "warn", Fixed: fixed, Message: msg, Details: details}, status, 3
		}
		return doctorCheckResult{Name: "daemon_health", Status: "pass", Fixed: fixed, Message: msg}, status, 0
	}

	return doctorCheckResult{
		Name:    "daemon_health",
		Status:  "warn",
		Fixed:   fixed,
		Message: "daemon is not running (auto-starts on wrap/ui, or run 'wardcage daemon')",
		Details: details,
	}, status, 3
}

func runDoctorPolicyConfigCheck(cfg *config.Config, resolvedPath string, loadErr error) (doctorCheckResult, string) {
	if loadErr != nil {
		return doctorCheckResult{
			Name:    "policy_config",
			Status:  "fail",
			Message: fmt.Sprintf("failed to load policy config: %v", loadErr),
		}, ""
	}
	if cfg == nil {
		return doctorCheckResult{
			Name:    "policy_config",
			Status:  "warn",
			Message: "no configuration found; using built-in defaults",
		}, "strict"
	}
	if err := cfg.Validate(); err != nil {
		return doctorCheckResult{
			Name:    "policy_config",
			Status:  "fail",
			Message: fmt.Sprintf("invalid policy configuration: %v", err),
		}, cfg.EffectiveProfile()
	}

	var details []string
	for _, root := range cfg.Security.AllowedWorkspaceRoots {
		fi, err := os.Stat(root)
		if err != nil {
			details = append(details, fmt.Sprintf("allowed_workspace_root missing or unreadable: %s (%v)", root, err))
		} else if !fi.IsDir() {
			details = append(details, fmt.Sprintf("allowed_workspace_root is not a directory: %s", root))
		}
	}

	prof := cfg.EffectiveProfile()
	srcLabel := resolvedPath
	if srcLabel == "" {
		srcLabel = "(built-in default)"
	}
	if len(details) > 0 {
		return doctorCheckResult{
			Name:    "policy_config",
			Status:  "warn",
			Message: fmt.Sprintf("loaded %s (profile=%s) with %d workspace warning(s)", srcLabel, prof, len(details)),
			Details: details,
		}, prof
	}
	return doctorCheckResult{
		Name:    "policy_config",
		Status:  "pass",
		Message: fmt.Sprintf("valid policy %s (profile=%s, servers=%d)", srcLabel, prof, len(cfg.Servers)),
	}, prof
}

func runDoctorClientConfigsCheck(scanOpts scanner.ConfigScanOptions, targets []scanner.DiscoveredConfigTarget, discoverErr error) (doctorCheckResult, []scanner.ParsedServerInfo, int) {
	if discoverErr != nil {
		return doctorCheckResult{
			Name:    "client_configs",
			Status:  "fail",
			Message: fmt.Sprintf("failed to discover client configs: %v", discoverErr),
		}, nil, 1
	}

	var (
		allServers []scanner.ParsedServerInfo
		parseErrs  []string
		doubleWrap []string
		unwrapped  int
		wrapped    int
	)

	for _, t := range targets {
		srvs, _, perr := scanner.ParseClientConfigFile(t.FilePath)
		if perr != nil {
			parseErrs = append(parseErrs, fmt.Sprintf("%s: %v", t.FilePath, perr))
			continue
		}
		for _, s := range srvs {
			allServers = append(allServers, s)
			if s.Wrapped {
				wrapped++
				// Check for accidental double wrapping.
				for i := 0; i+1 < len(s.Args); i++ {
					if s.Args[i] == "--" && scanner.IsWrappedWithWardCage(s.Args[i+1], s.Args[i+2:]) {
						doubleWrap = append(doubleWrap, fmt.Sprintf("%s (%s)", s.Name, t.FilePath))
						break
					}
				}
			} else if s.Command != "" {
				unwrapped++
			}
		}
	}

	if len(parseErrs) > 0 {
		return doctorCheckResult{
			Name:    "client_configs",
			Status:  "fail",
			Message: fmt.Sprintf("%d client config(s) failed syntax parsing", len(parseErrs)),
			Details: parseErrs,
		}, allServers, 4
	}
	if len(doubleWrap) > 0 {
		return doctorCheckResult{
			Name:    "client_configs",
			Status:  "fail",
			Message: fmt.Sprintf("detected %d double-wrapped MCP server(s)", len(doubleWrap)),
			Details: doubleWrap,
		}, allServers, 4
	}

	rep, serr := scanner.ScanConfig(scanOpts)
	if serr == nil && rep != nil && rep.Summary.Critical+rep.Summary.High > 0 {
		return doctorCheckResult{
			Name:    "client_configs",
			Status:  "warn",
			Message: fmt.Sprintf("%d config(s) scanned: %d wrapped, %d unwrapped stdio, %d critical/high finding(s)", len(targets), wrapped, unwrapped, rep.Summary.Critical+rep.Summary.High),
		}, allServers, 3
	}
	if unwrapped > 0 {
		return doctorCheckResult{
			Name:    "client_configs",
			Status:  "warn",
			Message: fmt.Sprintf("%d config(s) scanned: %d wrapped, %d unwrapped stdio server(s)", len(targets), wrapped, unwrapped),
		}, allServers, 3
	}

	return doctorCheckResult{
		Name:    "client_configs",
		Status:  "pass",
		Message: fmt.Sprintf("%d config(s) scanned, %d server(s) checked (%d wrapped)", len(targets), len(allServers), wrapped),
	}, allServers, 0
}

func runDoctorWindowsCompatCheck(servers []scanner.ParsedServerInfo, localAppData string) (doctorCheckResult, int) {
	if runtime.GOOS != "windows" {
		return doctorCheckResult{
			Name:    "windows_compat",
			Status:  "pass",
			Message: "non-Windows host (Windows .cmd/MSIX checks skipped)",
		}, 0
	}

	var details []string
	var issues int
	comspec := strings.TrimSpace(os.Getenv("COMSPEC"))
	if comspec == "" {
		details = append(details, "COMSPEC environment variable is empty")
		issues++
	} else if _, err := os.Stat(comspec); err != nil {
		details = append(details, fmt.Sprintf("COMSPEC %q is not accessible: %v", comspec, err))
		issues++
	}
	if strings.TrimSpace(os.Getenv("APPDATA")) == "" {
		details = append(details, "APPDATA is unset")
	}
	if strings.TrimSpace(localAppData) == "" {
		details = append(details, "LOCALAPPDATA is unset")
	}

	cmdTargets := 0
	var forbiddenCmdServers []string
	for _, s := range servers {
		origCmd, origArgs := unwrapServerCommandForDoctor(s.Command, s.Args)
		lower := strings.ToLower(strings.TrimSpace(origCmd))
		if strings.HasSuffix(lower, ".cmd") || strings.HasSuffix(lower, ".bat") || lower == "npx" || lower == "npm" || lower == "pnpm" {
			cmdTargets++
			if containsWindowsCmdForbiddenChar(origCmd) || anyArgContainsWindowsCmdForbiddenChar(origArgs) {
				forbiddenCmdServers = append(forbiddenCmdServers, s.Name)
				issues++
			}
		}
	}
	if cmdTargets > 0 {
		details = append(details, fmt.Sprintf("%d server(s) use Windows .cmd/.bat/npm targets (handled via COMSPEC wrapper)", cmdTargets))
	}
	if len(forbiddenCmdServers) > 0 {
		details = append(details, fmt.Sprintf("server(s) %v contain cmd.exe forbidden characters (CR, LF, NUL, \", %%, !); use direct 'node <entry.js>' invocation to bypass cmd.exe limits", forbiddenCmdServers))
	}

	msixPaths := scanner.WindowsMSIXClaudeConfigPaths(localAppData)
	for _, p := range msixPaths {
		f, err := os.OpenFile(p, os.O_RDWR, 0)
		if err != nil {
			details = append(details, fmt.Sprintf("MSIX Claude Desktop config not writable (%s): %v", p, err))
			issues++
		} else {
			_ = f.Close()
			details = append(details, fmt.Sprintf("MSIX Claude Desktop config writable: %s", p))
		}
	}

	if issues > 0 {
		return doctorCheckResult{
			Name:    "windows_compat",
			Status:  "warn",
			Message: fmt.Sprintf("%d Windows compatibility warning(s)", issues),
			Details: details,
		}, 3
	}
	return doctorCheckResult{
		Name:    "windows_compat",
		Status:  "pass",
		Message: "Windows .cmd/COMSPEC/MSIX compatibility verified",
		Details: details,
	}, 0
}

func runDoctorLiveProbeCheck(ctx context.Context, servers []scanner.ParsedServerInfo, enabled bool, lang i18n.Lang) (doctorCheckResult, int) {
	if !enabled {
		return doctorCheckResult{
			Name:    "live_probe",
			Status:  "skip",
			Message: "skipped (pass --probe to run live MCP initialize/tools/list handshakes)",
		}, 0
	}
	if len(servers) == 0 {
		return doctorCheckResult{
			Name:    "live_probe",
			Status:  "pass",
			Message: "no MCP servers discovered to probe",
		}, 0
	}

	seen := make(map[string]bool)
	var details []string
	passed := 0
	failed := 0
	poisonFound := false

	for _, srv := range servers {
		if ctx.Err() != nil {
			break
		}
		if srv.Command != "" {
			origCmd, origArgs := unwrapServerCommandForDoctor(srv.Command, srv.Args)
			key := "stdio\x00" + srv.Name + "\x00" + origCmd + "\x00" + strings.Join(origArgs, "\x00")
			if seen[key] {
				continue
			}
			seen[key] = true
			pr := oobe.ProbeSTDIOServer(ctx, srv.Name, origCmd, origArgs, mapEnvToSlice(srv.Env), 0)
			if pr.OK {
				passed++
				details = append(details, fmt.Sprintf("OK %s (stdio, tools=%d, %dms)", srv.Name, pr.ToolsCount, pr.LatencyMs))
			} else {
				failed++
				if len(pr.PoisonFindings) > 0 {
					poisonFound = true
				}
				details = append(details, fmt.Sprintf("FAIL %s (stdio): %s", srv.Name, appendWindowsCmdNodeHint(pr.Error, lang)))
			}
		} else if srv.URL != "" && !scanner.IsWrappedHTTPURL(srv.URL) {
			key := "http\x00" + srv.Name + "\x00" + srv.URL
			if seen[key] {
				continue
			}
			seen[key] = true
			pr := oobe.ProbeHTTPServer(ctx, srv.Name, srv.URL, srv.Headers, false, oobe.DefaultProbeTimeout)
			if pr.OK {
				passed++
				details = append(details, fmt.Sprintf("OK %s (http, tools=%d, %dms)", srv.Name, pr.ToolsCount, pr.LatencyMs))
			} else {
				failed++
				if len(pr.PoisonFindings) > 0 {
					poisonFound = true
				}
				details = append(details, fmt.Sprintf("FAIL %s (http): %s", srv.Name, pr.Error))
			}
		}
	}

	if poisonFound {
		return doctorCheckResult{
			Name:    "live_probe",
			Status:  "fail",
			Message: fmt.Sprintf("live probe detected tool poisoning (%d passed, %d failed)", passed, failed),
			Details: details,
		}, 4
	}
	if failed > 0 {
		return doctorCheckResult{
			Name:    "live_probe",
			Status:  "warn",
			Message: fmt.Sprintf("live probe finished with warnings (%d passed, %d failed)", passed, failed),
			Details: details,
		}, 3
	}
	return doctorCheckResult{
		Name:    "live_probe",
		Status:  "pass",
		Message: fmt.Sprintf("all %d probed server(s) passed MCP initialize + tools/list", passed),
		Details: details,
	}, 0
}

func runDoctorAuditLedgerCheck(ctx context.Context, cfg *config.Config, stateDir string, hasValidCfg bool) (doctorCheckResult, int) {
	effectiveCfg := cfg
	if !hasValidCfg || effectiveCfg == nil {
		effectiveCfg = config.DefaultConfig()
	}
	dbPath, err := config.ResolveSQLitePath(effectiveCfg, stateDir)
	if err != nil {
		return doctorCheckResult{
			Name:    "audit_ledger",
			Status:  "warn",
			Message: fmt.Sprintf("could not resolve audit ledger path: %v", err),
		}, 3
	}

	if _, serr := os.Stat(dbPath); errors.Is(serr, os.ErrNotExist) {
		return doctorCheckResult{
			Name:    "audit_ledger",
			Status:  "pass",
			Message: fmt.Sprintf("audit ledger not yet created at %s (will initialize on first run)", dbPath),
		}, 0
	}

	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return doctorCheckResult{
			Name:    "audit_ledger",
			Status:  "fail",
			Message: fmt.Sprintf("failed opening audit ledger %s: %v", dbPath, err),
		}, 1
	}
	defer func() { _ = st.Close() }()

	res, err := store.VerifyAuditDB(ctx, st)
	if err != nil {
		return doctorCheckResult{
			Name:    "audit_ledger",
			Status:  "fail",
			Message: fmt.Sprintf("audit ledger hash-chain verification FAILED (%s): %v", dbPath, err),
		}, 1
	}
	return doctorCheckResult{
		Name:    "audit_ledger",
		Status:  "pass",
		Message: fmt.Sprintf("verified %d audit record(s) at %s (tail_seq=%d)", res.Count, dbPath, res.TailSeq),
	}, 0
}

func unwrapServerCommandForDoctor(command string, args []string) (string, []string) {
	if !scanner.IsWrappedWithWardCage(command, args) {
		return command, args
	}
	for i := 0; i < len(args); i++ {
		if args[i] == "--" && i+1 < len(args) {
			return args[i+1], append([]string(nil), args[i+2:]...)
		}
	}
	return command, args
}

func absCleanPathCLI(p string) string {
	clean := filepath.Clean(strings.TrimSpace(p))
	if clean == "" || clean == "." {
		return clean
	}
	if abs, err := filepath.Abs(clean); err == nil {
		return filepath.Clean(abs)
	}
	return clean
}

func mapEnvToSlice(envMap map[string]string) []string {
	if len(envMap) == 0 {
		return nil
	}
	out := make([]string, 0, len(envMap))
	for k, v := range envMap {
		if strings.TrimSpace(k) == "" || scanner.IsSecretPlaceholder(v) {
			continue
		}
		out = append(out, k+"="+v)
	}
	return out
}

type envRefEntry struct {
	Field   string
	VarName string
}

// collectConfigEnvRefs 收集有效配置中的所有 env:VAR_NAME 引用（绝不读取或暴露变量值）。
func collectConfigEnvRefs(cfg *config.Config) []envRefEntry {
	if cfg == nil {
		return nil
	}
	var refs []envRefEntry
	addIfEnv := func(field, raw string) {
		if varName, ok := strings.CutPrefix(strings.TrimSpace(raw), "env:"); ok && strings.TrimSpace(varName) != "" {
			refs = append(refs, envRefEntry{Field: field, VarName: strings.TrimSpace(varName)})
		}
	}
	addMap := func(prefix string, m map[string]string) {
		if len(m) == 0 {
			return
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			addIfEnv(fmt.Sprintf("%s[%s]", prefix, k), m[k])
		}
	}

	addIfEnv("daemon.mcp_auth_token", cfg.Daemon.MCPAuthToken)
	addMap("observability.otel_headers", cfg.Observability.OtelHeaders)
	addMap("observability.webhook_alerts.headers", cfg.Observability.WebhookAlerts.Headers)
	addIfEnv("observability.webhook_alerts.secret", cfg.Observability.WebhookAlerts.Secret)

	srvIDs := make([]string, 0, len(cfg.Servers))
	for id := range cfg.Servers {
		srvIDs = append(srvIDs, id)
	}
	slices.Sort(srvIDs)
	for _, id := range srvIDs {
		srv := cfg.Servers[id]
		addIfEnv(fmt.Sprintf("servers.%s.auth_bearer_secret", id), srv.AuthBearerSecret)
		addMap(fmt.Sprintf("servers.%s.upstream_headers", id), srv.UpstreamHeaders)
		addMap(fmt.Sprintf("servers.%s.injected_secrets", id), srv.InjectedSecrets)
	}
	return refs
}

func runDoctorEnvReachabilityCheck(cfg *config.Config, resolvedPath string, loadErr error, lang i18n.Lang) (doctorCheckResult, int) {
	if loadErr != nil || cfg == nil {
		return doctorCheckResult{
			Name:    "env_reachability",
			Status:  "skip",
			Message: "skipped env:VAR_NAME reachability check because configuration could not be loaded",
		}, 0
	}

	refs := collectConfigEnvRefs(cfg)
	if len(refs) == 0 {
		return doctorCheckResult{
			Name:    "env_reachability",
			Status:  "pass",
			Message: "no env:VAR_NAME references declared in active configuration",
		}, 0
	}

	var (
		missingVars []string
		missingSeen = make(map[string]bool)
		details     []string
	)
	for _, ref := range refs {
		val, ok := os.LookupEnv(ref.VarName)
		if !ok || val == "" {
			if !missingSeen[ref.VarName] {
				missingSeen[ref.VarName] = true
				missingVars = append(missingVars, ref.VarName)
			}
			details = append(details, fmt.Sprintf("missing or empty env var %s (referenced at %s)", ref.VarName, ref.Field))
		}
	}

	if len(missingVars) > 0 {
		slices.Sort(missingVars)
		if lang == i18n.ZH {
			details = append(details, "排查提示: 通过桌面图标启动的 GUI IDE（Claude Desktop/Cursor/VS Code）通常不会继承终端 shell 的 export 环境变量，请在系统/IDE 环境变量配置中设置或从终端启动 IDE")
		} else {
			details = append(details, "Troubleshooting: GUI IDEs (Claude Desktop, Cursor, VS Code) launched from the desktop often do not inherit terminal shell exports; configure variables in system/IDE environment or launch the IDE from your shell")
		}
		src := resolvedPath
		if src == "" {
			src = "active config"
		}
		return doctorCheckResult{
			Name:    "env_reachability",
			Status:  "warn",
			Message: fmt.Sprintf("%d env:VAR_NAME reference(s) missing or empty in %s: %s", len(missingVars), src, strings.Join(missingVars, ", ")),
			Details: details,
		}, 3
	}

	return doctorCheckResult{
		Name:    "env_reachability",
		Status:  "pass",
		Message: fmt.Sprintf("all %d env:VAR_NAME reference(s) are set and non-empty", len(refs)),
	}, 0
}

func containsWindowsCmdForbiddenChar(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00\"%!")
}

func anyArgContainsWindowsCmdForbiddenChar(args []string) bool {
	for _, a := range args {
		if containsWindowsCmdForbiddenChar(a) {
			return true
		}
	}
	return false
}

func appendWindowsCmdNodeHint(errMsg string, lang i18n.Lang) string {
	lower := strings.ToLower(errMsg)
	if !strings.Contains(lower, "forbidden character") &&
		!strings.Contains(lower, "cr, lf, nul") &&
		!strings.Contains(lower, "cmd.exe") {
		return errMsg
	}
	if lang == i18n.ZH {
		return errMsg + "（建议改用 `node <entry.js>` 直连配置，以绕过 Windows cmd.exe 对 CR/LF/NUL/\"/%/! 的字符限制）"
	}
	return errMsg + " (hint: switch to direct `node <entry.js>` invocation to bypass Windows cmd.exe restrictions on CR, LF, NUL, \", %, !)"
}
