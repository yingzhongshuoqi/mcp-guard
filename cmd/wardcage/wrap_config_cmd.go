package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/oobe"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
)

func scanSeverityRank(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case scanner.SeverityCritical:
		return 4
	case scanner.SeverityHigh:
		return 3
	case scanner.SeverityMedium:
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func parseFailOnThreshold(raw string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "none":
		return 0, nil
	case "low":
		return 1, nil
	case "medium":
		return 2, nil
	case "high":
		return 3, nil
	case "critical":
		return 4, nil
	default:
		return 0, fmt.Errorf("invalid --fail-on %q (expected none, low, medium, high, or critical)", raw)
	}
}

func isWriterTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func runScanCommand(args []string, stdout, stderr io.Writer) int {
	return runScanCommandWithLang(args, "", stdout, stderr)
}

func runScanCommandWithLang(args []string, defaultLangFlag string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	var (
		formatFlag     string
		failOnFlag     string
		homeDir        string
		workspaceFlag  string
		pathsFlag      string
		summaryFlag    bool
		cardFlag       bool
		langFlag       string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&formatFlag, "format", "terminal", "Output format: terminal, json, or sarif")
	fs.StringVar(&failOnFlag, "fail-on", "none", "Exit with code 1 if any finding meets or exceeds severity: none, low, medium, high, critical")
	fs.StringVar(&homeDir, "home", "", "Override home directory used for client config discovery")
	fs.StringVar(&workspaceFlag, "workspace", "", "Scan project-local MCP configs under workspace root")
	fs.StringVar(&pathsFlag, "paths", "", "Comma-separated list of explicit config file paths to scan")
	fs.BoolVar(&summaryFlag, "summary", false, "Print a concise <=5-line scan summary")
	fs.BoolVar(&cardFlag, "card", false, "Print a 100%-redacted, shareable security scorecard")
	fs.StringVar(&langFlag, "lang", defaultLangFlag, "Output language for --card: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	visited, code, ok := parseSubcommandFlags(fs, args, "Usage: wardcage scan [flags]", stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "scan",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage scan"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage scan: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "scan",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage scan: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "scan",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		} else {
			fmt.Fprint(stderr, formatUsage("Usage: wardcage scan [flags]", fs))
		}
		return 2
	}

	format := strings.ToLower(strings.TrimSpace(formatFlag))
	if format != "terminal" && format != "json" && format != "sarif" {
		msg := fmt.Sprintf("invalid --format %q (expected \"terminal\", \"json\", or \"sarif\")", formatFlag)
		fmt.Fprintf(stderr, "wardcage scan: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "scan",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage("Usage: wardcage scan [flags]", fs))
		}
		return 2
	}
	if jsonFlag && visited["format"] && format == "sarif" {
		msg := "--json cannot be combined with --format sarif"
		fmt.Fprintf(stderr, "wardcage scan: %s\n", msg)
		_ = writeAgentEnvelope(stdout, agentEnvelope{
			Command:  "scan",
			OK:       false,
			ExitCode: 2,
			Errors:   []string{msg},
		})
		return 2
	}
	if summaryFlag && (format == "sarif" || format == "json") {
		msg := fmt.Sprintf("--summary cannot be combined with --format %s", format)
		fmt.Fprintf(stderr, "wardcage scan: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "scan",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	if cardFlag && jsonFlag {
		msg := "--card cannot be combined with --json"
		fmt.Fprintf(stderr, "wardcage scan: %s\n", msg)
		_ = writeAgentEnvelope(stdout, agentEnvelope{
			Command:  "scan",
			OK:       false,
			ExitCode: 2,
			Errors:   []string{msg},
		})
		return 2
	}
	if cardFlag && (format == "json" || format == "sarif") {
		msg := fmt.Sprintf("--card cannot be combined with --format %s", format)
		fmt.Fprintf(stderr, "wardcage scan: %s\n", msg)
		return 2
	}
	if cardFlag && summaryFlag {
		msg := "--card cannot be combined with --summary"
		fmt.Fprintf(stderr, "wardcage scan: %s\n", msg)
		return 2
	}

	failRank, err := parseFailOnThreshold(failOnFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage scan: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "scan",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{err.Error()},
			})
		} else {
			fmt.Fprint(stderr, formatUsage("Usage: wardcage scan [flags]", fs))
		}
		return 2
	}

	var paths []string
	if strings.TrimSpace(pathsFlag) != "" {
		for _, part := range strings.Split(pathsFlag, ",") {
			if p := strings.TrimSpace(part); p != "" {
				paths = append(paths, p)
			}
		}
	}

	var localAppData string
	if strings.TrimSpace(homeDir) != "" {
		localAppData = filepath.Join(filepath.Clean(homeDir), "AppData", "Local")
	}

	scanOpts := scanner.ConfigScanOptions{
		HomeDir:      homeDir,
		LocalAppData: localAppData,
		WorkspaceDir: workspaceFlag,
		Paths:        paths,
	}
	report, err := scanner.ScanConfig(scanOpts)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage scan: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "scan",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	exitCode := 0
	if failRank > 0 {
		for _, f := range report.Findings {
			if scanSeverityRank(f.Severity) >= failRank {
				exitCode = 1
				break
			}
		}
	}

	if jsonFlag {
		warnings := make([]any, 0, len(report.Findings))
		for _, f := range report.Findings {
			warnings = append(warnings, oobe.WarningItem{
				Code:       f.RuleID,
				Severity:   f.Severity,
				ServerName: f.ServerName,
				FilePath:   f.FilePath,
				Message:    f.Description,
			})
		}
		var next []string
		if report.Summary.TotalFindings > 0 {
			next = []string{"Run 'wardcage setup --non-interactive --profile guarded --json' to protect detected MCP servers"}
		}
		env := agentEnvelope{
			Command:     "scan",
			OK:          exitCode == 0,
			ExitCode:    exitCode,
			ScanSummary: scanReportToAgentScanSummary(report),
			Warnings:    warnings,
			NextSteps:   next,
			Data:        report,
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage scan: format json: %v\n", err)
			return 1
		}
		return exitCode
	}

	switch {
	case cardFlag:
		var clients []string
		if targets, derr := scanner.DiscoverClientConfigs(scanOpts, "all"); derr == nil && len(targets) > 0 {
			clients = make([]string, 0, len(targets))
			for _, t := range targets {
				clients = append(clients, t.Client)
			}
		}
		card := scanner.BuildSecurityCard(report, clients)
		color := !nonInteractive && isWriterTTY(stdout) && os.Getenv("NO_COLOR") == ""
		fmt.Fprint(stdout, scanner.FormatSecurityCard(card, string(lang), color))
	case summaryFlag:
		fmt.Fprint(stdout, scanner.FormatReportSummary(report))
	case format == "json":
		data, err := scanner.FormatReportJSON(report)
		if err != nil {
			fmt.Fprintf(stderr, "wardcage scan: format json: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(data))
	case format == "sarif":
		data, err := scanner.FormatReportSARIF(report, version)
		if err != nil {
			fmt.Fprintf(stderr, "wardcage scan: format sarif: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(data))
	default:
		fmt.Fprint(stdout, scanner.FormatReportTerminal(report))
	}

	return exitCode
}

func resolveWrapConfigPathLock(configPath, stateDirFlag, homeDir string, tracker *compatNoticeTracker) string {
	if strings.TrimSpace(configPath) != "" {
		return scanner.ResolveWrapConfigPath(configPath)
	}
	if _, foundPath, err := loadConfigOrDefaultWithTracker("", stateDirFlag, tracker); err == nil && strings.TrimSpace(foundPath) != "" {
		return scanner.ResolveWrapConfigPath(foundPath)
	}
	if strings.TrimSpace(homeDir) != "" {
		for _, cand := range []string{
			filepath.Join(filepath.Clean(homeDir), ".wardcage", "wardcage.yaml"),
			filepath.Join(filepath.Clean(homeDir), ".wardcage", "managed.yaml"),
		} {
			if fi, err := os.Stat(cand); err == nil && fi.Mode().IsRegular() {
				return scanner.ResolveWrapConfigPath(cand)
			}
		}
	}
	return ""
}

func runWrapConfigCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("wrap-config", flag.ContinueOnError)
	var (
		pathFlag       string
		clientFlag     string
		homeDir        string
		workspaceFlag  string
		configPath     string
		stateDirFlag   string
		binaryPathFlag string
		dryRun         bool
		backupDir      string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&pathFlag, "path", "", "Explicit client config file path to wrap")
	fs.StringVar(&clientFlag, "client", "", "Target client: claude, cursor, vscode, windsurf, codex, opencode, antigravity, hermes, or all")
	fs.StringVar(&homeDir, "home", "", "Override home directory used for client config discovery")
	fs.StringVar(&workspaceFlag, "workspace", "", "Override workspace directory used for project-local configs")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml passed to wrapped servers")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&binaryPathFlag, "binary-path", "", "Override wardcage executable path written into client configs")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview planned changes without modifying any file")
	fs.StringVar(&backupDir, "backup-dir", "", "Directory where timestamped .wardcage.bak files are stored")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, "Usage: wardcage wrap-config [flags]", stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "wrap-config",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage wrap-config"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage wrap-config: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "wrap-config",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	_ = nonInteractive

	if strings.TrimSpace(pathFlag) != "" && strings.TrimSpace(clientFlag) != "" {
		msg := "--path and --client cannot be used together"
		fmt.Fprintf(stderr, "wardcage wrap-config: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "wrap-config",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage("Usage: wardcage wrap-config [flags]", fs))
		}
		return 2
	}
	if strings.TrimSpace(clientFlag) != "" {
		if _, err := scanner.NormalizeConfigClient(clientFlag); err != nil {
			fmt.Fprintf(stderr, "wardcage wrap-config: %v\n", err)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "wrap-config",
					OK:       false,
					ExitCode: 2,
					Errors:   []string{err.Error()},
				})
			} else {
				fmt.Fprint(stderr, formatUsage("Usage: wardcage wrap-config [flags]", fs))
			}
			return 2
		}
	}

	tracker := newCompatNoticeTracker(stderr)
	lockedConfigPath := resolveWrapConfigPathLock(configPath, stateDirFlag, homeDir, tracker)

	var localAppData string
	if strings.TrimSpace(homeDir) != "" {
		localAppData = filepath.Join(filepath.Clean(homeDir), "AppData", "Local")
	}

	report, err := scanner.WrapConfig(scanner.WrapConfigOptions{
		Path:         pathFlag,
		Client:       clientFlag,
		HomeDir:      homeDir,
		LocalAppData: localAppData,
		WorkspaceDir: workspaceFlag,
		ConfigPath:   lockedConfigPath,
		BinaryPath:   binaryPathFlag,
		DryRun:       dryRun,
		BackupDir:    backupDir,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage wrap-config: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "wrap-config",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	var secretWarnings []any
	for _, f := range report.Files {
		for _, w := range f.SecretWarnings {
			fmt.Fprintf(stderr, "wardcage wrap-config: WARNING (%s): %s\n", f.FilePath, w)
			secretWarnings = append(secretWarnings, oobe.WarningItem{
				Code:     scanner.ConfigRulePlaintextSecret,
				Severity: scanner.SeverityCritical,
				FilePath: f.FilePath,
				Message:  w,
			})
		}
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "wrap-config",
			OK:       true,
			ExitCode: 0,
			Changes:  report.Files,
			Warnings: secretWarnings,
			Data: map[string]any{
				"dry_run":            report.DryRun,
				"locked_config_path": lockedConfigPath,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage wrap-config: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if len(report.Files) == 0 {
		fmt.Fprintln(stdout, "wardcage wrap-config: no matching MCP client config files found")
		return 0
	}

	for _, f := range report.Files {
		if report.DryRun {
			fmt.Fprintf(stdout, "[DRY-RUN] %s (%s): wrapped=%v skipped=%v changed=%v\n",
				f.FilePath, f.Format, f.WrappedServers, f.SkippedServers, f.Changed)
			if f.PreviewDiff != "" {
				fmt.Fprint(stdout, f.PreviewDiff)
			}
		} else {
			fmt.Fprintf(stdout, "%s (%s): wrapped=%v skipped=%v changed=%v",
				f.FilePath, f.Format, f.WrappedServers, f.SkippedServers, f.Changed)
			if f.BackupPath != "" {
				fmt.Fprintf(stdout, " backup=%s", f.BackupPath)
			}
			fmt.Fprintln(stdout)
		}
	}
	return 0
}

func runUnwrapCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("unwrap", flag.ContinueOnError)
	var (
		pathFlag       string
		clientFlag     string
		homeDir        string
		workspaceFlag  string
		fromBackup     bool
		backupDir      string
		dryRun         bool
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&pathFlag, "path", "", "Explicit client config file path to unwrap")
	fs.StringVar(&clientFlag, "client", "", "Target client: claude, cursor, vscode, windsurf, codex, opencode, antigravity, hermes, or all")
	fs.StringVar(&homeDir, "home", "", "Override home directory used for client config discovery")
	fs.StringVar(&workspaceFlag, "workspace", "", "Override workspace directory used for project-local configs")
	fs.BoolVar(&fromBackup, "from-backup", false, "Restore original configuration from the latest .wardcage.bak (or legacy .mcp-guard.bak) backup")
	fs.StringVar(&backupDir, "backup-dir", "", "Directory where timestamped .wardcage.bak files are stored")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview planned unwrap changes without modifying any file")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, "Usage: wardcage unwrap [flags]", stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "unwrap",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage unwrap"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage unwrap: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "unwrap",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	_ = nonInteractive

	if strings.TrimSpace(pathFlag) != "" && strings.TrimSpace(clientFlag) != "" {
		msg := "--path and --client cannot be used together"
		fmt.Fprintf(stderr, "wardcage unwrap: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "unwrap",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage("Usage: wardcage unwrap [flags]", fs))
		}
		return 2
	}
	if strings.TrimSpace(clientFlag) != "" {
		if _, err := scanner.NormalizeConfigClient(clientFlag); err != nil {
			fmt.Fprintf(stderr, "wardcage unwrap: %v\n", err)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "unwrap",
					OK:       false,
					ExitCode: 2,
					Errors:   []string{err.Error()},
				})
			} else {
				fmt.Fprint(stderr, formatUsage("Usage: wardcage unwrap [flags]", fs))
			}
			return 2
		}
	}

	var localAppData string
	if strings.TrimSpace(homeDir) != "" {
		localAppData = filepath.Join(filepath.Clean(homeDir), "AppData", "Local")
	}

	report, err := scanner.UnwrapConfig(scanner.UnwrapConfigOptions{
		Path:         pathFlag,
		Client:       clientFlag,
		HomeDir:      homeDir,
		LocalAppData: localAppData,
		WorkspaceDir: workspaceFlag,
		FromBackup:   fromBackup,
		BackupDir:    backupDir,
		DryRun:       dryRun,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage unwrap: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "unwrap",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "unwrap",
			OK:       true,
			ExitCode: 0,
			Changes:  report.Files,
			Data: map[string]any{
				"dry_run": report.DryRun,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage unwrap: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if len(report.Files) == 0 {
		fmt.Fprintln(stdout, "wardcage unwrap: no matching MCP client config files found")
		return 0
	}

	for _, f := range report.Files {
		if report.DryRun {
			fmt.Fprintf(stdout, "[DRY-RUN] %s (%s): unwrapped=%v skipped=%v changed=%v\n",
				f.FilePath, f.Format, f.UnwrappedServers, f.SkippedServers, f.Changed)
			if f.PreviewDiff != "" {
				fmt.Fprint(stdout, f.PreviewDiff)
			}
		} else {
			fmt.Fprintf(stdout, "%s (%s): unwrapped=%v skipped=%v changed=%v",
				f.FilePath, f.Format, f.UnwrappedServers, f.SkippedServers, f.Changed)
			if f.BackupPath != "" {
				fmt.Fprintf(stdout, " restored_from=%s", f.BackupPath)
			}
			fmt.Fprintln(stdout)
		}
	}
	return 0
}
