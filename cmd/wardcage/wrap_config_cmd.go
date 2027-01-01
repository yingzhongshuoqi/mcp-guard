package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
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
	return runScanCommandWithContext(context.Background(), args, "", stdout, stderr)
}

func runScanCommandWithLang(args []string, defaultLangFlag string, stdout, stderr io.Writer) int {
	return runScanCommandWithContext(context.Background(), args, defaultLangFlag, stdout, stderr)
}

func runScanCommandWithContext(ctx context.Context, args []string, defaultLangFlag string, stdout, stderr io.Writer) int {
	globalOpts := CLIGlobalOptsFromContext(ctx)
	if strings.TrimSpace(defaultLangFlag) == "" {
		defaultLangFlag = globalOpts.Lang
	}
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
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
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
		color := !nonInteractive && !EffectiveNoColor(ctx) && isWriterTTY(stdout)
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

func resolveWrapConfigPathLock(configPath, stateDirFlag, homeDir string) string {
	if strings.TrimSpace(configPath) != "" {
		return scanner.ResolveWrapConfigPath(configPath)
	}
	if _, foundPath, err := loadConfigOrDefault("", stateDirFlag); err == nil && strings.TrimSpace(foundPath) != "" {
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
	return runWrapConfigCommandWithContext(context.Background(), args, stdout, stderr)
}

func runWrapConfigCommandWithContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	globalOpts := CLIGlobalOptsFromContext(ctx)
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
		wrapRemote     bool
		portFlag       int
		langFlag       string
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
	fs.BoolVar(&wrapRemote, "wrap-remote", false, "Rewrite remote streamable-http server URLs to route through WardCage proxy")
	fs.IntVar(&portFlag, "port", 0, "Override proxy HTTP port for --wrap-remote (defaults to daemon.listen port or 8787)")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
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
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage wrap-config: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "wrap-config",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	if portFlag < 0 || portFlag > 65535 {
		msg := fmt.Sprintf("invalid --port %d (expected 0..65535)", portFlag)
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

	lockedConfigPath := resolveWrapConfigPathLock(configPath, stateDirFlag, homeDir)
	stateDir, _ := resolveSetupStateDir(stateDirFlag, homeDir)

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
		WrapRemote:   wrapRemote,
		ProxyPort:    portFlag,
		StateDir:     stateDir,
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

	var unwrappedRemoteServers []string
	if !wrapRemote {
		unwrappedRemoteServers = collectSkippedRemoteServers(report.Files)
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
		var nextSteps []string
		if !wrapRemote && len(unwrappedRemoteServers) > 0 {
			nextSteps = append(nextSteps, "Run 'wardcage wrap-config --wrap-remote' to proxy remote streamable-http servers")
		}
		env := agentEnvelope{
			Command:   "wrap-config",
			OK:        true,
			ExitCode:  0,
			Changes:   report.Files,
			Warnings:  secretWarnings,
			NextSteps: nextSteps,
			Data: map[string]any{
				"dry_run":                  report.DryRun,
				"locked_config_path":       lockedConfigPath,
				"wrap_remote":              wrapRemote,
				"unwrapped_remote_servers": unwrappedRemoteServers,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage wrap-config: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if globalOpts.Quiet {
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
	if !wrapRemote && len(unwrappedRemoteServers) > 0 {
		if lang == i18n.ZH {
			fmt.Fprintf(stdout, "提示: 跳过远程 HTTP Server %v；如需通过代理转发请传入 `--wrap-remote`。\n", unwrappedRemoteServers)
		} else {
			fmt.Fprintf(stdout, "Note: skipped remote HTTP server(s) %v; pass `--wrap-remote` to rewrite them to the WardCage proxy.\n", unwrappedRemoteServers)
		}
	}
	return 0
}

func collectSkippedRemoteServers(files []scanner.ConfigTransformFileResult) []string {
	seen := make(map[string]bool)
	var out []string
	for _, f := range files {
		if len(f.SkippedServers) == 0 {
			continue
		}
		srvs, _, err := scanner.ParseClientConfigFile(f.FilePath)
		if err != nil {
			continue
		}
		remoteByName := make(map[string]bool, len(srvs))
		for _, s := range srvs {
			if s.Command == "" && s.URL != "" && !scanner.IsWrappedHTTPURL(s.URL) {
				remoteByName[s.Name] = true
			}
		}
		for _, name := range f.SkippedServers {
			if remoteByName[name] && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	return out
}

func runUnwrapCommand(args []string, stdout, stderr io.Writer) int {
	return runUnwrapCommandWithContext(context.Background(), args, stdout, stderr)
}

func runUnwrapCommandWithContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("unwrap", flag.ContinueOnError)
	var (
		pathFlag       string
		clientFlag     string
		homeDir        string
		workspaceFlag  string
		stateDirFlag   string
		fromBackup     bool
		backupDir      string
		dryRun         bool
		wrapRemote     bool
		portFlag       int
		langFlag       string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&pathFlag, "path", "", "Explicit client config file path to unwrap")
	fs.StringVar(&clientFlag, "client", "", "Target client: claude, cursor, vscode, windsurf, codex, opencode, antigravity, hermes, or all")
	fs.StringVar(&homeDir, "home", "", "Override home directory used for client config discovery")
	fs.StringVar(&workspaceFlag, "workspace", "", "Override workspace directory used for project-local configs")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&fromBackup, "from-backup", false, "Restore original configuration from the latest .wardcage.bak backup")
	fs.StringVar(&backupDir, "backup-dir", "", "Directory where timestamped .wardcage.bak files are stored")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview planned unwrap changes without modifying any file")
	fs.BoolVar(&wrapRemote, "wrap-remote", false, "Restore wrapped remote streamable-http server URLs from backup/state")
	fs.IntVar(&portFlag, "port", 0, "Override proxy HTTP port hint when unwrapping remote URLs")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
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
	if _, lerr := i18n.Resolve(langFlag); lerr != nil {
		fmt.Fprintf(stderr, "wardcage unwrap: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "unwrap",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	if portFlag < 0 || portFlag > 65535 {
		msg := fmt.Sprintf("invalid --port %d (expected 0..65535)", portFlag)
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
	stateDir, _ := resolveSetupStateDir(stateDirFlag, homeDir)

	report, err := scanner.UnwrapConfig(scanner.UnwrapConfigOptions{
		Path:         pathFlag,
		Client:       clientFlag,
		HomeDir:      homeDir,
		LocalAppData: localAppData,
		WorkspaceDir: workspaceFlag,
		FromBackup:   fromBackup,
		BackupDir:    backupDir,
		DryRun:       dryRun,
		WrapRemote:   wrapRemote,
		ProxyPort:    portFlag,
		StateDir:     stateDir,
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
				"dry_run":     report.DryRun,
				"wrap_remote": wrapRemote,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage unwrap: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if globalOpts.Quiet {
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
