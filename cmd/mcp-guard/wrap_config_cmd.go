package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/yingzhongshuoqi/mcp-guard/internal/scanner"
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

func runScanCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	var (
		formatFlag    string
		failOnFlag    string
		homeDir       string
		workspaceFlag string
		pathsFlag     string
	)
	fs.StringVar(&formatFlag, "format", "terminal", "Output format: terminal, json, or sarif")
	fs.StringVar(&failOnFlag, "fail-on", "none", "Exit with code 1 if any finding meets or exceeds severity: none, low, medium, high, critical")
	fs.StringVar(&homeDir, "home", "", "Override home directory used for client config discovery")
	fs.StringVar(&workspaceFlag, "workspace", "", "Scan project-local MCP configs under workspace root")
	fs.StringVar(&pathsFlag, "paths", "", "Comma-separated list of explicit config file paths to scan")

	_, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard scan [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcp-guard scan: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	format := strings.ToLower(strings.TrimSpace(formatFlag))
	if format != "terminal" && format != "json" && format != "sarif" {
		fmt.Fprintf(stderr, "mcp-guard scan: invalid --format %q (expected \"terminal\", \"json\", or \"sarif\")\n", formatFlag)
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard scan [flags]", fs))
		return 2
	}

	failRank, err := parseFailOnThreshold(failOnFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard scan: %v\n", err)
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard scan [flags]", fs))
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

	report, err := scanner.ScanConfig(scanner.ConfigScanOptions{
		HomeDir:      homeDir,
		WorkspaceDir: workspaceFlag,
		Paths:        paths,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard scan: %v\n", err)
		return 1
	}

	switch format {
	case "json":
		data, err := scanner.FormatReportJSON(report)
		if err != nil {
			fmt.Fprintf(stderr, "mcp-guard scan: format json: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(data))
	case "sarif":
		data, err := scanner.FormatReportSARIF(report, version)
		if err != nil {
			fmt.Fprintf(stderr, "mcp-guard scan: format sarif: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(data))
	default:
		fmt.Fprint(stdout, scanner.FormatReportTerminal(report))
	}

	if failRank > 0 {
		for _, f := range report.Findings {
			if scanSeverityRank(f.Severity) >= failRank {
				return 1
			}
		}
	}
	return 0
}

func runWrapConfigCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("wrap-config", flag.ContinueOnError)
	var (
		pathFlag       string
		clientFlag     string
		homeDir        string
		workspaceFlag  string
		configPath     string
		binaryPathFlag string
		dryRun         bool
		backupDir      string
	)
	fs.StringVar(&pathFlag, "path", "", "Explicit client config file path to wrap")
	fs.StringVar(&clientFlag, "client", "", "Target client: claude, cursor, vscode, windsurf, codex, opencode, or all")
	fs.StringVar(&homeDir, "home", "", "Override home directory used for client config discovery")
	fs.StringVar(&workspaceFlag, "workspace", "", "Override workspace directory used for project-local configs")
	fs.StringVar(&configPath, "config", "", "Path to mcp-guard.yaml passed to wrapped servers")
	fs.StringVar(&binaryPathFlag, "binary-path", "", "Override mcp-guard executable path written into client configs")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview planned changes without modifying any file")
	fs.StringVar(&backupDir, "backup-dir", "", "Directory where timestamped .mcp-guard.bak files are stored")

	_, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard wrap-config [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcp-guard wrap-config: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	if strings.TrimSpace(pathFlag) != "" && strings.TrimSpace(clientFlag) != "" {
		fmt.Fprintln(stderr, "mcp-guard wrap-config: --path and --client cannot be used together")
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard wrap-config [flags]", fs))
		return 2
	}
	if strings.TrimSpace(clientFlag) != "" {
		if _, err := scanner.NormalizeConfigClient(clientFlag); err != nil {
			fmt.Fprintf(stderr, "mcp-guard wrap-config: %v\n", err)
			fmt.Fprint(stderr, formatUsage("Usage: mcp-guard wrap-config [flags]", fs))
			return 2
		}
	}

	report, err := scanner.WrapConfig(scanner.WrapConfigOptions{
		Path:         pathFlag,
		Client:       clientFlag,
		HomeDir:      homeDir,
		WorkspaceDir: workspaceFlag,
		ConfigPath:   configPath,
		BinaryPath:   binaryPathFlag,
		DryRun:       dryRun,
		BackupDir:    backupDir,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard wrap-config: %v\n", err)
		return 1
	}

	for _, f := range report.Files {
		for _, w := range f.SecretWarnings {
			fmt.Fprintf(stderr, "mcp-guard wrap-config: WARNING (%s): %s\n", f.FilePath, w)
		}
	}

	if len(report.Files) == 0 {
		fmt.Fprintln(stdout, "mcp-guard wrap-config: no matching MCP client config files found")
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
		pathFlag      string
		clientFlag    string
		homeDir       string
		workspaceFlag string
		fromBackup    bool
		backupDir     string
		dryRun        bool
	)
	fs.StringVar(&pathFlag, "path", "", "Explicit client config file path to unwrap")
	fs.StringVar(&clientFlag, "client", "", "Target client: claude, cursor, vscode, windsurf, codex, opencode, or all")
	fs.StringVar(&homeDir, "home", "", "Override home directory used for client config discovery")
	fs.StringVar(&workspaceFlag, "workspace", "", "Override workspace directory used for project-local configs")
	fs.BoolVar(&fromBackup, "from-backup", false, "Restore original configuration from the latest .mcp-guard.bak backup")
	fs.StringVar(&backupDir, "backup-dir", "", "Directory where timestamped .mcp-guard.bak files are stored")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview planned unwrap changes without modifying any file")

	_, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard unwrap [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcp-guard unwrap: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	if strings.TrimSpace(pathFlag) != "" && strings.TrimSpace(clientFlag) != "" {
		fmt.Fprintln(stderr, "mcp-guard unwrap: --path and --client cannot be used together")
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard unwrap [flags]", fs))
		return 2
	}
	if strings.TrimSpace(clientFlag) != "" {
		if _, err := scanner.NormalizeConfigClient(clientFlag); err != nil {
			fmt.Fprintf(stderr, "mcp-guard unwrap: %v\n", err)
			fmt.Fprint(stderr, formatUsage("Usage: mcp-guard unwrap [flags]", fs))
			return 2
		}
	}

	report, err := scanner.UnwrapConfig(scanner.UnwrapConfigOptions{
		Path:         pathFlag,
		Client:       clientFlag,
		HomeDir:      homeDir,
		WorkspaceDir: workspaceFlag,
		FromBackup:   fromBackup,
		BackupDir:    backupDir,
		DryRun:       dryRun,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard unwrap: %v\n", err)
		return 1
	}

	if len(report.Files) == 0 {
		fmt.Fprintln(stdout, "mcp-guard unwrap: no matching MCP client config files found")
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
