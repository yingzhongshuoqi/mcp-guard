package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

func runPolicyCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printPolicyUsage(stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		if sub == "help" && len(rest) > 0 {
			switch rest[0] {
			case "suggest":
				return runPolicySuggest(ctx, []string{"--help"}, stdout, stderr)
			case "converge":
				return runPolicyConverge(ctx, []string{"--help"}, stdout, stderr)
			case "keygen":
				return runPolicyKeygen([]string{"--help"}, stdout, stderr)
			case "bundle":
				return runPolicyBundle([]string{"--help"}, stdout, stderr)
			case "verify":
				return runPolicyVerify([]string{"--help"}, stdout, stderr)
			case "pins":
				return runPolicyPins(ctx, rest[1:], stdout, stderr, true)
			default:
				fmt.Fprintf(stderr, "wardcage policy help: unknown subcommand %q\n\n", rest[0])
				printPolicyUsage(stderr)
				return 2
			}
		}
		printPolicyUsage(stdout)
		return 0
	case "suggest":
		return runPolicySuggest(ctx, rest, stdout, stderr)
	case "converge":
		return runPolicyConverge(ctx, rest, stdout, stderr)
	case "keygen":
		return runPolicyKeygen(rest, stdout, stderr)
	case "bundle":
		return runPolicyBundle(rest, stdout, stderr)
	case "verify":
		return runPolicyVerify(rest, stdout, stderr)
	case "pins":
		return runPolicyPins(ctx, rest, stdout, stderr, false)
	default:
		fmt.Fprintf(stderr, "wardcage policy: unknown subcommand %q\n\n", sub)
		printPolicyUsage(stderr)
		return 2
	}
}

func printPolicyUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: wardcage policy <subcommand> [flags]

Subcommands:
  suggest    Generate least-privilege allow_tools YAML suggestions from observed tool calls
  converge   Preview or atomically apply observed least-privilege rules to a policy YAML file
  keygen     Generate an Ed25519 keypair for signing and verifying policy bundles
  bundle     Create a signed Ed25519 policy bundle (wardcage-policy.bundle.json)
  verify     Verify an Ed25519 signed policy bundle and optionally extract config/pins
  pins       Export or verify deterministic tool pin lockfiles (export | verify)

Run "wardcage policy <subcommand> --help" for subcommand flags.
`)
}

func runPolicySuggest(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage policy suggest [flags]"
	fs := flag.NewFlagSet("policy suggest", flag.ContinueOnError)
	var (
		serverID       string
		sinceFlag      string
		stateDirFlag   string
		configPath     string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&serverID, "server-id", "", "Filter suggestions to a single server_id")
	fs.StringVar(&sinceFlag, "since", "", "Filter observations seen within duration (e.g. 24h, 30m)")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy suggest",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage policy suggest"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage policy suggest: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy suggest",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	_ = nonInteractive

	var sinceUnixMs int64
	if strings.TrimSpace(sinceFlag) != "" {
		dur, err := time.ParseDuration(strings.TrimSpace(sinceFlag))
		if err != nil || dur < 0 {
			msg := fmt.Sprintf("invalid --since duration %q", sinceFlag)
			fmt.Fprintf(stderr, "wardcage policy suggest: %s\n", msg)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy suggest",
					OK:       false,
					ExitCode: 2,
					Errors:   []string{msg},
				})
			}
			return 2
		}
		sinceUnixMs = time.Now().Add(-dur).UnixMilli()
	}

	tracker := newCompatNoticeTracker(stderr)
	cfg, _, cfgErr := loadConfigOrDefaultWithTracker(configPath, stateDirFlag, tracker)
	if cfgErr != nil {
		fmt.Fprintf(stderr, "wardcage policy suggest: %v\n", cfgErr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy suggest",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{cfgErr.Error()},
			})
		}
		return 1
	}

	stateDir, err := resolveEffectiveStateDirWithTracker(stateDirFlag, cfg, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy suggest: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy suggest",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	obs, err := fetchObservations(ctx, cfg, stateDir, strings.TrimSpace(serverID), sinceUnixMs)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy suggest: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy suggest",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	suggestions := store.BuildSuggestedServerPolicies(obs)

	if jsonFlag {
		env := agentEnvelope{
			Command:  "policy suggest",
			OK:       true,
			ExitCode: 0,
			Daemon:   collectDaemonStatus(ctx, stateDir),
			Data: map[string]any{
				"observations_count": len(obs),
				"suggestions":        suggestions,
			},
			NextSteps: []string{
				"Review suggested allow_tools and run 'wardcage policy converge --config <path> --apply' to harden policy",
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage policy suggest: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if len(suggestions) == 0 {
		fmt.Fprintln(stdout, "# No policy observations recorded yet.")
		return 0
	}

	yamlSnippet, err := renderSuggestedPoliciesYAML(suggestions)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy suggest: render yaml: %v\n", err)
		return 1
	}
	fmt.Fprint(stdout, yamlSnippet)
	return 0
}

func runPolicyConverge(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage policy converge [flags]"
	fs := flag.NewFlagSet("policy converge", flag.ContinueOnError)
	var (
		configPath     string
		serverID       string
		applyFlag      bool
		stateDirFlag   string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&configPath, "config", "", "Target policy YAML file (defaults to active config or <state-dir>/managed.yaml)")
	fs.StringVar(&serverID, "server-id", "", "Converge only the specified server_id")
	fs.BoolVar(&applyFlag, "apply", false, "Atomically apply converged rules to the policy file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy converge",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage policy converge"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage policy converge: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy converge",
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
		fmt.Fprintf(stderr, "wardcage policy converge: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy converge",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	resolvedCfgPath := strings.TrimSpace(configPath)
	if resolvedCfgPath == "" {
		_, foundPath, lerr := loadConfigOrDefaultWithTracker("", stateDir, tracker)
		if lerr != nil {
			fmt.Fprintf(stderr, "wardcage policy converge: %v\n", lerr)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy converge",
					OK:       false,
					ExitCode: 1,
					Errors:   []string{lerr.Error()},
				})
			}
			return 1
		}
		if foundPath != "" {
			resolvedCfgPath = foundPath
		} else {
			resolvedCfgPath = filepath.Join(stateDir, "managed.yaml")
		}
	}
	resolvedCfgPath = scanner.ResolveWrapConfigPath(resolvedCfgPath)

	origBytes, err := os.ReadFile(resolvedCfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy converge: read %q: %v\n", resolvedCfgPath, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy converge",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	cfg, err := config.Load(resolvedCfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy converge: load %q: %v\n", resolvedCfgPath, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy converge",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	serverFilter := strings.TrimSpace(serverID)
	obs, err := fetchObservations(ctx, cfg, stateDir, serverFilter, 0)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy converge: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy converge",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	suggestions := store.BuildSuggestedServerPolicies(obs)
	convergeConfigWithSuggestionsCLI(cfg, suggestions, serverFilter)
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "wardcage policy converge: validate converged config: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy converge",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	newBytes, err := marshalConfigPreservingHeaderCLI(origBytes, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy converge: marshal config: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy converge",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	diff := scanner.BuildUnifiedPreviewDiff(resolvedCfgPath, string(origBytes), string(newBytes))
	changed := diff != ""

	var txID string
	var rollbackCmd string
	applied := false
	if applyFlag && changed {
		manifest, txErr := scanner.ExecuteFileTransaction(stateDir, "policy-converge", resolvedCfgPath, []scanner.TxWriteFile{
			{
				Path:    resolvedCfgPath,
				NewData: newBytes,
				Perm:    0o600,
				Mode:    "policy_converge",
			},
		})
		if txErr != nil {
			fmt.Fprintf(stderr, "wardcage policy converge: commit failed: %v\n", txErr)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy converge",
					OK:       false,
					ExitCode: 1,
					Errors:   []string{txErr.Error()},
				})
			}
			return 1
		}
		txID = manifest.TxID
		rollbackCmd = fmt.Sprintf("wardcage rollback --tx %s", txID)
		applied = true
	}

	if jsonFlag {
		var next []string
		if !applyFlag && changed {
			next = []string{fmt.Sprintf("Re-run with --apply to write converged policy to %s", resolvedCfgPath)}
		}
		env := agentEnvelope{
			Command:         "policy converge",
			OK:              true,
			ExitCode:        0,
			Profile:         cfg.EffectiveProfile(),
			TxID:            txID,
			Daemon:          collectDaemonStatus(ctx, stateDir),
			RollbackCommand: rollbackCmd,
			NextSteps:       next,
			Data: map[string]any{
				"config_path":  resolvedCfgPath,
				"applied":      applied,
				"changed":      changed,
				"unified_diff": diff,
				"suggestions":  suggestions,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage policy converge: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if !changed {
		fmt.Fprintf(stdout, "Policy %s is already converged (no changes needed).\n", resolvedCfgPath)
		return 0
	}
	if applyFlag {
		fmt.Fprintf(stdout, "Converged policy %s (profile=%s, tx_id=%s)\n", resolvedCfgPath, cfg.EffectiveProfile(), txID)
		fmt.Fprintf(stdout, "Rollback: %s\n", rollbackCmd)
	} else {
		fmt.Fprintf(stdout, "[PREVIEW] Converge diff for %s (pass --apply to write):\n", resolvedCfgPath)
	}
	fmt.Fprint(stdout, diff)
	return 0
}

func fetchObservations(ctx context.Context, cfg *config.Config, stateDir, serverID string, sinceUnixMs int64) ([]store.ObservationRecord, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
	client, err := ipc.Dial(dialCtx, stateDir)
	if err == nil {
		recs, lerr := client.ListObservations(dialCtx, serverID, sinceUnixMs)
		_ = client.Close()
		cancel()
		if lerr == nil {
			out := make([]store.ObservationRecord, 0, len(recs))
			for _, r := range recs {
				out = append(out, store.ObservationRecord{
					ServerID:        r.ServerID,
					ToolName:        r.ToolName,
					ArgShape:        r.ArgShape,
					ServerKind:      r.ServerKind,
					HitCount:        r.HitCount,
					LastDecision:    r.LastDecision,
					InferredRisk:    r.InferredRisk,
					InferredTags:    append([]string(nil), r.InferredTags...),
					ArgKeys:         append([]string(nil), r.ArgKeys...),
					PathRoots:       append([]string(nil), r.PathRoots...),
					AnnotationsJSON: r.AnnotationsJSON,
					FirstSeenAt:     r.FirstSeenAt,
					LastSeenAt:      r.LastSeenAt,
				})
			}
			return out, nil
		}
	} else {
		cancel()
	}

	dbPath, err := config.ResolveSQLitePath(cfg, stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve sqlite path: %w", err)
	}
	if _, serr := os.Stat(dbPath); errors.Is(serr, os.ErrNotExist) {
		return []store.ObservationRecord{}, nil
	}
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite store: %w", err)
	}
	defer func() { _ = st.Close() }()
	return st.ListObservations(ctx, serverID, sinceUnixMs)
}

func renderSuggestedPoliciesYAML(suggestions []store.SuggestedServerPolicy) (string, error) {
	type yamlTool struct {
		Name          string   `yaml:"name"`
		RiskLevel     string   `yaml:"risk_level"`
		Tags          []string `yaml:"tags,omitempty"`
		RequireHitl   bool     `yaml:"require_hitl,omitempty"`
		PathArgFields []string `yaml:"path_arg_fields,omitempty"`
		PathPrefixes  []string `yaml:"path_prefixes,omitempty"`
	}
	type yamlServer struct {
		TrustOnFirstUse bool       `yaml:"trust_on_first_use"`
		AllowTools      []yamlTool `yaml:"allow_tools"`
	}
	doc := struct {
		Servers map[string]yamlServer `yaml:"servers"`
	}{
		Servers: make(map[string]yamlServer, len(suggestions)),
	}
	for _, sp := range suggestions {
		tools := make([]yamlTool, 0, len(sp.Tools))
		for _, t := range sp.Tools {
			tools = append(tools, yamlTool{
				Name:          t.Name,
				RiskLevel:     t.RiskLevel,
				Tags:          t.Tags,
				RequireHitl:   t.RequireHitl,
				PathArgFields: t.PathArgFields,
				PathPrefixes:  t.PathPrefixes,
			})
		}
		doc.Servers[sp.ServerID] = yamlServer{
			TrustOnFirstUse: false,
			AllowTools:      tools,
		}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func convergeConfigWithSuggestionsCLI(cfg *config.Config, suggestions []store.SuggestedServerPolicy, serverFilter string) {
	if cfg == nil {
		return
	}
	if cfg.Servers == nil {
		cfg.Servers = make(map[string]config.ServerConfig)
	}

	for _, sp := range suggestions {
		srv, exists := cfg.Servers[sp.ServerID]
		if !exists {
			srv = config.ServerConfig{
				Transport: "stdio",
				TimeoutMs: config.DefaultServerTimeoutMs,
			}
		}

		isLocal := sp.ServerKind == store.ServerKindLocalResource && config.IsLocalResourceServer(sp.ServerID, srv)
		toolIdx := make(map[string]int, len(srv.AllowTools))
		for i, t := range srv.AllowTools {
			toolIdx[t.Name] = i
		}

		for _, tp := range sp.Tools {
			if tp.Name == "" || tp.Name == "*" || strings.Contains(tp.Name, "*") {
				continue
			}
			var pathFields, pathPrefixes []string
			if isLocal {
				pathFields = append([]string(nil), tp.PathArgFields...)
				pathPrefixes = append([]string(nil), tp.PathPrefixes...)
			}
			if idx, ok := toolIdx[tp.Name]; ok {
				existing := srv.AllowTools[idx]
				if policyRiskRankCLI(tp.RiskLevel) > policyRiskRankCLI(existing.RiskLevel) {
					existing.RiskLevel = tp.RiskLevel
				}
				existing.Tags = mergeUniqueSortedCLI(existing.Tags, tp.Tags)
				existing.RequireHitl = existing.RequireHitl || tp.RequireHitl
				if isLocal {
					existing.PathArgFields = mergeUniqueSortedCLI(existing.PathArgFields, pathFields)
					existing.PathPrefixes = mergeUniqueSortedCLI(existing.PathPrefixes, pathPrefixes)
				}
				srv.AllowTools[idx] = existing
			} else {
				toolIdx[tp.Name] = len(srv.AllowTools)
				srv.AllowTools = append(srv.AllowTools, config.AllowToolConfig{
					Name:          tp.Name,
					RiskLevel:     tp.RiskLevel,
					Tags:          mergeUniqueSortedCLI(nil, tp.Tags),
					RequireHitl:   tp.RequireHitl,
					PathArgFields: pathFields,
					PathPrefixes:  pathPrefixes,
				})
			}
		}

		srv.TrustOnFirstUse = false
		srv.TrustOnFirstUseSet = true
		cfg.Servers[sp.ServerID] = srv
	}

	if len(suggestions) > 0 {
		allConverged := serverFilter == ""
		if !allConverged {
			allConverged = true
			for _, srv := range cfg.Servers {
				if srv.TrustOnFirstUse {
					allConverged = false
					break
				}
			}
		}
		if allConverged {
			tofu := false
			cfg.Security.Profile = "strict"
			cfg.Security.DefaultAction = config.DefaultActionDeny
			cfg.Security.TrustOnFirstUse = &tofu
		}
	}
}

func policyRiskRankCLI(risk string) int {
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func mergeUniqueSortedCLI(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" || seen[trimmed] {
				continue
			}
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

func marshalConfigPreservingHeaderCLI(origBytes []byte, cfg *config.Config) ([]byte, error) {
	var header strings.Builder
	for _, line := range strings.Split(strings.ReplaceAll(string(origBytes), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			header.WriteString(line)
			header.WriteByte('\n')
			continue
		}
		break
	}

	var yamlBuf bytes.Buffer
	enc := yaml.NewEncoder(&yamlBuf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}

	if header.Len() == 0 {
		return yamlBuf.Bytes(), nil
	}
	var out bytes.Buffer
	out.WriteString(strings.TrimRight(header.String(), "\n"))
	out.WriteString("\n\n")
	out.Write(yamlBuf.Bytes())
	return out.Bytes(), nil
}
