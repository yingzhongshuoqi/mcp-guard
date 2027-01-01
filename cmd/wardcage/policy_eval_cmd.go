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
	"slices"
	"strconv"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/sandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
)

type policyValidateCheck struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"` // "pass" | "fail" | "warn"
	Message string   `json:"message"`
	Details []string `json:"details,omitempty"`
}

func runPolicyValidate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage policy validate [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
	var (
		configPath     string
		stateDirFlag   string
		jsonFlag       bool
		langFlag       string
		nonInteractive bool
	)
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy validate",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage policy validate"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage policy validate: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy validate",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage policy validate: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy validate",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	var (
		checks       []policyValidateCheck
		errs         []string
		cfg          *config.Config
		resolvedPath string
	)

	if strings.TrimSpace(configPath) != "" {
		resolvedPath = strings.TrimSpace(configPath)
		loaded, loadErr := config.Load(resolvedPath)
		if loadErr != nil {
			errs = append(errs, loadErr.Error())
			checks = append(checks, policyValidateCheck{
				Name:    "yaml_parse_and_schema",
				Status:  "fail",
				Message: loadErr.Error(),
			})
		} else {
			cfg = loaded
			checks = append(checks, policyValidateCheck{
				Name:    "yaml_parse_and_schema",
				Status:  "pass",
				Message: fmt.Sprintf("parsed and validated %s", resolvedPath),
			})
		}
	} else {
		loaded, foundPath, loadErr := loadConfigOrDefault("", stateDirFlag)
		resolvedPath = foundPath
		if loadErr != nil {
			errs = append(errs, loadErr.Error())
			checks = append(checks, policyValidateCheck{
				Name:    "yaml_parse_and_schema",
				Status:  "fail",
				Message: loadErr.Error(),
			})
		} else {
			cfg = loaded
			src := foundPath
			if src == "" {
				src = "(built-in default)"
			}
			checks = append(checks, policyValidateCheck{
				Name:    "yaml_parse_and_schema",
				Status:  "pass",
				Message: fmt.Sprintf("parsed and validated %s", src),
			})
		}
	}

	activeProfile := ""
	serversCount := 0
	if cfg != nil {
		activeProfile = cfg.EffectiveProfile()
		serversCount = len(cfg.Servers)

		if verr := cfg.Validate(); verr != nil {
			errs = append(errs, verr.Error())
			checks = append(checks, policyValidateCheck{
				Name:    "config_validate",
				Status:  "fail",
				Message: verr.Error(),
			})
		} else {
			checks = append(checks, policyValidateCheck{
				Name:    "config_validate",
				Status:  "pass",
				Message: fmt.Sprintf("config.Validate() passed (profile=%s, servers=%d)", activeProfile, serversCount),
			})
		}

		if _, engErr := policy.NewEngine(cfg); engErr != nil {
			errs = append(errs, engErr.Error())
			checks = append(checks, policyValidateCheck{
				Name:    "policy_engine_compile",
				Status:  "fail",
				Message: engErr.Error(),
			})
		} else {
			checks = append(checks, policyValidateCheck{
				Name:    "policy_engine_compile",
				Status:  "pass",
				Message: "CEL expressions and JSON Schema overrides compiled successfully",
			})
		}

		var missingRoots []string
		for _, root := range cfg.Security.AllowedWorkspaceRoots {
			trimmed := strings.TrimSpace(root)
			if trimmed == "" {
				missingRoots = append(missingRoots, "(empty workspace root)")
				continue
			}
			fi, serr := os.Stat(trimmed)
			if serr != nil {
				missingRoots = append(missingRoots, fmt.Sprintf("%s (%v)", trimmed, serr))
			} else if !fi.IsDir() {
				missingRoots = append(missingRoots, fmt.Sprintf("%s (not a directory)", trimmed))
			}
		}
		if len(missingRoots) > 0 {
			msg := fmt.Sprintf("%d allowed_workspace_roots entry(ies) missing or invalid", len(missingRoots))
			errs = append(errs, msg+": "+strings.Join(missingRoots, "; "))
			checks = append(checks, policyValidateCheck{
				Name:    "workspace_roots",
				Status:  "fail",
				Message: msg,
				Details: missingRoots,
			})
		} else {
			checks = append(checks, policyValidateCheck{
				Name:    "workspace_roots",
				Status:  "pass",
				Message: fmt.Sprintf("verified %d allowed_workspace_roots directory(ies)", len(cfg.Security.AllowedWorkspaceRoots)),
			})
		}
	}

	valid := len(errs) == 0
	exitCode := 0
	if !valid {
		exitCode = 1
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "policy validate",
			OK:       valid,
			ExitCode: exitCode,
			Profile:  activeProfile,
			Checks:   checks,
			Errors:   errs,
			Data: map[string]any{
				"valid":                   valid,
				"config_path":             resolvedPath,
				"profile":                 activeProfile,
				"servers_count":           serversCount,
				"workspace_roots_checked": len(workspaceRootsFromCfg(cfg)),
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage policy validate: encode json: %v\n", err)
			return 1
		}
		return exitCode
	}

	srcLabel := resolvedPath
	if srcLabel == "" {
		srcLabel = "(built-in default)"
	}
	if valid {
		if !globalOpts.Quiet {
			if lang == i18n.ZH {
				fmt.Fprintf(stdout, "策略校验通过: %s (profile=%s, servers=%d)\n", srcLabel, activeProfile, serversCount)
			} else {
				fmt.Fprintf(stdout, "Policy validation passed: %s (profile=%s, servers=%d)\n", srcLabel, activeProfile, serversCount)
			}
			for _, chk := range checks {
				fmt.Fprintf(stdout, "  [PASS] %-24s %s\n", chk.Name, chk.Message)
			}
		}
		return 0
	}

	if lang == i18n.ZH {
		fmt.Fprintf(stderr, "策略校验失败: %s\n", srcLabel)
	} else {
		fmt.Fprintf(stderr, "Policy validation failed: %s\n", srcLabel)
	}
	for _, chk := range checks {
		tag := strings.ToUpper(chk.Status)
		fmt.Fprintf(stdout, "  [%s] %-24s %s\n", tag, chk.Name, chk.Message)
		for _, d := range chk.Details {
			fmt.Fprintf(stdout, "      %s\n", d)
		}
	}
	return 1
}

func workspaceRootsFromCfg(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	return cfg.Security.AllowedWorkspaceRoots
}

type explainStageResult struct {
	Stage       string   `json:"stage"`
	Status      string   `json:"status"` // "allow" | "hitl" | "deny" | "pass" | "skip"
	RuleID      string   `json:"rule_id,omitempty"`
	Message     string   `json:"message"`
	Field       string   `json:"field,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Details     []string `json:"details,omitempty"`
}

func runPolicyExplain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage policy explain --server <id> --tool <name> [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("policy explain", flag.ContinueOnError)
	var (
		serverFlag     string
		serverIDFlag   string
		toolName       string
		argsJSON       string
		taintedFlag    string
		configPath     string
		stateDirFlag   string
		jsonFlag       bool
		langFlag       string
		nonInteractive bool
	)
	fs.StringVar(&serverFlag, "server", "", "Target MCP server_id (required)")
	fs.StringVar(&serverIDFlag, "server-id", "", "Alias for --server")
	fs.StringVar(&toolName, "tool", "", "Target MCP tool name (required)")
	fs.StringVar(&argsJSON, "args", "{}", "JSON object of tool arguments")
	fs.StringVar(&taintedFlag, "tainted", "", "Simulated session taint flags (uint32 or comma-separated taint tags)")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy explain",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage policy explain"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage policy explain: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy explain",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage policy explain: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy explain",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	serverID, serr := resolveServerPairFlag(serverFlag, serverIDFlag)
	if serr != nil {
		fmt.Fprintf(stderr, "wardcage policy explain: %v\n", serr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy explain",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{serr.Error()},
			})
		}
		return 2
	}
	toolName = strings.TrimSpace(toolName)
	if serverID == "" || toolName == "" {
		msg := "--server (or --server-id) and --tool are required"
		fmt.Fprintf(stderr, "wardcage policy explain: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy explain",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		}
		return 2
	}

	rawArgs := bytes.TrimSpace([]byte(argsJSON))
	if len(rawArgs) == 0 {
		rawArgs = []byte("{}")
	}
	if !json.Valid(rawArgs) {
		msg := fmt.Sprintf("invalid JSON in --args: %q", argsJSON)
		fmt.Fprintf(stderr, "wardcage policy explain: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy explain",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	taintState, terr := parseExplainTaintFlag(taintedFlag)
	if terr != nil {
		fmt.Fprintf(stderr, "wardcage policy explain: %v\n", terr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy explain",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{terr.Error()},
			})
		}
		return 2
	}

	cfg, resolvedPath, cfgErr := loadConfigOrDefault(configPath, stateDirFlag)
	if cfgErr != nil {
		fmt.Fprintf(stderr, "wardcage policy explain: %v\n", cfgErr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy explain",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{cfgErr.Error()},
			})
		}
		return 1
	}

	eng, err := policy.NewEngine(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy explain: compile policy engine: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy explain",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	stages, verdict, reasonCode, reason, remediation, evalRes := evaluatePolicyExplainTrace(ctx, cfg, eng, serverID, toolName, json.RawMessage(rawArgs), taintState)

	riskLevel := "low"
	var tags []string
	if evalRes != nil {
		if strings.TrimSpace(evalRes.RiskLevel) != "" {
			riskLevel = strings.ToLower(strings.TrimSpace(evalRes.RiskLevel))
		}
		tags = append([]string(nil), evalRes.Tags...)
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "policy explain",
			OK:       true,
			ExitCode: 0,
			Profile:  cfg.EffectiveProfile(),
			Data: map[string]any{
				"config_path": resolvedPath,
				"server_id":   serverID,
				"tool":        toolName,
				"verdict":     verdict,
				"reason_code": reasonCode,
				"reason":      reason,
				"remediation": remediation,
				"risk_level":  riskLevel,
				"tags":        tags,
				"tainted":     taintState,
				"stages":      stages,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage policy explain: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	srcLabel := resolvedPath
	if srcLabel == "" {
		srcLabel = "(built-in default)"
	}
	if lang == i18n.ZH {
		fmt.Fprintf(stdout, "策略推演结果: %s (server=%s, tool=%s, profile=%s, config=%s)\n",
			verdict, serverID, toolName, cfg.EffectiveProfile(), srcLabel)
		fmt.Fprintf(stdout, "  风险等级: %s | 标签: %v | 原因码: %s\n", riskLevel, tags, reasonCode)
		fmt.Fprintf(stdout, "  判定原因: %s\n", reason)
		if remediation != "" {
			fmt.Fprintf(stdout, "  修复建议: %s\n", remediation)
		}
		fmt.Fprintln(stdout, "逐层评估轨迹:")
	} else {
		fmt.Fprintf(stdout, "Policy Explain Verdict: %s (server=%s, tool=%s, profile=%s, config=%s)\n",
			verdict, serverID, toolName, cfg.EffectiveProfile(), srcLabel)
		fmt.Fprintf(stdout, "  risk_level=%s tags=%v reason_code=%s\n", riskLevel, tags, reasonCode)
		fmt.Fprintf(stdout, "  reason: %s\n", reason)
		if remediation != "" {
			fmt.Fprintf(stdout, "  remediation: %s\n", remediation)
		}
		fmt.Fprintln(stdout, "Evaluation Trace:")
	}
	for _, st := range stages {
		fmt.Fprintf(stdout, "  [%-5s] %-22s %s", strings.ToUpper(st.Status), st.Stage, st.Message)
		if st.RuleID != "" {
			fmt.Fprintf(stdout, " (%s)", st.RuleID)
		}
		fmt.Fprintln(stdout)
		for _, d := range st.Details {
			fmt.Fprintf(stdout, "      %s\n", d)
		}
	}
	return 0
}

func evaluatePolicyExplainTrace(
	ctx context.Context,
	cfg *config.Config,
	eng *policy.Engine,
	serverID, toolName string,
	rawArgs json.RawMessage,
	taintState policy.TaintState,
) (stages []explainStageResult, verdict, reasonCode, reason, remediation string, evalRes *policy.EvalResult) {
	srv, serverConfigured := cfg.Servers[serverID]
	effectiveProfile := cfg.EffectiveProfile()
	defaultAction := cfg.Security.DefaultAction
	if defaultAction == "" {
		defaultAction = config.DefaultActionDeny
	}

	// 1. Tools / DefaultAction / Schema / CEL
	evalRes, evalErr := eng.EvaluateToolCall(ctx, serverID, toolName, rawArgs)
	if evalErr != nil {
		var pe *protocol.ProtocolError
		if errors.As(evalErr, &pe) && pe != nil {
			ruleID := "RULE_POLICY_DENIED"
			field := ""
			rem := ""
			if pd, ok := pe.Data.(*protocol.ProtocolErrorData); ok && pd != nil {
				if pd.RuleID != "" {
					ruleID = pd.RuleID
				}
				field = pd.Field
				rem = pd.Remediation
			}
			stages = append(stages, explainStageResult{
				Stage:       "tools_schema_cel",
				Status:      "deny",
				RuleID:      ruleID,
				Message:     pe.Message,
				Field:       field,
				Remediation: rem,
			})
			return stages, "DENY", ruleID, pe.Message, rem, nil
		}
		stages = append(stages, explainStageResult{
			Stage:   "tools_schema_cel",
			Status:  "deny",
			RuleID:  "RULE_POLICY_DENIED",
			Message: evalErr.Error(),
		})
		return stages, "DENY", "RULE_POLICY_DENIED", evalErr.Error(), "", nil
	}

	serverNote := "configured server"
	if !serverConfigured {
		serverNote = fmt.Sprintf("undeclared server (profile=%s, default_action=%s)", effectiveProfile, defaultAction)
	}
	stages = append(stages, explainStageResult{
		Stage:   "tools_schema_cel",
		Status:  "allow",
		RuleID:  evalRes.ReasonCode,
		Message: fmt.Sprintf("%s; risk=%s tags=%v require_hitl=%v", serverNote, evalRes.RiskLevel, evalRes.Tags, evalRes.RequireHITL),
	})

	forceHITL := false
	hitlReasons := make([]string, 0, 4)
	if evalRes.RequireHITL {
		forceHITL = true
		hitlReasons = append(hitlReasons, "tool policy require_hitl=true")
	}
	switch strings.ToLower(strings.TrimSpace(evalRes.RiskLevel)) {
	case "high", "critical":
		forceHITL = true
		hitlReasons = append(hitlReasons, fmt.Sprintf("risk_level=%s", evalRes.RiskLevel))
	}

	// 2. Classifier
	if cfg.Security.ClassifierHook.Enabled {
		mode := strings.ToLower(strings.TrimSpace(cfg.Security.ClassifierHook.Mode))
		if mode == "webhook" || (mode == "" && strings.TrimSpace(cfg.Security.ClassifierHook.Endpoint) != "") {
			stages = append(stages, explainStageResult{
				Stage:   "classifier",
				Status:  "skip",
				Message: "webhook classifier enabled (skipped external HTTP call in offline explain)",
			})
		} else {
			hook, herr := policy.NewClassifierHook(cfg.Security.ClassifierHook)
			if herr != nil {
				stages = append(stages, explainStageResult{
					Stage:   "classifier",
					Status:  "deny",
					RuleID:  "RULE_CLASSIFIER_DENY",
					Message: herr.Error(),
				})
				return stages, "DENY", "RULE_CLASSIFIER_DENY", herr.Error(), "", evalRes
			}
			var toolCfgPtr *config.AllowToolConfig
			if tc, ok := eng.AllowToolConfig(serverID, toolName); ok {
				toolCfgPtr = &tc
			}
			outcome := policy.EvaluateClassifierWithTool(ctx, hook, cfg.Security.ClassifierHook.TimeoutMs, policy.ClassifyInput{
				ServerID:      serverID,
				SessionID:     "explain",
				ToolName:      toolName,
				RiskLevel:     evalRes.RiskLevel,
				Tags:          append([]string(nil), evalRes.Tags...),
				Arguments:     rawArgs,
				FieldRoles:    evalRes.FieldRoles,
				SuppressRules: append([]string(nil), evalRes.SuppressRules...),
			}, toolCfgPtr)
			if !outcome.Allowed && !outcome.EscalateToHITL {
				msg := "policy denied by classifier"
				if strings.TrimSpace(outcome.Reason) != "" {
					msg = outcome.Reason
				}
				stages = append(stages, explainStageResult{
					Stage:   "classifier",
					Status:  "deny",
					RuleID:  "RULE_CLASSIFIER_DENY",
					Message: msg,
				})
				return stages, "DENY", "RULE_CLASSIFIER_DENY", msg, "Review tool arguments against contextual security rules", evalRes
			}
			if outcome.EscalateToHITL {
				forceHITL = true
				hitlReasons = append(hitlReasons, "classifier escalated to HITL: "+outcome.Reason)
				stages = append(stages, explainStageResult{
					Stage:   "classifier",
					Status:  "hitl",
					Message: fmt.Sprintf("escalated to HITL (%s)", outcome.Reason),
				})
			} else {
				stages = append(stages, explainStageResult{
					Stage:   "classifier",
					Status:  "pass",
					Message: fmt.Sprintf("passed (%s)", modeOrDefault(mode)),
				})
			}
		}
	} else {
		stages = append(stages, explainStageResult{
			Stage:   "classifier",
			Status:  "skip",
			Message: "classifier_hook disabled",
		})
	}

	// 3. Layer 1 Path Gate
	pathStage, pathErr := evaluateExplainLayer1Path(cfg, srv, serverID, toolName, evalRes, rawArgs)
	stages = append(stages, pathStage)
	if pathErr != nil {
		return stages, "DENY", pathStage.RuleID, pathErr.Error(), pathStage.Remediation, evalRes
	}

	// 4. Taint Policy
	if !taintState.IsTainted() {
		stages = append(stages, explainStageResult{
			Stage:   "taint_policy",
			Status:  "pass",
			Message: "session is clean (no active taint flags)",
		})
	} else {
		reqFresh, terr := policy.EvaluateTaintForTool(taintState, cfg.Security.TaintPolicy, evalRes)
		if terr != nil {
			ruleID := "RULE_TAINT_BLOCKED"
			rem := ""
			if pe, ok := protocol.AsProtocolError(terr); ok {
				if pd, ok := pe.Data.(*protocol.ProtocolErrorData); ok && pd != nil {
					if pd.RuleID != "" {
						ruleID = pd.RuleID
					}
					rem = pd.Remediation
				}
			}
			stages = append(stages, explainStageResult{
				Stage:       "taint_policy",
				Status:      "deny",
				RuleID:      ruleID,
				Message:     terr.Error(),
				Remediation: rem,
			})
			return stages, "DENY", ruleID, terr.Error(), rem, evalRes
		}
		if reqFresh {
			forceHITL = true
			hitlReasons = append(hitlReasons, fmt.Sprintf("taint policy requires fresh HITL (%v)", policy.ActiveTaintNames(taintState)))
			stages = append(stages, explainStageResult{
				Stage:   "taint_policy",
				Status:  "hitl",
				Message: fmt.Sprintf("session tainted (%v); fresh single-use HITL required", policy.ActiveTaintNames(taintState)),
			})
		} else {
			stages = append(stages, explainStageResult{
				Stage:   "taint_policy",
				Status:  "pass",
				Message: fmt.Sprintf("session tainted (%v); allowed without additional HITL", policy.ActiveTaintNames(taintState)),
			})
		}
	}

	if forceHITL {
		return stages, "HITL", "RULE_HITL_REQUIRED", strings.Join(hitlReasons, "; "), "Approve via UI or `wardcage hitl approve <approval_id>` at runtime", evalRes
	}
	return stages, "ALLOW", evalRes.ReasonCode, "all policy layers passed", "", evalRes
}

func modeOrDefault(m string) string {
	if strings.TrimSpace(m) == "" {
		return "heuristic"
	}
	return m
}

func evaluateExplainLayer1Path(
	cfg *config.Config,
	srv config.ServerConfig,
	serverID, toolName string,
	evalRes *policy.EvalResult,
	rawArgs json.RawMessage,
) (explainStageResult, error) {
	effectiveProfile := cfg.EffectiveProfile()
	isGuardedOrObserve := effectiveProfile == "guarded" || effectiveProfile == "observe"
	allowedRoots := cfg.Security.AllowedWorkspaceRoots
	workspaceRoot := strings.TrimSpace(srv.WorkspaceRoot)
	if workspaceRoot == "" && len(allowedRoots) == 1 {
		workspaceRoot = strings.TrimSpace(allowedRoots[0])
	}
	effectiveRoots := allowedRoots
	if len(effectiveRoots) == 0 && workspaceRoot != "" && isGuardedOrObserve {
		effectiveRoots = []string{workspaceRoot}
	}

	isWriteOp := isExplainWriteToolOp(evalRes, toolName)
	allowIntraSymlinks := cfg.EffectiveAllowIntraWorkspaceSymlinks()

	if len(evalRes.PathArgFields) > 0 || len(evalRes.OptionalPathArgFields) > 0 {
		extracted, perr := policy.ExtractPathFieldsWithOptional(evalRes.PathArgFields, evalRes.OptionalPathArgFields, rawArgs)
		if perr != nil {
			return explainStageResult{
				Stage:       "layer1_path",
				Status:      "deny",
				RuleID:      "RULE_PATH_BOUNDARY",
				Message:     perr.Error(),
				Remediation: "Provide valid path arguments matching path_arg_fields",
			}, perr
		}
		if (len(evalRes.PathArgFields) > 0 || len(extracted) > 0) && len(effectiveRoots) == 0 {
			err := errors.New("no allowed_workspace_roots configured for path-scoped tool")
			return explainStageResult{
				Stage:       "layer1_path",
				Status:      "deny",
				RuleID:      "RULE_PATH_BOUNDARY",
				Message:     err.Error(),
				Remediation: "Configure security.allowed_workspace_roots in wardcage.yaml",
			}, err
		}
		return checkExplainExtractedPaths(extracted, effectiveRoots, workspaceRoot, evalRes.PathPrefixes, isGuardedOrObserve, allowIntraSymlinks, isWriteOp)
	}

	if isGuardedOrObserve && config.IsLocalResourceServer(serverID, srv) {
		extracted, perr := extractExplainCommonLocalPathFields(rawArgs)
		if perr != nil {
			return explainStageResult{
				Stage:       "layer1_path",
				Status:      "deny",
				RuleID:      "RULE_PATH_BOUNDARY",
				Message:     perr.Error(),
				Remediation: "Provide valid non-empty path arguments",
			}, perr
		}
		if len(extracted) > 0 {
			return checkExplainExtractedPaths(extracted, effectiveRoots, workspaceRoot, nil, true, allowIntraSymlinks, isWriteOp)
		}
	}

	return explainStageResult{
		Stage:   "layer1_path",
		Status:  "skip",
		Message: "no path-scoped arguments inspected",
	}, nil
}

func checkExplainExtractedPaths(
	extracted map[string][]string,
	effectiveRoots []string,
	workspaceRoot string,
	pathPrefixes []string,
	isGuardedOrObserve bool,
	allowIntraSymlinks bool,
	isWriteOp bool,
) (explainStageResult, error) {
	fieldNames := make([]string, 0, len(extracted))
	for f := range extracted {
		fieldNames = append(fieldNames, f)
	}
	slices.Sort(fieldNames)

	var details []string
	for _, field := range fieldNames {
		for _, rawPath := range extracted[field] {
			if err := sandbox.CheckSensitiveHostPath(rawPath); err != nil {
				return explainStageResult{
					Stage:       "layer1_path",
					Status:      "deny",
					RuleID:      "RULE_PATH_BOUNDARY",
					Field:       field,
					Message:     err.Error(),
					Remediation: "Access to sensitive host paths is blocked",
				}, err
			}
			if isWriteOp {
				if err := sandbox.CheckSensitiveWriteTarget(rawPath); err != nil {
					return explainStageResult{
						Stage:       "layer1_path",
						Status:      "deny",
						RuleID:      "RULE_PATH_BOUNDARY",
						Field:       field,
						Message:     err.Error(),
						Remediation: "Writing to sensitive configuration or credential files is blocked",
					}, err
				}
			}

			cleanPath := rawPath
			if len(effectiveRoots) > 0 {
				var verr error
				if isGuardedOrObserve {
					if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rawPath)), "file://") {
						cleanPath, _, verr = sandbox.ValidateFileURI(effectiveRoots, rawPath)
					} else {
						cleanPath, verr = sandbox.NormalizeWorkspaceRelativePath(effectiveRoots, workspaceRoot, rawPath)
					}
				} else {
					cleanPath, _, verr = sandbox.ValidateLocalPath(effectiveRoots, rawPath)
				}
				if verr != nil {
					return explainStageResult{
						Stage:       "layer1_path",
						Status:      "deny",
						RuleID:      "RULE_PATH_BOUNDARY",
						Field:       field,
						Message:     verr.Error(),
						Remediation: "Ensure target path stays within configured allowed_workspace_roots",
					}, verr
				}

				var perr error
				if isGuardedOrObserve {
					cleanPath, perr = sandbox.PreForwardCheckWithOptions(effectiveRoots, cleanPath, sandbox.PathCheckOptions{
						AllowIntraWorkspaceSymlinks:  allowIntraSymlinks,
						AllowIntraWorkspaceHardlinks: !isWriteOp,
						BlockSensitiveWrites:         isWriteOp,
					})
				} else {
					cleanPath, perr = sandbox.PreForwardCheck(effectiveRoots, rawPath)
				}
				if perr != nil {
					return explainStageResult{
						Stage:       "layer1_path",
						Status:      "deny",
						RuleID:      "RULE_PATH_BOUNDARY",
						Field:       field,
						Message:     perr.Error(),
						Remediation: "Ensure path is not a forbidden symlink, hardlink, or sensitive host file",
					}, perr
				}
			}

			if len(pathPrefixes) > 0 {
				matched := false
				for _, p := range pathPrefixes {
					if strings.TrimSpace(p) != "" && policy.CheckSegmentBoundary(p, cleanPath) == nil {
						matched = true
						break
					}
				}
				if !matched {
					err := fmt.Errorf("policy denied: path %q outside tool path_prefixes", cleanPath)
					return explainStageResult{
						Stage:       "layer1_path",
						Status:      "deny",
						RuleID:      "RULE_PATH_BOUNDARY",
						Field:       field,
						Message:     err.Error(),
						Remediation: "Target path must match declared tool path_prefixes",
					}, err
				}
			}

			details = append(details, fmt.Sprintf("%s=%s", field, cleanPath))
		}
	}

	return explainStageResult{
		Stage:   "layer1_path",
		Status:  "pass",
		Message: fmt.Sprintf("validated %d path field(s)", len(details)),
		Details: details,
	}, nil
}

func isExplainWriteToolOp(evalRes *policy.EvalResult, rawToolName string) bool {
	if evalRes != nil {
		for _, tag := range evalRes.Tags {
			switch strings.ToLower(strings.TrimSpace(tag)) {
			case "write_fs", "filesystem_write", "git_write", "external_write":
				return true
			}
		}
	}
	lower := strings.ToLower(rawToolName)
	for _, tok := range []string{"write", "edit", "patch", "delete", "remove", "mkdir", "rename", "move", "copy", "chmod", "chown", "create", "put", "append"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func extractExplainCommonLocalPathFields(rawArgs json.RawMessage) (map[string][]string, error) {
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var argsMap map[string]any
	if err := json.Unmarshal(trimmed, &argsMap); err != nil || len(argsMap) == 0 {
		return nil, nil
	}
	commonKeys := map[string]bool{
		"path": true, "file_path": true, "filepath": true, "file": true,
		"dir": true, "directory": true, "target": true, "uri": true, "repo_path": true,
	}
	out := make(map[string][]string)
	for k, v := range argsMap {
		if v == nil || !commonKeys[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		switch tv := v.(type) {
		case string:
			if strings.TrimSpace(tv) == "" {
				return nil, fmt.Errorf("path argument %q cannot be empty", k)
			}
			out[k] = []string{tv}
		case []any:
			var vals []string
			for idx, elem := range tv {
				s, isStr := elem.(string)
				if !isStr {
					continue
				}
				if strings.TrimSpace(s) == "" {
					return nil, fmt.Errorf("path argument %q[%d] cannot be empty", k, idx)
				}
				vals = append(vals, s)
			}
			if len(vals) > 0 {
				out[k] = vals
			}
		}
	}
	return out, nil
}

func parseExplainTaintFlag(raw string) (policy.TaintState, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "0" || strings.EqualFold(trimmed, "none") || strings.EqualFold(trimmed, "clean") {
		return policy.TaintState{SessionID: "explain"}, nil
	}
	if v, err := strconv.ParseUint(trimmed, 0, 32); err == nil {
		st := policy.TaintState{
			SessionID:  "explain",
			TaintFlags: uint32(v),
		}
		st.ActiveTaints = policy.ActiveTaintNames(st)
		return st, nil
	}

	var flags uint32
	var active []string
	for _, part := range strings.Split(trimmed, ",") {
		tok := strings.ToUpper(strings.TrimSpace(part))
		if tok == "" {
			continue
		}
		switch tok {
		case "TAINT_UNTRUSTED_EXTERNAL", "UNTRUSTED_EXTERNAL", "UNTRUSTED":
			flags |= policy.TaintUntrustedExternal
		case "TAINT_SENSITIVE_READ", "SENSITIVE_READ", "SENSITIVE":
			flags |= policy.TaintSensitiveRead
		case "TAINT_PUBLIC_DOCS", "PUBLIC_DOCS", "PUBLIC":
			flags |= policy.TaintPublicDocs
		default:
			if !strings.HasPrefix(tok, "TAINT_") {
				return policy.TaintState{}, fmt.Errorf("invalid --tainted tag %q (expected uint32 or TAINT_UNTRUSTED_EXTERNAL, TAINT_SENSITIVE_READ, TAINT_PUBLIC_DOCS)", part)
			}
			active = append(active, tok)
		}
	}
	st := policy.TaintState{
		SessionID:    "explain",
		TaintFlags:   flags,
		ActiveTaints: active,
	}
	st.ActiveTaints = policy.ActiveTaintNames(st)
	return st, nil
}

func resolveServerPairFlag(serverFlag, serverIDFlag string) (string, error) {
	s1 := strings.TrimSpace(serverFlag)
	s2 := strings.TrimSpace(serverIDFlag)
	if s1 != "" && s2 != "" && s1 != s2 {
		return "", fmt.Errorf("--server (%q) and --server-id (%q) conflict", s1, s2)
	}
	if s1 != "" {
		return s1, nil
	}
	return s2, nil
}

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			*s = append(*s, trimmed)
		}
	}
	return nil
}

func runPolicyAllow(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage policy allow --server <id> --tool <name> [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("policy allow", flag.ContinueOnError)
	var (
		serverFlag     string
		serverIDFlag   string
		toolName       string
		riskFlag       string
		hitlFlag       bool
		pathPrefixes   stringListFlag
		configPath     string
		stateDirFlag   string
		applyFlag      bool
		jsonFlag       bool
		langFlag       string
		nonInteractive bool
	)
	fs.StringVar(&serverFlag, "server", "", "Target MCP server_id (required)")
	fs.StringVar(&serverIDFlag, "server-id", "", "Alias for --server")
	fs.StringVar(&toolName, "tool", "", "Tool name to allow (required)")
	fs.StringVar(&riskFlag, "risk", "low", "Tool risk level: low, medium, high, or critical")
	fs.BoolVar(&hitlFlag, "hitl", false, "Require HITL approval for this tool (require_hitl: true)")
	fs.Var(&pathPrefixes, "path-prefix", "Allowed path prefix(es) (comma-separated or repeatable)")
	fs.StringVar(&configPath, "config", "", "Target policy YAML file (defaults to active config or <state-dir>/managed.yaml)")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&applyFlag, "apply", false, "Atomically apply policy change via transaction")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")

	wantJSON := argsWantJSON(args)
	visited, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage policy allow"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage policy allow: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage policy allow: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	serverID, serr := resolveServerPairFlag(serverFlag, serverIDFlag)
	if serr != nil {
		fmt.Fprintf(stderr, "wardcage policy allow: %v\n", serr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{serr.Error()},
			})
		}
		return 2
	}
	toolName = strings.TrimSpace(toolName)
	if serverID == "" || toolName == "" {
		msg := "--server (or --server-id) and --tool are required"
		fmt.Fprintf(stderr, "wardcage policy allow: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		}
		return 2
	}

	normRisk := strings.ToLower(strings.TrimSpace(riskFlag))
	switch normRisk {
	case "low", "medium", "high", "critical":
	default:
		msg := fmt.Sprintf("invalid --risk %q (expected low, medium, high, or critical)", riskFlag)
		fmt.Fprintf(stderr, "wardcage policy allow: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	stateDir, err := config.ResolveStateDir(stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy allow: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	resolvedCfgPath := strings.TrimSpace(configPath)
	if resolvedCfgPath == "" {
		_, foundPath, lerr := loadConfigOrDefault("", stateDir)
		if lerr != nil {
			fmt.Fprintf(stderr, "wardcage policy allow: %v\n", lerr)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy allow",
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
		fmt.Fprintf(stderr, "wardcage policy allow: read %q: %v\n", resolvedCfgPath, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	cfg, err := config.Load(resolvedCfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy allow: load %q: %v\n", resolvedCfgPath, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	if cfg.Servers == nil {
		cfg.Servers = make(map[string]config.ServerConfig)
	}
	srv, srvExists := cfg.Servers[serverID]
	if !srvExists {
		srv = config.ServerConfig{
			Transport: "stdio",
			TimeoutMs: config.DefaultServerTimeoutMs,
		}
	}

	normPrefixes := mergeUniqueSortedCLI(nil, pathPrefixes)
	foundIdx := -1
	for i := range srv.AllowTools {
		if srv.AllowTools[i].Name == toolName {
			foundIdx = i
			break
		}
	}
	if foundIdx >= 0 {
		existing := srv.AllowTools[foundIdx]
		if visited["risk"] || strings.TrimSpace(existing.RiskLevel) == "" {
			existing.RiskLevel = normRisk
		}
		if visited["hitl"] {
			existing.RequireHitl = hitlFlag
		}
		if len(normPrefixes) > 0 {
			existing.PathPrefixes = mergeUniqueSortedCLI(existing.PathPrefixes, normPrefixes)
		}
		srv.AllowTools[foundIdx] = existing
	} else {
		srv.AllowTools = append(srv.AllowTools, config.AllowToolConfig{
			Name:         toolName,
			RiskLevel:    normRisk,
			RequireHitl:  hitlFlag,
			PathPrefixes: normPrefixes,
		})
	}
	cfg.Servers[serverID] = srv

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "wardcage policy allow: validate config: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}
	if _, err := policy.NewEngine(cfg); err != nil {
		fmt.Fprintf(stderr, "wardcage policy allow: compile policy engine: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	newBytes, err := marshalConfigPreservingHeaderCLI(origBytes, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy allow: marshal config: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy allow",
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
		perm := os.FileMode(0o600)
		if fi, serr := os.Stat(resolvedCfgPath); serr == nil && fi.Mode().Perm() != 0 {
			perm = fi.Mode().Perm()
		}
		manifest, txErr := scanner.ExecuteFileTransaction(stateDir, "policy-allow", resolvedCfgPath, []scanner.TxWriteFile{
			{
				Path:    resolvedCfgPath,
				NewData: newBytes,
				Perm:    perm,
				Mode:    "policy_allow",
			},
		})
		if txErr != nil {
			fmt.Fprintf(stderr, "wardcage policy allow: commit failed: %v\n", txErr)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy allow",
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
			next = []string{fmt.Sprintf("Re-run with --apply to write allow rule to %s", resolvedCfgPath)}
		}
		env := agentEnvelope{
			Command:         "policy allow",
			OK:              true,
			ExitCode:        0,
			Profile:         cfg.EffectiveProfile(),
			TxID:            txID,
			Daemon:          collectDaemonStatus(ctx, stateDir),
			RollbackCommand: rollbackCmd,
			NextSteps:       next,
			Data: map[string]any{
				"config_path":  resolvedCfgPath,
				"server_id":    serverID,
				"tool":         toolName,
				"risk_level":   normRisk,
				"require_hitl": hitlFlag,
				"path_prefix":  normPrefixes,
				"applied":      applied,
				"changed":      changed,
				"unified_diff": diff,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage policy allow: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if !changed {
		if lang == i18n.ZH {
			fmt.Fprintf(stdout, "策略 %s 中已存在完全匹配的放行规则（无需变更）。\n", resolvedCfgPath)
		} else {
			fmt.Fprintf(stdout, "Policy %s already contains matching allow rule (no changes needed).\n", resolvedCfgPath)
		}
		return 0
	}
	if applyFlag {
		if lang == i18n.ZH {
			fmt.Fprintf(stdout, "已写入放行规则 %s/%s 到 %s (tx_id=%s)\n", serverID, toolName, resolvedCfgPath, txID)
			fmt.Fprintf(stdout, "回滚命令: %s\n", rollbackCmd)
		} else {
			fmt.Fprintf(stdout, "Applied allow rule %s/%s to %s (tx_id=%s)\n", serverID, toolName, resolvedCfgPath, txID)
			fmt.Fprintf(stdout, "Rollback: %s\n", rollbackCmd)
		}
	} else {
		if lang == i18n.ZH {
			fmt.Fprintf(stdout, "[预览] 即将写入 %s 的差异（传入 --apply 生效）:\n", resolvedCfgPath)
		} else {
			fmt.Fprintf(stdout, "[PREVIEW] Diff for %s (pass --apply to write):\n", resolvedCfgPath)
		}
	}
	fmt.Fprint(stdout, diff)
	return 0
}
