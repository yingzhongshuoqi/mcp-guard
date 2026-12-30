package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/sandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/taint"
)

const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"
	DecisionAsk   = "ask"

	EventPreToolUse        = "PreToolUse"
	EventPostToolUse       = "PostToolUse"
	EventBeforeMCPExec     = "beforeMCPExecution"
	EventAfterMCPExec      = "afterMCPExecution"
)

// ErrInvalidHookInput indicates malformed JSON, an unsupported hook event,
// or missing required payload fields (mapped to exit code 2 by the CLI).
var ErrInvalidHookInput = errors.New("invalid hook input")

// HookVerdict captures the normalized pre-execution decision returned by the policy pipeline.
type HookVerdict struct {
	Permission string `json:"permission"`
	Reason     string `json:"reason"`
	ServerID   string `json:"server_id,omitempty"`
	ToolName   string `json:"tool_name,omitempty"`
}

// OutboundMetadata summarizes redaction, invisible-character stripping, and poisoning checks
// performed during PostToolUse / afterMCPExecution.
type OutboundMetadata struct {
	Redacted               bool                     `json:"redacted"`
	SecretLeaks            []policy.SecretLeakEvent `json:"secret_leaks"`
	InvisibleCharsStripped bool                     `json:"invisible_chars_stripped"`
	PoisoningDetected      bool                     `json:"poisoning_detected"`
	PoisoningFindings      []string                 `json:"poisoning_findings,omitempty"`
	SanitizedResponse      any                      `json:"sanitized_response,omitempty"`
}

// CursorOutboundMetadata mirrors OutboundMetadata using Cursor's field name sanitized_result_json.
type CursorOutboundMetadata struct {
	Redacted               bool                     `json:"redacted"`
	SecretLeaks            []policy.SecretLeakEvent `json:"secret_leaks"`
	InvisibleCharsStripped bool                     `json:"invisible_chars_stripped"`
	PoisoningDetected      bool                     `json:"poisoning_detected"`
	PoisoningFindings      []string                 `json:"poisoning_findings,omitempty"`
	SanitizedResultJSON    any                      `json:"sanitized_result_json,omitempty"`
}

type claudeHookSpecificPreOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

type claudeHookSpecificPostOutput struct {
	HookEventName     string `json:"hookEventName"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type claudePreResponse struct {
	HookSpecificOutput claudeHookSpecificPreOutput `json:"hookSpecificOutput"`
}

type claudePostResponse struct {
	HookSpecificOutput claudeHookSpecificPostOutput `json:"hookSpecificOutput"`
	WardCage           OutboundMetadata             `json:"wardcage"`
}

type cursorPreResponse struct {
	Permission   string `json:"permission"`
	UserMessage  string `json:"user_message,omitempty"`
	AgentMessage string `json:"agent_message,omitempty"`
}

type cursorPostResponse struct {
	Continue     bool                   `json:"continue"`
	UserMessage  string                 `json:"user_message,omitempty"`
	AgentMessage string                 `json:"agent_message,omitempty"`
	WardCage     CursorOutboundMetadata `json:"wardcage"`
}

var commonPathKeys = map[string]struct{}{
	"path":       {},
	"file_path":  {},
	"filepath":   {},
	"file":       {},
	"dir":        {},
	"directory":  {},
	"target":     {},
	"uri":        {},
	"repo_path":  {},
}

var nonFileSchemePattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)

// HookOptions configures language and fallback default posture for hook evaluation.
type HookOptions struct {
	Lang           i18n.Lang
	DefaultProfile string // "" | "guarded" | "strict" | "observe"
}

// ResolveHookConfig returns cfg if non-nil, or constructs a default config matching
// defaultProfile ("guarded", "observe", or strict DefaultConfig).
func ResolveHookConfig(cfg *config.Config, defaultProfile string) *config.Config {
	if cfg != nil {
		return cfg
	}
	switch strings.ToLower(strings.TrimSpace(defaultProfile)) {
	case "guarded":
		return config.NewGuardedDefaultConfig()
	case "observe":
		c := config.NewGuardedDefaultConfig()
		c.Security.Profile = "observe"
		return c
	default:
		return config.DefaultConfig()
	}
}

// EvaluateClaudeCodeHook evaluates a Claude Code hook payload (PreToolUse or PostToolUse)
// and returns pure single-line JSON matching Claude Code's hook schema (defaulting to English).
func EvaluateClaudeCodeHook(ctx context.Context, cfg *config.Config, engine *policy.Engine, eventName string, rawJSON []byte) ([]byte, error) {
	return EvaluateClaudeCodeHookWithOptions(ctx, cfg, engine, eventName, rawJSON, HookOptions{Lang: i18n.EN})
}

// EvaluateClaudeCodeHookWithLang evaluates a Claude Code hook payload (PreToolUse or PostToolUse)
// using lang for human-readable reason/warning strings while preserving JSON schema and fence tags.
func EvaluateClaudeCodeHookWithLang(ctx context.Context, cfg *config.Config, engine *policy.Engine, eventName string, rawJSON []byte, lang i18n.Lang) ([]byte, error) {
	return EvaluateClaudeCodeHookWithOptions(ctx, cfg, engine, eventName, rawJSON, HookOptions{Lang: lang})
}

// EvaluateClaudeCodeHookWithOptions evaluates a Claude Code hook payload using HookOptions.
func EvaluateClaudeCodeHookWithOptions(ctx context.Context, cfg *config.Config, engine *policy.Engine, eventName string, rawJSON []byte, opts HookOptions) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg = ResolveHookConfig(cfg, opts.DefaultProfile)
	lang := normalizeHookLang(opts.Lang)

	payload, err := decodeHookPayloadObject(rawJSON)
	if err != nil {
		return nil, err
	}

	effectiveEvent := strings.TrimSpace(eventName)
	if effectiveEvent == "" {
		effectiveEvent = strings.TrimSpace(payload.HookEventName)
	}
	switch effectiveEvent {
	case EventPreToolUse, EventPostToolUse:
	default:
		return nil, fmt.Errorf("%w: unsupported Claude Code hook event %q (expected PreToolUse or PostToolUse)", ErrInvalidHookInput, effectiveEvent)
	}

	if engine == nil {
		engine, err = policy.NewEngine(cfg)
		if err != nil {
			return nil, fmt.Errorf("compile policy engine: %w", err)
		}
	}

	toolName := strings.TrimSpace(payload.ToolName)
	if toolName == "" {
		return nil, fmt.Errorf("%w: missing required \"tool_name\" field", ErrInvalidHookInput)
	}

	serverID, rawToolName := resolveServerAndTool(cfg, payload.ServerName, toolName)

	if effectiveEvent == EventPreToolUse {
		toolInput, ierr := normalizeToolInputJSON(payload.ToolInput)
		if ierr != nil {
			reason := i18n.Pick(lang,
				fmt.Sprintf("已拦截：无效的 tool_input 载荷：%v", ierr),
				fmt.Sprintf("blocked: invalid tool_input payload: %v", ierr),
			)
			verdict := HookVerdict{
				Permission: DecisionDeny,
				Reason:     reason,
				ServerID:   serverID,
				ToolName:   rawToolName,
			}
			return marshalSingleLineJSON(claudePreResponse{
				HookSpecificOutput: claudeHookSpecificPreOutput{
					HookEventName:            EventPreToolUse,
					PermissionDecision:       verdict.Permission,
					PermissionDecisionReason: verdict.Reason,
				},
			})
		}

		verdict := evaluatePreExecution(ctx, cfg, engine, payload.SessionID, serverID, rawToolName, EventPreToolUse, toolInput, lang)
		return marshalSingleLineJSON(claudePreResponse{
			HookSpecificOutput: claudeHookSpecificPreOutput{
				HookEventName:            EventPreToolUse,
				PermissionDecision:       verdict.Permission,
				PermissionDecisionReason: verdict.Reason,
			},
		})
	}

	// PostToolUse
	outRes, err := evaluateOutboundPayload(cfg, serverID, payload.SessionID, EventPostToolUse, rawToolName, payload.ToolResponse, false, lang)
	if err != nil {
		return nil, err
	}
	return marshalSingleLineJSON(claudePostResponse{
		HookSpecificOutput: claudeHookSpecificPostOutput{
			HookEventName:     EventPostToolUse,
			AdditionalContext: outRes.contextText,
		},
		WardCage: OutboundMetadata{
			Redacted:               outRes.redacted,
			SecretLeaks:            outRes.secretLeaks,
			InvisibleCharsStripped: outRes.invisibleStripped,
			PoisoningDetected:      outRes.poisoningDetected,
			PoisoningFindings:      outRes.poisoningFindings,
			SanitizedResponse:      outRes.sanitizedValue,
		},
	})
}

// EvaluateCursorHook evaluates a Cursor hook payload (beforeMCPExecution or afterMCPExecution)
// and returns pure single-line JSON matching Cursor's hook schema (defaulting to English).
func EvaluateCursorHook(ctx context.Context, cfg *config.Config, engine *policy.Engine, eventName string, rawJSON []byte) ([]byte, error) {
	return EvaluateCursorHookWithOptions(ctx, cfg, engine, eventName, rawJSON, HookOptions{Lang: i18n.EN})
}

// EvaluateCursorHookWithLang evaluates a Cursor hook payload (beforeMCPExecution or afterMCPExecution)
// using lang for human-readable user_message/agent_message strings while preserving JSON schema and fence tags.
func EvaluateCursorHookWithLang(ctx context.Context, cfg *config.Config, engine *policy.Engine, eventName string, rawJSON []byte, lang i18n.Lang) ([]byte, error) {
	return EvaluateCursorHookWithOptions(ctx, cfg, engine, eventName, rawJSON, HookOptions{Lang: lang})
}

// EvaluateCursorHookWithOptions evaluates a Cursor hook payload using HookOptions.
func EvaluateCursorHookWithOptions(ctx context.Context, cfg *config.Config, engine *policy.Engine, eventName string, rawJSON []byte, opts HookOptions) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg = ResolveHookConfig(cfg, opts.DefaultProfile)
	lang := normalizeHookLang(opts.Lang)

	payload, err := decodeHookPayloadObject(rawJSON)
	if err != nil {
		return nil, err
	}

	effectiveEvent := strings.TrimSpace(eventName)
	if effectiveEvent == "" {
		effectiveEvent = strings.TrimSpace(payload.HookEventName)
	}
	switch effectiveEvent {
	case EventBeforeMCPExec, EventAfterMCPExec:
	default:
		return nil, fmt.Errorf("%w: unsupported Cursor hook event %q (expected beforeMCPExecution or afterMCPExecution)", ErrInvalidHookInput, effectiveEvent)
	}

	if engine == nil {
		engine, err = policy.NewEngine(cfg)
		if err != nil {
			return nil, fmt.Errorf("compile policy engine: %w", err)
		}
	}

	toolName := strings.TrimSpace(payload.ToolName)
	if toolName == "" {
		return nil, fmt.Errorf("%w: missing required \"tool_name\" field", ErrInvalidHookInput)
	}

	sessionID := strings.TrimSpace(payload.SessionID)
	if sessionID == "" {
		sessionID = strings.TrimSpace(payload.ConversationID)
	}
	serverID, rawToolName := resolveServerAndTool(cfg, payload.ServerName, toolName)

	if effectiveEvent == EventBeforeMCPExec {
		toolInput, ierr := normalizeToolInputJSON(payload.ToolInput)
		if ierr != nil {
			return marshalSingleLineJSON(cursorPreResponse{
				Permission: DecisionDeny,
				UserMessage: i18n.Pick(lang,
					fmt.Sprintf("WardCage 已拦截 %s：无效的 tool_input（%v）", rawToolName, ierr),
					fmt.Sprintf("WardCage blocked %s: invalid tool_input (%v)", rawToolName, ierr),
				),
				AgentMessage: i18n.Pick(lang,
					fmt.Sprintf("已拦截：无效的 tool_input 载荷：%v", ierr),
					fmt.Sprintf("blocked: invalid tool_input payload: %v", ierr),
				),
			})
		}

		verdict := evaluatePreExecution(ctx, cfg, engine, sessionID, serverID, rawToolName, EventBeforeMCPExec, toolInput, lang)
		userMsg, agentMsg := formatCursorPreMessages(verdict)
		return marshalSingleLineJSON(cursorPreResponse{
			Permission:   verdict.Permission,
			UserMessage:  userMsg,
			AgentMessage: agentMsg,
		})
	}

	// afterMCPExecution
	rawResult := payload.ResultJSON
	if len(bytes.TrimSpace(rawResult)) == 0 {
		rawResult = payload.ToolResponse
	}
	outRes, err := evaluateOutboundPayload(cfg, serverID, sessionID, EventAfterMCPExec, rawToolName, rawResult, true, lang)
	if err != nil {
		return nil, err
	}

	userMsg := ""
	agentMsg := ""
	if outRes.warningSummary != "" {
		userMsg = outRes.warningSummary
	}
	if outRes.contextText != "" {
		agentMsg = outRes.contextText
	}

	return marshalSingleLineJSON(cursorPostResponse{
		Continue:     true,
		UserMessage:  userMsg,
		AgentMessage: agentMsg,
		WardCage: CursorOutboundMetadata{
			Redacted:               outRes.redacted,
			SecretLeaks:            outRes.secretLeaks,
			InvisibleCharsStripped: outRes.invisibleStripped,
			PoisoningDetected:      outRes.poisoningDetected,
			PoisoningFindings:      outRes.poisoningFindings,
			SanitizedResultJSON:    outRes.sanitizedValue,
		},
	})
}

func normalizeHookLang(lang i18n.Lang) i18n.Lang {
	if lang == i18n.ZH {
		return i18n.ZH
	}
	return i18n.EN
}

type hookPayloadEnvelope struct {
	SessionID      string          `json:"session_id"`
	ConversationID string          `json:"conversation_id"`
	HookEventName  string          `json:"hook_event_name"`
	ServerName     string          `json:"server_name"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	ToolResponse   json.RawMessage `json:"tool_response"`
	ResultJSON     json.RawMessage `json:"result_json"`
}

func decodeHookPayloadObject(rawJSON []byte) (*hookPayloadEnvelope, error) {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty JSON payload", ErrInvalidHookInput)
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var top any
	if err := dec.Decode(&top); err != nil {
		return nil, fmt.Errorf("%w: malformed JSON: %v", ErrInvalidHookInput, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: unexpected trailing JSON data", ErrInvalidHookInput)
	}
	if _, ok := top.(map[string]any); !ok {
		return nil, fmt.Errorf("%w: hook payload must be a JSON object", ErrInvalidHookInput)
	}

	var env hookPayloadEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, fmt.Errorf("%w: decode hook payload: %v", ErrInvalidHookInput, err)
	}
	return &env, nil
}

func resolveServerAndTool(cfg *config.Config, explicitServer, toolName string) (string, string) {
	srv := strings.TrimSpace(explicitServer)
	tool := strings.TrimSpace(toolName)
	if srv != "" {
		return srv, tool
	}

	if strings.HasPrefix(tool, "mcp__") {
		rest := strings.TrimPrefix(tool, "mcp__")
		if s, t, ok := strings.Cut(rest, "__"); ok && s != "" && t != "" {
			return s, t
		}
	}

	if s, t, ok := strings.Cut(tool, "__"); ok && s != "" && t != "" {
		return s, t
	}

	if cfg != nil && len(cfg.Servers) > 0 && tool != "" {
		serverIDs := make([]string, 0, len(cfg.Servers))
		for sid := range cfg.Servers {
			serverIDs = append(serverIDs, sid)
		}
		sort.Strings(serverIDs)

		var matches []string
		for _, sid := range serverIDs {
			for _, allow := range cfg.Servers[sid].AllowTools {
				if allow.Name == tool {
					matches = append(matches, sid)
					break
				}
			}
		}
		if len(matches) == 1 {
			return matches[0], tool
		}
	}

	return "", tool
}

func normalizeToolInputJSON(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return json.RawMessage("{}"), nil
	}
	if trimmed[0] == '"' {
		var inner string
		if err := json.Unmarshal(trimmed, &inner); err != nil {
			return nil, fmt.Errorf("invalid string-encoded tool_input: %w", err)
		}
		innerTrimmed := strings.TrimSpace(inner)
		if innerTrimmed == "" {
			return json.RawMessage("{}"), nil
		}
		if !json.Valid([]byte(innerTrimmed)) {
			return nil, errors.New("string-encoded tool_input is not valid JSON")
		}
		return json.RawMessage(innerTrimmed), nil
	}
	if !json.Valid(trimmed) {
		return nil, errors.New("tool_input is not valid JSON")
	}
	return trimmed, nil
}

func evaluatePreExecution(
	ctx context.Context,
	cfg *config.Config,
	engine *policy.Engine,
	sessionID string,
	serverID string,
	rawToolName string,
	eventName string,
	toolInputRaw json.RawMessage,
	lang i18n.Lang,
) HookVerdict {
	// 1. Deterministic Policy Engine (Default-Deny, Schema, CEL, DestructiveHint, undeclared risk-floor).
	evalRes, err := engine.EvaluateToolCall(ctx, serverID, rawToolName, toolInputRaw)
	if err != nil {
		return HookVerdict{
			Permission: DecisionDeny,
			Reason: i18n.Pick(lang,
				fmt.Sprintf("策略已拦截：%v", err),
				err.Error(),
			),
			ServerID: serverID,
			ToolName: rawToolName,
		}
	}

	// 2. Optional Secondary Classifier Hook (150ms heuristic or SSRF-hardened webhook).
	classifierAskReason := ""
	if cfg != nil && cfg.Security.ClassifierHook.Enabled {
		cHook, herr := policy.NewClassifierHook(cfg.Security.ClassifierHook)
		if herr != nil {
			return HookVerdict{
				Permission: DecisionDeny,
				Reason: i18n.Pick(lang,
					fmt.Sprintf("策略已拦截：分类器初始化失败：%v", herr),
					fmt.Sprintf("policy denied: classifier initialization failed: %v", herr),
				),
				ServerID: serverID,
				ToolName: rawToolName,
			}
		}
		if cHook != nil {
			var toolCfgPtr *config.AllowToolConfig
			if engine != nil {
				if tc, ok := engine.AllowToolConfig(serverID, rawToolName); ok {
					toolCfgPtr = &tc
				}
			}
			outcome := policy.EvaluateClassifierWithTool(ctx, cHook, cfg.Security.ClassifierHook.TimeoutMs, policy.ClassifyInput{
				ServerID:      serverID,
				SessionID:     sessionID,
				ToolName:      rawToolName,
				RiskLevel:     evalRes.RiskLevel,
				Tags:          append([]string(nil), evalRes.Tags...),
				Arguments:     toolInputRaw,
				FieldRoles:    evalRes.FieldRoles,
				SuppressRules: append([]string(nil), evalRes.SuppressRules...),
			}, toolCfgPtr)
			if !outcome.Allowed {
				if outcome.EscalateToHITL {
					trimmedReason := strings.TrimSpace(outcome.Reason)
					if trimmedReason == "" {
						classifierAskReason = i18n.Pick(lang,
							"分类器超时或出错且当前工具非低风险，需要人工确认",
							"classifier timed out or errored on non-low-risk tool; user confirmation required",
						)
					} else {
						classifierAskReason = i18n.Pick(lang,
							fmt.Sprintf("需要人工确认（分类器）：%s", trimmedReason),
							trimmedReason,
						)
					}
				} else {
					reason := strings.TrimSpace(outcome.Reason)
					if lang == i18n.ZH {
						if reason == "" {
							reason = "策略被分类器拒绝"
						} else {
							reason = "策略被分类器拒绝：" + reason
						}
					} else {
						if reason == "" {
							reason = "policy denied by classifier"
						} else if !strings.HasPrefix(strings.ToLower(reason), "policy denied") {
							reason = "policy denied by classifier: " + reason
						}
					}
					return HookVerdict{
						Permission: DecisionDeny,
						Reason:     reason,
						ServerID:   serverID,
						ToolName:   rawToolName,
					}
				}
			}
		}
	}

	// 3. Layer 1 Path Check (runs BEFORE HITL escalation so path traversal is always denied, never asked).
	if perr := validateHookPaths(cfg, evalRes, toolInputRaw); perr != nil {
		return HookVerdict{
			Permission: DecisionDeny,
			Reason: i18n.Pick(lang,
				fmt.Sprintf("路径安全拦截：%v", perr),
				perr.Error(),
			),
			ServerID: serverID,
			ToolName: rawToolName,
		}
	}

	// 4. Inbound Secret Leak Check (per-entry secret resolution; never drops literals on unset env:VAR).
	secretVals := resolveHookSecrets(cfg, serverID)
	var leaks []policy.SecretLeakEvent
	redactor := policy.NewRedactor(secretVals, func(ev policy.SecretLeakEvent) {
		leaks = append(leaks, ev)
	})
	if _, changed, rerr := redactor.RedactJSON(serverID, sessionID, "hook/"+eventName, toolInputRaw); rerr != nil {
		return HookVerdict{
			Permission: DecisionDeny,
			Reason: i18n.Pick(lang,
				fmt.Sprintf("已拦截：扫描 tool_input 密钥泄露失败：%v", rerr),
				fmt.Sprintf("blocked: failed to scan tool_input for secret leaks: %v", rerr),
			),
			ServerID: serverID,
			ToolName: rawToolName,
		}
	} else if changed || len(leaks) > 0 {
		ruleIDs := uniqueLeakRuleIDs(leaks)
		return HookVerdict{
			Permission: DecisionDeny,
			Reason: i18n.Pick(lang,
				fmt.Sprintf("已拦截：在 tool_input 中检测到敏感密钥模式（%s）", strings.Join(ruleIDs, ", ")),
				fmt.Sprintf("blocked: sensitive secret pattern detected in tool_input (%s)", strings.Join(ruleIDs, ", ")),
			),
			ServerID: serverID,
			ToolName: rawToolName,
		}
	}

	// 5. HITL Escalation Check (aligned with internal/proxy/pipeline.go:955-959).
	if evalRes.RequireHITL ||
		strings.EqualFold(evalRes.RiskLevel, "high") ||
		strings.EqualFold(evalRes.RiskLevel, "critical") {
		risk := strings.ToLower(strings.TrimSpace(evalRes.RiskLevel))
		if risk == "" {
			risk = "high"
		}
		reason := i18n.Pick(lang,
			fmt.Sprintf("WardCage 需要人工确认工具 %q（server=%q, risk_level=%s）", rawToolName, serverID, risk),
			fmt.Sprintf("WardCage requires human confirmation for tool %q (server=%q, risk_level=%s)", rawToolName, serverID, risk),
		)
		if evalRes.RequireHITL {
			reason += " [require_hitl=true]"
		}
		return HookVerdict{
			Permission: DecisionAsk,
			Reason:     reason,
			ServerID:   serverID,
			ToolName:   rawToolName,
		}
	}
	if classifierAskReason != "" {
		return HookVerdict{
			Permission: DecisionAsk,
			Reason:     classifierAskReason,
			ServerID:   serverID,
			ToolName:   rawToolName,
		}
	}

	return HookVerdict{
		Permission: DecisionAllow,
		Reason: i18n.Pick(lang,
			fmt.Sprintf("已通过 WardCage 策略放行（server=%q, tool=%q）", serverID, rawToolName),
			fmt.Sprintf("allowed by WardCage policy (server=%q, tool=%q)", serverID, rawToolName),
		),
		ServerID: serverID,
		ToolName: rawToolName,
	}
}

func validateHookPaths(cfg *config.Config, evalRes *policy.EvalResult, toolInputRaw json.RawMessage) error {
	var prefixRoots []string
	var workspaceRoots []string
	if evalRes != nil && len(evalRes.PathPrefixes) > 0 {
		prefixRoots = evalRes.PathPrefixes
	}
	if cfg != nil && len(cfg.Security.AllowedWorkspaceRoots) > 0 {
		workspaceRoots = cfg.Security.AllowedWorkspaceRoots
	}

	var serverID, rawToolName string
	var srv config.ServerConfig
	if evalRes != nil {
		serverID = evalRes.ServerID
		rawToolName = evalRes.ToolName
	}
	if cfg != nil && cfg.Servers != nil && serverID != "" {
		srv = cfg.Servers[serverID]
	}
	if len(workspaceRoots) == 0 && strings.TrimSpace(srv.WorkspaceRoot) != "" {
		workspaceRoots = []string{srv.WorkspaceRoot}
	}

	candidateRoots := prefixRoots
	if len(candidateRoots) == 0 {
		candidateRoots = workspaceRoots
	}
	isWrite := isHookWriteTool(evalRes, rawToolName)

	if evalRes != nil && (len(evalRes.PathArgFields) > 0 || len(evalRes.OptionalPathArgFields) > 0) {
		extracted, err := policy.ExtractPathFieldsWithOptional(evalRes.PathArgFields, evalRes.OptionalPathArgFields, toolInputRaw)
		if err != nil {
			return err
		}
		fields := make([]string, 0, len(extracted))
		for k := range extracted {
			fields = append(fields, k)
		}
		sort.Strings(fields)
		if len(candidateRoots) == 0 {
			for _, field := range fields {
				for _, rawPath := range extracted[field] {
					if err := checkSensitivePathWithoutRoots(rawPath, isWrite); err != nil {
						return err
					}
				}
			}
		}
		if len(evalRes.PathArgFields) > 0 && len(candidateRoots) == 0 {
			return &protocol.ProtocolError{
				Code:    protocol.ErrPathTraversalOrSymlink,
				Message: "no allowed_workspace_roots configured for path-scoped tool",
			}
		}
		if len(extracted) > 0 && len(candidateRoots) == 0 {
			return &protocol.ProtocolError{
				Code:    protocol.ErrPathTraversalOrSymlink,
				Message: "no allowed_workspace_roots configured for path-scoped tool",
			}
		}
		for _, field := range fields {
			for _, rawPath := range extracted[field] {
				if err := validateSinglePath(cfg, srv, candidateRoots, rawPath, isWrite); err != nil {
					return err
				}
				if len(prefixRoots) > 0 && len(workspaceRoots) > 0 {
					if err := validateSinglePath(cfg, srv, workspaceRoots, rawPath, isWrite); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}

	if !shouldScanCommonPathKeys(cfg, serverID) {
		return nil
	}

	val, err := decodeJSONValueWithNumber(toolInputRaw)
	if err != nil {
		if len(candidateRoots) == 0 {
			return nil
		}
		return &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("invalid tool_input JSON: %v", err),
		}
	}
	argsMap, ok := val.(map[string]any)
	if !ok || len(argsMap) == 0 {
		return nil
	}

	keys := make([]string, 0, len(argsMap))
	for k := range argsMap {
		if _, isPathKey := commonPathKeys[strings.ToLower(strings.TrimSpace(k))]; isPathKey {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	for _, k := range keys {
		rawVal := argsMap[k]
		if rawVal == nil {
			continue
		}
		isURIKey := strings.EqualFold(strings.TrimSpace(k), "uri")
		switch tv := rawVal.(type) {
		case string:
			if len(candidateRoots) == 0 {
				if isNonFileURLScheme(tv) {
					continue
				}
				if err := checkSensitivePathWithoutRoots(tv, isWrite); err != nil {
					return err
				}
				continue
			}
			if strings.TrimSpace(tv) == "" {
				return &protocol.ProtocolError{
					Code:    protocol.ErrPathTraversalOrSymlink,
					Message: fmt.Sprintf("path argument %q cannot be empty", k),
				}
			}
			if isURIKey && isNonFileURLScheme(tv) {
				continue
			}
			if err := validateSinglePath(cfg, srv, candidateRoots, tv, isWrite); err != nil {
				return err
			}
			if len(prefixRoots) > 0 && len(workspaceRoots) > 0 {
				if err := validateSinglePath(cfg, srv, workspaceRoots, tv, isWrite); err != nil {
					return err
				}
			}
		case []any:
			for idx, elem := range tv {
				s, isStr := elem.(string)
				if !isStr {
					continue
				}
				if len(candidateRoots) == 0 {
					if isNonFileURLScheme(s) {
						continue
					}
					if err := checkSensitivePathWithoutRoots(s, isWrite); err != nil {
						return err
					}
					continue
				}
				if strings.TrimSpace(s) == "" {
					return &protocol.ProtocolError{
						Code:    protocol.ErrPathTraversalOrSymlink,
						Message: fmt.Sprintf("path argument %q[%d] cannot be empty", k, idx),
					}
				}
				if isURIKey && isNonFileURLScheme(s) {
					continue
				}
				if err := validateSinglePath(cfg, srv, candidateRoots, s, isWrite); err != nil {
					return err
				}
				if len(prefixRoots) > 0 && len(workspaceRoots) > 0 {
					if err := validateSinglePath(cfg, srv, workspaceRoots, s, isWrite); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func checkSensitivePathWithoutRoots(rawPath string, isWrite bool) error {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || isNonFileURLScheme(trimmed) {
		return nil
	}
	if err := sandbox.CheckSensitiveHostPath(trimmed); err != nil {
		return err
	}
	if isWrite {
		if err := sandbox.CheckSensitiveWriteTarget(trimmed); err != nil {
			return err
		}
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "file://") {
		if u, err := url.Parse(trimmed); err == nil {
			escaped := u.EscapedPath()
			if escaped == "" {
				escaped = u.Path
			}
			if decoded, uerr := url.PathUnescape(escaped); uerr == nil && decoded != "" {
				if err := sandbox.CheckSensitiveHostPath(decoded); err != nil {
					return err
				}
				if isWrite {
					if err := sandbox.CheckSensitiveWriteTarget(decoded); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func shouldScanCommonPathKeys(cfg *config.Config, serverID string) bool {
	if strings.TrimSpace(serverID) == "" {
		return true
	}
	var srv config.ServerConfig
	if cfg != nil && cfg.Servers != nil {
		srv = cfg.Servers[serverID]
	}
	return config.IsLocalResourceServer(serverID, srv)
}

func isHookWriteTool(evalRes *policy.EvalResult, rawToolName string) bool {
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

func isNonFileURLScheme(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "file://") || strings.HasPrefix(lower, "file:") {
		return false
	}
	if nonFileSchemePattern.MatchString(trimmed) {
		return true
	}
	return strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "urn:") ||
		strings.HasPrefix(lower, "data:")
}

func validateSinglePath(cfg *config.Config, srv config.ServerConfig, roots []string, rawPath string, isWrite bool) error {
	var (
		cleanPath   string
		matchedRoot string
		err         error
	)
	trimmed := strings.TrimSpace(rawPath)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "file://") {
		cleanPath, matchedRoot, err = sandbox.ValidateFileURI(roots, rawPath)
	} else if cfg != nil && (cfg.EffectiveProfile() == "guarded" || cfg.EffectiveProfile() == "observe") &&
		(!filepath.IsAbs(rawPath) || strings.HasPrefix(rawPath, "~")) {
		cleanPath, err = sandbox.NormalizeWorkspaceRelativePath(roots, srv.WorkspaceRoot, rawPath)
		if err == nil {
			_, matchedRoot, err = sandbox.ValidateLocalPath(roots, cleanPath)
		}
	} else {
		cleanPath, matchedRoot, err = sandbox.ValidateLocalPath(roots, rawPath)
	}
	if err != nil {
		return err
	}
	if err := sandbox.CheckSensitiveHostPath(cleanPath); err != nil {
		return err
	}
	if isWrite {
		if err := sandbox.CheckSensitiveWriteTarget(cleanPath); err != nil {
			return err
		}
	}
	if matchedRoot != "" {
		if fi, serr := os.Stat(matchedRoot); serr == nil && fi.IsDir() {
			opts := sandbox.PathCheckOptions{
				AllowIntraWorkspaceSymlinks: cfg != nil && cfg.EffectiveAllowIntraWorkspaceSymlinks(),
				BlockSensitiveWrites:       isWrite,
			}
			if _, perr := sandbox.PreForwardCheckWithOptions(roots, cleanPath, opts); perr != nil {
				return perr
			}
		}
	}
	return nil
}

// resolveHookSecrets resolves each injected_secrets entry individually so an unset
// env:VAR is skipped cleanly without dropping literal secrets or other present env:VAR entries.
func resolveHookSecrets(cfg *config.Config, serverID string) []string {
	if cfg == nil || len(cfg.Servers) == 0 {
		return nil
	}

	var serverIDs []string
	if serverID != "" {
		if _, ok := cfg.Servers[serverID]; ok {
			serverIDs = []string{serverID}
		}
	} else {
		serverIDs = make([]string, 0, len(cfg.Servers))
		for sid := range cfg.Servers {
			serverIDs = append(serverIDs, sid)
		}
		sort.Strings(serverIDs)
	}

	var secretValues []string
	seen := make(map[string]struct{})
	for _, sid := range serverIDs {
		srv := cfg.Servers[sid]
		if len(srv.InjectedSecrets) == 0 {
			continue
		}
		keys := make([]string, 0, len(srv.InjectedSecrets))
		for k := range srv.InjectedSecrets {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			spec := srv.InjectedSecrets[k]
			if spec == "" {
				continue
			}
			var val string
			switch {
			case strings.HasPrefix(spec, "env:"):
				hostVar := strings.TrimPrefix(spec, "env:")
				if hostVar == "" {
					continue
				}
				v, ok := os.LookupEnv(hostVar)
				if !ok {
					continue
				}
				val = v
			case strings.HasPrefix(spec, "op://"):
				continue
			default:
				val = spec
			}
			if len(val) >= 12 {
				if _, dup := seen[val]; !dup {
					seen[val] = struct{}{}
					secretValues = append(secretValues, val)
				}
			}
		}
	}
	return secretValues
}

type outboundEvalResult struct {
	redacted          bool
	secretLeaks       []policy.SecretLeakEvent
	invisibleStripped bool
	poisoningDetected bool
	poisoningFindings []string
	sanitizedValue    any
	warningSummary    string
	contextText       string
}

func evaluateOutboundPayload(
	cfg *config.Config,
	serverID string,
	sessionID string,
	method string,
	rawToolName string,
	rawPayload json.RawMessage,
	unwrapJSONString bool,
	lang i18n.Lang,
) (*outboundEvalResult, error) {
	res := &outboundEvalResult{
		secretLeaks: []policy.SecretLeakEvent{},
	}

	isUntrusted := isServerOrToolUntrusted(cfg, serverID, rawToolName)
	trimmed := bytes.TrimSpace(rawPayload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		if isUntrusted {
			res.contextText = taint.FenceUntrustedData(serverID, rawToolName, "")
		}
		return res, nil
	}

	val, err := decodeJSONValueWithNumber(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid outbound payload JSON: %v", ErrInvalidHookInput, err)
	}

	wasWrappedString := false
	if unwrapJSONString {
		if strVal, ok := val.(string); ok {
			innerTrim := strings.TrimSpace(strVal)
			if (strings.HasPrefix(innerTrim, "{") || strings.HasPrefix(innerTrim, "[")) && json.Valid([]byte(innerTrim)) {
				if innerDecoded, ierr := decodeJSONValueWithNumber([]byte(innerTrim)); ierr == nil {
					val = innerDecoded
					wasWrappedString = true
				}
			}
		}
	}

	// 1. Check poisoning patterns BEFORE stripping invisible runes so Unicode Cf/VS poisoning is captured.
	poisonFindings := detectOutboundPoisoning(serverID, rawToolName, val)
	if len(poisonFindings) > 0 {
		res.poisoningDetected = true
		res.poisoningFindings = poisonFindings
	}

	// 2. Redact managed secrets (per-entry resolution) + standard token patterns.
	secretVals := resolveHookSecrets(cfg, serverID)
	redactor := policy.NewRedactor(secretVals, func(ev policy.SecretLeakEvent) {
		res.secretLeaks = append(res.secretLeaks, ev)
	})
	redactedVal, redactedChanged := redactAny(redactor, serverID, sessionID, "hook/"+method, "$", val)
	res.redacted = redactedChanged || len(res.secretLeaks) > 0

	// 3. Strip dangerous invisible / Bidi / tag / variation-selector Unicode runes.
	strippedVal, invStripped := stripInvisibleAny(redactedVal)
	res.invisibleStripped = invStripped

	if wasWrappedString {
		encoded, eerr := marshalSingleLineValue(strippedVal)
		if eerr != nil {
			return nil, eerr
		}
		res.sanitizedValue = string(encoded)
	} else {
		res.sanitizedValue = strippedVal
	}

	if isUntrusted || res.redacted || res.invisibleStripped || res.poisoningDetected {
		var warnings []string
		if res.redacted {
			ruleIDs := uniqueLeakRuleIDs(res.secretLeaks)
			warnings = append(warnings, i18n.Pick(lang,
				fmt.Sprintf("WardCage 已脱敏密钥泄露（%s）", strings.Join(ruleIDs, ", ")),
				fmt.Sprintf("WardCage redacted secret leak (%s)", strings.Join(ruleIDs, ", ")),
			))
		}
		if res.invisibleStripped {
			warnings = append(warnings, i18n.Pick(lang,
				"WardCage 已剥离危险的不可见/双向控制 Unicode 字符",
				"WardCage stripped dangerous invisible/Bidi Unicode characters",
			))
		}
		if res.poisoningDetected {
			warnings = append(warnings, i18n.Pick(lang,
				fmt.Sprintf("WardCage 检测到潜在投毒/提示词注入模式（%s）", strings.Join(res.poisoningFindings, "; ")),
				fmt.Sprintf("WardCage detected potential poisoning/injection pattern (%s)", strings.Join(res.poisoningFindings, "; ")),
			))
		}
		if len(warnings) > 0 {
			res.warningSummary = strings.Join(warnings, i18n.Pick(lang, "；", "; "))
		}

		bodyText, berr := renderPayloadText(strippedVal)
		if berr != nil {
			return nil, berr
		}
		fenced := taint.FenceUntrustedData(serverID, rawToolName, bodyText)
		if res.warningSummary != "" {
			res.contextText = res.warningSummary + "\n" + fenced
		} else {
			res.contextText = fenced
		}
	}

	return res, nil
}

func isServerOrToolUntrusted(cfg *config.Config, serverID, rawToolName string) bool {
	if cfg == nil || serverID == "" {
		return false
	}
	srv, ok := cfg.Servers[serverID]
	if !ok {
		profile := cfg.EffectiveProfile()
		if profile == "guarded" || profile == "observe" || strings.EqualFold(cfg.Security.DefaultAction, config.DefaultActionAllow) {
			return config.IsKnownUntrustedExternalServer(serverID)
		}
		return false
	}
	if srv.UntrustedSource {
		return true
	}
	for _, allow := range srv.AllowTools {
		if allow.Name == rawToolName {
			for _, tag := range allow.Tags {
				if strings.EqualFold(strings.TrimSpace(tag), "untrusted_read") {
					return true
				}
			}
		}
	}
	if cfg.EffectiveProfile() == "guarded" && !srv.UntrustedSourceSet && config.IsKnownUntrustedExternalServer(serverID) {
		return true
	}
	return false
}

func detectOutboundPoisoning(serverID, rawToolName string, val any) []string {
	rawFindings := scanner.ScanUntrustedOutput(serverID, rawToolName, val)
	if len(rawFindings) == 0 {
		return nil
	}

	findings := make([]string, 0, len(rawFindings))
	seen := make(map[string]struct{}, len(rawFindings))
	for _, f := range rawFindings {
		msg := fmt.Sprintf("%s: %s", f.RuleID, f.Description)
		if _, ok := seen[msg]; !ok {
			seen[msg] = struct{}{}
			findings = append(findings, msg)
		}
	}
	return findings
}

func stripInvisibleBidiAndC0(s string) string {
	s = taint.StripInvisibleAndBidi(s)
	hasControl := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7F {
			hasControl = true
			break
		}
	}
	if !hasControl {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7F {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func redactAny(r *policy.Redactor, serverID, sessionID, method, path string, val any) (any, bool) {
	if r == nil {
		return val, false
	}
	switch v := val.(type) {
	case string:
		return r.RedactString(serverID, sessionID, method, path, v)
	case map[string]any:
		if len(v) == 0 {
			return v, false
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		changed := false
		out := make(map[string]any, len(v))
		for _, k := range keys {
			childPath := path + "." + k
			if !isSimpleKey(k) {
				childPath = path + "[" + strconv.Quote(k) + "]"
			}
			redactedChild, c := redactAny(r, serverID, sessionID, method, childPath, v[k])
			if c {
				changed = true
			}
			out[k] = redactedChild
		}
		return out, changed
	case []any:
		if len(v) == 0 {
			return v, false
		}
		changed := false
		out := make([]any, len(v))
		for i := range v {
			redactedChild, c := redactAny(r, serverID, sessionID, method, path+"["+strconv.Itoa(i)+"]", v[i])
			if c {
				changed = true
			}
			out[i] = redactedChild
		}
		return out, changed
	default:
		return val, false
	}
}

func stripInvisibleAny(val any) (any, bool) {
	switch v := val.(type) {
	case string:
		cleaned := stripInvisibleBidiAndC0(v)
		return cleaned, cleaned != v
	case map[string]any:
		if len(v) == 0 {
			return v, false
		}
		changed := false
		out := make(map[string]any, len(v))
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			cleanK := stripInvisibleBidiAndC0(k)
			if cleanK != k {
				changed = true
			}
			cleanV, c := stripInvisibleAny(v[k])
			if c {
				changed = true
			}
			out[cleanK] = cleanV
		}
		return out, changed
	case []any:
		if len(v) == 0 {
			return v, false
		}
		changed := false
		out := make([]any, len(v))
		for i := range v {
			cleanElem, c := stripInvisibleAny(v[i])
			if c {
				changed = true
			}
			out[i] = cleanElem
		}
		return out, changed
	default:
		return val, false
	}
}

func renderPayloadText(val any) (string, error) {
	if s, ok := val.(string); ok {
		return s, nil
	}
	b, err := marshalSingleLineValue(val)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeJSONValueWithNumber(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON token")
	}
	return val, nil
}

func uniqueLeakRuleIDs(leaks []policy.SecretLeakEvent) []string {
	if len(leaks) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(leaks))
	var out []string
	for _, ev := range leaks {
		if ev.RuleID == "" {
			continue
		}
		if _, ok := seen[ev.RuleID]; !ok {
			seen[ev.RuleID] = struct{}{}
			out = append(out, ev.RuleID)
		}
	}
	sort.Strings(out)
	return out
}

func formatCursorPreMessages(verdict HookVerdict) (userMsg string, agentMsg string) {
	switch verdict.Permission {
	case DecisionAllow:
		return "", ""
	case DecisionAsk:
		return verdict.Reason, verdict.Reason
	default:
		return verdict.Reason, verdict.Reason
	}
}

func isSimpleKey(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func marshalSingleLineJSON(v any) ([]byte, error) {
	return marshalSingleLineValue(v)
}

func marshalSingleLineValue(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
