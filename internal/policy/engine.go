package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

const (
	// DefaultCELEvalTimeout caps per-call CEL evaluation time to fail closed.
	DefaultCELEvalTimeout = 5 * time.Millisecond
	celInterruptFreq      = 1
	internalSchemaURL     = "https://wardcage.local/schema.json"
)

// EvalResult describes the policy outcome for an allowed tool invocation.
type EvalResult struct {
	Allowed               bool
	ServerID              string
	ToolName              string
	RiskLevel             string
	Tags                  []string
	RequireHITL           bool
	PathArgFields         []string
	OptionalPathArgFields []string
	PathPrefixes          []string
	FieldRoles            map[string]string
	SuppressRules         []string
	ObservedCandidate     bool
	OpenWorld             bool
	ReasonCode            string
}

// ToolAnnotations captures MCP tool hint annotations used to preserve or elevate risk.
type ToolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

type toolPolicyKey struct {
	serverID string
	toolName string
}

type compiledToolPolicy struct {
	allowTool           config.AllowToolConfig
	celProg             cel.Program
	overrideSchema      *jsonschema.Schema
	normalizedOverrides map[string]any
}

// Engine evaluates default-deny tool allowlists, merged JSON Schemas (jsonschema/v6),
// and pre-compiled CEL expressions (cel-go) with bounded evaluation timeouts.
type Engine struct {
	cfg      *config.Config
	policies map[toolPolicyKey]*compiledToolPolicy

	mu                    sync.RWMutex
	registeredSchemas     map[toolPolicyKey]*jsonschema.Schema
	registeredAnnotations map[toolPolicyKey]ToolAnnotations
}

// NewEngine compiles all configured schema_overrides and cel_condition expressions
// at startup so invalid policy configurations fail fast.
func NewEngine(cfg *config.Config) (*Engine, error) {
	return NewEngineForServer(cfg, "")
}

// NewEngineForServer compiles configured schema_overrides and cel_condition expressions
// for onlyServerID (or all configured servers when onlyServerID is empty).
func NewEngineForServer(cfg *config.Config, onlyServerID string) (*Engine, error) {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	var celEnv *cel.Env
	eng := &Engine{
		cfg:                   cfg,
		policies:              make(map[toolPolicyKey]*compiledToolPolicy),
		registeredSchemas:     make(map[toolPolicyKey]*jsonschema.Schema),
		registeredAnnotations: make(map[toolPolicyKey]ToolAnnotations),
	}

	compileServer := func(serverID string, srv config.ServerConfig) error {
		for _, toolCfg := range srv.AllowTools {
			key := toolPolicyKey{serverID: serverID, toolName: toolCfg.Name}
			if _, exists := eng.policies[key]; exists {
				return fmt.Errorf("server %q: duplicate allow_tools entry %q", serverID, toolCfg.Name)
			}

			cp := &compiledToolPolicy{
				allowTool: toolCfg,
			}

			if len(toolCfg.SchemaOverrides) > 0 {
				normOverrides, err := normalizeSchemaMap(toolCfg.SchemaOverrides)
				if err != nil {
					return fmt.Errorf("server %q tool %q: invalid schema_overrides: %w", serverID, toolCfg.Name, err)
				}
				compiledOverride, err := compileSchemaMap(normOverrides)
				if err != nil {
					return fmt.Errorf("server %q tool %q: compile schema_overrides: %w", serverID, toolCfg.Name, err)
				}
				cp.normalizedOverrides = normOverrides
				cp.overrideSchema = compiledOverride
			}

			if expr := strings.TrimSpace(toolCfg.CelCondition); expr != "" {
				if celEnv == nil {
					var err error
					celEnv, err = cel.NewEnv(
						cel.Variable("args", cel.MapType(cel.StringType, cel.DynType)),
						cel.Variable("tool", cel.StringType),
						cel.Variable("server_id", cel.StringType),
						cel.Variable("risk_level", cel.StringType),
						cel.Variable("tags", cel.ListType(cel.StringType)),
						cel.Function("norm_nfkc",
							cel.Overload("norm_nfkc_string",
								[]*cel.Type{cel.StringType}, cel.StringType,
								cel.UnaryBinding(func(arg ref.Val) ref.Val {
									s, ok := arg.(types.String)
									if !ok {
										return types.MaybeNoSuchOverloadErr(arg)
									}
									return types.String(protocol.NormalizeNFKCStripCf(string(s)))
								}),
							),
						),
						cel.Function("url_decode",
							cel.Overload("url_decode_string",
								[]*cel.Type{cel.StringType}, cel.StringType,
								cel.UnaryBinding(func(arg ref.Val) ref.Val {
									s, ok := arg.(types.String)
									if !ok {
										return types.MaybeNoSuchOverloadErr(arg)
									}
									return types.String(protocol.SafeURLDecode(string(s), 3))
								}),
							),
						),
					)
					if err != nil {
						return fmt.Errorf("create cel environment: %w", err)
					}
				}
				ast, iss := celEnv.Compile(expr)
				if iss != nil && iss.Err() != nil {
					return fmt.Errorf("server %q tool %q: compile cel_condition: %w", serverID, toolCfg.Name, iss.Err())
				}
				if ast.OutputType() != cel.BoolType && ast.OutputType() != cel.DynType {
					return fmt.Errorf("server %q tool %q: cel_condition must return bool, got %s", serverID, toolCfg.Name, ast.OutputType())
				}
				prg, err := celEnv.Program(ast, cel.InterruptCheckFrequency(celInterruptFreq))
				if err != nil {
					return fmt.Errorf("server %q tool %q: build cel program: %w", serverID, toolCfg.Name, err)
				}
				cp.celProg = prg
			}

			eng.policies[key] = cp
		}
		return nil
	}

	if onlyServerID != "" {
		if srv, ok := cfg.Servers[onlyServerID]; ok {
			if err := compileServer(onlyServerID, srv); err != nil {
				return nil, err
			}
		}
		return eng, nil
	}

	for serverID, srv := range cfg.Servers {
		if err := compileServer(serverID, srv); err != nil {
			return nil, err
		}
	}

	return eng, nil
}

// RegisterToolSchema parses an upstream tool's inputSchema (defaulting empty/null to {}),
// recursively merges any configured schema_overrides on top, compiles the merged schema
// with jsonschema/v6, and caches it for tools/call validation.
func (e *Engine) RegisterToolSchema(serverID, rawToolName string, inputSchema json.RawMessage) error {
	if e == nil {
		return fmt.Errorf("policy engine is nil")
	}
	if strings.TrimSpace(rawToolName) == "" {
		return fmt.Errorf("tool name cannot be empty")
	}

	baseMap, err := decodeSchemaObject(inputSchema)
	if err != nil {
		return fmt.Errorf("server %q tool %q: invalid inputSchema: %w", serverID, rawToolName, err)
	}

	key := toolPolicyKey{serverID: serverID, toolName: rawToolName}
	merged := baseMap
	if cp, ok := e.policies[key]; ok && len(cp.normalizedOverrides) > 0 {
		merged = deepMergeMaps(baseMap, cp.normalizedOverrides)
	}

	compiled, err := compileSchemaMap(merged)
	if err != nil {
		return fmt.Errorf("server %q tool %q: compile merged schema: %w", serverID, rawToolName, err)
	}

	e.mu.Lock()
	if e.registeredSchemas == nil {
		e.registeredSchemas = make(map[toolPolicyKey]*jsonschema.Schema)
	}
	e.registeredSchemas[key] = compiled
	e.mu.Unlock()
	return nil
}

// RegisterToolAnnotations parses and stores optional MCP tool annotations for a tool.
// Empty or "null" payloads clear any prior annotations for the tool without error.
func (e *Engine) RegisterToolAnnotations(serverID, rawToolName string, rawAnnotations json.RawMessage) error {
	if e == nil {
		return fmt.Errorf("policy engine is nil")
	}
	if strings.TrimSpace(rawToolName) == "" {
		return fmt.Errorf("tool name cannot be empty")
	}

	key := toolPolicyKey{serverID: serverID, toolName: rawToolName}
	trimmed := bytes.TrimSpace(rawAnnotations)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		e.mu.Lock()
		if e.registeredAnnotations != nil {
			delete(e.registeredAnnotations, key)
		}
		e.mu.Unlock()
		return nil
	}

	var ann ToolAnnotations
	if err := json.Unmarshal(trimmed, &ann); err != nil {
		return fmt.Errorf("server %q tool %q: invalid annotations: %w", serverID, rawToolName, err)
	}

	e.mu.Lock()
	if e.registeredAnnotations == nil {
		e.registeredAnnotations = make(map[toolPolicyKey]ToolAnnotations)
	}
	e.registeredAnnotations[key] = ann
	e.mu.Unlock()
	return nil
}

// EvaluateToolCall enforces default-deny allowlisting, JSON Schema validation,
// and bounded-timeout (5 ms) CEL evaluation for a single tools/call request.
func (e *Engine) EvaluateToolCall(ctx context.Context, serverID, rawToolName string, arguments json.RawMessage) (*EvalResult, error) {
	if e == nil {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: "policy denied: engine unavailable",
			Data: &protocol.ProtocolErrorData{
				RuleID:   "RULE_POLICY_ENGINE_UNAVAILABLE",
				ServerID: serverID,
				ToolName: rawToolName,
			},
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("policy denied: context error: %v", err),
			Data: &protocol.ProtocolErrorData{
				RuleID:   "RULE_CONTEXT_CANCELED",
				ServerID: serverID,
				ToolName: rawToolName,
			},
		}
	}

	key := toolPolicyKey{serverID: serverID, toolName: rawToolName}
	cp, allowedListed := e.policies[key]

	effectiveProfile := e.cfg.EffectiveProfile()
	defaultAction := e.cfg.Security.DefaultAction
	if defaultAction == "" {
		defaultAction = config.DefaultActionDeny
	}
	allowUndeclared := effectiveProfile == "guarded" ||
		effectiveProfile == "observe" ||
		(effectiveProfile == "" && defaultAction == config.DefaultActionAllow)
	if !allowedListed && !allowUndeclared {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("policy denied: tool %q on server %q is not in allow_tools", rawToolName, serverID),
			Data: &protocol.ProtocolErrorData{
				RuleID:      "RULE_UNMAPPED_TOOL",
				ServerID:    serverID,
				ToolName:    rawToolName,
				Remediation: fmt.Sprintf("Declare tool %q under servers.%s.allow_tools or run `wardcage policy allow --server %s --tool %s`", rawToolName, serverID, serverID, rawToolName),
			},
		}
	}

	schemaVal, err := decodeArgumentsWithNumber(arguments)
	if err != nil {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("policy denied: invalid arguments for tool %q: %v", rawToolName, err),
			Data: &protocol.ProtocolErrorData{
				RuleID:      "RULE_INVALID_ARGUMENTS",
				ServerID:    serverID,
				ToolName:    rawToolName,
				Remediation: "Provide valid JSON object arguments matching the tool inputSchema",
			},
		}
	}

	e.mu.RLock()
	schema := e.registeredSchemas[key]
	ann, hasAnn := e.registeredAnnotations[key]
	e.mu.RUnlock()
	if schema == nil && cp != nil {
		schema = cp.overrideSchema
	}

	if schema != nil {
		if err := schema.Validate(schemaVal); err != nil {
			field := extractSchemaErrorField(err)
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: argument schema validation failed for tool %q: %v", rawToolName, err),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_SCHEMA_INVALID",
					ServerID:    serverID,
					ToolName:    rawToolName,
					Field:       field,
					Remediation: "Ensure tool arguments satisfy the declared schema constraints",
				},
			}
		}
	}

	if cp != nil && cp.celProg != nil {
		celFieldHint := extractCELFieldContext(cp.allowTool.CelCondition)
		celVal, normErr := normalizeValuesForCEL(schemaVal)
		if normErr != nil {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: invalid arguments for tool %q: %v", rawToolName, normErr),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_INVALID_ARGUMENTS",
					ServerID:    serverID,
					ToolName:    rawToolName,
					Remediation: "Provide valid JSON object arguments without duplicate normalized keys",
				},
			}
		}
		celArgs, ok := celVal.(map[string]any)
		if !ok {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: arguments for tool %q must be a JSON object", rawToolName),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_INVALID_ARGUMENTS",
					ServerID:    serverID,
					ToolName:    rawToolName,
					Remediation: "Tool arguments must be a JSON object",
				},
			}
		}

		tags := cp.allowTool.Tags
		if tags == nil {
			tags = []string{}
		}
		vars := map[string]any{
			"args":       celArgs,
			"tool":       rawToolName,
			"server_id":  serverID,
			"risk_level": cp.allowTool.RiskLevel,
			"tags":       tags,
		}

		evalCtx, cancel := context.WithTimeout(ctx, DefaultCELEvalTimeout)
		out, _, evalErr := cp.celProg.ContextEval(evalCtx, vars)
		cancel()

		if evalErr != nil {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: cel_condition evaluation error for tool %q: %v", rawToolName, evalErr),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_CEL_FAILED",
					ServerID:    serverID,
					ToolName:    rawToolName,
					Field:       celFieldHint,
					Remediation: "Adjust tool arguments to satisfy the configured cel_condition policy",
				},
			}
		}
		if out == nil {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: cel_condition returned nil for tool %q", rawToolName),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_CEL_FAILED",
					ServerID:    serverID,
					ToolName:    rawToolName,
					Field:       celFieldHint,
					Remediation: "Adjust tool arguments to satisfy the configured cel_condition policy",
				},
			}
		}
		passed, ok := out.Value().(bool)
		if !ok || !passed {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: cel_condition evaluated to false for tool %q", rawToolName),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_CEL_FAILED",
					ServerID:    serverID,
					ToolName:    rawToolName,
					Field:       celFieldHint,
					Remediation: "Adjust tool arguments to satisfy the configured cel_condition policy",
				},
			}
		}
	}

	res := &EvalResult{
		Allowed:  true,
		ServerID: serverID,
		ToolName: rawToolName,
	}
	if cp != nil {
		res.ReasonCode = "RULE_ALLOW_DECLARED"
		res.RiskLevel = cp.allowTool.RiskLevel
		if len(cp.allowTool.Tags) > 0 {
			res.Tags = append([]string(nil), cp.allowTool.Tags...)
		}
		res.RequireHITL = cp.allowTool.RequireHitl
		if len(cp.allowTool.PathArgFields) > 0 {
			res.PathArgFields = append([]string(nil), cp.allowTool.PathArgFields...)
		}
		if len(cp.allowTool.OptionalPathArgFields) > 0 {
			res.OptionalPathArgFields = append([]string(nil), cp.allowTool.OptionalPathArgFields...)
		}
		if len(cp.allowTool.PathPrefixes) > 0 {
			res.PathPrefixes = append([]string(nil), cp.allowTool.PathPrefixes...)
		}
		if len(cp.allowTool.FieldRoles) > 0 {
			res.FieldRoles = make(map[string]string, len(cp.allowTool.FieldRoles))
			for k, v := range cp.allowTool.FieldRoles {
				res.FieldRoles[k] = v
			}
		}
		if len(cp.allowTool.SuppressRules) > 0 {
			res.SuppressRules = append([]string(nil), cp.allowTool.SuppressRules...)
		}
	} else {
		res.ReasonCode = "RULE_ALLOW_UNDECLARED"
		riskFloor, inferredTags := inferUndeclaredToolRisk(rawToolName)
		res.RiskLevel = riskFloor
		if len(inferredTags) > 0 {
			res.Tags = inferredTags
		}
		if effectiveProfile == "guarded" || effectiveProfile == "observe" {
			res.ObservedCandidate = true
		}
	}

	// openWorldHint: true 的未声明工具附加外部不可信与外泄风险语义提示（保留 readOnlyHint: true 不降级）。
	if hasAnn && ann.OpenWorldHint {
		res.OpenWorld = true
		if cp == nil {
			res.Tags = appendUniqueTagFold(res.Tags, "network_egress")
			res.Tags = appendUniqueTagFold(res.Tags, "untrusted_read")
			switch strings.ToLower(strings.TrimSpace(res.RiskLevel)) {
			case "", "low":
				res.RiskLevel = "medium"
			}
		}
	}

	// DestructiveHint elevates risk to at least "high"; ReadOnlyHint never downgrades risk.
	if hasAnn && ann.DestructiveHint {
		switch strings.ToLower(strings.TrimSpace(res.RiskLevel)) {
		case "", "low", "medium":
			res.RiskLevel = "high"
		}
	}
	if cp == nil && (effectiveProfile == "guarded" || effectiveProfile == "observe") {
		normRisk := strings.ToLower(strings.TrimSpace(res.RiskLevel))
		if normRisk == "high" || normRisk == "critical" || (hasAnn && ann.DestructiveHint) {
			res.RequireHITL = true
		}
	}
	return res, nil
}

// AllowToolConfig returns the declared AllowToolConfig for (serverID, rawToolName) if configured.
func (e *Engine) AllowToolConfig(serverID, rawToolName string) (config.AllowToolConfig, bool) {
	if e == nil {
		return config.AllowToolConfig{}, false
	}
	cp, ok := e.policies[toolPolicyKey{serverID: serverID, toolName: rawToolName}]
	if !ok || cp == nil {
		return config.AllowToolConfig{}, false
	}
	return cp.allowTool, true
}

func normalizeSchemaMap(raw map[string]any) (map[string]any, error) {
	sanitized, err := toJSONCompatible(raw)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(sanitized)
	if err != nil {
		return nil, err
	}
	return decodeSchemaObject(encoded)
}

func toJSONCompatible(v any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			conv, err := toJSONCompatible(val)
			if err != nil {
				return nil, err
			}
			out[k] = conv
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			conv, err := toJSONCompatible(val)
			if err != nil {
				return nil, err
			}
			out[fmt.Sprint(k)] = conv
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			conv, err := toJSONCompatible(elem)
			if err != nil {
				return nil, err
			}
			out[i] = conv
		}
		return out, nil
	default:
		return v, nil
	}
}

func decodeSchemaObject(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON token in schema")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("schema must be a JSON object")
	}
	return obj, nil
}

func compileSchemaMap(schemaMap map[string]any) (*jsonschema.Schema, error) {
	if schemaMap == nil {
		schemaMap = map[string]any{}
	}
	raw, err := json.Marshal(schemaMap)
	if err != nil {
		return nil, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(internalSchemaURL, doc); err != nil {
		return nil, err
	}
	return c.Compile(internalSchemaURL)
}

func deepMergeMaps(base, override map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(override))
	for k, v := range base {
		out[k] = deepCloneValue(v)
	}
	for k, ov := range override {
		if bv, exists := out[k]; exists {
			bMap, bIsMap := bv.(map[string]any)
			oMap, oIsMap := ov.(map[string]any)
			if bIsMap && oIsMap {
				out[k] = deepMergeMaps(bMap, oMap)
				continue
			}
		}
		out[k] = deepCloneValue(ov)
	}
	return out
}

func deepCloneValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = deepCloneValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			out[i] = deepCloneValue(elem)
		}
		return out
	default:
		return v
	}
}

func decodeArgumentsWithNumber(raw json.RawMessage) (any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON token in arguments")
	}
	if val == nil {
		return map[string]any{}, nil
	}
	return val, nil
}

func isPlainASCIIForCEL(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func canReuseMapForCEL(v any) bool {
	switch x := v.(type) {
	case string:
		return isPlainASCIIForCEL(x)
	case bool, nil, int64, float64:
		return true
	case json.Number:
		return false
	case []any:
		for _, elem := range x {
			if !canReuseMapForCEL(elem) {
				return false
			}
		}
		return true
	case map[string]any:
		for k, val := range x {
			if !isPlainASCIIForCEL(k) || !canReuseMapForCEL(val) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func normalizeValuesForCEL(v any) (any, error) {
	if canReuseMapForCEL(v) {
		return v, nil
	}
	return normalizeValuesForCELSlow(v)
}

func normalizeValuesForCELSlow(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i, nil
		}
		if f, err := x.Float64(); err == nil {
			return f, nil
		}
		return protocol.NormalizeNFKCStripCf(x.String()), nil
	case string:
		return protocol.NormalizeNFKCStripCf(x), nil
	case map[string]any:
		out := make(map[string]any, len(x))
		if len(x) <= 1 {
			for k, val := range x {
				normKey := protocol.NormalizeNFKCStripCf(k)
				normVal, err := normalizeValuesForCELSlow(val)
				if err != nil {
					return nil, err
				}
				out[normKey] = normVal
			}
			return out, nil
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			normKey := protocol.NormalizeNFKCStripCf(k)
			if _, exists := out[normKey]; exists {
				return nil, fmt.Errorf("duplicate normalized argument key %q", normKey)
			}
			normVal, err := normalizeValuesForCELSlow(x[k])
			if err != nil {
				return nil, err
			}
			out[normKey] = normVal
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			normElem, err := normalizeValuesForCELSlow(elem)
			if err != nil {
				return nil, err
			}
			out[i] = normElem
		}
		return out, nil
	default:
		return v, nil
	}
}

var (
	highRiskToolTokens = map[string]struct{}{
		"exec":             {},
		"execute":          {},
		"exec_command":     {},
		"execute_command":  {},
		"run_command":      {},
		"run_shell":        {},
		"execute_shell":    {},
		"shell":            {},
		"bash":             {},
		"sh":               {},
		"cmd":              {},
		"powershell":       {},
		"eval":             {},
		"browser_evaluate": {},
		"run_sql":          {},
		"exec_sql":         {},
		"execute_sql":      {},
		"sql_exec":         {},
		"sql_execute":      {},
		"eval_sql":         {},
		"delete":           {},
		"remove":           {},
		"drop":             {},
		"write":            {},
		"edit":             {},
		"patch":            {},
		"push":             {},
		"deploy":           {},
		"k8s":              {},
		"kubectl":          {},
		"post":             {},
		"send":             {},
		"upload":           {},
		"curl":             {},
		"http":             {},
		"fetch_post":       {},
		"slack_post":       {},
		"email":            {},
	}

	mediumRiskToolTokens = map[string]struct{}{
		"create": {},
		"update": {},
		"put":    {},
		"set":    {},
		"modify": {},
		"append": {},
		"mkdir":  {},
		"rename": {},
		"move":   {},
		"copy":   {},
		"chmod":  {},
		"chown":  {},
	}

	shellExecTagTokens = map[string]struct{}{
		"exec":             {},
		"execute":          {},
		"exec_command":     {},
		"execute_command":  {},
		"run_command":      {},
		"run_shell":        {},
		"execute_shell":    {},
		"shell":            {},
		"bash":             {},
		"sh":               {},
		"cmd":              {},
		"powershell":       {},
		"eval":             {},
		"browser_evaluate": {},
		"run_sql":          {},
		"exec_sql":         {},
		"execute_sql":      {},
		"sql_exec":         {},
		"sql_execute":      {},
		"eval_sql":         {},
	}

	writeFSTagTokens = map[string]struct{}{
		"write":  {},
		"edit":   {},
		"patch":  {},
		"delete": {},
		"remove": {},
		"drop":   {},
		"create": {},
		"update": {},
		"put":    {},
		"modify": {},
		"append": {},
		"mkdir":  {},
		"rename": {},
		"move":   {},
		"copy":   {},
		"chmod":  {},
		"chown":  {},
	}

	networkEgressTagTokens = map[string]struct{}{
		"push":       {},
		"deploy":     {},
		"k8s":        {},
		"kubectl":    {},
		"post":       {},
		"send":       {},
		"upload":     {},
		"curl":       {},
		"http":       {},
		"fetch_post": {},
		"slack_post": {},
		"email":      {},
	}
)

func inferUndeclaredToolRisk(rawToolName string) (string, []string) {
	tokens := tokenizeToolName(rawToolName)
	if len(tokens) == 0 {
		return "low", nil
	}

	candidates := make([]string, 0, len(tokens)*2)
	candidates = append(candidates, tokens...)
	for i := 0; i+1 < len(tokens); i++ {
		candidates = append(candidates, tokens[i]+"_"+tokens[i+1])
	}

	risk := "low"
	var hasShellExec, hasWriteFS, hasNetworkEgress bool
	for _, tok := range candidates {
		if _, ok := highRiskToolTokens[tok]; ok {
			risk = "high"
		} else if _, ok := mediumRiskToolTokens[tok]; ok && risk != "high" {
			risk = "medium"
		}

		if _, ok := shellExecTagTokens[tok]; ok {
			hasShellExec = true
		}
		if _, ok := writeFSTagTokens[tok]; ok {
			hasWriteFS = true
		}
		if _, ok := networkEgressTagTokens[tok]; ok {
			hasNetworkEgress = true
		}
	}

	var tags []string
	if hasShellExec {
		tags = append(tags, "shell_exec")
	}
	if hasWriteFS {
		tags = append(tags, "write_fs")
	}
	if hasNetworkEgress {
		tags = append(tags, "network_egress")
	}
	return risk, tags
}

func tokenizeToolName(rawToolName string) []string {
	runes := []rune(rawToolName)
	if len(runes) == 0 {
		return nil
	}

	var tokens []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}

	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := cur[len(cur)-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextIsLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}

var (
	celArgsFieldOnce sync.Once
	celArgsFieldRe   *regexp.Regexp
)

func getCELArgsFieldRe() *regexp.Regexp {
	celArgsFieldOnce.Do(func() {
		celArgsFieldRe = regexp.MustCompile(`\bargs(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[["']([A-Za-z0-9_.-]+)["']\])`)
	})
	return celArgsFieldRe
}

// extractCELFieldContext 从 CEL 表达式中安全提取涉及的参数字段名，避免暴露任何参数值或敏感路径。
func extractCELFieldContext(expr string) string {
	if strings.TrimSpace(expr) == "" || !strings.Contains(expr, "args") {
		return ""
	}
	matches := getCELArgsFieldRe().FindAllStringSubmatch(expr, -1)
	if len(matches) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(matches))
	fields := make([]string, 0, len(matches))
	for _, m := range matches {
		field := m[1]
		if field == "" {
			field = m[2]
		}
		if field == "" {
			continue
		}
		if _, ok := seen[field]; !ok {
			seen[field] = struct{}{}
			fields = append(fields, field)
		}
	}
	return strings.Join(fields, ", ")
}

// extractSchemaErrorField 从 jsonschema.ValidationError 安全提取实例字段路径（不含输入值）。
func extractSchemaErrorField(err error) string {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) || ve == nil {
		return ""
	}
	if loc := firstSchemaInstanceLoc(ve); len(loc) > 0 {
		return strings.Join(loc, ".")
	}
	return ""
}

func firstSchemaInstanceLoc(ve *jsonschema.ValidationError) []string {
	if ve == nil {
		return nil
	}
	if len(ve.InstanceLocation) > 0 {
		return ve.InstanceLocation
	}
	for _, cause := range ve.Causes {
		if loc := firstSchemaInstanceLoc(cause); len(loc) > 0 {
			return loc
		}
	}
	return nil
}

func appendUniqueTagFold(tags []string, tag string) []string {
	for _, existing := range tags {
		if strings.EqualFold(strings.TrimSpace(existing), tag) {
			return tags
		}
	}
	return append(tags, tag)
}
