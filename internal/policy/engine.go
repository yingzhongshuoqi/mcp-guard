package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

const (
	// DefaultCELEvalTimeout caps per-call CEL evaluation time to fail closed.
	DefaultCELEvalTimeout = 5 * time.Millisecond
	celInterruptFreq      = 1
	internalSchemaURL     = "https://mcp-guard.local/schema.json"
)

// EvalResult describes the policy outcome for an allowed tool invocation.
type EvalResult struct {
	Allowed       bool
	ServerID      string
	ToolName      string
	RiskLevel     string
	Tags          []string
	RequireHITL   bool
	PathArgFields []string
	PathPrefixes  []string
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

	mu                sync.RWMutex
	registeredSchemas map[toolPolicyKey]*jsonschema.Schema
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
		cfg:               cfg,
		policies:          make(map[toolPolicyKey]*compiledToolPolicy),
		registeredSchemas: make(map[toolPolicyKey]*jsonschema.Schema),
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
	e.registeredSchemas[key] = compiled
	e.mu.Unlock()
	return nil
}

// EvaluateToolCall enforces default-deny allowlisting, JSON Schema validation,
// and bounded-timeout (5 ms) CEL evaluation for a single tools/call request.
func (e *Engine) EvaluateToolCall(ctx context.Context, serverID, rawToolName string, arguments json.RawMessage) (*EvalResult, error) {
	if e == nil {
		return nil, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "policy denied: engine unavailable"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("policy denied: context error: %v", err),
		}
	}

	key := toolPolicyKey{serverID: serverID, toolName: rawToolName}
	cp, allowedListed := e.policies[key]

	defaultAction := e.cfg.Security.DefaultAction
	if defaultAction == "" {
		defaultAction = config.DefaultActionDeny
	}
	if defaultAction != config.DefaultActionAllow && !allowedListed {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("policy denied: tool %q on server %q is not in allow_tools", rawToolName, serverID),
		}
	}

	schemaVal, err := decodeArgumentsWithNumber(arguments)
	if err != nil {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("policy denied: invalid arguments for tool %q: %v", rawToolName, err),
		}
	}

	e.mu.RLock()
	schema := e.registeredSchemas[key]
	e.mu.RUnlock()
	if schema == nil && cp != nil {
		schema = cp.overrideSchema
	}

	if schema != nil {
		if err := schema.Validate(schemaVal); err != nil {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: argument schema validation failed for tool %q: %v", rawToolName, err),
			}
		}
	}

	if cp != nil && cp.celProg != nil {
		celVal := normalizeNumbersForCEL(schemaVal)
		celArgs, ok := celVal.(map[string]any)
		if !ok {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: arguments for tool %q must be a JSON object", rawToolName),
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
			}
		}
		if out == nil {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: cel_condition returned nil for tool %q", rawToolName),
			}
		}
		passed, ok := out.Value().(bool)
		if !ok || !passed {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: cel_condition evaluated to false for tool %q", rawToolName),
			}
		}
	}

	res := &EvalResult{
		Allowed:  true,
		ServerID: serverID,
		ToolName: rawToolName,
	}
	if cp != nil {
		res.RiskLevel = cp.allowTool.RiskLevel
		if len(cp.allowTool.Tags) > 0 {
			res.Tags = append([]string(nil), cp.allowTool.Tags...)
		}
		res.RequireHITL = cp.allowTool.RequireHitl
		if len(cp.allowTool.PathArgFields) > 0 {
			res.PathArgFields = append([]string(nil), cp.allowTool.PathArgFields...)
		}
		if len(cp.allowTool.PathPrefixes) > 0 {
			res.PathPrefixes = append([]string(nil), cp.allowTool.PathPrefixes...)
		}
	}
	return res, nil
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

func normalizeNumbersForCEL(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		if f, err := x.Float64(); err == nil {
			return f
		}
		return x.String()
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeNumbersForCEL(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			out[i] = normalizeNumbersForCEL(elem)
		}
		return out
	default:
		return v
	}
}
