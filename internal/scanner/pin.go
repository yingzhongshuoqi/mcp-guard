package scanner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// CanonicalToolPayload represents the full RFC 8785 canonicalized tool definition
// hashed for pin_hash computation. All 9 keys are always emitted, using JSON null
// for any optional field absent from the tool JSON object.
type CanonicalToolPayload struct {
	ServerID             string `json:"server_id"`
	Name                 string `json:"name"`
	Title                any    `json:"title"`
	Description          any    `json:"description"`
	CanonicalInputSchema any    `json:"canonical_input_schema"`
	OutputSchema         any    `json:"outputSchema"`
	Execution            any    `json:"execution"`
	Annotations          any    `json:"annotations"`
	Meta                 any    `json:"_meta"`
}

// ExtractedToolPin holds a tool's pin computation alongside its raw name, inputSchema, and annotations.
type ExtractedToolPin struct {
	PinInput    PinVerifyInput
	RawName     string
	InputSchema json.RawMessage
	Annotations json.RawMessage
}

// BuildCanonicalToolPayload builds the 9-field CanonicalToolPayload from a single tool JSON object.
func BuildCanonicalToolPayload(serverID string, toolRaw json.RawMessage) (*CanonicalToolPayload, error) {
	fields, err := decodeStrictJSONObject(toolRaw)
	if err != nil {
		return nil, fmt.Errorf("pin: invalid tool object: %w", err)
	}

	nameAny, ok := fields["name"]
	if !ok {
		return nil, errors.New("pin: tool object missing required \"name\" field")
	}
	name, ok := nameAny.(string)
	if !ok || strings.TrimSpace(name) == "" {
		return nil, errors.New("pin: tool object \"name\" must be a non-empty string")
	}

	getOptional := func(key string) any {
		val, exists := fields[key]
		if !exists {
			return nil
		}
		return val
	}

	return &CanonicalToolPayload{
		ServerID:             serverID,
		Name:                 name,
		Title:                getOptional("title"),
		Description:          getOptional("description"),
		CanonicalInputSchema: getOptional("inputSchema"),
		OutputSchema:         getOptional("outputSchema"),
		Execution:            getOptional("execution"),
		Annotations:          getOptional("annotations"),
		Meta:                 getOptional("_meta"),
	}, nil
}

// ComputeToolPin computes the RFC 8785 JCS snapshot and SHA-256 pin_hash for a tool JSON object.
func ComputeToolPin(serverID string, toolRaw json.RawMessage) (PinVerifyInput, error) {
	payload, err := BuildCanonicalToolPayload(serverID, toolRaw)
	if err != nil {
		return PinVerifyInput{}, err
	}

	jcsMap := map[string]any{
		"server_id":              payload.ServerID,
		"name":                   payload.Name,
		"title":                  payload.Title,
		"description":            payload.Description,
		"canonical_input_schema": payload.CanonicalInputSchema,
		"outputSchema":           payload.OutputSchema,
		"execution":              payload.Execution,
		"annotations":            payload.Annotations,
		"_meta":                  payload.Meta,
	}

	canonBytes, err := CanonicalizeJCSValue(jcsMap)
	if err != nil {
		return PinVerifyInput{}, fmt.Errorf("pin: canonicalize tool %q: %w", payload.Name, err)
	}

	sum := sha256.Sum256(canonBytes)
	return PinVerifyInput{
		ToolName:       payload.Name,
		PinHash:        hex.EncodeToString(sum[:]),
		SchemaSnapshot: string(canonBytes),
	}, nil
}

// ExtractToolsListPins extracts PinVerifyInput and raw inputSchema for every tool in a tools/list result.
func ExtractToolsListPins(serverID string, toolsListResult json.RawMessage) ([]ExtractedToolPin, error) {
	if len(bytes.TrimSpace(toolsListResult)) == 0 {
		return nil, errors.New("pin: empty tools/list result")
	}

	var resultObj map[string]json.RawMessage
	if err := json.Unmarshal(toolsListResult, &resultObj); err != nil || resultObj == nil {
		return nil, errors.New("pin: tools/list result must be a JSON object")
	}

	toolsRaw, hasTools := resultObj["tools"]
	if !hasTools {
		return []ExtractedToolPin{}, nil
	}

	var toolItems []json.RawMessage
	if err := json.Unmarshal(toolsRaw, &toolItems); err != nil || toolItems == nil {
		return nil, errors.New("pin: tools/list result.tools must be a JSON array")
	}

	out := make([]ExtractedToolPin, 0, len(toolItems))
	for i, itemRaw := range toolItems {
		pinInput, err := ComputeToolPin(serverID, itemRaw)
		if err != nil {
			return nil, fmt.Errorf("pin: tools[%d]: %w", i, err)
		}
		var itemObj map[string]json.RawMessage
		_ = json.Unmarshal(itemRaw, &itemObj)
		var annotations json.RawMessage
		if rawAnn := bytes.TrimSpace(itemObj["annotations"]); len(rawAnn) > 0 && !bytes.Equal(rawAnn, []byte("null")) {
			var annObj map[string]json.RawMessage
			if err := json.Unmarshal(rawAnn, &annObj); err == nil && annObj != nil {
				annotations = itemObj["annotations"]
			}
		}
		out = append(out, ExtractedToolPin{
			PinInput:    pinInput,
			RawName:     pinInput.ToolName,
			InputSchema: itemObj["inputSchema"],
			Annotations: annotations,
		})
	}
	return out, nil
}

// ExtractPinVerifyInputs extracts only PinVerifyInput items from a tools/list JSON-RPC result.
func ExtractPinVerifyInputs(serverID string, toolsListResult json.RawMessage) ([]PinVerifyInput, error) {
	extracted, err := ExtractToolsListPins(serverID, toolsListResult)
	if err != nil {
		return nil, err
	}
	inputs := make([]PinVerifyInput, len(extracted))
	for i, e := range extracted {
		inputs[i] = e.PinInput
	}
	return inputs, nil
}

// ComputeResourcePin computes the RFC 8785 JCS snapshot and SHA-256 pin_hash for a
// resource (isTemplate=false) or resourceTemplate (isTemplate=true) JSON object.
func ComputeResourcePin(serverID string, resRaw json.RawMessage, isTemplate bool) (PinVerifyInput, error) {
	fields, err := decodeStrictJSONObject(resRaw)
	if err != nil {
		return PinVerifyInput{}, fmt.Errorf("pin: invalid resource object: %w", err)
	}

	kind := "resource"
	idKey := "uri"
	if isTemplate {
		kind = "resourceTemplate"
		idKey = "uriTemplate"
	}

	idAny, ok := fields[idKey]
	if !ok {
		return PinVerifyInput{}, fmt.Errorf("pin: %s object missing required %q field", kind, idKey)
	}
	idVal, ok := idAny.(string)
	if !ok || strings.TrimSpace(idVal) == "" {
		return PinVerifyInput{}, fmt.Errorf("pin: %s object %q must be a non-empty string", kind, idKey)
	}

	getOptional := func(key string) any {
		val, exists := fields[key]
		if !exists {
			return nil
		}
		return val
	}

	jcsMap := map[string]any{
		"server_id":   serverID,
		"kind":        kind,
		idKey:         idVal,
		"name":        getOptional("name"),
		"title":       getOptional("title"),
		"description": getOptional("description"),
		"mimeType":    getOptional("mimeType"),
		"annotations": getOptional("annotations"),
		"_meta":       getOptional("_meta"),
	}

	canonBytes, err := CanonicalizeJCSValue(jcsMap)
	if err != nil {
		return PinVerifyInput{}, fmt.Errorf("pin: canonicalize %s %q: %w", kind, idVal, err)
	}

	sum := sha256.Sum256(canonBytes)
	return PinVerifyInput{
		ToolName:       kind + ":" + idVal,
		PinHash:        hex.EncodeToString(sum[:]),
		SchemaSnapshot: string(canonBytes),
	}, nil
}

// ExtractResourcesListPins extracts PinVerifyInput items from a resources/list
// (or resources/templates/list) JSON-RPC result, handling both "resources" and "resourceTemplates".
func ExtractResourcesListPins(serverID string, rawResult json.RawMessage) ([]PinVerifyInput, error) {
	if len(bytes.TrimSpace(rawResult)) == 0 {
		return nil, errors.New("pin: empty resources/list result")
	}

	var resultObj map[string]json.RawMessage
	if err := json.Unmarshal(rawResult, &resultObj); err != nil || resultObj == nil {
		return nil, errors.New("pin: resources/list result must be a JSON object")
	}

	out := make([]PinVerifyInput, 0)
	if resRaw, hasRes := resultObj["resources"]; hasRes {
		var items []json.RawMessage
		if err := json.Unmarshal(resRaw, &items); err != nil || items == nil {
			return nil, errors.New("pin: resources/list result.resources must be a JSON array")
		}
		for i, itemRaw := range items {
			pinInput, err := ComputeResourcePin(serverID, itemRaw, false)
			if err != nil {
				return nil, fmt.Errorf("pin: resources[%d]: %w", i, err)
			}
			out = append(out, pinInput)
		}
	}
	if tmplRaw, hasTmpl := resultObj["resourceTemplates"]; hasTmpl {
		if !bytes.Equal(bytes.TrimSpace(tmplRaw), []byte("null")) {
			var items []json.RawMessage
			if err := json.Unmarshal(tmplRaw, &items); err != nil || items == nil {
				return nil, errors.New("pin: resources/list result.resourceTemplates must be a JSON array")
			}
			for i, itemRaw := range items {
				pinInput, err := ComputeResourcePin(serverID, itemRaw, true)
				if err != nil {
					return nil, fmt.Errorf("pin: resourceTemplates[%d]: %w", i, err)
				}
				out = append(out, pinInput)
			}
		}
	}
	return out, nil
}

// ComputePromptPin computes the RFC 8785 JCS snapshot and SHA-256 pin_hash for a prompt JSON object.
func ComputePromptPin(serverID string, promptRaw json.RawMessage) (PinVerifyInput, error) {
	fields, err := decodeStrictJSONObject(promptRaw)
	if err != nil {
		return PinVerifyInput{}, fmt.Errorf("pin: invalid prompt object: %w", err)
	}

	nameAny, ok := fields["name"]
	if !ok {
		return PinVerifyInput{}, errors.New("pin: prompt object missing required \"name\" field")
	}
	name, ok := nameAny.(string)
	if !ok || strings.TrimSpace(name) == "" {
		return PinVerifyInput{}, errors.New("pin: prompt object \"name\" must be a non-empty string")
	}

	getOptional := func(key string) any {
		val, exists := fields[key]
		if !exists {
			return nil
		}
		return val
	}

	jcsMap := map[string]any{
		"server_id":   serverID,
		"kind":        "prompt",
		"name":        name,
		"title":       getOptional("title"),
		"description": getOptional("description"),
		"arguments":   getOptional("arguments"),
		"_meta":       getOptional("_meta"),
	}

	canonBytes, err := CanonicalizeJCSValue(jcsMap)
	if err != nil {
		return PinVerifyInput{}, fmt.Errorf("pin: canonicalize prompt %q: %w", name, err)
	}

	sum := sha256.Sum256(canonBytes)
	return PinVerifyInput{
		ToolName:       "prompt:" + name,
		PinHash:        hex.EncodeToString(sum[:]),
		SchemaSnapshot: string(canonBytes),
	}, nil
}

// ExtractPromptsListPins extracts PinVerifyInput items from a prompts/list JSON-RPC result.
func ExtractPromptsListPins(serverID string, rawResult json.RawMessage) ([]PinVerifyInput, error) {
	if len(bytes.TrimSpace(rawResult)) == 0 {
		return nil, errors.New("pin: empty prompts/list result")
	}

	var resultObj map[string]json.RawMessage
	if err := json.Unmarshal(rawResult, &resultObj); err != nil || resultObj == nil {
		return nil, errors.New("pin: prompts/list result must be a JSON object")
	}

	promptsRaw, hasPrompts := resultObj["prompts"]
	if !hasPrompts {
		return []PinVerifyInput{}, nil
	}

	var promptItems []json.RawMessage
	if err := json.Unmarshal(promptsRaw, &promptItems); err != nil || promptItems == nil {
		return nil, errors.New("pin: prompts/list result.prompts must be a JSON array")
	}

	out := make([]PinVerifyInput, 0, len(promptItems))
	for i, itemRaw := range promptItems {
		pinInput, err := ComputePromptPin(serverID, itemRaw)
		if err != nil {
			return nil, fmt.Errorf("pin: prompts[%d]: %w", i, err)
		}
		out = append(out, pinInput)
	}
	return out, nil
}

func decodeStrictJSONObject(raw []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("empty json object")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := decodeJCSValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after json object")
	}
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return nil, errors.New("expected json object")
	}
	return obj, nil
}
