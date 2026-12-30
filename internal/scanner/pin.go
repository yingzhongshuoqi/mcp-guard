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
