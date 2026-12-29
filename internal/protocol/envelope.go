package protocol

import (
	"bytes"
	"encoding/json"
	"sort"
)

// JSONRPCEnvelope preserves known JSON-RPC 2.0 fields as well as arbitrary
// top-level MCP extension fields (_meta, structuredContent, outputSchema,
// execution, tasks, annotations, etc.) and nested payloads losslessly.
type JSONRPCEnvelope struct {
	JSONRPC string                     `json:"jsonrpc"`
	ID      json.RawMessage            `json:"id,omitempty"`
	Method  string                     `json:"method,omitempty"`
	Params  json.RawMessage            `json:"params,omitempty"`
	Result  json.RawMessage            `json:"result,omitempty"`
	Error   json.RawMessage            `json:"error,omitempty"`
	Extra   map[string]json.RawMessage `json:"-"`
}

// UnmarshalJSON decodes a JSON-RPC 2.0 object while retaining unknown top-level
// fields in Extra and preserving raw JSON values for nested structures.
func (e *JSONRPCEnvelope) UnmarshalJSON(data []byte) error {
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return &ProtocolError{Code: ErrInvalidRequest, Message: "invalid json-rpc envelope"}
	}
	if rawMap == nil {
		return &ProtocolError{Code: ErrInvalidRequest, Message: "json-rpc envelope must be a JSON object"}
	}

	*e = JSONRPCEnvelope{}

	for k, v := range rawMap {
		cloned := append(json.RawMessage(nil), bytes.TrimSpace(v)...)
		switch k {
		case "jsonrpc":
			var ver string
			if err := json.Unmarshal(cloned, &ver); err != nil {
				return &ProtocolError{Code: ErrInvalidRequest, Message: "invalid jsonrpc version field"}
			}
			e.JSONRPC = ver
		case "id":
			e.ID = cloned
		case "method":
			var method string
			if err := json.Unmarshal(cloned, &method); err != nil {
				return &ProtocolError{Code: ErrInvalidRequest, Message: "invalid method field"}
			}
			e.Method = method
		case "params":
			e.Params = cloned
		case "result":
			e.Result = cloned
		case "error":
			e.Error = cloned
		default:
			if e.Extra == nil {
				e.Extra = make(map[string]json.RawMessage)
			}
			e.Extra[k] = cloned
		}
	}

	return nil
}

// MarshalJSON serializes the envelope into compact single-line JSON without HTML escaping,
// preserving all known and unknown fields losslessly.
func (e JSONRPCEnvelope) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	first := true

	writeField := func(key string, raw json.RawMessage) error {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			return nil
		}
		if !first {
			buf.WriteByte(',')
		}
		first = false
		if err := writeJSONString(&buf, key); err != nil {
			return err
		}
		buf.WriteByte(':')
		if err := json.Compact(&buf, trimmed); err != nil {
			return err
		}
		return nil
	}

	writeStringField := func(key, val string) error {
		if !first {
			buf.WriteByte(',')
		}
		first = false
		if err := writeJSONString(&buf, key); err != nil {
			return err
		}
		buf.WriteByte(':')
		return writeJSONString(&buf, val)
	}

	if err := writeStringField("jsonrpc", e.JSONRPC); err != nil {
		return nil, err
	}
	if err := writeField("id", e.ID); err != nil {
		return nil, err
	}
	if e.Method != "" {
		if err := writeStringField("method", e.Method); err != nil {
			return nil, err
		}
	}
	if err := writeField("params", e.Params); err != nil {
		return nil, err
	}
	if err := writeField("result", e.Result); err != nil {
		return nil, err
	}
	if err := writeField("error", e.Error); err != nil {
		return nil, err
	}

	if len(e.Extra) > 0 {
		keys := make([]string, 0, len(e.Extra))
		for k := range e.Extra {
			switch k {
			case "jsonrpc", "id", "method", "params", "result", "error":
				continue
			default:
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := writeField(k, e.Extra[k]); err != nil {
				return nil, err
			}
		}
	}

	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// IsNotification returns true if the envelope is a JSON-RPC notification (method set, id omitted).
func (e *JSONRPCEnvelope) IsNotification() bool {
	return len(bytes.TrimSpace(e.ID)) == 0 && e.Method != ""
}

// IsRequest returns true if the envelope is a JSON-RPC request (method set and id present).
func (e *JSONRPCEnvelope) IsRequest() bool {
	return e.Method != "" && len(bytes.TrimSpace(e.ID)) > 0
}

// IsResponse returns true if the envelope represents a JSON-RPC response (no method, result or error present).
func (e *JSONRPCEnvelope) IsResponse() bool {
	return e.Method == "" && (len(bytes.TrimSpace(e.Result)) > 0 || len(bytes.TrimSpace(e.Error)) > 0)
}

// HasValidVersion returns true when jsonrpc equals "2.0".
func (e *JSONRPCEnvelope) HasValidVersion() bool {
	return e.JSONRPC == "2.0"
}

func writeJSONString(buf *bytes.Buffer, s string) error {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return err
	}
	b := bytes.TrimSuffix(tmp.Bytes(), []byte("\n"))
	buf.Write(b)
	return nil
}
