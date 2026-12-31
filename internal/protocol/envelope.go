package protocol

import (
	"bytes"
	"encoding/json"
	"sort"
	"unicode/utf8"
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
		trimmed := bytes.TrimSpace(v)
		switch k {
		case "jsonrpc":
			var ver string
			if err := json.Unmarshal(trimmed, &ver); err != nil {
				return &ProtocolError{Code: ErrInvalidRequest, Message: "invalid jsonrpc version field"}
			}
			e.JSONRPC = ver
		case "id":
			e.ID = clipRawMessage(trimmed)
		case "method":
			var method string
			if err := json.Unmarshal(trimmed, &method); err != nil {
				return &ProtocolError{Code: ErrInvalidRequest, Message: "invalid method field"}
			}
			e.Method = method
		case "params":
			e.Params = clipRawMessage(trimmed)
		case "result":
			e.Result = clipRawMessage(trimmed)
		case "error":
			e.Error = clipRawMessage(trimmed)
		default:
			if e.Extra == nil {
				e.Extra = make(map[string]json.RawMessage)
			}
			e.Extra[k] = clipRawMessage(trimmed)
		}
	}

	return nil
}

func clipRawMessage(trimmed []byte) json.RawMessage {
	if len(trimmed) == 0 {
		return nil
	}
	return json.RawMessage(trimmed[:len(trimmed):len(trimmed)])
}

// MarshalJSON serializes the envelope into compact single-line JSON without HTML escaping,
// preserving all known and unknown fields losslessly.
func (e JSONRPCEnvelope) MarshalJSON() ([]byte, error) {
	capHint := 32 + len(e.JSONRPC) + len(e.Method) + len(e.ID) + len(e.Params) + len(e.Result) + len(e.Error)
	buf := make([]byte, 0, capHint)
	buf = append(buf, '{')
	first := true

	var compactBuf *bytes.Buffer

	appendRawField := func(key string, raw json.RawMessage) error {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			return nil
		}
		if !first {
			buf = append(buf, ',')
		}
		first = false
		buf = appendJSONString(buf, key)
		buf = append(buf, ':')
		if bytes.IndexAny(trimmed, " \t\n\r") < 0 {
			if !json.Valid(trimmed) {
				var tmp bytes.Buffer
				return json.Compact(&tmp, trimmed)
			}
			buf = append(buf, trimmed...)
			return nil
		}
		if compactBuf == nil {
			compactBuf = &bytes.Buffer{}
		} else {
			compactBuf.Reset()
		}
		if err := json.Compact(compactBuf, trimmed); err != nil {
			return err
		}
		buf = append(buf, compactBuf.Bytes()...)
		return nil
	}

	appendStringField := func(key, val string) {
		if !first {
			buf = append(buf, ',')
		}
		first = false
		buf = appendJSONString(buf, key)
		buf = append(buf, ':')
		buf = appendJSONString(buf, val)
	}

	appendStringField("jsonrpc", e.JSONRPC)
	if err := appendRawField("id", e.ID); err != nil {
		return nil, err
	}
	if e.Method != "" {
		appendStringField("method", e.Method)
	}
	if err := appendRawField("params", e.Params); err != nil {
		return nil, err
	}
	if err := appendRawField("result", e.Result); err != nil {
		return nil, err
	}
	if err := appendRawField("error", e.Error); err != nil {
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
			if err := appendRawField(k, e.Extra[k]); err != nil {
				return nil, err
			}
		}
	}

	buf = append(buf, '}')
	return buf, nil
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

const hexChars = "0123456789abcdef"

// appendJSONString encodes s as a JSON string literal implementing RFC 8259
// and encoding/json (SetEscapeHTML(false)) escaping directly into dst.
func appendJSONString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		if b := s[i]; b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' {
				i++
				continue
			}
			if start < i {
				dst = append(dst, s[start:i]...)
			}
			switch b {
			case '"':
				dst = append(dst, '\\', '"')
			case '\\':
				dst = append(dst, '\\', '\\')
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hexChars[b>>4], hexChars[b&0x0f])
			}
			i++
			start = i
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			if start < i {
				dst = append(dst, s[start:i]...)
			}
			dst = append(dst, `\ufffd`...)
			i += size
			start = i
			continue
		}
		if c == '\u2028' || c == '\u2029' {
			if start < i {
				dst = append(dst, s[start:i]...)
			}
			if c == '\u2028' {
				dst = append(dst, `\u2028`...)
			} else {
				dst = append(dst, `\u2029`...)
			}
			i += size
			start = i
			continue
		}
		i += size
	}
	if start < len(s) {
		dst = append(dst, s[start:]...)
	}
	dst = append(dst, '"')
	return dst
}
