package protocol

import (
	"bytes"
	"encoding/json"
)

// Supported MCP protocol versions.
const (
	Version20241105 = "2024-11-05"
	Version20250326 = "2025-03-26"
	Version20250618 = "2025-06-18"
	Version20251125 = "2025-11-25"
)

// IsSupportedVersion reports whether v is a supported MCP protocol revision.
func IsSupportedVersion(v string) bool {
	switch v {
	case Version20241105, Version20250326, Version20250618, Version20251125:
		return true
	default:
		return false
	}
}

// AllowsBatch reports whether JSON-RPC batch arrays are permitted for the
// negotiated MCP protocol version. Only 2024-11-05 and 2025-03-26 allow batches.
func AllowsBatch(v string) bool {
	switch v {
	case Version20241105, Version20250326:
		return true
	default:
		return false
	}
}

// ParseFrame validates a raw JSON-RPC frame (depth & duplicate keys) and unpacks
// single objects or allowed batch arrays according to the negotiated MCP version.
func ParseFrame(raw []byte, negotiatedVersion string, maxDepth int) (items []json.RawMessage, isBatch bool, err error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false, &ProtocolError{Code: ErrInvalidRequest, Message: "empty json-rpc frame"}
	}

	if err := ValidateJSON(trimmed, maxDepth); err != nil {
		return nil, false, err
	}

	switch trimmed[0] {
	case '[':
		if !AllowsBatch(negotiatedVersion) {
			return nil, false, &ProtocolError{
				Code:    ErrInvalidRequest,
				Message: "json-rpc batch requests are rejected for negotiated protocol version",
			}
		}
		var batch []json.RawMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil || len(batch) == 0 {
			return nil, false, &ProtocolError{
				Code:    ErrInvalidRequest,
				Message: "invalid or empty json-rpc batch",
			}
		}
		for _, item := range batch {
			it := bytes.TrimSpace(item)
			if len(it) == 0 || it[0] != '{' {
				return nil, false, &ProtocolError{
					Code:    ErrInvalidRequest,
					Message: "json-rpc batch elements must be objects",
				}
			}
		}
		return batch, true, nil
	case '{':
		return []json.RawMessage{trimmed}, false, nil
	default:
		return nil, false, &ProtocolError{
			Code:    ErrInvalidRequest,
			Message: "json-rpc frame must be a JSON object or array",
		}
	}
}
