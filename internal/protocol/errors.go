package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Unified JSON-RPC 2.0 & WardCage security error codes.
const (
	ErrInvalidRequest          = -32600 // ERR_INVALID_REQUEST
	ErrFrameLimitExceeded      = -32002 // ERR_FRAME_LIMIT_EXCEEDED
	ErrRugPullDetected         = -32010 // ERR_RUG_PULL_DETECTED
	ErrToolPoisoningDetected   = -32011 // ERR_TOOL_POISONING_DETECTED
	ErrPolicyDenied            = -32012 // ERR_POLICY_DENIED
	ErrHITLTimeoutOrRejected   = -32013 // ERR_HITL_TIMEOUT_OR_REJECTED
	ErrKillSwitchActive        = -32014 // ERR_KILL_SWITCH_ACTIVE
	ErrPathTraversalOrSymlink  = -32015 // ERR_PATH_TRAVERSAL_OR_SYMLINK
	ErrTaintFlowBlocked        = -32016 // ERR_TAINT_FLOW_BLOCKED
	ErrSSRFBlocked             = -32017 // ERR_SSRF_BLOCKED
	ErrToolShadowingOrConflict = -32018 // ERR_TOOL_SHADOWING_OR_CONFLICT
	ErrAuditLedgerUnavailable  = -32019 // ERR_AUDIT_LEDGER_UNAVAILABLE
	ErrControlPlaneUnavailable = -32020 // ERR_CONTROL_PLANE_UNAVAILABLE
)

// ProtocolErrorData carries sanitized structured metadata explaining a security or protocol rejection.
type ProtocolErrorData struct {
	RuleID      string `json:"rule_id,omitempty"`
	ServerID    string `json:"server_id,omitempty"`
	ToolName    string `json:"tool_name,omitempty"`
	Field       string `json:"field,omitempty"`
	TaintReason string `json:"taint_reason,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// ProtocolError represents a structured JSON-RPC 2.0 error returned by protocol guards or policy checks.
type ProtocolError struct {
	Code    int
	Message string
	Data    any
}

// Error implements the error interface.
func (e *ProtocolError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("protocol error %d: %s", e.Code, e.Message)
}

// ErrorCode returns the numeric JSON-RPC error code.
func (e *ProtocolError) ErrorCode() int {
	if e == nil {
		return 0
	}
	return e.Code
}

// AsProtocolError extracts a *ProtocolError from err if present in its unwrap chain.
func AsProtocolError(err error) (*ProtocolError, bool) {
	var pe *ProtocolError
	if errors.As(err, &pe) && pe != nil {
		return pe, true
	}
	return nil, false
}

type jsonRPCErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type jsonRPCErrorResponse struct {
	JSONRPC string           `json:"jsonrpc"`
	ID      json.RawMessage  `json:"id"`
	Error   jsonRPCErrorBody `json:"error"`
}

// MarshalErrorResponse emits a single-line JSON-RPC 2.0 error response without HTML escaping.
// If id is empty or invalid JSON, it falls back to null.
func MarshalErrorResponse(id json.RawMessage, code int, message string) ([]byte, error) {
	return MarshalErrorResponseWithData(id, code, message, nil)
}

// MarshalErrorResponseWithData emits a single-line JSON-RPC 2.0 error response with optional
// structured error data and without HTML escaping. If id is empty or invalid JSON, it falls back to null.
func MarshalErrorResponseWithData(id json.RawMessage, code int, message string, data any) ([]byte, error) {
	trimmedID := bytes.TrimSpace(id)
	if len(trimmedID) == 0 || !json.Valid(trimmedID) {
		trimmedID = json.RawMessage("null")
	} else {
		var compacted bytes.Buffer
		if err := json.Compact(&compacted, trimmedID); err != nil {
			trimmedID = json.RawMessage("null")
		} else {
			trimmedID = compacted.Bytes()
		}
	}

	if d, ok := data.(*ProtocolErrorData); ok && d == nil {
		data = nil
	}

	resp := jsonRPCErrorResponse{
		JSONRPC: "2.0",
		ID:      trimmedID,
		Error: jsonRPCErrorBody{
			Code:    code,
			Message: message,
			Data:    data,
		},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(resp); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
