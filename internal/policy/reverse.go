package policy

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

const (
	// ReverseMethodSamplingCreateMessage is the MCP server->client sampling reverse request method.
	ReverseMethodSamplingCreateMessage = "sampling/createMessage"
	// ReverseMethodElicitationCreate is the MCP server->client elicitation reverse request method.
	ReverseMethodElicitationCreate = "elicitation/create"
)

// ReverseRequestInfo describes an inbound server->client reverse request requiring governance.
type ReverseRequestInfo struct {
	ServerID  string
	SessionID string
	Method    string
	Params    json.RawMessage
}

// HITLApprover decides whether a reverse request configured for "hitl" should proceed.
type HITLApprover interface {
	ApproveReverseRequest(ctx context.Context, req ReverseRequestInfo) (bool, error)
}

// IsGovernedReverseMethod reports whether method is a governed MCP server->client reverse request.
func IsGovernedReverseMethod(method string) bool {
	switch method {
	case ReverseMethodSamplingCreateMessage, ReverseMethodElicitationCreate:
		return true
	default:
		return false
	}
}

// EvaluateReverseRequest enforces reverse_requests policy ("deny" or "hitl", defaulting to "deny")
// for governed server->client methods.
func EvaluateReverseRequest(ctx context.Context, srv config.ServerConfig, serverID, sessionID, method string, params json.RawMessage, approver HITLApprover) error {
	var action string
	switch method {
	case ReverseMethodSamplingCreateMessage:
		action = srv.ReverseRequests.Sampling
	case ReverseMethodElicitationCreate:
		action = srv.ReverseRequests.Elicitation
	default:
		return nil
	}

	if action == "" {
		action = "deny"
	}

	switch action {
	case "deny":
		return &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("reverse request %q denied by policy for server %q", method, serverID),
		}
	case "hitl":
		if approver == nil {
			return &protocol.ProtocolError{
				Code:    protocol.ErrHITLTimeoutOrRejected,
				Message: fmt.Sprintf("reverse request %q requires HITL approval for server %q, but no approver is configured", method, serverID),
			}
		}
		if ctx == nil {
			ctx = context.Background()
		}
		approved, err := approver.ApproveReverseRequest(ctx, ReverseRequestInfo{
			ServerID:  serverID,
			SessionID: sessionID,
			Method:    method,
			Params:    params,
		})
		if err != nil {
			return &protocol.ProtocolError{
				Code:    protocol.ErrHITLTimeoutOrRejected,
				Message: fmt.Sprintf("reverse request %q HITL approval failed for server %q: %v", method, serverID, err),
			}
		}
		if !approved {
			return &protocol.ProtocolError{
				Code:    protocol.ErrHITLTimeoutOrRejected,
				Message: fmt.Sprintf("reverse request %q rejected by HITL approver for server %q", method, serverID),
			}
		}
		return nil
	default:
		return &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("reverse request %q denied due to invalid action %q for server %q", method, action, serverID),
		}
	}
}
