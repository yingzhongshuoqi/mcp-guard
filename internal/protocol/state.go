package protocol

import (
	"context"
	"encoding/json"
	"sync"
)

// SessionState tracks the lifecycle state of an MCP session.
type SessionState int

const (
	SessionStateInit SessionState = iota
	SessionStateInitializing
	SessionStateActive
	SessionStateSuspendedHITL
	SessionStateKilled
	SessionStateClosed
)

// String returns the canonical name of the SessionState.
func (s SessionState) String() string {
	switch s {
	case SessionStateInit:
		return "INIT"
	case SessionStateInitializing:
		return "INITIALIZING"
	case SessionStateActive:
		return "ACTIVE"
	case SessionStateSuspendedHITL:
		return "SUSPENDED_HITL"
	case SessionStateKilled:
		return "KILLED"
	case SessionStateClosed:
		return "CLOSED"
	default:
		return "UNKNOWN"
	}
}

// ToolCatalogState tracks verification state of the server's tool catalog.
type ToolCatalogState int

const (
	ToolCatalogUnverified ToolCatalogState = iota
	ToolCatalogPinVerified
	ToolCatalogStaleRevalidating
	ToolCatalogDriftBlocked
)

// String returns the canonical name of the ToolCatalogState.
func (s ToolCatalogState) String() string {
	switch s {
	case ToolCatalogUnverified:
		return "UNVERIFIED"
	case ToolCatalogPinVerified:
		return "PIN_VERIFIED"
	case ToolCatalogStaleRevalidating:
		return "STALE_REVALIDATING"
	case ToolCatalogDriftBlocked:
		return "DRIFT_BLOCKED"
	default:
		return "UNKNOWN"
	}
}

// ToolCatalogValidator is the extension seam for verifying tools/list results
// (pinning, rug-pull detection, poisoning checks in M2+).
type ToolCatalogValidator interface {
	ValidateToolsList(ctx context.Context, serverID string, result json.RawMessage) error
}

// DefaultM0CatalogValidator provides baseline structural validation for tools/list
// responses in M0 so valid catalogs transition to PIN_VERIFIED.
type DefaultM0CatalogValidator struct{}

// ValidateToolsList verifies result is a JSON object and that tools (if present) is an array.
func (DefaultM0CatalogValidator) ValidateToolsList(ctx context.Context, serverID string, result json.RawMessage) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(result, &obj); err != nil || obj == nil {
		return &ProtocolError{Code: ErrInvalidRequest, Message: "tools/list result must be a JSON object"}
	}
	if toolsRaw, ok := obj["tools"]; ok {
		var tools []json.RawMessage
		if err := json.Unmarshal(toolsRaw, &tools); err != nil || tools == nil {
			return &ProtocolError{Code: ErrInvalidRequest, Message: "tools/list result.tools must be an array"}
		}
	}
	return nil
}

// SessionStateMachine manages the dual orthogonal SessionState and ToolCatalogState
// transitions in a concurrency-safe manner.
type SessionStateMachine struct {
	mu                sync.RWMutex
	sessionState      SessionState
	toolCatalogState  ToolCatalogState
	negotiatedVersion string
}

// NewSessionStateMachine creates a state machine initialized to INIT and UNVERIFIED.
func NewSessionStateMachine() *SessionStateMachine {
	return &SessionStateMachine{
		sessionState:     SessionStateInit,
		toolCatalogState: ToolCatalogUnverified,
	}
}

// SessionState returns the current session lifecycle state.
func (m *SessionStateMachine) SessionState() SessionState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessionState
}

// ToolCatalogState returns the current tool catalog verification state.
func (m *SessionStateMachine) ToolCatalogState() ToolCatalogState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.toolCatalogState
}

// NegotiatedVersion returns the negotiated MCP protocol version, if set.
func (m *SessionStateMachine) NegotiatedVersion() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.negotiatedVersion
}

// SetNegotiatedVersion records the negotiated MCP protocol version.
func (m *SessionStateMachine) SetNegotiatedVersion(v string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.negotiatedVersion = v
}

// OnInitializeRequest validates and transitions INIT -> INITIALIZING.
func (m *SessionStateMachine) OnInitializeRequest() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	switch m.sessionState {
	case SessionStateKilled:
		return &ProtocolError{Code: ErrKillSwitchActive, Message: "session killed"}
	case SessionStateClosed:
		return &ProtocolError{Code: ErrPolicyDenied, Message: "session closed"}
	case SessionStateInit:
		m.sessionState = SessionStateInitializing
		return nil
	default:
		return &ProtocolError{Code: ErrInvalidRequest, Message: "initialize only permitted in INIT state"}
	}
}

// OnInitializedNotification validates and transitions INITIALIZING -> ACTIVE
// without altering ToolCatalogState.
func (m *SessionStateMachine) OnInitializedNotification() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	switch m.sessionState {
	case SessionStateKilled:
		return &ProtocolError{Code: ErrKillSwitchActive, Message: "session killed"}
	case SessionStateClosed:
		return &ProtocolError{Code: ErrPolicyDenied, Message: "session closed"}
	case SessionStateInitializing:
		m.sessionState = SessionStateActive
		return nil
	default:
		return &ProtocolError{Code: ErrInvalidRequest, Message: "notifications/initialized requires INITIALIZING state"}
	}
}

// OnToolsListValidated updates ToolCatalogState based on tools/list validation outcome.
func (m *SessionStateMachine) OnToolsListValidated(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err == nil {
		m.toolCatalogState = ToolCatalogPinVerified
	} else {
		m.toolCatalogState = ToolCatalogDriftBlocked
	}
}

// OnToolsListChanged marks a previously PIN_VERIFIED catalog as STALE_REVALIDATING.
func (m *SessionStateMachine) OnToolsListChanged() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.toolCatalogState == ToolCatalogPinVerified {
		m.toolCatalogState = ToolCatalogStaleRevalidating
	}
}

// SetSuspendedHITL transitions ACTIVE -> SUSPENDED_HITL.
func (m *SessionStateMachine) SetSuspendedHITL() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	switch m.sessionState {
	case SessionStateKilled:
		return &ProtocolError{Code: ErrKillSwitchActive, Message: "session killed"}
	case SessionStateClosed:
		return &ProtocolError{Code: ErrPolicyDenied, Message: "session closed"}
	case SessionStateActive:
		m.sessionState = SessionStateSuspendedHITL
		return nil
	default:
		return &ProtocolError{Code: ErrInvalidRequest, Message: "HITL suspension requires ACTIVE state"}
	}
}

// ResumeFromHITL transitions SUSPENDED_HITL -> ACTIVE.
func (m *SessionStateMachine) ResumeFromHITL() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	switch m.sessionState {
	case SessionStateKilled:
		return &ProtocolError{Code: ErrKillSwitchActive, Message: "session killed"}
	case SessionStateClosed:
		return &ProtocolError{Code: ErrPolicyDenied, Message: "session closed"}
	case SessionStateSuspendedHITL:
		m.sessionState = SessionStateActive
		return nil
	default:
		return &ProtocolError{Code: ErrInvalidRequest, Message: "HITL resume requires SUSPENDED_HITL state"}
	}
}

// CheckRequestAllowed enforces both SessionState and ToolCatalogState rules for an incoming method.
func (m *SessionStateMachine) CheckRequestAllowed(method string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.sessionState == SessionStateKilled {
		return &ProtocolError{Code: ErrKillSwitchActive, Message: "kill switch active"}
	}
	if m.sessionState == SessionStateClosed {
		return &ProtocolError{Code: ErrPolicyDenied, Message: "session closed"}
	}

	if method == "ping" {
		return nil
	}

	if m.sessionState == SessionStateSuspendedHITL {
		return &ProtocolError{Code: ErrHITLTimeoutOrRejected, Message: "session suspended pending HITL approval"}
	}

	switch method {
	case "initialize":
		if m.sessionState != SessionStateInit {
			return &ProtocolError{Code: ErrInvalidRequest, Message: "initialize only permitted in INIT state"}
		}
		return nil
	case "notifications/initialized":
		if m.sessionState != SessionStateInitializing {
			return &ProtocolError{Code: ErrInvalidRequest, Message: "notifications/initialized requires INITIALIZING state"}
		}
		return nil
	case "tools/call":
		if m.sessionState != SessionStateActive {
			return &ProtocolError{Code: ErrPolicyDenied, Message: "session is not ACTIVE"}
		}
		switch m.toolCatalogState {
		case ToolCatalogPinVerified:
			return nil
		case ToolCatalogDriftBlocked:
			return &ProtocolError{Code: ErrRugPullDetected, Message: "tool catalog drift detected"}
		default:
			return &ProtocolError{Code: ErrPolicyDenied, Message: "tool catalog not verified"}
		}
	default:
		if m.sessionState != SessionStateActive {
			return &ProtocolError{Code: ErrPolicyDenied, Message: "session is not ACTIVE"}
		}
		return nil
	}
}

// Kill forcibly transitions the session into the terminal KILLED state.
func (m *SessionStateMachine) Kill() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessionState = SessionStateKilled
}

// Close transitions the session into CLOSED unless already KILLED.
func (m *SessionStateMachine) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessionState != SessionStateKilled {
		m.sessionState = SessionStateClosed
	}
}
