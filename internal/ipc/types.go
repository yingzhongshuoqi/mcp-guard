package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const (
	EnvStateDir = "MCP_GUARD_STATE_DIR"

	OpPing              = "ping"
	OpRegisterPIDTree   = "register_pid_tree"
	OpUnregisterPIDTree = "unregister_pid_tree"
	OpSubscribe         = "subscribe"
	OpGetUILaunchURL    = "get_ui_launch_url"
	OpKillAll           = "kill_all"
	OpVerifyToolPin     = "verify_tool_pin"
	OpTrustToolPin      = "trust_tool_pin"
	OpListToolPins      = "list_tool_pins"

	EventTypeEvent = "event"
	EventKill      = "kill"

	CodePermissionDenied = "permission_denied"
	CodeInvalidRequest   = "invalid_request"
	CodeInternalError    = "internal_error"
	CodeNotFound         = "not_found"
	CodeConflict         = "conflict"
)

var (
	// ErrUnavailable indicates the daemon control plane could not be reached or disconnected unexpectedly.
	ErrUnavailable = errors.New("ipc: control plane unavailable")
	// ErrPermissionDenied indicates the daemon rejected the request due to peer identity or security checks.
	ErrPermissionDenied = errors.New("ipc: permission denied")
	// ErrTimeout indicates an IPC operation or daemon startup exceeded its deadline.
	ErrTimeout = errors.New("ipc: operation timed out")
	// ErrProtocol indicates malformed or unexpected line-JSON framing on the IPC channel.
	ErrProtocol = errors.New("ipc: protocol error")
)

// PinVerifyInput describes a single tool pin verification payload over IPC.
type PinVerifyInput struct {
	ToolName       string `json:"tool_name"`
	PinHash        string `json:"pin_hash"`
	SchemaSnapshot string `json:"schema_snapshot"`
}

// PinRecord represents a stored tool pin record returned over IPC.
type PinRecord struct {
	ServerID       string `json:"server_id"`
	ToolName       string `json:"tool_name"`
	PinHash        string `json:"pin_hash"`
	SchemaSnapshot string `json:"schema_snapshot"`
	Status         string `json:"status"`
	FirstSeenAt    int64  `json:"first_seen_at"`
	UpdatedAt      int64  `json:"updated_at"`
	Drifted        bool   `json:"drifted,omitempty"`
}

// Request represents a line-JSON control-plane request sent over IPC.
type Request struct {
	ID              string           `json:"id"`
	Op              string           `json:"op"`
	PID             int              `json:"pid,omitempty"`
	PGID            int              `json:"pgid,omitempty"`
	ServerID        string           `json:"server_id,omitempty"`
	SessionID       string           `json:"session_id,omitempty"`
	ToolName        string           `json:"tool_name,omitempty"`
	TrustOnFirstUse bool             `json:"trust_on_first_use,omitempty"`
	Force           bool             `json:"force,omitempty"`
	Pins            []PinVerifyInput `json:"pins,omitempty"`
}

// Response represents a line-JSON control-plane response returned by the daemon.
type Response struct {
	ID              string      `json:"id"`
	OK              bool        `json:"ok"`
	Error           string      `json:"error,omitempty"`
	Code            string      `json:"code,omitempty"`
	LaunchURL       string      `json:"launch_url,omitempty"`
	Killed          bool        `json:"killed,omitempty"`
	TerminatedTrees int         `json:"terminated_trees,omitempty"`
	DaemonPID       int         `json:"daemon_pid,omitempty"`
	PinResults      []PinRecord `json:"pin_results,omitempty"`
	UpdatedCount    int         `json:"updated_count,omitempty"`
}

// Event represents an asynchronous push notification delivered on a subscribe connection.
type Event struct {
	Type   string `json:"type"`
	Event  string `json:"event"`
	Reason string `json:"reason,omitempty"`
}

// RemoteError represents a structured error returned by the daemon in a Response.
type RemoteError struct {
	Code    string
	Message string
}

func (e *RemoteError) Error() string {
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("ipc error (%s): %s", e.Code, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("ipc error: %s", e.Message)
	}
	if e.Code != "" {
		return fmt.Sprintf("ipc error (%s)", e.Code)
	}
	return "ipc error"
}

func (e *RemoteError) Unwrap() error {
	if e.Code == CodePermissionDenied {
		return ErrPermissionDenied
	}
	return nil
}

// PeerCred captures OS-verified identity credentials for an IPC connection peer.
type PeerCred struct {
	PID int
	UID uint32
}

// Conn extends net.Conn with verified peer credentials.
type Conn interface {
	net.Conn
	PeerCred() PeerCred
}

// Listener accepts authenticated IPC connections.
type Listener interface {
	Accept() (Conn, error)
	Close() error
	Addr() net.Addr
}

// ResolveStateDir resolves the runtime state directory in priority order:
// 1. explicit override
// 2. MCP_GUARD_STATE_DIR environment variable
// 3. ~/.mcp-guard
func ResolveStateDir(override string) (string, error) {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return filepath.Clean(trimmed), nil
	}
	if envDir := strings.TrimSpace(os.Getenv(EnvStateDir)); envDir != "" {
		return filepath.Clean(envDir), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".mcp-guard"), nil
}

// EnsureStateDir creates the state directory if missing and enforces restrictive permissions (0700).
func EnsureStateDir(stateDir string) error {
	if strings.TrimSpace(stateDir) == "" {
		return errors.New("state directory cannot be empty")
	}
	clean := filepath.Clean(stateDir)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return fmt.Errorf("create state dir %q: %w", clean, err)
	}
	if err := os.Chmod(clean, 0o700); err != nil {
		return fmt.Errorf("chmod state dir %q: %w", clean, err)
	}
	return nil
}
