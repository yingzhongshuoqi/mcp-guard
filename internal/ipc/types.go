package ipc

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
)

const (
	EnvStateDir = "WARDCAGE_STATE_DIR"

	OpPing               = "ping"
	OpRegisterPIDTree    = "register_pid_tree"
	OpUnregisterPIDTree  = "unregister_pid_tree"
	OpSubscribe          = "subscribe"
	OpGetUILaunchURL     = "get_ui_launch_url"
	OpKillAll            = "kill_all"
	OpDaemonStop         = "daemon_stop"
	OpDaemonResume       = "daemon_resume"
	OpVerifyToolPin      = "verify_tool_pin"
	OpTrustToolPin       = "trust_tool_pin"
	OpListToolPins       = "list_tool_pins"
	OpConsumeScopedLease = "consume_scoped_lease"
	OpRequestHITL        = "request_hitl"
	OpExecDockerSandbox  = "exec_docker_sandbox"
	OpGetSessionTaint    = "get_session_taint"
	OpSetSessionTaint    = "set_session_taint"
	OpRecordAudit         = "record_audit"
	OpRecordObservation   = "record_observation"
	OpListObservations    = "list_observations"
	OpReloadConfig        = "reload_config"
	OpListPendingHITL     = "list_pending_hitl"
	OpResolveHITL         = "resolve_hitl"
	OpListTaintedSessions = "list_tainted_sessions"
	OpQueryAudit          = "query_audit"

	RuntimeInfoFileName = "runtime.json"

	EventTypeEvent      = "event"
	EventKill           = "kill"
	EventTaintUpdated   = "taint_updated"
	EventConfigReloaded = "config_reloaded"
	EventPinTrusted     = "pin_trusted"

	CodePermissionDenied = "permission_denied"
	CodeInvalidRequest   = "invalid_request"
	CodeInternalError    = "internal_error"
	CodeNotFound         = "not_found"
	CodeConflict         = "conflict"
	CodeAuditUnavailable = "audit_unavailable"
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
	ServerID           string   `json:"server_id"`
	ToolName           string   `json:"tool_name"`
	PinHash            string   `json:"pin_hash"`
	SchemaSnapshot     string   `json:"schema_snapshot"`
	PrevPinHash        string   `json:"prev_pin_hash,omitempty"`
	PrevSchemaSnapshot string   `json:"prev_schema_snapshot,omitempty"`
	DiffSummary        []string `json:"diff_summary,omitempty"`
	Status             string   `json:"status"`
	FirstSeenAt        int64    `json:"first_seen_at"`
	UpdatedAt          int64    `json:"updated_at"`
	Drifted            bool     `json:"drifted,omitempty"`
	AutoRefreshed      bool     `json:"auto_refreshed,omitempty"`
}

// ObservationInput describes a runtime policy observation submitted by a proxy over IPC.
type ObservationInput struct {
	ServerID        string   `json:"server_id"`
	ToolName        string   `json:"tool_name"`
	ArgShape        string   `json:"arg_shape"`
	ServerKind      string   `json:"server_kind"`
	LastDecision    string   `json:"last_decision"`
	InferredRisk    string   `json:"inferred_risk"`
	InferredTags    []string `json:"inferred_tags,omitempty"`
	ArgKeys         []string `json:"arg_keys,omitempty"`
	PathRoots       []string `json:"path_roots,omitempty"`
	AnnotationsJSON string   `json:"annotations_json,omitempty"`
}

// ObservationRecord represents a persisted policy observation returned over IPC.
type ObservationRecord struct {
	ServerID        string   `json:"server_id"`
	ToolName        string   `json:"tool_name"`
	ArgShape        string   `json:"arg_shape"`
	ServerKind      string   `json:"server_kind"`
	HitCount        int64    `json:"hit_count"`
	LastDecision    string   `json:"last_decision"`
	InferredRisk    string   `json:"inferred_risk"`
	InferredTags    []string `json:"inferred_tags,omitempty"`
	ArgKeys         []string `json:"arg_keys,omitempty"`
	PathRoots       []string `json:"path_roots,omitempty"`
	AnnotationsJSON string   `json:"annotations_json,omitempty"`
	FirstSeenAt     int64    `json:"first_seen_at"`
	LastSeenAt      int64    `json:"last_seen_at"`
}

// RuntimeInfo describes the live daemon runtime metadata stored in <stateDir>/runtime.json.
// SECURITY INVARIANT: RuntimeInfo NEVER stores token, launch_url, or #token= fragments.
type RuntimeInfo struct {
	PID         int    `json:"pid"`
	HTTPAddr    string `json:"http_addr"`
	IPCAddr     string `json:"ipc_addr"`
	Version     string `json:"version"`
	IdleTimeout string `json:"idle_timeout,omitempty"`
	StartedAt   string `json:"started_at"`
}

// HITLNormalizedArgs describes sanitized tool call arguments displayed on an approval card.
type HITLNormalizedArgs struct {
	ResolvedPaths map[string][]string `json:"resolved_paths,omitempty"`
	ContentBytes  *int                `json:"content_bytes,omitempty"`
	ContentSHA256 string              `json:"content_sha256,omitempty"`
	SafeSummary   map[string]string   `json:"safe_summary,omitempty"`
}

// HITLCard describes an out-of-band human-in-the-loop approval request payload.
type HITLCard struct {
	ApprovalID          string              `json:"approval_id"`
	SessionID           string              `json:"session_id"`
	ServerID            string              `json:"server_id"`
	ToolName            string              `json:"tool_name"`
	RiskLevel           string              `json:"risk_level"`
	ActiveTaints        []string            `json:"active_taints"`
	TaintEpoch          int64               `json:"taint_epoch"`
	TaintReason         string              `json:"taint_reason,omitempty"`
	AllowMultiCallLease bool                `json:"allow_multi_call_lease"`
	NormalizedArgs      HITLNormalizedArgs  `json:"normalized_args"`
	SuggestedLeaseScope map[string][]string `json:"suggested_lease_scope"`
	CreatedAtMs         int64               `json:"created_at_ms"`
	ExpiresAtMs         int64               `json:"expires_at_ms"`
}

// TaintState captures the current taint flags and monotonic taint epoch for a session.
type TaintState struct {
	SessionID    string   `json:"session_id"`
	TaintFlags   uint32   `json:"taint_flags"`
	ActiveTaints []string `json:"active_taints"`
	TaintEpoch   int64    `json:"taint_epoch"`
	TaintReason  string   `json:"taint_reason,omitempty"`
	ExpiresAtMs  int64    `json:"expires_at_ms,omitempty"`
}

// DockerExecRequest describes a command workload to execute inside a Layer 3 Docker sandbox.
type DockerExecRequest struct {
	Image        string   `json:"image,omitempty"`
	Command      []string `json:"command"`
	Env          []string `json:"env,omitempty"`
	WorkDir      string   `json:"work_dir,omitempty"`
	AllowedRoots []string `json:"allowed_roots,omitempty"`
	TimeoutMs    int      `json:"timeout_ms,omitempty"`
	Network      string   `json:"network,omitempty"`
	ReadOnlyRoot *bool    `json:"read_only_root,omitempty"`
	MemoryMB     int      `json:"memory_mb,omitempty"`
	Memory       string   `json:"memory,omitempty"`
	PidsLimit    int      `json:"pids_limit,omitempty"`
	NanoCPUs     int64    `json:"nano_cpus,omitempty"`
	MemorySwap   int64    `json:"memory_swap,omitempty"`
	NofileLimit  int64    `json:"nofile_limit,omitempty"`
}

// DockerExecResult captures the exit status and output of a Layer 3 Docker sandbox execution.
type DockerExecResult struct {
	ExitCode    int    `json:"exit_code"`
	Stdout      string `json:"stdout"`
	Stderr      string `json:"stderr"`
	ContainerID string `json:"container_id,omitempty"`
	TimedOut    bool   `json:"timed_out,omitempty"`
	DurationMs  int64  `json:"duration_ms"`
}

// AuditRecord represents an audit ledger entry submitted or queried over IPC.
type AuditRecord struct {
	Seq               int64  `json:"seq,omitempty"`
	TimestampUTC      string `json:"timestamp_utc"`
	TraceID           string `json:"trace_id"`
	SpanID            string `json:"span_id"`
	SessionID         string `json:"session_id"`
	ServerID          string `json:"server_id"`
	ToolName          string `json:"tool_name"`
	ArgsSHA256        string `json:"args_sha256"`
	Decision          string `json:"decision"`
	ErrorCode         int    `json:"error_code,omitempty"`
	RiskLevel         string `json:"risk_level"`
	TaintFlags        uint32 `json:"taint_flags"`
	LatencyUs         int64  `json:"latency_us"`
	ClassifierTimeout bool   `json:"classifier_timeout,omitempty"`
	OperationName     string `json:"operation_name,omitempty"`
	ToolCallID        string `json:"tool_call_id,omitempty"`
	ReasonCode        string `json:"reason_code,omitempty"`
	Detail            string `json:"detail,omitempty"`
}

// AuditQueryFilter defines filtering and pagination parameters for OpQueryAudit over IPC.
type AuditQueryFilter struct {
	Limit     int    `json:"limit,omitempty"`
	Offset    int    `json:"offset,omitempty"`
	AfterSeq  int64  `json:"after_seq,omitempty"`
	ServerID  string `json:"server_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	Decision  string `json:"decision,omitempty"`
	RiskLevel string `json:"risk_level,omitempty"`
	SinceUTC  string `json:"since_utc,omitempty"`
	UntilUTC  string `json:"until_utc,omitempty"`
}

// Request represents a line-JSON control-plane request sent over IPC.
type Request struct {
	ID              string              `json:"id"`
	Op              string              `json:"op"`
	PID             int                 `json:"pid,omitempty"`
	PGID            int                 `json:"pgid,omitempty"`
	ServerID        string              `json:"server_id,omitempty"`
	SessionID       string              `json:"session_id,omitempty"`
	ToolName        string              `json:"tool_name,omitempty"`
	Profile         string              `json:"profile,omitempty"`
	TrustOnFirstUse bool                `json:"trust_on_first_use,omitempty"`
	Force           bool                `json:"force,omitempty"`
	Pins            []PinVerifyInput    `json:"pins,omitempty"`
	ArgScopeHash    string              `json:"arg_scope_hash,omitempty"`
	ResolvedPaths   map[string][]string `json:"resolved_paths,omitempty"`
	TaintEpoch      int64               `json:"taint_epoch,omitempty"`
	TaintFlags      uint32              `json:"taint_flags,omitempty"`
	ActiveTaints    []string            `json:"active_taints,omitempty"`
	TaintReason     string              `json:"taint_reason,omitempty"`
	ClearTaint      bool                `json:"clear_taint,omitempty"`
	HITLCard        *HITLCard           `json:"hitl_card,omitempty"`
	TimeoutSec      int                 `json:"timeout_sec,omitempty"`
	DockerRequest   *DockerExecRequest  `json:"docker_request,omitempty"`
	Audit           *AuditRecord        `json:"audit,omitempty"`
	AuditSync       bool                `json:"audit_sync,omitempty"`
	Observation     *ObservationInput   `json:"observation,omitempty"`
	SinceUnixMs     int64               `json:"since_unix_ms,omitempty"`
	ApprovalID      string              `json:"approval_id,omitempty"`
	Decision        string              `json:"decision,omitempty"`
	MaxCalls        int                 `json:"max_calls,omitempty"`
	TTLSec          int                 `json:"ttl_sec,omitempty"`
	AuditFilter     *AuditQueryFilter   `json:"audit_filter,omitempty"`
}

// Response represents a line-JSON control-plane response returned by the daemon.
type Response struct {
	ID                string              `json:"id"`
	OK                bool                `json:"ok"`
	Error             string              `json:"error,omitempty"`
	Code              string              `json:"code,omitempty"`
	LaunchURL         string              `json:"launch_url,omitempty"`
	Killed            bool                `json:"killed,omitempty"`
	TerminatedTrees   int                 `json:"terminated_trees,omitempty"`
	DaemonPID         int                 `json:"daemon_pid,omitempty"`
	PinResults        []PinRecord         `json:"pin_results,omitempty"`
	UpdatedCount      int                 `json:"updated_count,omitempty"`
	Consumed          bool                `json:"consumed,omitempty"`
	LeaseID           string              `json:"lease_id,omitempty"`
	RemainingCalls    int                 `json:"remaining_calls,omitempty"`
	Approved          bool                `json:"approved,omitempty"`
	Decision          string              `json:"decision,omitempty"`
	ApprovalID        string              `json:"approval_id,omitempty"`
	EffectiveMaxCalls int                 `json:"effective_max_calls,omitempty"`
	TaintState        *TaintState         `json:"taint_state,omitempty"`
	DockerResult      *DockerExecResult   `json:"docker_result,omitempty"`
	AuditSeq          int64               `json:"audit_seq,omitempty"`
	AuditEntryHash    string              `json:"audit_entry_hash,omitempty"`
	Observations      []ObservationRecord `json:"observations,omitempty"`
	PendingHITL       []HITLCard          `json:"pending_hitl,omitempty"`
	TaintedSessions   []TaintState        `json:"tainted_sessions,omitempty"`
	AuditRecords      []AuditRecord       `json:"audit_records,omitempty"`
	AuditTotal        int64               `json:"audit_total,omitempty"`
	AuditHasMore      bool                `json:"audit_has_more,omitempty"`
	Reloaded          bool                `json:"reloaded,omitempty"`
}

// Event represents an asynchronous push notification delivered on a subscribe connection.
type Event struct {
	Type       string      `json:"type"`
	Event      string      `json:"event"`
	Reason     string      `json:"reason,omitempty"`
	SessionID  string      `json:"session_id,omitempty"`
	ServerID   string      `json:"server_id,omitempty"`
	ToolName   string      `json:"tool_name,omitempty"`
	TaintState *TaintState `json:"taint_state,omitempty"`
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
	switch e.Code {
	case CodePermissionDenied:
		return ErrPermissionDenied
	case CodeAuditUnavailable:
		return ErrAuditUnavailable
	default:
		return nil
	}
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
// 2. WARDCAGE_STATE_DIR environment variable
// 3. ~/.wardcage via config.ResolveStateDir
func ResolveStateDir(override string) (string, error) {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return filepath.Clean(trimmed), nil
	}
	if envDir, ok := os.LookupEnv(EnvStateDir); ok && strings.TrimSpace(envDir) != "" {
		return filepath.Clean(envDir), nil
	}
	return config.ResolveStateDir("")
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

// RuntimeInfoPath returns the path to <stateDir>/runtime.json.
func RuntimeInfoPath(stateDir string) string {
	return filepath.Join(filepath.Clean(stateDir), RuntimeInfoFileName)
}

// WriteRuntimeInfo atomically persists runtime.json with 0600 permissions inside stateDir.
func WriteRuntimeInfo(stateDir string, info RuntimeInfo) error {
	if err := EnsureStateDir(stateDir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal runtime info: %w", err)
	}
	data = append(data, '\n')

	target := RuntimeInfoPath(stateDir)
	tmp, err := os.CreateTemp(filepath.Dir(target), "runtime-*.json.tmp")
	if err != nil {
		return fmt.Errorf("create temp runtime info: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp runtime info: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp runtime info: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp runtime info: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("rename runtime info to %q: %w", target, err)
	}
	if err := os.Chmod(target, 0o600); err != nil {
		return fmt.Errorf("chmod runtime info %q: %w", target, err)
	}
	cleanup = false
	return nil
}

// ReadRuntimeInfo reads and parses <stateDir>/runtime.json.
func ReadRuntimeInfo(stateDir string) (RuntimeInfo, error) {
	if strings.TrimSpace(stateDir) == "" {
		return RuntimeInfo{}, errors.New("state directory cannot be empty")
	}
	data, err := os.ReadFile(RuntimeInfoPath(stateDir))
	if err != nil {
		return RuntimeInfo{}, err
	}
	var info RuntimeInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return RuntimeInfo{}, fmt.Errorf("parse runtime info: %w", err)
	}
	return info, nil
}

// RemoveRuntimeInfo removes <stateDir>/runtime.json best-effort. When expectedPID > 0,
// it only removes the file if its recorded PID matches expectedPID.
func RemoveRuntimeInfo(stateDir string, expectedPID int) error {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	target := RuntimeInfoPath(stateDir)
	if expectedPID > 0 {
		info, err := ReadRuntimeInfo(stateDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return nil
		}
		if info.PID != 0 && info.PID != expectedPID {
			return nil
		}
	}
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
