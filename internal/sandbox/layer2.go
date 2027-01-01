package sandbox

import (
	"context"
	"io"
)

const (
	// ShimFD is the inherited file descriptor number (ExtraFiles[0]) used on Linux
	// to pass JSON-encoded Layer2Config to the __sandbox-shim re-exec child.
	ShimFD = 3

	// DefaultNofileLimit is the default RLIMIT_NOFILE limit for Layer 2 children.
	DefaultNofileLimit = 1024
	// DefaultNprocLimit is the default RLIMIT_NPROC floor for Layer 2 children.
	DefaultNprocLimit = 64
	// DefaultMemoryLimitBytes is the default 512 MiB physical/job memory limit (Linux Cgroup v2).
	DefaultMemoryLimitBytes = 512 * 1024 * 1024
	// DefaultWindowsMemoryLimitBytes is the default 1024 MiB Windows JobObject memory limit.
	DefaultWindowsMemoryLimitBytes = 1024 * 1024 * 1024
)

// Layer2Config configures OS-level Layer 2 lightweight process isolation.
type Layer2Config struct {
	Mode                string   `json:"mode,omitempty"` // "" or "os" -> enabled; "none" -> disabled
	WriteTokenFile      bool     `json:"write_token_file,omitempty"`
	RequireDirIsolation bool     `json:"require_dir_isolation,omitempty"`
	AllowedRoots        []string `json:"allowed_roots,omitempty"`
	StateDir            string   `json:"state_dir,omitempty"`
	IsolatedHome        string   `json:"isolated_home,omitempty"`
	LowIntegrity        bool     `json:"low_integrity,omitempty"`
	MemoryLimitMB       int      `json:"memory_limit_mb,omitempty"`
	NofileLimit         uint64   `json:"nofile_limit,omitempty"`
	NprocLimit          uint64   `json:"nproc_limit,omitempty"`
	StrictNproc         bool     `json:"strict_nproc,omitempty"`
	MemoryLimitBytes    uint64   `json:"memory_limit_bytes,omitempty"`
	JobMemoryLimitBytes uint64   `json:"job_memory_limit_bytes,omitempty"`
	DisableCgroups      bool     `json:"disable_cgroups,omitempty"`
	EnableSeatbelt      bool     `json:"enable_seatbelt,omitempty"`
	RestrictNetwork     bool     `json:"restrict_network,omitempty"`
	RequireNetIsolation bool     `json:"require_net_isolation,omitempty"`
	AllowedNetPorts     []uint16 `json:"allowed_net_ports,omitempty"`
	CPULimitSec         uint64   `json:"cpu_limit_sec,omitempty"`
}

func (c Layer2Config) enabled() bool {
	return c.Mode != "none"
}

// ProcessOptions configures StartProcess for Layer 2 managed subprocess execution.
type ProcessOptions struct {
	Command string
	Args    []string
	Env     []string
	Dir     string
	Stdin   io.Reader // nil -> creates pipe accessible via ManagedProcess.Stdin()
	Stdout  io.Writer // nil -> creates pipe accessible via ManagedProcess.Stdout()
	Stderr  io.Writer // nil -> defaults to os.Stderr
	Layer2  Layer2Config
}

// StartProcess spawns a subprocess inside Layer 2 OS lightweight isolation.
func StartProcess(ctx context.Context, opts ProcessOptions) (*ManagedProcess, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return startProcessOS(ctx, opts)
}

// ApplySelfLayer2 applies Layer 2 OS constraints (PR_SET_NO_NEW_PRIVS, Landlock LSM,
// resource limits, never RLIMIT_AS) to the calling process on Linux.
// On Windows and Darwin it is a safe no-op returning nil.
func ApplySelfLayer2(cfg Layer2Config) error {
	return applySelfLayer2OS(cfg, nil)
}

// RunSelfLayer2Shim parses --shim-fd=<N> and target command after "--", applies
// Layer 2 constraints from the inherited pipe FD, closes the FD, and execs the target
// on Linux with zero shim environment variables.
func RunSelfLayer2Shim(args []string) error {
	return runSelfLayer2ShimOS(args)
}
