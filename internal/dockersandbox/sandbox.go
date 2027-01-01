package dockersandbox

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
)

const (
	DefaultImage       = "alpine:3.20"
	DefaultUser        = "10001:10001"
	DefaultNetworkMode = "none"
	DefaultPidsLimit   = int64(64)
	DefaultMemoryBytes = int64(256 * 1024 * 1024) // 256 MiB
	DefaultNanoCPUs    = int64(1_000_000_000)     // 1 vCPU
	DefaultNofileLimit = int64(1024)
	DefaultTmpfsPath   = "/tmp"
	DefaultTmpfsOpts   = "rw,noexec,nosuid,size=64m"
)

// DockerUlimit represents a Docker Engine HostConfig.Ulimits entry.
type DockerUlimit struct {
	Name string `json:"Name"`
	Soft int64  `json:"Soft"`
	Hard int64  `json:"Hard"`
}

// SandboxRequest describes a containerized command execution request under M4 Layer 3.
type SandboxRequest struct {
	Image         string
	Command       []string
	Env           []string
	WorkDir       string
	AllowedRoots  []string
	TimeoutMs     int
	ContainerName string
	ReadOnlyRoot  *bool
	Network       string
	MemoryMB      int
	Memory        string
	PidsLimit     int
	NanoCPUs      int64
	MemorySwap    int64
	NofileLimit   int64
	DockerOptions config.DockerOptionsConfig
	OnStarted     func(ctx context.Context, containerID string) error
}

// SandboxResult contains the output and metadata from a Docker sandbox execution.
type SandboxResult struct {
	ExitCode    int    `json:"exit_code"`
	Stdout      string `json:"stdout"`
	Stderr      string `json:"stderr"`
	ContainerID string `json:"container_id,omitempty"`
	TimedOut    bool   `json:"timed_out,omitempty"`
	DurationMs  int64  `json:"duration_ms"`
}

// DockerCreatePayload mirrors the Docker Engine `POST /containers/create` request payload.
type DockerCreatePayload struct {
	Image        string     `json:"Image"`
	Cmd          []string   `json:"Cmd,omitempty"`
	Env          []string   `json:"Env,omitempty"`
	User         string     `json:"User"`
	WorkingDir   string     `json:"WorkingDir,omitempty"`
	AttachStdout bool       `json:"AttachStdout"`
	AttachStderr bool       `json:"AttachStderr"`
	Tty          bool       `json:"Tty"`
	HostConfig   HostConfig `json:"HostConfig"`
}

// HostConfig enforces M4 Layer 3 minimal-privilege container constraints.
type HostConfig struct {
	Binds          []string          `json:"Binds,omitempty"`
	NetworkMode    string            `json:"NetworkMode"`
	ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
	Tmpfs          map[string]string `json:"Tmpfs"`
	CapDrop        []string          `json:"CapDrop"`
	SecurityOpt    []string          `json:"SecurityOpt"`
	PidsLimit      int64             `json:"PidsLimit"`
	Memory         int64             `json:"Memory"`
	MemorySwap     int64             `json:"MemorySwap"`
	NanoCpus       int64             `json:"NanoCpus"`
	Ulimits        []DockerUlimit    `json:"Ulimits,omitempty"`
}

// ParseMemoryBytes parses Docker-style memory strings such as "256m", "512MiB", "1g", or "268435456".
func ParseMemoryBytes(raw string) (int64, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, errors.New("empty memory specification")
	}

	var multiplier int64 = 1
	numPart := s
	switch {
	case strings.HasSuffix(s, "gib"):
		multiplier = 1024 * 1024 * 1024
		numPart = strings.TrimSuffix(s, "gib")
	case strings.HasSuffix(s, "gb"):
		multiplier = 1024 * 1024 * 1024
		numPart = strings.TrimSuffix(s, "gb")
	case strings.HasSuffix(s, "g"):
		multiplier = 1024 * 1024 * 1024
		numPart = strings.TrimSuffix(s, "g")
	case strings.HasSuffix(s, "mib"):
		multiplier = 1024 * 1024
		numPart = strings.TrimSuffix(s, "mib")
	case strings.HasSuffix(s, "mb"):
		multiplier = 1024 * 1024
		numPart = strings.TrimSuffix(s, "mb")
	case strings.HasSuffix(s, "m"):
		multiplier = 1024 * 1024
		numPart = strings.TrimSuffix(s, "m")
	case strings.HasSuffix(s, "kib"):
		multiplier = 1024
		numPart = strings.TrimSuffix(s, "kib")
	case strings.HasSuffix(s, "kb"):
		multiplier = 1024
		numPart = strings.TrimSuffix(s, "kb")
	case strings.HasSuffix(s, "k"):
		multiplier = 1024
		numPart = strings.TrimSuffix(s, "k")
	case strings.HasSuffix(s, "b"):
		multiplier = 1
		numPart = strings.TrimSuffix(s, "b")
	}

	numPart = strings.TrimSpace(numPart)
	val, err := strconv.ParseInt(numPart, 10, 64)
	if err != nil || val <= 0 {
		return 0, fmt.Errorf("invalid memory specification %q", raw)
	}
	if val > (1<<62)/multiplier {
		return 0, fmt.Errorf("memory specification %q overflows int64", raw)
	}
	return val * multiplier, nil
}

func resolveDockerUser(configured string) (string, error) {
	trimmed := strings.TrimSpace(configured)
	if trimmed != "" {
		if strings.ContainsAny(trimmed, "\r\n\x00 \t") {
			return "", fmt.Errorf("dockersandbox: invalid user %q", configured)
		}
		return trimmed, nil
	}
	if runtime.GOOS == "linux" && os.Getuid() > 0 {
		return fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), nil
	}
	return DefaultUser, nil
}

// BuildCreatePayload builds a hardened DockerCreatePayload enforcing all M4 Layer 3 security baselines.
func BuildCreatePayload(req SandboxRequest) (DockerCreatePayload, error) {
	if len(req.Command) == 0 || strings.TrimSpace(req.Command[0]) == "" {
		return DockerCreatePayload{}, errors.New("dockersandbox: command must be non-empty")
	}

	image := strings.TrimSpace(req.Image)
	if image == "" {
		image = strings.TrimSpace(req.DockerOptions.Image)
	}
	if image == "" {
		image = DefaultImage
	}

	readOnlyRoot := true
	if req.ReadOnlyRoot != nil {
		readOnlyRoot = *req.ReadOnlyRoot
	}

	networkMode := strings.TrimSpace(req.Network)
	if networkMode == "" {
		networkMode = strings.TrimSpace(req.DockerOptions.Network)
	}
	if networkMode == "" {
		networkMode = DefaultNetworkMode
	}

	pidsLimit := DefaultPidsLimit
	if req.PidsLimit > 0 {
		pidsLimit = int64(req.PidsLimit)
	} else if req.DockerOptions.PidsLimit > 0 {
		pidsLimit = int64(req.DockerOptions.PidsLimit)
	}

	memoryBytes := DefaultMemoryBytes
	switch {
	case strings.TrimSpace(req.Memory) != "":
		parsed, err := ParseMemoryBytes(req.Memory)
		if err != nil {
			return DockerCreatePayload{}, err
		}
		memoryBytes = parsed
	case req.MemoryMB > 0:
		memoryBytes = int64(req.MemoryMB) * 1024 * 1024
	case strings.TrimSpace(req.DockerOptions.Memory) != "":
		parsed, err := ParseMemoryBytes(req.DockerOptions.Memory)
		if err != nil {
			return DockerCreatePayload{}, err
		}
		memoryBytes = parsed
	case req.DockerOptions.MemoryMB > 0:
		memoryBytes = int64(req.DockerOptions.MemoryMB) * 1024 * 1024
	}

	nanoCPUs := DefaultNanoCPUs
	switch {
	case req.NanoCPUs > 0:
		nanoCPUs = req.NanoCPUs
	case req.DockerOptions.NanoCPUs > 0:
		nanoCPUs = req.DockerOptions.NanoCPUs
	case req.DockerOptions.CPUs > 0:
		derived := int64(math.Round(req.DockerOptions.CPUs * 1_000_000_000))
		if derived > 0 {
			nanoCPUs = derived
		}
	}

	memorySwap := memoryBytes
	switch {
	case req.MemorySwap > 0:
		memorySwap = req.MemorySwap
	case req.DockerOptions.MemorySwap > 0:
		memorySwap = req.DockerOptions.MemorySwap
	}

	nofileLimit := DefaultNofileLimit
	switch {
	case req.NofileLimit > 0:
		nofileLimit = req.NofileLimit
	case req.DockerOptions.NofileLimit > 0:
		nofileLimit = req.DockerOptions.NofileLimit
	}

	effectiveRoots := req.AllowedRoots
	if len(effectiveRoots) == 0 && len(req.DockerOptions.AllowedRoots) > 0 {
		effectiveRoots = req.DockerOptions.AllowedRoots
	}

	binds, err := buildWorkspaceBinds(effectiveRoots)
	if err != nil {
		return DockerCreatePayload{}, err
	}

	workingDir := ""
	if strings.TrimSpace(req.WorkDir) != "" {
		translatedWD, err := TranslateHostWorkDir(req.WorkDir, effectiveRoots)
		if err != nil {
			return DockerCreatePayload{}, err
		}
		workingDir = translatedWD
	}

	cmdCopy := make([]string, len(req.Command))
	copy(cmdCopy, req.Command)

	var envCopy []string
	if len(req.Env) > 0 {
		envCopy = make([]string, len(req.Env))
		copy(envCopy, req.Env)
	}

	user, err := resolveDockerUser(req.DockerOptions.User)
	if err != nil {
		return DockerCreatePayload{}, err
	}

	return DockerCreatePayload{
		Image:        image,
		Cmd:          cmdCopy,
		Env:          envCopy,
		User:         user,
		WorkingDir:   workingDir,
		AttachStdout: true,
		AttachStderr: true,
		Tty:          false,
		HostConfig: HostConfig{
			Binds:          binds,
			NetworkMode:    networkMode,
			ReadonlyRootfs: readOnlyRoot,
			Tmpfs: map[string]string{
				DefaultTmpfsPath: DefaultTmpfsOpts,
			},
			CapDrop:     []string{"ALL"},
			SecurityOpt: []string{"no-new-privileges:true"},
			PidsLimit:   pidsLimit,
			Memory:      memoryBytes,
			MemorySwap:  memorySwap,
			NanoCpus:    nanoCPUs,
			Ulimits: []DockerUlimit{
				{
					Name: "nofile",
					Soft: nofileLimit,
					Hard: nofileLimit,
				},
			},
		},
	}, nil
}

type workspaceBindEntry struct {
	hostBind      string
	normMatchPath string
	containerDir  string
	isWindows     bool
}

func buildWorkspaceBindEntries(roots []string) ([]workspaceBindEntry, error) {
	if len(roots) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(roots))
	var entries []workspaceBindEntry
	winIdx := 0

	for _, raw := range roots {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if isWindowsDrivePath(trimmed) {
			hostBind, normSlash, isDriveRoot, err := cleanWindowsDrivePath(trimmed)
			if err != nil {
				return nil, err
			}
			if isDriveRoot {
				return nil, fmt.Errorf("dockersandbox: refusing to bind drive root %q", trimmed)
			}
			key := strings.ToLower(normSlash)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			target := "/workspace"
			if winIdx > 0 {
				target = fmt.Sprintf("/workspace/root_%d", winIdx)
			}
			winIdx++
			entries = append(entries, workspaceBindEntry{
				hostBind:      hostBind,
				normMatchPath: normSlash,
				containerDir:  target,
				isWindows:     true,
			})
			continue
		}

		if strings.Contains(trimmed, `\`) || !strings.HasPrefix(trimmed, "/") {
			return nil, fmt.Errorf("dockersandbox: allowed workspace root %q must be an absolute path", raw)
		}
		clean := path.Clean(trimmed)
		if clean == "/" {
			return nil, errors.New("dockersandbox: refusing to bind host filesystem root /")
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		entries = append(entries, workspaceBindEntry{
			hostBind:      clean,
			normMatchPath: clean,
			containerDir:  clean,
			isWindows:     false,
		})
	}

	return entries, nil
}

func buildWorkspaceBinds(roots []string) ([]string, error) {
	entries, err := buildWorkspaceBindEntries(roots)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}
	binds := make([]string, 0, len(entries))
	for _, entry := range entries {
		binds = append(binds, fmt.Sprintf("%s:%s:rw", entry.hostBind, entry.containerDir))
	}
	return binds, nil
}

// TranslateHostWorkDir maps a host workDir into its mounted POSIX container path
// against allowedRoots using OS-independent Windows and POSIX path cleaning.
func TranslateHostWorkDir(workDir string, allowedRoots []string) (string, error) {
	trimmed := strings.TrimSpace(workDir)
	if trimmed == "" {
		return "", nil
	}

	entries, err := buildWorkspaceBindEntries(allowedRoots)
	if err != nil {
		return "", err
	}
	if len(entries) == 0 {
		return "", fmt.Errorf("dockersandbox: work_dir %q is outside allowed workspace roots", workDir)
	}

	if isWindowsDrivePath(trimmed) {
		_, normWD, isRoot, err := cleanWindowsDrivePath(trimmed)
		if err != nil {
			return "", err
		}
		if isRoot {
			return "", fmt.Errorf("dockersandbox: refusing drive root work_dir %q", workDir)
		}
		lowerWD := strings.ToLower(normWD)
		bestLen := -1
		translated := ""
		for _, entry := range entries {
			if !entry.isWindows {
				continue
			}
			lowerRoot := strings.ToLower(entry.normMatchPath)
			if lowerWD == lowerRoot {
				if len(lowerRoot) > bestLen {
					bestLen = len(lowerRoot)
					translated = entry.containerDir
				}
				continue
			}
			if strings.HasPrefix(lowerWD, lowerRoot+"/") {
				if len(lowerRoot) > bestLen {
					bestLen = len(lowerRoot)
					rel := normWD[len(lowerRoot)+1:]
					translated = path.Clean(entry.containerDir + "/" + rel)
				}
			}
		}
		if translated == "" {
			return "", fmt.Errorf("dockersandbox: work_dir %q is outside allowed workspace roots", workDir)
		}
		return translated, nil
	}

	if strings.Contains(trimmed, `\`) || !strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("dockersandbox: work_dir %q must be an absolute path", workDir)
	}
	cleanWD := path.Clean(trimmed)
	if cleanWD == "/" {
		return "", errors.New("dockersandbox: refusing root work_dir /")
	}
	for _, entry := range entries {
		if entry.isWindows {
			continue
		}
		if cleanWD == entry.normMatchPath || strings.HasPrefix(cleanWD, entry.normMatchPath+"/") {
			return cleanWD, nil
		}
	}
	return "", fmt.Errorf("dockersandbox: work_dir %q is outside allowed workspace roots", workDir)
}

func cleanWindowsDrivePath(raw string) (hostBindPath string, normSlashPath string, isDriveRoot bool, err error) {
	s := strings.TrimSpace(raw)
	if !isWindowsDrivePath(s) {
		return "", "", false, fmt.Errorf("dockersandbox: %q is not a Windows drive path", raw)
	}
	drive := s[:2]
	rest := strings.ReplaceAll(s[2:], `\`, "/")
	if rest == "" || rest[0] != '/' {
		return "", "", false, fmt.Errorf("dockersandbox: Windows path %q must be drive-absolute", raw)
	}
	cleanedRest := path.Clean(rest)
	if cleanedRest == "/" {
		return drive + `\`, strings.ToLower(drive) + "/", true, nil
	}
	hostBindPath = drive + strings.ReplaceAll(cleanedRest, "/", `\`)
	normSlashPath = strings.ToLower(drive) + cleanedRest
	return hostBindPath, normSlashPath, false, nil
}

func isWindowsDrivePath(p string) bool {
	if len(p) < 2 {
		return false
	}
	c := p[0]
	return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && p[1] == ':'
}

// Runner executes commands inside hardened ephemeral Docker containers.
type Runner struct {
	client *Client
}

// NewRunner creates a Runner backed by the given Docker Engine client.
func NewRunner(client *Client) *Runner {
	return &Runner{client: client}
}

// Run creates, starts, waits on, captures logs from, and cleans up an isolated Docker container.
// On timeout_ms expiry, Run forcibly kills (SIGKILL) and deletes the container using a non-canceled
// cleanup context and returns TimedOut=true with zero leftover containers.
func (r *Runner) Run(ctx context.Context, req SandboxRequest) (*SandboxResult, error) {
	if r == nil || r.client == nil {
		return nil, errors.New("dockersandbox: runner client is nil")
	}

	payload, err := BuildCreatePayload(req)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	containerID, err := r.client.CreateContainer(ctx, req.ContainerName, payload)
	if err != nil {
		if IsNotFound(err) {
			if req.DockerOptions.AutoPull {
				if pullErr := r.client.PullImage(ctx, payload.Image); pullErr != nil {
					return nil, fmt.Errorf("docker auto_pull image %q failed: %w", payload.Image, pullErr)
				}
				containerID, err = r.client.CreateContainer(ctx, req.ContainerName, payload)
				if err != nil {
					return nil, err
				}
			} else {
				return nil, fmt.Errorf("docker image %q not found locally; run `docker pull %s` or set `sandbox.docker_options.auto_pull: true`: %w", payload.Image, payload.Image, err)
			}
		} else {
			return nil, err
		}
	}

	cleanupContainer := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		delErr := r.client.DeleteContainer(cleanupCtx, containerID, true)
		if delErr != nil && !IsNotFound(delErr) {
			return delErr
		}
		return nil
	}

	killAndCleanup := func() (string, string, error) {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()

		killErr := r.client.KillContainer(cleanupCtx, containerID, "SIGKILL")
		if killErr != nil && !IsNotFound(killErr) && !IsConflict(killErr) {
			// Best-effort force delete even if kill failed
			_ = r.client.DeleteContainer(cleanupCtx, containerID, true)
			return "", "", killErr
		}
		stdout, stderr, _ := r.client.ContainerLogs(cleanupCtx, containerID, payload.Tty)
		delErr := r.client.DeleteContainer(cleanupCtx, containerID, true)
		if delErr != nil && !IsNotFound(delErr) {
			return stdout, stderr, delErr
		}
		return stdout, stderr, nil
	}

	if err := r.client.StartContainer(ctx, containerID); err != nil {
		_ = cleanupContainer()
		return nil, err
	}

	if req.OnStarted != nil {
		if err := req.OnStarted(ctx, containerID); err != nil {
			_, _, _ = killAndCleanup()
			return nil, err
		}
	}

	var (
		waitCtx    context.Context
		cancelWait context.CancelFunc
	)
	if req.TimeoutMs > 0 {
		waitCtx, cancelWait = context.WithTimeout(ctx, time.Duration(req.TimeoutMs)*time.Millisecond)
	} else {
		waitCtx, cancelWait = context.WithCancel(ctx)
	}
	defer cancelWait()

	exitCode, waitErr := r.client.WaitContainer(waitCtx, containerID)
	if waitErr != nil {
		if req.TimeoutMs > 0 && errors.Is(waitCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			stdout, stderr, cleanupErr := killAndCleanup()
			if cleanupErr != nil {
				return nil, fmt.Errorf("docker timeout cleanup failed: %w", cleanupErr)
			}
			return &SandboxResult{
				ExitCode:    -1,
				Stdout:      stdout,
				Stderr:      stderr,
				ContainerID: containerID,
				TimedOut:    true,
				DurationMs:  time.Since(start).Milliseconds(),
			}, nil
		}
		_, _, _ = killAndCleanup()
		return nil, waitErr
	}

	cleanupCtx, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancelCleanup()

	stdout, stderr, logErr := r.client.ContainerLogs(cleanupCtx, containerID, payload.Tty)
	delErr := r.client.DeleteContainer(cleanupCtx, containerID, true)
	if delErr != nil && !IsNotFound(delErr) {
		return nil, delErr
	}
	if logErr != nil {
		return nil, logErr
	}

	return &SandboxResult{
		ExitCode:    exitCode,
		Stdout:      stdout,
		Stderr:      stderr,
		ContainerID: containerID,
		TimedOut:    false,
		DurationMs:  time.Since(start).Milliseconds(),
	}, nil
}
