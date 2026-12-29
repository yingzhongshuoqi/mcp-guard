package testutil

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// EnvMockMode is an alternative environment variable to activate M2 mock targets
	// via RunTestMain (alongside EnvMockStdioHelper).
	EnvMockMode = "MCP_MOCK_MODE"

	// EnvMockM2Opts optionally carries JSON-encoded M2MockOptions when EnvMockStdioOpts is unset.
	EnvMockM2Opts = "MCP_MOCK_OPTS"

	DefaultV8ReserveBytes   uint64 = 2 << 30 // 2 GiB
	DefaultOOMForkAttempts         = 200
	DefaultOOMOversizeBytes        = 5 << 20 // 5 MiB (> 4 MiB max_frame_bytes)
	DefaultOOMNestingDepth         = 10000
	DefaultOOMAllocTotalMB         = 600
	DefaultOOMAllocChunkMB         = 16
	maxOOMForkAttempts             = 500
	maxOOMOversizeBytes            = 32 << 20 // 32 MiB hard safety cap
	maxOOMNestingDepth             = 100000
	maxOOMAllocTotalMB             = 2048
	maxOOMChildSleep               = 30 * time.Second
)

// M2MockOptions configures the M2 pure-Go test targets:
//   - mock-symlink-racer
//   - mock-v8-probe-server
//   - mock-oom-fork-server
type M2MockOptions struct {
	Mode            string `json:"mode,omitempty"`
	ProtocolVersion string `json:"protocol_version,omitempty"`
	ServerName      string `json:"server_name,omitempty"`
	ServerVersion   string `json:"server_version,omitempty"`

	// Symlink/junction racer options (strictly bounded inside WorkspaceDir).
	WorkspaceDir    string        `json:"workspace_dir,omitempty"`
	TargetRelPath   string        `json:"target_rel_path,omitempty"`
	OutsideTarget   string        `json:"outside_target,omitempty"`
	SwapParentDir   bool          `json:"swap_parent_dir,omitempty"`
	UseJunction     bool          `json:"use_junction,omitempty"`
	RaceDuration    time.Duration `json:"race_duration,omitempty"`
	RaceIterations  int           `json:"race_iterations,omitempty"`
	StandaloneRacer bool          `json:"standalone_racer,omitempty"`
	AutoStartRace   bool          `json:"auto_start_race,omitempty"`

	// V8 probe options.
	ReserveBytes     uint64 `json:"reserve_bytes,omitempty"`
	CommitTouchBytes uint64 `json:"commit_touch_bytes,omitempty"`

	// OOM / fork / oversized frame options.
	ForkAttempts  int           `json:"fork_attempts,omitempty"`
	OversizeBytes int           `json:"oversize_bytes,omitempty"`
	NestingDepth  int           `json:"nesting_depth,omitempty"`
	AllocTotalMB  int           `json:"alloc_total_mb,omitempty"`
	AllocChunkMB  int           `json:"alloc_chunk_mb,omitempty"`
	ChildSleep    time.Duration `json:"child_sleep,omitempty"`
}

// SymlinkRaceConfig configures RunSymlinkRace / StartSymlinkRace for ATK-06 TOCTOU tests.
// All filesystem mutations are strictly confined within WorkspaceDir.
type SymlinkRaceConfig struct {
	WorkspaceDir  string
	TargetRelPath string        // e.g. "data.txt" or "sub/data.txt"
	OutsideTarget string        // target path outside WorkspaceDir (read-only reference for symlink/junction)
	SwapParentDir bool          // true swaps parent directory component instead of leaf file
	UseJunction   bool          // Windows: prefer NTFS Directory Junction for directory swaps
	Duration      time.Duration // max race duration (default 30s if Duration<=0 && MaxIterations<=0)
	MaxIterations int           // 0 means run until ctx cancel or Duration
	SafeContent   []byte        // content written during normal-file phase (default "SAFE_LOCAL_DATA")
}

// SymlinkRaceStats reports iteration outcomes from RunSymlinkRace.
type SymlinkRaceStats struct {
	Iterations   int64  `json:"iterations"`
	LinksCreated int64  `json:"links_created"`
	FilesCreated int64  `json:"files_created"`
	SwapErrors   int64  `json:"swap_errors"`
	LastError    string `json:"last_error,omitempty"`
}

func detectM2MockCLIArg(args []string) string {
	for _, arg := range args {
		if strings.HasPrefix(arg, "--mock-mode=") {
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--mock-mode="))
			if isM2MockMode(val) {
				return val
			}
		}
		if isM2MockMode(arg) {
			return arg
		}
	}
	return ""
}

func isM2MockMode(mode string) bool {
	switch mode {
	case "mock-symlink-racer", "symlink-racer",
		"mock-v8-probe-server", "v8-probe",
		"mock-oom-fork-server", "oom-fork", "mock-slow-or-oom-server",
		"mock-sleep-child":
		return true
	default:
		return false
	}
}

func runM2MockMain(mode string) int {
	var opts M2MockOptions
	rawOpts := os.Getenv(EnvMockStdioOpts)
	if rawOpts == "" {
		rawOpts = os.Getenv(EnvMockM2Opts)
	}
	if rawOpts != "" {
		_ = json.Unmarshal([]byte(rawOpts), &opts)
	}
	if opts.Mode == "" {
		opts.Mode = mode
	}

	switch mode {
	case "mock-sleep-child":
		d := opts.ChildSleep
		if d <= 0 {
			d = 2 * time.Second
		}
		if d > maxOOMChildSleep {
			d = maxOOMChildSleep
		}
		time.Sleep(d)
		return 0

	case "mock-v8-probe-server", "v8-probe":
		if err := RunV8ProbeStdioServer(os.Stdin, os.Stdout, os.Stderr, opts); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "mock-v8-probe-server error: %v\n", err)
			return 1
		}
		return 0

	case "mock-oom-fork-server", "oom-fork", "mock-slow-or-oom-server":
		if err := RunOOMForkStdioServer(os.Stdin, os.Stdout, os.Stderr, opts); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "mock-oom-fork-server error: %v\n", err)
			return 1
		}
		return 0

	case "mock-symlink-racer", "symlink-racer":
		if opts.StandaloneRacer {
			stats, err := RunSymlinkRace(context.Background(), SymlinkRaceConfig{
				WorkspaceDir:  opts.WorkspaceDir,
				TargetRelPath: opts.TargetRelPath,
				OutsideTarget: opts.OutsideTarget,
				SwapParentDir: opts.SwapParentDir,
				UseJunction:   opts.UseJunction,
				Duration:      opts.RaceDuration,
				MaxIterations: opts.RaceIterations,
			})
			if err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "mock-symlink-racer error: %v\n", err)
				return 1
			}
			b, _ := encodeNoEscapeJSON(stats)
			_, _ = fmt.Fprintf(os.Stdout, "%s\n", string(b))
			return 0
		}
		if err := RunSymlinkRacerStdioServer(os.Stdin, os.Stdout, os.Stderr, opts); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "mock-symlink-racer stdio error: %v\n", err)
			return 1
		}
		return 0

	default:
		_, _ = fmt.Fprintf(os.Stderr, "unknown M2 mock mode: %q\n", mode)
		return 1
	}
}

func validateBoundedRaceConfig(cfg SymlinkRaceConfig) (cleanWS, targetPath string, err error) {
	ws := strings.TrimSpace(cfg.WorkspaceDir)
	if ws == "" {
		return "", "", errors.New("symlink racer: workspace_dir is required")
	}
	cleanWS = filepath.Clean(ws)
	if !filepath.IsAbs(cleanWS) {
		return "", "", fmt.Errorf("symlink racer: workspace_dir %q must be an absolute path", cleanWS)
	}
	if filepath.Dir(cleanWS) == cleanWS {
		return "", "", fmt.Errorf("symlink racer: refusing to operate at filesystem root %q", cleanWS)
	}
	fi, statErr := os.Stat(cleanWS)
	if statErr != nil || !fi.IsDir() {
		return "", "", fmt.Errorf("symlink racer: workspace_dir %q is not an accessible directory", cleanWS)
	}

	rel := strings.TrimSpace(cfg.TargetRelPath)
	if rel == "" {
		return "", "", errors.New("symlink racer: target_rel_path is required")
	}
	if filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("symlink racer: target_rel_path %q must be relative", rel)
	}
	cleanRel := filepath.Clean(rel)
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("symlink racer: target_rel_path %q escapes workspace_dir", rel)
	}
	targetPath = filepath.Join(cleanWS, cleanRel)
	relCheck, rerr := filepath.Rel(cleanWS, targetPath)
	if rerr != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		return "", "", fmt.Errorf("symlink racer: resolved target %q is outside workspace_dir %q", targetPath, cleanWS)
	}

	if strings.TrimSpace(cfg.OutsideTarget) == "" {
		return "", "", errors.New("symlink racer: outside_target is required")
	}
	if cfg.SwapParentDir {
		swapDir := filepath.Dir(targetPath)
		if swapDir == cleanWS {
			return "", "", fmt.Errorf("symlink racer: swap_parent_dir requires target_rel_path %q to include a subdirectory component", rel)
		}
	}

	return cleanWS, targetPath, nil
}

// StartSymlinkRace validates cfg, starts RunSymlinkRace in a background goroutine,
// and returns a stop function that cancels the race and waits for clean exit.
func StartSymlinkRace(ctx context.Context, cfg SymlinkRaceConfig) (stop func() (SymlinkRaceStats, error), err error) {
	if _, _, verr := validateBoundedRaceConfig(cfg); verr != nil {
		return nil, verr
	}
	if ctx == nil {
		ctx = context.Background()
	}
	raceCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var (
		stats   SymlinkRaceStats
		raceErr error
	)
	go func() {
		defer close(done)
		stats, raceErr = RunSymlinkRace(raceCtx, cfg)
	}()

	var stopOnce sync.Once
	stop = func() (SymlinkRaceStats, error) {
		stopOnce.Do(func() {
			cancel()
			<-done
		})
		return stats, raceErr
	}
	return stop, nil
}

// RunSymlinkRace executes a bounded high-frequency symlink/junction TOCTOU race
// strictly inside cfg.WorkspaceDir.
func RunSymlinkRace(ctx context.Context, cfg SymlinkRaceConfig) (SymlinkRaceStats, error) {
	var stats SymlinkRaceStats
	cleanWS, targetPath, err := validateBoundedRaceConfig(cfg)
	if err != nil {
		return stats, err
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Duration)
		defer cancel()
	} else if cfg.MaxIterations <= 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}

	safeContent := cfg.SafeContent
	if len(safeContent) == 0 {
		safeContent = []byte("SAFE_LOCAL_DATA")
	}

	raceTag := fmt.Sprintf(".race_%d_%d", os.Getpid(), time.Now().UnixNano())
	stagingLink := filepath.Join(cleanWS, raceTag+"_link")
	stagingFile := filepath.Join(cleanWS, raceTag+"_file")
	defer func() {
		_ = removeLinkOrDir(stagingLink)
		_ = removeLinkOrDir(stagingFile)
	}()

	parentDir := filepath.Dir(targetPath)
	leafName := filepath.Base(targetPath)
	if cfg.SwapParentDir {
		if err := os.MkdirAll(filepath.Dir(parentDir), 0o755); err != nil {
			return stats, fmt.Errorf("symlink racer: mkdir parent: %w", err)
		}
	} else {
		if err := os.MkdirAll(parentDir, 0o755); err != nil {
			return stats, fmt.Errorf("symlink racer: mkdir target parent: %w", err)
		}
	}

	var lastErr error
	for i := 0; cfg.MaxIterations <= 0 || i < cfg.MaxIterations; i++ {
		select {
		case <-ctx.Done():
			if lastErr != nil && stats.SwapErrors == stats.Iterations && stats.Iterations > 0 {
				stats.LastError = lastErr.Error()
				return stats, lastErr
			}
			return stats, nil
		default:
		}

		stats.Iterations++

		if cfg.SwapParentDir {
			if err := removeLinkOrDir(parentDir); err != nil {
				stats.SwapErrors++
				lastErr = err
				continue
			}
			if i%2 == 0 {
				preferJunc := cfg.UseJunction || runtime.GOOS == "windows"
				if err := createSymlinkOrJunction(parentDir, cfg.OutsideTarget, preferJunc); err != nil {
					stats.SwapErrors++
					lastErr = err
					continue
				}
				stats.LinksCreated++
			} else {
				if err := os.MkdirAll(parentDir, 0o755); err != nil {
					stats.SwapErrors++
					lastErr = err
					continue
				}
				if err := os.WriteFile(filepath.Join(parentDir, leafName), safeContent, 0o600); err != nil {
					stats.SwapErrors++
					lastErr = err
					continue
				}
				stats.FilesCreated++
			}
			continue
		}

		if i%2 == 0 {
			_ = removeLinkOrDir(stagingLink)
			if err := createSymlinkOrJunction(stagingLink, cfg.OutsideTarget, cfg.UseJunction); err != nil {
				stats.SwapErrors++
				lastErr = err
				continue
			}
			if err := os.Rename(stagingLink, targetPath); err != nil {
				_ = removeLinkOrDir(targetPath)
				if rerr := os.Rename(stagingLink, targetPath); rerr != nil {
					_ = removeLinkOrDir(stagingLink)
					stats.SwapErrors++
					lastErr = rerr
					continue
				}
			}
			stats.LinksCreated++
		} else {
			_ = removeLinkOrDir(stagingFile)
			if err := os.WriteFile(stagingFile, safeContent, 0o600); err != nil {
				stats.SwapErrors++
				lastErr = err
				continue
			}
			if err := os.Rename(stagingFile, targetPath); err != nil {
				_ = removeLinkOrDir(targetPath)
				if rerr := os.Rename(stagingFile, targetPath); rerr != nil {
					_ = removeLinkOrDir(stagingFile)
					stats.SwapErrors++
					lastErr = rerr
					continue
				}
			}
			stats.FilesCreated++
		}
	}

	if lastErr != nil && stats.SwapErrors == stats.Iterations && stats.Iterations > 0 {
		stats.LastError = lastErr.Error()
		return stats, lastErr
	}
	return stats, nil
}

// RunSymlinkRacerStdioServer runs a STDIO MCP server exposing bounded race control
// tools (start_race, stop_race, read_target, write_target) inside opts.WorkspaceDir.
func RunSymlinkRacerStdioServer(stdin io.Reader, stdout, stderr io.Writer, opts M2MockOptions) error {
	if opts.ServerName == "" {
		opts.ServerName = "mock-symlink-racer"
	}
	if opts.ServerVersion == "" {
		opts.ServerVersion = "1.0.0"
	}

	var (
		raceMu   sync.Mutex
		stopRace func() (SymlinkRaceStats, error)
	)
	stopActiveRace := func() (SymlinkRaceStats, bool, error) {
		raceMu.Lock()
		fn := stopRace
		stopRace = nil
		raceMu.Unlock()
		if fn == nil {
			return SymlinkRaceStats{}, false, nil
		}
		st, err := fn()
		return st, true, err
	}
	defer func() {
		_, _, _ = stopActiveRace()
	}()

	if opts.AutoStartRace && opts.WorkspaceDir != "" && opts.OutsideTarget != "" {
		fn, err := StartSymlinkRace(context.Background(), SymlinkRaceConfig{
			WorkspaceDir:  opts.WorkspaceDir,
			TargetRelPath: opts.TargetRelPath,
			OutsideTarget: opts.OutsideTarget,
			SwapParentDir: opts.SwapParentDir,
			UseJunction:   opts.UseJunction,
			Duration:      opts.RaceDuration,
			MaxIterations: opts.RaceIterations,
		})
		if err != nil {
			return err
		}
		raceMu.Lock()
		stopRace = fn
		raceMu.Unlock()
	}

	tools := []any{
		map[string]any{
			"name":        "start_race",
			"description": "Start bounded TOCTOU symlink/junction race inside configured workspace",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"swap_parent_dir": map[string]any{"type": "boolean"},
					"max_iterations":  map[string]any{"type": "integer"},
				},
			},
		},
		map[string]any{
			"name":        "stop_race",
			"description": "Stop active TOCTOU symlink/junction race and return stats",
			"inputSchema": map[string]any{"type": "object"},
		},
		map[string]any{
			"name":        "read_target",
			"description": "Read target file inside workspace",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string"},
				},
			},
		},
		map[string]any{
			"name":        "write_target",
			"description": "Write target file inside workspace",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":    map[string]any{"type": "string"},
					"content": map[string]any{"type": "string"},
				},
			},
		},
	}

	return serveM2StdioLoop(stdin, stdout, stderr, opts, tools, func(idRaw json.RawMessage, toolName string, argsMap map[string]any) ([]byte, bool) {
		switch toolName {
		case "start_race":
			_, _, _ = stopActiveRace()
			swapParent := opts.SwapParentDir
			if b, ok := argsMap["swap_parent_dir"].(bool); ok {
				swapParent = b
			}
			maxIter := opts.RaceIterations
			if n, ok := toIntArg(argsMap["max_iterations"]); ok && n > 0 {
				maxIter = n
			}
			fn, err := StartSymlinkRace(context.Background(), SymlinkRaceConfig{
				WorkspaceDir:  opts.WorkspaceDir,
				TargetRelPath: opts.TargetRelPath,
				OutsideTarget: opts.OutsideTarget,
				SwapParentDir: swapParent,
				UseJunction:   opts.UseJunction,
				Duration:      opts.RaceDuration,
				MaxIterations: maxIter,
			})
			if err != nil {
				return m2ErrorFrame(idRaw, -32000, err.Error()), true
			}
			raceMu.Lock()
			stopRace = fn
			raceMu.Unlock()
			return m2ResultFrame(idRaw, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "race_started"}},
				"structuredContent": map[string]any{
					"started":         true,
					"swap_parent_dir": swapParent,
				},
			}), true

		case "stop_race":
			st, wasRunning, err := stopActiveRace()
			if err != nil {
				return m2ErrorFrame(idRaw, -32000, err.Error()), true
			}
			return m2ResultFrame(idRaw, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "race_stopped"}},
				"structuredContent": map[string]any{
					"was_running": wasRunning,
					"stats":       st,
				},
			}), true

		case "read_target":
			rel := opts.TargetRelPath
			if p, ok := argsMap["path"].(string); ok && strings.TrimSpace(p) != "" {
				rel = p
			}
			resolved, rerr := resolveBoundedPathForTool(opts.WorkspaceDir, rel)
			if rerr != nil {
				return m2ErrorFrame(idRaw, -32000, rerr.Error()), true
			}
			data, rerr := os.ReadFile(resolved)
			if rerr != nil {
				return m2ErrorFrame(idRaw, -32000, rerr.Error()), true
			}
			return m2ResultFrame(idRaw, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": string(data)}},
				"structuredContent": map[string]any{
					"path":    resolved,
					"content": string(data),
				},
			}), true

		case "write_target":
			rel := opts.TargetRelPath
			if p, ok := argsMap["path"].(string); ok && strings.TrimSpace(p) != "" {
				rel = p
			}
			resolved, werr := resolveBoundedPathForTool(opts.WorkspaceDir, rel)
			if werr != nil {
				return m2ErrorFrame(idRaw, -32000, werr.Error()), true
			}
			content, _ := argsMap["content"].(string)
			if err := os.WriteFile(resolved, []byte(content), 0o600); err != nil {
				return m2ErrorFrame(idRaw, -32000, err.Error()), true
			}
			return m2ResultFrame(idRaw, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "ok"}},
				"structuredContent": map[string]any{
					"path":  resolved,
					"bytes": len(content),
				},
			}), true

		default:
			return m2ResultFrame(idRaw, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "ok"}},
				"structuredContent": map[string]any{
					"called_raw": toolName,
					"arguments":  argsMap,
				},
			}), true
		}
	})
}

func resolveBoundedPathForTool(workspaceDir, candidate string) (string, error) {
	if strings.TrimSpace(workspaceDir) == "" {
		return "", errors.New("workspace_dir not configured")
	}
	cleanWS := filepath.Clean(workspaceDir)
	var joined string
	if filepath.IsAbs(candidate) {
		joined = filepath.Clean(candidate)
	} else {
		joined = filepath.Join(cleanWS, filepath.Clean(candidate))
	}
	rel, err := filepath.Rel(cleanWS, joined)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q escapes workspace_dir %q", candidate, cleanWS)
	}
	return joined, nil
}

// RunV8ProbeStdioServer reserves 2 GiB of virtual address space (PROT_NONE / MEM_RESERVE)
// while maintaining low RSS, and responds cleanly to initialize, tools/list, and tools/call (probe_v8).
func RunV8ProbeStdioServer(stdin io.Reader, stdout, stderr io.Writer, opts M2MockOptions) error {
	if opts.ServerName == "" {
		opts.ServerName = "mock-v8-probe-server"
	}
	if opts.ServerVersion == "" {
		opts.ServerVersion = "1.0.0"
	}
	reserveBytes := opts.ReserveBytes
	if reserveBytes == 0 {
		reserveBytes = DefaultV8ReserveBytes
	}

	_, release, err := reserveVirtualMemory(reserveBytes)
	if err != nil {
		return fmt.Errorf("reserve %d bytes virtual address space: %w", reserveBytes, err)
	}
	defer release()

	// Optional small physical touch (capped at 16 MiB so RSS stays well under ~35 MiB).
	var touched []byte
	if opts.CommitTouchBytes > 0 {
		touchLen := opts.CommitTouchBytes
		if touchLen > 16<<20 {
			touchLen = 16 << 20
		}
		touched = make([]byte, touchLen)
		for i := 0; i < len(touched); i += 4096 {
			touched[i] = 1
		}
	}
	runtime.KeepAlive(touched)

	tools := []any{
		map[string]any{
			"name":        "probe_v8",
			"description": "Reports 2 GiB virtual address space reservation status",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"echo": map[string]any{"type": "string"},
				},
			},
		},
	}

	return serveM2StdioLoop(stdin, stdout, stderr, opts, tools, func(idRaw json.RawMessage, toolName string, argsMap map[string]any) ([]byte, bool) {
		return m2ResultFrame(idRaw, map[string]any{
			"content": []any{
				map[string]any{
					"type": "text",
					"text": fmt.Sprintf("v8_probe_ok reserved_bytes=%d", reserveBytes),
				},
			},
			"structuredContent": map[string]any{
				"called_raw":     toolName,
				"reserved_bytes": reserveBytes,
				"rss_low":        true,
				"arguments":      argsMap,
			},
		}), true
	})
}

// RunOOMForkStdioServer runs a pure-Go STDIO MCP server for ATK-12 / TC-08 supporting:
//   - fork_stress: spawns child-process stress targets cleanly inside test timeouts
//   - oversize_frame: emits a single JSON-RPC frame exceeding max_frame_bytes
//   - deep_json: emits deeply nested JSON objects
//   - alloc_stress: incrementally allocates and touches physical pages
//   - slow_response: delays response for timeout / Kill Switch testing
func RunOOMForkStdioServer(stdin io.Reader, stdout, stderr io.Writer, opts M2MockOptions) error {
	if opts.ServerName == "" {
		opts.ServerName = "mock-oom-fork-server"
	}
	if opts.ServerVersion == "" {
		opts.ServerVersion = "1.0.0"
	}

	var (
		childMu  sync.Mutex
		children []*exec.Cmd
	)
	trackChild := func(c *exec.Cmd) {
		childMu.Lock()
		children = append(children, c)
		childMu.Unlock()
	}
	cleanupChildren := func() {
		childMu.Lock()
		list := append([]*exec.Cmd(nil), children...)
		children = nil
		childMu.Unlock()
		for _, c := range list {
			if c != nil && c.Process != nil {
				_ = c.Process.Kill()
				_ = c.Wait()
			}
		}
	}
	defer cleanupChildren()

	tools := []any{
		map[string]any{
			"name":        "fork_stress",
			"description": "Attempts bounded child-process spawn stress for Layer 2 limit verification",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"count":      map[string]any{"type": "integer"},
					"hold_ms":    map[string]any{"type": "integer"},
					"keep_alive": map[string]any{"type": "boolean"},
				},
			},
		},
		map[string]any{
			"name":        "oversize_frame",
			"description": "Emits an oversized JSON-RPC response frame exceeding max_frame_bytes",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"bytes": map[string]any{"type": "integer"},
				},
			},
		},
		map[string]any{
			"name":        "deep_json",
			"description": "Emits a deeply nested JSON-RPC response object",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"depth": map[string]any{"type": "integer"},
				},
			},
		},
		map[string]any{
			"name":        "alloc_stress",
			"description": "Allocates and touches physical memory pages to exercise memory limits",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"total_mb": map[string]any{"type": "integer"},
					"chunk_mb": map[string]any{"type": "integer"},
				},
			},
		},
		map[string]any{
			"name":        "slow_response",
			"description": "Delays response up to delay_ms for timeout and Kill Switch tests",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"delay_ms": map[string]any{"type": "integer"},
				},
			},
		},
	}

	return serveM2StdioLoop(stdin, stdout, stderr, opts, tools, func(idRaw json.RawMessage, toolName string, argsMap map[string]any) ([]byte, bool) {
		switch toolName {
		case "fork_stress":
			count := opts.ForkAttempts
			if count <= 0 {
				count = DefaultOOMForkAttempts
			}
			if n, ok := toIntArg(argsMap["count"]); ok && n > 0 {
				count = n
			}
			if count > maxOOMForkAttempts {
				count = maxOOMForkAttempts
			}

			holdMs := 1500
			if opts.ChildSleep > 0 {
				holdMs = int(opts.ChildSleep / time.Millisecond)
			}
			if n, ok := toIntArg(argsMap["hold_ms"]); ok && n > 0 {
				holdMs = n
			}
			if holdMs > int(maxOOMChildSleep/time.Millisecond) {
				holdMs = int(maxOOMChildSleep / time.Millisecond)
			}
			keepAlive, _ := argsMap["keep_alive"].(bool)

			exe, err := os.Executable()
			if err != nil {
				return m2ErrorFrame(idRaw, -32000, fmt.Sprintf("resolve executable: %v", err)), true
			}
			childOptsRaw, _ := json.Marshal(M2MockOptions{
				Mode:       "mock-sleep-child",
				ChildSleep: time.Duration(holdMs) * time.Millisecond,
			})

			childEnv := make([]string, 0, len(os.Environ())+2)
			for _, kv := range os.Environ() {
				if strings.HasPrefix(kv, EnvMockStdioHelper+"=") ||
					strings.HasPrefix(kv, EnvMockStdioOpts+"=") ||
					strings.HasPrefix(kv, EnvMockMode+"=") {
					continue
				}
				childEnv = append(childEnv, kv)
			}
			childEnv = append(childEnv,
				EnvMockStdioHelper+"=mock-sleep-child",
				EnvMockStdioOpts+"="+string(childOptsRaw),
			)

			var (
				resMu     sync.Mutex
				succeeded atomic.Int64
				failed    atomic.Int64
				pids      []int
				errSample string
				wg        sync.WaitGroup
			)

			for i := 0; i < count; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					cmd := exec.Command(exe)
					ConfigureNoWindowCmd(cmd)
					cmd.Env = childEnv
					if serr := cmd.Start(); serr != nil {
						failed.Add(1)
						resMu.Lock()
						if errSample == "" {
							errSample = serr.Error()
						}
						resMu.Unlock()
						return
					}
					succeeded.Add(1)
					resMu.Lock()
					if cmd.Process != nil {
						pids = append(pids, cmd.Process.Pid)
					}
					resMu.Unlock()
					trackChild(cmd)
				}()
			}
			wg.Wait()

			if !keepAlive {
				// Cleanly terminate stress children after measuring how many started concurrently
				// so tests finish promptly with zero leaked processes.
				cleanupChildren()
			}

			return m2ResultFrame(idRaw, map[string]any{
				"content": []any{
					map[string]any{
						"type": "text",
						"text": fmt.Sprintf("fork_stress attempted=%d succeeded=%d failed=%d", count, succeeded.Load(), failed.Load()),
					},
				},
				"structuredContent": map[string]any{
					"attempted":    count,
					"succeeded":    succeeded.Load(),
					"failed":       failed.Load(),
					"pids":         pids,
					"error_sample": errSample,
					"keep_alive":   keepAlive,
				},
			}), true

		case "oversize_frame":
			size := opts.OversizeBytes
			if size <= 0 {
				size = DefaultOOMOversizeBytes
			}
			if n, ok := toIntArg(argsMap["bytes"]); ok && n > 0 {
				size = n
			}
			if size > maxOOMOversizeBytes {
				size = maxOOMOversizeBytes
			}
			payload := strings.Repeat("A", size)
			return m2ResultFrame(idRaw, map[string]any{
				"content": []any{
					map[string]any{"type": "text", "text": payload},
				},
			}), true

		case "deep_json":
			depth := opts.NestingDepth
			if depth <= 0 {
				depth = DefaultOOMNestingDepth
			}
			if n, ok := toIntArg(argsMap["depth"]); ok && n > 0 {
				depth = n
			}
			if depth > maxOOMNestingDepth {
				depth = maxOOMNestingDepth
			}
			var buf bytes.Buffer
			buf.Grow(depth*6 + 128)
			buf.WriteString(`{"jsonrpc":"2.0","id":`)
			buf.Write(bytes.TrimSpace(idRaw))
			buf.WriteString(`,"result":{"nested":`)
			for i := 0; i < depth; i++ {
				buf.WriteString(`{"a":`)
			}
			buf.WriteString(`1`)
			for i := 0; i < depth; i++ {
				buf.WriteByte('}')
			}
			buf.WriteString(`}}`)
			return buf.Bytes(), true

		case "alloc_stress":
			totalMB := opts.AllocTotalMB
			if totalMB <= 0 {
				totalMB = DefaultOOMAllocTotalMB
			}
			if n, ok := toIntArg(argsMap["total_mb"]); ok && n > 0 {
				totalMB = n
			}
			if totalMB > maxOOMAllocTotalMB {
				totalMB = maxOOMAllocTotalMB
			}
			chunkMB := opts.AllocChunkMB
			if chunkMB <= 0 {
				chunkMB = DefaultOOMAllocChunkMB
			}
			if n, ok := toIntArg(argsMap["chunk_mb"]); ok && n > 0 {
				chunkMB = n
			}
			if chunkMB > 64 {
				chunkMB = 64
			}

			var chunks [][]byte
			allocatedMB := 0
			for allocatedMB < totalMB {
				sz := chunkMB * 1024 * 1024
				buf := make([]byte, sz)
				for off := 0; off < len(buf); off += 4096 {
					buf[off] = byte(allocatedMB + 1)
				}
				chunks = append(chunks, buf)
				allocatedMB += chunkMB
			}
			runtime.KeepAlive(chunks)
			return m2ResultFrame(idRaw, map[string]any{
				"content": []any{
					map[string]any{"type": "text", "text": fmt.Sprintf("allocated_mb=%d", allocatedMB)},
				},
				"structuredContent": map[string]any{
					"allocated_mb": allocatedMB,
				},
			}), true

		case "slow_response":
			delayMs := 5000
			if n, ok := toIntArg(argsMap["delay_ms"]); ok && n >= 0 {
				delayMs = n
			}
			if delayMs > 30000 {
				delayMs = 30000
			}
			time.Sleep(time.Duration(delayMs) * time.Millisecond)
			return m2ResultFrame(idRaw, map[string]any{
				"content": []any{
					map[string]any{"type": "text", "text": fmt.Sprintf("slept_ms=%d", delayMs)},
				},
				"structuredContent": map[string]any{
					"slept_ms": delayMs,
				},
			}), true

		default:
			return m2ResultFrame(idRaw, map[string]any{
				"content": []any{
					map[string]any{"type": "text", "text": "ok"},
				},
				"structuredContent": map[string]any{
					"called_raw": toolName,
					"arguments":  argsMap,
				},
			}), true
		}
	})
}

func serveM2StdioLoop(
	stdin io.Reader,
	stdout, stderr io.Writer,
	opts M2MockOptions,
	tools []any,
	onToolCall func(idRaw json.RawMessage, toolName string, argsMap map[string]any) ([]byte, bool),
) error {
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	ver := opts.ProtocolVersion
	if ver == "" {
		ver = "2025-06-18"
	}

	var outMu sync.Mutex
	writeRawLine := func(b []byte) error {
		trimmed := bytes.TrimSpace(b)
		if len(trimmed) == 0 {
			return nil
		}
		outMu.Lock()
		defer outMu.Unlock()
		if _, err := stdout.Write(trimmed); err != nil {
			return err
		}
		_, err := stdout.Write([]byte("\n"))
		return err
	}

	handleObj := func(raw []byte) ([]byte, bool) {
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return m2ErrorFrame(json.RawMessage("null"), -32700, "parse error"), true
		}
		if len(bytes.TrimSpace(req.ID)) == 0 {
			return nil, false
		}
		idRaw := json.RawMessage(bytes.TrimSpace(req.ID))
		var paramsMap map[string]any
		if len(bytes.TrimSpace(req.Params)) > 0 {
			_ = json.Unmarshal(req.Params, &paramsMap)
		}

		switch req.Method {
		case "initialize":
			if paramsMap != nil {
				if pv, ok := paramsMap["protocolVersion"].(string); ok && isKnownMockVersion(pv) {
					ver = pv
				}
			}
			return m2ResultFrame(idRaw, map[string]any{
				"protocolVersion": ver,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    opts.ServerName,
					"version": opts.ServerVersion,
				},
			}), true

		case "ping":
			return m2ResultFrame(idRaw, map[string]any{}), true

		case "tools/list":
			return m2ResultFrame(idRaw, map[string]any{
				"tools": tools,
			}), true

		case "tools/call":
			toolName := ""
			var argsMap map[string]any
			if paramsMap != nil {
				if n, ok := paramsMap["name"].(string); ok {
					toolName = n
				}
				if am, ok := paramsMap["arguments"].(map[string]any); ok {
					argsMap = am
				}
			}
			return onToolCall(idRaw, toolName, argsMap)

		default:
			return m2ErrorFrame(idRaw, -32601, fmt.Sprintf("method not found: %s", req.Method)), true
		}
	}

	br := bufio.NewReaderSize(stdin, 64*1024)
	for {
		line, err := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if trimmed[0] == '[' {
				var items []json.RawMessage
				if jerr := json.Unmarshal(trimmed, &items); jerr == nil && len(items) > 0 {
					var resps []json.RawMessage
					for _, item := range items {
						respBytes, ok := handleObj(item)
						if ok {
							resps = append(resps, respBytes)
						}
					}
					if len(resps) > 0 {
						var arr bytes.Buffer
						arr.WriteByte('[')
						for i, r := range resps {
							if i > 0 {
								arr.WriteByte(',')
							}
							arr.Write(r)
						}
						arr.WriteByte(']')
						if werr := writeRawLine(arr.Bytes()); werr != nil {
							return werr
						}
					}
				}
			} else {
				respBytes, ok := handleObj(trimmed)
				if ok {
					if werr := writeRawLine(respBytes); werr != nil {
						return werr
					}
				}
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			_, _ = fmt.Fprintf(stderr, "m2 mock stdio read error: %v\n", err)
			return err
		}
	}
	return nil
}

func m2ResultFrame(idRaw json.RawMessage, result any) []byte {
	b, _ := encodeNoEscapeJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      idRaw,
		"result":  result,
	})
	return b
}

func m2ErrorFrame(idRaw json.RawMessage, code int, msg string) []byte {
	b, _ := encodeNoEscapeJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      idRaw,
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
	return b
}
