package proxy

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
	"sync"
	"sync/atomic"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

// StdioOptions configures RunStdio for the MCP STDIO zero-trust wrapper.
type StdioOptions struct {
	ServerID      string
	Config        *config.Config
	ConfigPath    string
	StateDir      string
	SessionKey    string
	WorkspaceRoot string
	StrictDaemon  *bool
	Standalone    bool
	Command       string
	Args          []string
	Env           []string
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
	Validator     protocol.ToolCatalogValidator
	IPCConnector  func(ctx context.Context, stateDir string) (*ipc.Client, error)
}

type inflightEntry struct {
	method  string
	rawID   json.RawMessage
	batch   *batchTracker
	slotIdx int
}

type batchTracker struct {
	mu      sync.Mutex
	slots   []json.RawMessage
	pending int
	flushed bool
}

// RunStdio launches the target STDIO MCP server in an isolated process group/job,
// enforces bounded framing, duplicate-key/depth/batch/state-machine protocol rules,
// coordinates daemon registration/kill-switch subscription, and guarantees that
// stdout contains strictly valid newline-delimited JSON-RPC 2.0 frames.
func RunStdio(ctx context.Context, opts StdioOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Command == "" {
		return errors.New("stdio command cannot be empty")
	}
	if opts.Standalone && opts.StrictDaemon != nil && *opts.StrictDaemon {
		return errors.New("conflicting options: standalone and strict-daemon cannot both be enabled")
	}

	cfg := opts.Config
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	maxFrameBytes := cfg.Security.MaxFrameBytes
	if maxFrameBytes <= 0 {
		maxFrameBytes = config.DefaultMaxFrameBytes
	}
	maxJSONDepth := cfg.Security.MaxJSONDepth
	if maxJSONDepth <= 0 {
		maxJSONDepth = config.DefaultMaxJSONDepth
	}

	strictDaemon := cfg.Daemon.StrictDaemon
	if opts.StrictDaemon != nil {
		strictDaemon = *opts.StrictDaemon
	}
	if opts.Standalone {
		strictDaemon = false
	}

	validator := opts.Validator
	if validator == nil {
		validator = protocol.DefaultM0CatalogValidator{}
	}

	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	sessionKey := opts.SessionKey
	if sessionKey == "" {
		sessionKey = os.Getenv("MCP_GUARD_SESSION_KEY")
	}
	workspaceRoot := opts.WorkspaceRoot
	if workspaceRoot == "" {
		workspaceRoot, _ = os.Getwd()
	}
	sessionID, err := DeriveCurrentSessionID(sessionKey, workspaceRoot)
	if err != nil {
		return fmt.Errorf("derive session id: %w", err)
	}

	stateDir := opts.StateDir
	if stateDir == "" {
		stateDir = cfg.Daemon.StateDir
	}

	var stdoutMu sync.Mutex
	writeOut := func(frame []byte) error {
		return writeJSONLine(&stdoutMu, stdout, frame)
	}

	// Connect to daemon control plane unless running standalone.
	var ipcClient *ipc.Client
	if !opts.Standalone {
		connectFn := opts.IPCConnector
		if connectFn == nil {
			connectFn = func(cctx context.Context, sd string) (*ipc.Client, error) {
				return ipc.EnsureDaemon(cctx, ipc.EnsureOptions{
					StateDir:       sd,
					ConfigPath:     opts.ConfigPath,
					WriteTokenFile: cfg.Daemon.WriteTokenFile,
				})
			}
		}
		connCtx, connCancel := context.WithTimeout(ctx, ipc.DefaultEnsureTimeout+500*time.Millisecond)
		client, connErr := connectFn(connCtx, stateDir)
		connCancel()
		if connErr != nil {
			if strictDaemon {
				handled, ferr := runFailClosedLoop(ctx, stdin, stdout, &stdoutMu, maxFrameBytes, maxJSONDepth, protocol.ErrControlPlaneUnavailable, "control plane unavailable")
				if ferr != nil {
					return ferr
				}
				if handled == 0 {
					return fmt.Errorf("%w: %v", ipc.ErrUnavailable, connErr)
				}
				return nil
			}
		} else {
			ipcClient = client
			defer func() { _ = ipcClient.Close() }()
		}
	}

	// Spawn child MCP server in isolated process group / job object.
	cmd := exec.Command(opts.Command, opts.Args...)
	if len(opts.Env) > 0 {
		cmd.Env = append(os.Environ(), opts.Env...)
	}
	configureChildCmd(cmd)

	childStdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("create child stdin pipe: %w", err)
	}
	childStdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = childStdin.Close()
		return fmt.Errorf("create child stdout pipe: %w", err)
	}
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		_ = childStdin.Close()
		_ = childStdout.Close()
		return fmt.Errorf("start child command %q: %w", opts.Command, err)
	}

	procHandle, err := attachChildProcess(cmd)
	if err != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		return fmt.Errorf("attach child process: %w", err)
	}
	defer func() { _ = procHandle.Close() }()

	sm := protocol.NewSessionStateMachine()
	var controlPlaneLost atomic.Bool
	var shuttingDown atomic.Bool

	// Register child PID tree (NEVER wrap's own PID) and subscribe to kill events.
	var subCancel context.CancelFunc
	var eventsCh <-chan ipc.Event
	var subErrCh <-chan error

	if ipcClient != nil {
		regCtx, regCancel := context.WithTimeout(ctx, 2*time.Second)
		regResp, regErr := ipcClient.RegisterPIDTree(regCtx, cmd.Process.Pid, procHandle.PGID(), opts.ServerID, sessionID)
		regCancel()

		if regErr != nil {
			if strictDaemon {
				_ = procHandle.Kill()
				_, _ = cmd.Process.Wait()
				handled, ferr := runFailClosedLoop(ctx, stdin, stdout, &stdoutMu, maxFrameBytes, maxJSONDepth, protocol.ErrControlPlaneUnavailable, "control plane registration failed")
				if ferr != nil {
					return ferr
				}
				if handled == 0 {
					return fmt.Errorf("%w: %v", ipc.ErrUnavailable, regErr)
				}
				return nil
			}
		} else {
			defer func() {
				uCtx, uCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				_, _ = ipcClient.UnregisterPIDTree(uCtx, cmd.Process.Pid, opts.ServerID, sessionID)
				uCancel()
			}()

			if regResp != nil && regResp.Killed {
				sm.Kill()
				_ = procHandle.Kill()
			} else {
				var sctx context.Context
				sctx, subCancel = context.WithCancel(ctx)
				defer subCancel()
				var serr error
				eventsCh, subErrCh, serr = ipcClient.Subscribe(sctx)
				if serr != nil && strictDaemon {
					_ = procHandle.Kill()
					_, _ = cmd.Process.Wait()
					handled, ferr := runFailClosedLoop(ctx, stdin, stdout, &stdoutMu, maxFrameBytes, maxJSONDepth, protocol.ErrControlPlaneUnavailable, "control plane subscribe failed")
					if ferr != nil {
						return ferr
					}
					if handled == 0 {
						return fmt.Errorf("%w: %v", ipc.ErrUnavailable, serr)
					}
					return nil
				}
			}
		}
	}

	var childStdinMu sync.Mutex
	writeChild := func(frame []byte) error {
		return writeJSONLine(&childStdinMu, childStdin, frame)
	}

	var inflightMu sync.Mutex
	inflight := make(map[string]inflightEntry)

	failAllPending := func(code int, msg string) {
		inflightMu.Lock()
		pending := inflight
		inflight = make(map[string]inflightEntry)
		inflightMu.Unlock()

		flushedBatches := make(map[*batchTracker]struct{})
		for _, entry := range pending {
			errResp, merr := protocol.MarshalErrorResponse(entry.rawID, code, msg)
			if merr != nil {
				continue
			}
			if entry.batch == nil {
				_ = writeOut(errResp)
				continue
			}
			entry.batch.mu.Lock()
			entry.batch.slots[entry.slotIdx] = errResp
			entry.batch.pending--
			done := entry.batch.pending == 0 && !entry.batch.flushed
			if done {
				entry.batch.flushed = true
			}
			entry.batch.mu.Unlock()
			if done {
				if _, seen := flushedBatches[entry.batch]; !seen {
					flushedBatches[entry.batch] = struct{}{}
					if out, ok := marshalBatchResponses(entry.batch.slots); ok {
						_ = writeOut(out)
					}
				}
			}
		}
	}

	// Monitor daemon events, unexpected control-plane disconnects, and context cancellation.
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		for eventsCh != nil || subErrCh != nil {
			select {
			case ev, ok := <-eventsCh:
				if !ok {
					eventsCh = nil
					continue
				}
				if ev.Event == ipc.EventKill {
					sm.Kill()
					_ = procHandle.Kill()
					failAllPending(protocol.ErrKillSwitchActive, "kill switch active")
				}
			case serr, ok := <-subErrCh:
				if !ok {
					subErrCh = nil
					continue
				}
				if serr != nil && !shuttingDown.Load() && sm.SessionState() != protocol.SessionStateKilled {
					if strictDaemon {
						controlPlaneLost.Store(true)
						_ = procHandle.Kill()
						failAllPending(protocol.ErrControlPlaneUnavailable, "control plane disconnected")
					}
				}
			case <-ctx.Done():
				_ = procHandle.Kill()
				return
			}
		}
	}()

	// Handle a single decoded response object from child stdout.
	handleChildResponse := func(env *protocol.JSONRPCEnvelope) ([]byte, bool) {
		if env.IsNotification() {
			if env.Method == "notifications/tools/list_changed" {
				sm.OnToolsListChanged()
			}
			raw, merr := env.MarshalJSON()
			if merr != nil {
				return nil, false
			}
			return raw, true
		}

		idKey := canonicalIDKey(env.ID)
		if idKey != "" {
			inflightMu.Lock()
			entry, found := inflight[idKey]
			if found {
				delete(inflight, idKey)
			}
			inflightMu.Unlock()

			if found {
				if len(bytes.TrimSpace(env.Error)) == 0 && len(bytes.TrimSpace(env.Result)) > 0 {
					switch entry.method {
					case "initialize":
						var initRes struct {
							ProtocolVersion string `json:"protocolVersion"`
						}
						if uerr := json.Unmarshal(env.Result, &initRes); uerr == nil && initRes.ProtocolVersion != "" {
							sm.SetNegotiatedVersion(initRes.ProtocolVersion)
						}
					case "tools/list":
						verr := validator.ValidateToolsList(ctx, opts.ServerID, env.Result)
						sm.OnToolsListValidated(verr)
						if verr != nil {
							code := protocol.ErrToolPoisoningDetected
							if pe, ok := protocol.AsProtocolError(verr); ok {
								code = pe.Code
							}
							errResp, merr := protocol.MarshalErrorResponse(env.ID, code, verr.Error())
							if merr == nil {
								if entry.batch != nil {
									if out, ready := completeBatchSlot(entry.batch, entry.slotIdx, errResp); ready {
										return out, true
									}
									return nil, false
								}
								return errResp, true
							}
						}
					}
				}

				raw, merr := env.MarshalJSON()
				if merr != nil {
					return nil, false
				}
				if entry.batch != nil {
					if out, ready := completeBatchSlot(entry.batch, entry.slotIdx, raw); ready {
						return out, true
					}
					return nil, false
				}
				return raw, true
			}
		}

		raw, merr := env.MarshalJSON()
		if merr != nil {
			return nil, false
		}
		return raw, true
	}

	// Read child stdout frames concurrently.
	childOutDone := make(chan struct{})
	go func() {
		defer close(childOutDone)
		br := bufio.NewReaderSize(childStdout, 64*1024)
		for {
			line, rerr := readBoundedLine(br, maxFrameBytes)
			if rerr != nil {
				if pe, ok := protocol.AsProtocolError(rerr); ok {
					if resp, merr := protocol.MarshalErrorResponse(nil, pe.Code, pe.Message); merr == nil {
						_ = writeOut(resp)
					}
					continue
				}
				return
			}
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				continue
			}

			if err := protocol.ValidateJSON(trimmed, maxJSONDepth); err != nil {
				code := protocol.ErrInvalidRequest
				if pe, ok := protocol.AsProtocolError(err); ok {
					code = pe.Code
				}
				if resp, merr := protocol.MarshalErrorResponse(nil, code, err.Error()); merr == nil {
					_ = writeOut(resp)
				}
				continue
			}

			if trimmed[0] == '[' {
				var items []json.RawMessage
				if uerr := json.Unmarshal(trimmed, &items); uerr != nil {
					continue
				}
				var outItems []json.RawMessage
				for _, it := range items {
					var env protocol.JSONRPCEnvelope
					if uerr := json.Unmarshal(it, &env); uerr != nil {
						continue
					}
					if out, emit := handleChildResponse(&env); emit {
						outItems = append(outItems, out)
					}
				}
				if out, ok := marshalBatchResponses(outItems); ok {
					_ = writeOut(out)
				}
				continue
			}

			var env protocol.JSONRPCEnvelope
			if uerr := json.Unmarshal(trimmed, &env); uerr != nil {
				continue
			}
			if out, emit := handleChildResponse(&env); emit {
				_ = writeOut(out)
			}
		}
	}()

	// Read client stdin frames until EOF or ctx cancellation.
	stdinReader := bufio.NewReaderSize(stdin, 64*1024)
	for {
		if ctx.Err() != nil {
			break
		}
		line, rerr := readBoundedLine(stdinReader, maxFrameBytes)
		if rerr != nil {
			if pe, ok := protocol.AsProtocolError(rerr); ok {
				if resp, merr := protocol.MarshalErrorResponse(nil, pe.Code, pe.Message); merr == nil {
					_ = writeOut(resp)
				}
				continue
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			break
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}

		// Parse frame (duplicate keys, depth, batch version matrix).
		items, isBatch, perr := protocol.ParseFrame(trimmed, sm.NegotiatedVersion(), maxJSONDepth)
		if perr != nil {
			id := extractTopLevelID(trimmed)
			code := protocol.ErrInvalidRequest
			msg := perr.Error()
			if pe, ok := protocol.AsProtocolError(perr); ok {
				code = pe.Code
				msg = pe.Message
			}
			if resp, merr := protocol.MarshalErrorResponse(id, code, msg); merr == nil {
				_ = writeOut(resp)
			}
			continue
		}

		if !isBatch {
			rawItem := items[0]
			var env protocol.JSONRPCEnvelope
			if uerr := json.Unmarshal(rawItem, &env); uerr != nil || !env.HasValidVersion() {
				if resp, merr := protocol.MarshalErrorResponse(extractTopLevelID(rawItem), protocol.ErrInvalidRequest, "invalid json-rpc 2.0 request"); merr == nil {
					_ = writeOut(resp)
				}
				continue
			}

			// Check kill switch or lost strict control plane before forwarding.
			if sm.SessionState() == protocol.SessionStateKilled {
				if !env.IsNotification() {
					if resp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrKillSwitchActive, "kill switch active"); merr == nil {
						_ = writeOut(resp)
					}
				}
				continue
			}
			if controlPlaneLost.Load() {
				if !env.IsNotification() {
					if resp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrControlPlaneUnavailable, "control plane unavailable"); merr == nil {
						_ = writeOut(resp)
					}
				}
				continue
			}

			if !env.IsRequest() && !env.IsNotification() {
				if resp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "json-rpc object must specify method"); merr == nil {
					_ = writeOut(resp)
				}
				continue
			}

			if err := checkAndTransitionInbound(sm, &env); err != nil {
				if !env.IsNotification() {
					code := protocol.ErrPolicyDenied
					msg := err.Error()
					if pe, ok := protocol.AsProtocolError(err); ok {
						code = pe.Code
						msg = pe.Message
					}
					if resp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
						_ = writeOut(resp)
					}
				}
				continue
			}

			canon, cerr := protocol.CanonicalizeJSON(rawItem, maxJSONDepth)
			if cerr != nil {
				if !env.IsNotification() {
					code := protocol.ErrInvalidRequest
					msg := cerr.Error()
					if pe, ok := protocol.AsProtocolError(cerr); ok {
						code = pe.Code
						msg = pe.Message
					}
					if resp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
						_ = writeOut(resp)
					}
				}
				continue
			}

			if env.IsRequest() {
				idKey := canonicalIDKey(env.ID)
				if idKey != "" {
					inflightMu.Lock()
					inflight[idKey] = inflightEntry{
						method: env.Method,
						rawID:  append(json.RawMessage(nil), env.ID...),
					}
					inflightMu.Unlock()
				}
			}

			if werr := writeChild(canon); werr != nil {
				if env.IsRequest() {
					idKey := canonicalIDKey(env.ID)
					if idKey != "" {
						inflightMu.Lock()
						delete(inflight, idKey)
						inflightMu.Unlock()
					}
					code := protocol.ErrControlPlaneUnavailable
					msg := "upstream stdio write failed"
					if sm.SessionState() == protocol.SessionStateKilled {
						code = protocol.ErrKillSwitchActive
						msg = "kill switch active"
					}
					if resp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
						_ = writeOut(resp)
					}
				}
			}
			continue
		}

		// Batch array (< 2025-06-18).
		tracker := &batchTracker{
			slots: make([]json.RawMessage, len(items)),
		}
		type forwardItem struct {
			slotIdx int
			env     protocol.JSONRPCEnvelope
			canon   []byte
		}
		var toForward []forwardItem

		for idx, rawItem := range items {
			var env protocol.JSONRPCEnvelope
			if uerr := json.Unmarshal(rawItem, &env); uerr != nil || !env.HasValidVersion() {
				if resp, merr := protocol.MarshalErrorResponse(extractTopLevelID(rawItem), protocol.ErrInvalidRequest, "invalid json-rpc 2.0 request"); merr == nil {
					tracker.slots[idx] = resp
				}
				continue
			}
			if sm.SessionState() == protocol.SessionStateKilled {
				if !env.IsNotification() {
					if resp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrKillSwitchActive, "kill switch active"); merr == nil {
						tracker.slots[idx] = resp
					}
				}
				continue
			}
			if controlPlaneLost.Load() {
				if !env.IsNotification() {
					if resp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrControlPlaneUnavailable, "control plane unavailable"); merr == nil {
						tracker.slots[idx] = resp
					}
				}
				continue
			}
			if !env.IsRequest() && !env.IsNotification() {
				if resp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "json-rpc object must specify method"); merr == nil {
					tracker.slots[idx] = resp
				}
				continue
			}
			if err := checkAndTransitionInbound(sm, &env); err != nil {
				if !env.IsNotification() {
					code := protocol.ErrPolicyDenied
					msg := err.Error()
					if pe, ok := protocol.AsProtocolError(err); ok {
						code = pe.Code
						msg = pe.Message
					}
					if resp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
						tracker.slots[idx] = resp
					}
				}
				continue
			}
			canon, cerr := protocol.CanonicalizeJSON(rawItem, maxJSONDepth)
			if cerr != nil {
				if !env.IsNotification() {
					code := protocol.ErrInvalidRequest
					msg := cerr.Error()
					if pe, ok := protocol.AsProtocolError(cerr); ok {
						code = pe.Code
						msg = pe.Message
					}
					if resp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
						tracker.slots[idx] = resp
					}
				}
				continue
			}
			if env.IsRequest() {
				tracker.pending++
			}
			toForward = append(toForward, forwardItem{slotIdx: idx, env: env, canon: canon})
		}

		if len(toForward) == 0 || tracker.pending == 0 {
			for _, fw := range toForward {
				_ = writeChild(fw.canon)
			}
			if out, ok := marshalBatchResponses(tracker.slots); ok {
				_ = writeOut(out)
			}
			continue
		}

		for _, fw := range toForward {
			if fw.env.IsRequest() {
				idKey := canonicalIDKey(fw.env.ID)
				if idKey != "" {
					inflightMu.Lock()
					inflight[idKey] = inflightEntry{
						method:  fw.env.Method,
						rawID:   append(json.RawMessage(nil), fw.env.ID...),
						batch:   tracker,
						slotIdx: fw.slotIdx,
					}
					inflightMu.Unlock()
				}
			}
			if werr := writeChild(fw.canon); werr != nil && fw.env.IsRequest() {
				idKey := canonicalIDKey(fw.env.ID)
				if idKey != "" {
					inflightMu.Lock()
					delete(inflight, idKey)
					inflightMu.Unlock()
				}
				code := protocol.ErrControlPlaneUnavailable
				msg := "upstream stdio write failed"
				if sm.SessionState() == protocol.SessionStateKilled {
					code = protocol.ErrKillSwitchActive
					msg = "kill switch active"
				}
				if resp, merr := protocol.MarshalErrorResponse(fw.env.ID, code, msg); merr == nil {
					if out, ready := completeBatchSlot(tracker, fw.slotIdx, resp); ready {
						_ = writeOut(out)
					}
				}
			}
		}
	}

	shuttingDown.Store(true)
	_ = childStdin.Close()
	if ctx.Err() != nil {
		_ = procHandle.Kill()
	}

	<-childOutDone
	if sm.SessionState() == protocol.SessionStateKilled {
		failAllPending(protocol.ErrKillSwitchActive, "kill switch active")
	} else if controlPlaneLost.Load() {
		failAllPending(protocol.ErrControlPlaneUnavailable, "control plane unavailable")
	}

	if subCancel != nil {
		subCancel()
	}
	<-monitorDone

	waitErr := cmd.Wait()
	if sm.SessionState() == protocol.SessionStateKilled || controlPlaneLost.Load() || ctx.Err() != nil {
		return ctx.Err()
	}
	if waitErr != nil {
		return waitErr
	}
	sm.Close()
	return nil
}

func checkAndTransitionInbound(sm *protocol.SessionStateMachine, env *protocol.JSONRPCEnvelope) error {
	if err := sm.CheckRequestAllowed(env.Method); err != nil {
		return err
	}
	switch env.Method {
	case "initialize":
		if !env.IsRequest() {
			return &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "initialize must be a request with id"}
		}
		return sm.OnInitializeRequest()
	case "notifications/initialized":
		return sm.OnInitializedNotification()
	default:
		return nil
	}
}

func completeBatchSlot(tracker *batchTracker, idx int, resp json.RawMessage) ([]byte, bool) {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	tracker.slots[idx] = resp
	tracker.pending--
	if tracker.pending == 0 && !tracker.flushed {
		tracker.flushed = true
		return marshalBatchResponses(tracker.slots)
	}
	return nil, false
}

func marshalBatchResponses(slots []json.RawMessage) ([]byte, bool) {
	var nonEmpty []json.RawMessage
	for _, s := range slots {
		trimmed := bytes.TrimSpace(s)
		if len(trimmed) > 0 {
			nonEmpty = append(nonEmpty, trimmed)
		}
	}
	if len(nonEmpty) == 0 {
		return nil, false
	}
	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, item := range nonEmpty {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(item)
	}
	buf.WriteByte(']')
	return buf.Bytes(), true
}

func runFailClosedLoop(ctx context.Context, stdin io.Reader, stdout io.Writer, stdoutMu *sync.Mutex, maxFrameBytes, maxJSONDepth, errCode int, errMsg string) (int, error) {
	br := bufio.NewReaderSize(stdin, 64*1024)
	handled := 0
	for {
		if ctx.Err() != nil {
			return handled, ctx.Err()
		}
		line, rerr := readBoundedLine(br, maxFrameBytes)
		if rerr != nil {
			if pe, ok := protocol.AsProtocolError(rerr); ok {
				handled++
				if resp, merr := protocol.MarshalErrorResponse(nil, pe.Code, pe.Message); merr == nil {
					_ = writeJSONLine(stdoutMu, stdout, resp)
				}
				continue
			}
			if errors.Is(rerr, io.EOF) {
				return handled, nil
			}
			return handled, rerr
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		handled++
		if err := protocol.ValidateJSON(trimmed, maxJSONDepth); err != nil {
			code := protocol.ErrInvalidRequest
			if pe, ok := protocol.AsProtocolError(err); ok {
				code = pe.Code
			}
			if resp, merr := protocol.MarshalErrorResponse(extractTopLevelID(trimmed), code, err.Error()); merr == nil {
				_ = writeJSONLine(stdoutMu, stdout, resp)
			}
			continue
		}
		if trimmed[0] == '[' {
			var items []json.RawMessage
			if uerr := json.Unmarshal(trimmed, &items); uerr != nil || len(items) == 0 {
				if resp, merr := protocol.MarshalErrorResponse(nil, protocol.ErrInvalidRequest, "invalid json-rpc batch"); merr == nil {
					_ = writeJSONLine(stdoutMu, stdout, resp)
				}
				continue
			}
			var resps []json.RawMessage
			for _, it := range items {
				var env protocol.JSONRPCEnvelope
				if uerr := json.Unmarshal(it, &env); uerr == nil && env.IsNotification() {
					continue
				}
				if resp, merr := protocol.MarshalErrorResponse(extractTopLevelID(it), errCode, errMsg); merr == nil {
					resps = append(resps, resp)
				}
			}
			if out, ok := marshalBatchResponses(resps); ok {
				_ = writeJSONLine(stdoutMu, stdout, out)
			}
			continue
		}
		var env protocol.JSONRPCEnvelope
		if uerr := json.Unmarshal(trimmed, &env); uerr == nil && env.IsNotification() {
			continue
		}
		if resp, merr := protocol.MarshalErrorResponse(extractTopLevelID(trimmed), errCode, errMsg); merr == nil {
			_ = writeJSONLine(stdoutMu, stdout, resp)
		}
	}
}

// readBoundedLine reads one '\n'-terminated line up to maxBytes without unbounded memory growth.
// If a line exceeds maxBytes, it drains until '\n' or EOF and returns -32002 (ErrFrameLimitExceeded).
func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = config.DefaultMaxFrameBytes
	}
	var buf []byte
	exceeded := false
	for {
		frag, err := r.ReadSlice('\n')
		if !exceeded {
			if len(buf)+len(frag) > maxBytes {
				exceeded = true
				buf = nil
			} else if len(frag) > 0 {
				buf = append(buf, frag...)
			}
		}
		if err == nil {
			if exceeded {
				return nil, &protocol.ProtocolError{
					Code:    protocol.ErrFrameLimitExceeded,
					Message: fmt.Sprintf("frame exceeds max_frame_bytes (%d)", maxBytes),
				}
			}
			return bytes.TrimRight(buf, "\r\n"), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if exceeded {
			if errors.Is(err, io.EOF) {
				return nil, &protocol.ProtocolError{
					Code:    protocol.ErrFrameLimitExceeded,
					Message: fmt.Sprintf("frame exceeds max_frame_bytes (%d)", maxBytes),
				}
			}
			return nil, err
		}
		if errors.Is(err, io.EOF) {
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return bytes.TrimRight(buf, "\r\n"), nil
		}
		return nil, err
	}
}

func writeJSONLine(mu *sync.Mutex, w io.Writer, frame []byte) error {
	trimmed := bytes.TrimSpace(frame)
	if len(trimmed) == 0 {
		return nil
	}
	line := make([]byte, len(trimmed)+1)
	copy(line, trimmed)
	line[len(trimmed)] = '\n'

	mu.Lock()
	defer mu.Unlock()
	for len(line) > 0 {
		n, err := w.Write(line)
		if n > 0 {
			line = line[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func canonicalIDKey(id json.RawMessage) string {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err != nil {
		return ""
	}
	return buf.String()
}

func extractTopLevelID(raw []byte) json.RawMessage {
	var obj struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil
	}
	trimmed := bytes.TrimSpace(obj.ID)
	if len(trimmed) == 0 {
		return nil
	}
	return trimmed
}
