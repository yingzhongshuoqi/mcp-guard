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
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/sandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/taint"
)

const (
	reservedRevalIDPrefix = "__wardcage_reval_"
	defaultChildExitGrace = 2 * time.Second
)

// StdioOptions configures RunStdio for the MCP STDIO zero-trust wrapper.
type StdioOptions struct {
	ServerID                string
	Config                  *config.Config
	ConfigPath              string
	StateDir                string
	SessionKey              string
	WorkspaceRoot           string
	StrictDaemon            *bool
	Standalone              bool
	Command                 string
	Args                    []string
	Env                     []string
	Stdin                   io.Reader
	Stdout                  io.Writer
	Stderr                  io.Writer
	Validator               protocol.ToolCatalogValidator
	IPCConnector            func(ctx context.Context, stateDir string) (*ipc.Client, error)
	PinStore                scanner.PinStore
	PolicyEngine            *policy.Engine
	HITLApprover            policy.HITLApprover
	TaintClient             TaintClient
	LeaseClient             LeaseClient
	HITLClient              HITLClient
	DockerClient            DockerClient
	AuditClient             AuditClient
	ClassifierHook          policy.ClassifierHook
	LocalTaintCache         *taint.LocalTaintCache
	OnSecretLeak            func(policy.SecretLeakEvent)
	PassthroughEnvAllowlist []string
	IsolateAppData          bool
}

type inflightEntry struct {
	meta        outboundCallMeta
	epoch       uint64
	resEpoch    uint64
	promptEpoch uint64
	batch       *batchTracker
	slotIdx     int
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
		sessionKey, _ = protocol.GetenvCompat("WARDCAGE_SESSION_KEY", "MCP_GUARD_SESSION_KEY")
	}
	srv := cfg.Servers[opts.ServerID]
	pinServerID := opts.ServerID
	if pinServerID == "" {
		pinServerID = "_default"
	}

	sessionWorkspaceRoot := opts.WorkspaceRoot
	if sessionWorkspaceRoot == "" && strings.TrimSpace(srv.WorkspaceRoot) != "" {
		sessionWorkspaceRoot = strings.TrimSpace(srv.WorkspaceRoot)
	}
	if sessionWorkspaceRoot == "" {
		sessionWorkspaceRoot, _ = os.Getwd()
	}
	sessionID, err := DeriveCurrentSessionID(sessionKey, sessionWorkspaceRoot)
	if err != nil {
		return fmt.Errorf("derive session id: %w", err)
	}

	stateDir := opts.StateDir
	if stateDir == "" {
		stateDir = cfg.Daemon.StateDir
	}

	policyEngine := opts.PolicyEngine
	if policyEngine == nil {
		policyEngine, err = policy.NewEngineForServer(cfg, opts.ServerID)
		if err != nil {
			return fmt.Errorf("init policy engine: %w", err)
		}
	}

	classifierHook := opts.ClassifierHook
	if classifierHook == nil && cfg.Security.ClassifierHook.Enabled {
		classifierHook, err = policy.NewClassifierHook(cfg.Security.ClassifierHook)
		if err != nil {
			return fmt.Errorf("init classifier hook: %w", err)
		}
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

	pinStore := opts.PinStore
	if pinStore == nil {
		if ipcClient != nil {
			pinStore = scanner.NewIPCPinStore(ipcClient)
		} else {
			pinStore = scanner.NewMemoryPinStore()
		}
	}

	hitlTimeoutSec := cfg.Daemon.HitlTimeoutSec
	if hitlTimeoutSec <= 0 {
		hitlTimeoutSec = config.DefaultHitlTimeoutSec
	}
	auditIPCClient := ipcClient
	if isSingleConnPipe(ipcClient) {
		auditIPCClient = nil
	}
	clients, effectiveApprover := resolvePipelineClientsWithStateDir(
		opts.Standalone,
		auditIPCClient,
		stateDir,
		opts.TaintClient,
		opts.LeaseClient,
		opts.HITLClient,
		opts.DockerClient,
		opts.AuditClient,
		opts.HITLApprover,
		hitlTimeoutSec,
	)

	localTaintCache := opts.LocalTaintCache
	if localTaintCache == nil && !opts.Standalone && opts.TaintClient == nil && auditIPCClient != nil {
		localTaintCache = taint.NewLocalTaintCache()
	}
	if cfg.Security.TaintPolicy.TTLSec > 0 {
		taintTTL := time.Duration(cfg.Security.TaintPolicy.TTLSec) * time.Second
		if localTaintCache != nil {
			localTaintCache.SetTTL(taintTTL)
		}
		if mt, ok := clients.taint.(*memoryTaintClient); ok {
			mt.SetTTL(taintTTL)
		}
	}
	taskTracker := newTaskMetaTracker()

	childEnv, secretValues, err := policy.BuildChildEnv(policy.EnvOptions{
		ServerID:             opts.ServerID,
		Config:               cfg,
		StateDir:             stateDir,
		ExplicitEnv:          opts.Env,
		PassthroughAllowlist: opts.PassthroughEnvAllowlist,
		IsolateAppData:       opts.IsolateAppData,
	})
	if err != nil {
		return fmt.Errorf("build child env: %w", err)
	}
	redactor := policy.NewRedactor(secretValues, opts.OnSecretLeak)

	// Spawn child MCP server in Layer 2 OS lightweight isolation with stripped env.
	layer2Cfg := buildLayer2Config(cfg, srv, stateDir)
	procHandle, err := sandbox.StartProcess(ctx, sandbox.ProcessOptions{
		Command: opts.Command,
		Args:    opts.Args,
		Env:     childEnv,
		Stderr:  stderr,
		Layer2:  layer2Cfg,
	})
	if err != nil {
		return fmt.Errorf("start child command %q: %w", opts.Command, err)
	}
	defer func() { _ = procHandle.Close() }()

	childStdin := procHandle.Stdin()
	childStdout := procHandle.Stdout()

	sm := protocol.NewSessionStateMachine()
	nsMapper := scanner.NewNamespaceMapper()
	hitlReg := newHITLCancelRegistry()
	catalogState := newCatalogPinState()
	var revalMu sync.Mutex
	var resRevalMu sync.Mutex
	var promptRevalMu sync.Mutex
	var revalSeq atomic.Uint64
	var postCatalogFreed atomic.Bool
	var postFirstCallFreed atomic.Bool
	var idleTrimMu sync.Mutex
	var idleTrimTimer *time.Timer
	var idleTrimDone chan struct{}
	var callsSinceTrim atomic.Int64
	var lastInboundNano atomic.Int64
	var stdioClosed atomic.Bool
	defer func() {
		stdioClosed.Store(true)
		idleTrimMu.Lock()
		if idleTrimTimer != nil {
			idleTrimTimer.Stop()
			idleTrimTimer = nil
		}
		done := idleTrimDone
		idleTrimMu.Unlock()
		if done != nil {
			<-done
		}
	}()

	var controlPlaneLost atomic.Bool
	var shuttingDown atomic.Bool

	// Register child PID tree (NEVER wrap's own PID) and subscribe to kill events.
	var subCancel context.CancelFunc
	var eventsCh <-chan ipc.Event
	var subErrCh <-chan error

	if ipcClient != nil {
		regCtx, regCancel := context.WithTimeout(ctx, 2*time.Second)
		regResp, regErr := ipcClient.RegisterPIDTree(regCtx, procHandle.PID(), procHandle.PGID(), opts.ServerID, sessionID)
		regCancel()

		if regErr != nil {
			if strictDaemon {
				_ = procHandle.Kill()
				_ = procHandle.Wait()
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
				_, _ = ipcClient.UnregisterPIDTree(uCtx, procHandle.PID(), opts.ServerID, sessionID)
				uCancel()
			}()

			if regResp != nil && regResp.Killed {
				sm.Kill()
				hitlReg.killAll()
				_ = procHandle.Kill()
			} else {
				var sctx context.Context
				sctx, subCancel = context.WithCancel(ctx)
				defer subCancel()
				var serr error
				eventsCh, subErrCh, serr = ipcClient.Subscribe(sctx)
				if serr != nil && strictDaemon {
					_ = procHandle.Kill()
					_ = procHandle.Wait()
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

	cancelIdleTrim := func() {
		idleTrimMu.Lock()
		if idleTrimTimer != nil {
			idleTrimTimer.Stop()
		}
		idleTrimMu.Unlock()
	}

	scheduleIdleTrim := func() {
		if stdioClosed.Load() {
			return
		}
		idleTrimMu.Lock()
		defer idleTrimMu.Unlock()
		if stdioClosed.Load() {
			return
		}
		if idleTrimTimer != nil {
			idleTrimTimer.Reset(10 * time.Millisecond)
			return
		}
		idleTrimTimer = time.AfterFunc(10*time.Millisecond, func() {
			if stdioClosed.Load() {
				return
			}
			idleTrimMu.Lock()
			if stdioClosed.Load() || idleTrimDone != nil {
				idleTrimMu.Unlock()
				return
			}
			done := make(chan struct{})
			idleTrimDone = done
			idleTrimMu.Unlock()
			defer func() {
				close(done)
				idleTrimMu.Lock()
				if idleTrimDone == done {
					idleTrimDone = nil
				}
				idleTrimMu.Unlock()
			}()

			inflightMu.Lock()
			empty := len(inflight) == 0
			inflightMu.Unlock()
			if !empty || stdioClosed.Load() || time.Since(time.Unix(0, lastInboundNano.Load())) < 8*time.Millisecond {
				return
			}
			if callsSinceTrim.Swap(0) > 0 {
				runtime.GC()
				debug.FreeOSMemory()
			}
		})
	}

	var internalMu sync.Mutex
	internalInflight := make(map[string]chan *protocol.JSONRPCEnvelope)

	var reverseMu sync.Mutex
	pendingReverseReqs := make(map[string]struct{})
	var reverseWg sync.WaitGroup
	revRootCtx, revRootCancel := context.WithCancel(ctx)
	defer revRootCancel()

	wakeInternalInflight := func() {
		internalMu.Lock()
		for k, ch := range internalInflight {
			delete(internalInflight, k)
			close(ch)
		}
		internalMu.Unlock()
	}

	failAllPending := func(code int, msg string) {
		wakeInternalInflight()

		inflightMu.Lock()
		pending := inflight
		inflight = make(map[string]inflightEntry)
		inflightMu.Unlock()

		flushedBatches := make(map[*batchTracker]struct{})
		for _, entry := range pending {
			errResp, merr := protocol.MarshalErrorResponse(entry.meta.rawID, code, msg)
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
				switch ev.Event {
				case ipc.EventKill:
					sm.Kill()
					hitlReg.killAll()
					_ = procHandle.Kill()
					failAllPending(protocol.ErrKillSwitchActive, "kill switch active")
				case ipc.EventTaintUpdated:
					if localTaintCache != nil && ev.TaintState != nil {
						sid := ev.TaintState.SessionID
						if sid == "" {
							sid = ev.SessionID
						}
						localTaintCache.ApplyUpdate(taint.Snapshot{
							SessionID:    sid,
							TaintFlags:   ev.TaintState.TaintFlags,
							ActiveTaints: append([]string(nil), ev.TaintState.ActiveTaints...),
							TaintEpoch:   ev.TaintState.TaintEpoch,
							TaintReason:  ev.TaintState.TaintReason,
							ExpiresAtMs:  ev.TaintState.ExpiresAtMs,
						})
					}
				}
			case serr, ok := <-subErrCh:
				if !ok {
					subErrCh = nil
					continue
				}
				if serr != nil && !shuttingDown.Load() && sm.SessionState() != protocol.SessionStateKilled {
					if strictDaemon {
						controlPlaneLost.Store(true)
						hitlReg.killAll()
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

	// Handle a single decoded response/notification/reverse-request object from child stdout.
	handleChildResponse := func(env *protocol.JSONRPCEnvelope) ([]byte, bool) {
		// Strict frame direction separation (PROTO-03):
		// Frames with Method != "" are ALWAYS server->client requests or notifications and
		// MUST NEVER touch internalInflight or inflight.
		if env.Method != "" {
			if !env.IsRequest() {
				switch env.Method {
				case "notifications/tools/list_changed":
					sm.OnToolsListChanged()
				case "notifications/resources/list_changed":
					catalogState.OnResourcesListChanged()
				case "notifications/prompts/list_changed":
					catalogState.OnPromptsListChanged()
				}
				if _, rerr := redactor.RedactEnvelope(opts.ServerID, sessionID, env.Method, env); rerr != nil {
					return nil, false
				}
				raw, merr := env.MarshalJSON()
				if merr != nil {
					return nil, false
				}
				return raw, true
			}

			// Handle governed child -> client reverse requests asynchronously so childOutDone never blocks on HITL.
			if policy.IsGovernedReverseMethod(env.Method) {
				reqCopy := cloneEnvelope(env)
				reverseWg.Add(1)
				go func() {
					defer reverseWg.Done()
					hitlSec := cfg.Daemon.HitlTimeoutSec
					if hitlSec <= 0 {
						hitlSec = config.DefaultHitlTimeoutSec
					}
					revCtx, revCancel := context.WithTimeout(revRootCtx, time.Duration(hitlSec)*time.Second)
					defer revCancel()

					revErr := policy.EvaluateReverseRequest(revCtx, srv, opts.ServerID, sessionID, reqCopy.Method, reqCopy.Params, effectiveApprover)
					if revErr != nil {
						code, msg := extractProtoErr(revErr, protocol.ErrPolicyDenied)
						if errResp, merr := protocol.MarshalErrorResponse(reqCopy.ID, code, msg); merr == nil {
							_ = writeChild(errResp)
						}
						return
					}

					idKey := canonicalIDKey(reqCopy.ID)
					if idKey == "" {
						if errResp, merr := protocol.MarshalErrorResponse(reqCopy.ID, protocol.ErrHITLTimeoutOrRejected, "reverse request missing valid id"); merr == nil {
							_ = writeChild(errResp)
						}
						return
					}
					reverseMu.Lock()
					pendingReverseReqs[idKey] = struct{}{}
					reverseMu.Unlock()

					if _, rerr := redactor.RedactEnvelope(opts.ServerID, sessionID, reqCopy.Method, reqCopy); rerr != nil {
						reverseMu.Lock()
						delete(pendingReverseReqs, idKey)
						reverseMu.Unlock()
						if errResp, merr := protocol.MarshalErrorResponse(reqCopy.ID, protocol.ErrInvalidRequest, "failed to redact reverse request"); merr == nil {
							_ = writeChild(errResp)
						}
						return
					}

					raw, merr := reqCopy.MarshalJSON()
					if merr != nil {
						reverseMu.Lock()
						delete(pendingReverseReqs, idKey)
						reverseMu.Unlock()
						if errResp, eerr := protocol.MarshalErrorResponse(reqCopy.ID, protocol.ErrInvalidRequest, "failed to marshal reverse request"); eerr == nil {
							_ = writeChild(errResp)
						}
						return
					}
					if werr := writeOut(raw); werr != nil {
						reverseMu.Lock()
						delete(pendingReverseReqs, idKey)
						reverseMu.Unlock()
						if errResp, eerr := protocol.MarshalErrorResponse(reqCopy.ID, protocol.ErrHITLTimeoutOrRejected, "failed to forward reverse request to client"); eerr == nil {
							_ = writeChild(errResp)
						}
					}
				}()
				return nil, false
			}

			// Non-governed server->client requests (e.g., roots/list, ping):
			// track in pendingReverseReqs, redact, marshal, and forward to client without touching inflight.
			idKey := canonicalIDKey(env.ID)
			if idKey == "" {
				return nil, false
			}
			reverseMu.Lock()
			pendingReverseReqs[idKey] = struct{}{}
			reverseMu.Unlock()

			if _, rerr := redactor.RedactEnvelope(opts.ServerID, sessionID, env.Method, env); rerr != nil {
				reverseMu.Lock()
				delete(pendingReverseReqs, idKey)
				reverseMu.Unlock()
				return nil, false
			}
			raw, merr := env.MarshalJSON()
			if merr != nil {
				reverseMu.Lock()
				delete(pendingReverseReqs, idKey)
				reverseMu.Unlock()
				return nil, false
			}
			return raw, true
		}

		idKey := canonicalIDKey(env.ID)
		if idKey != "" {
			internalMu.Lock()
			ch, isInternal := internalInflight[idKey]
			if isInternal {
				delete(internalInflight, idKey)
			}
			internalMu.Unlock()
			if isInternal {
				ch <- cloneEnvelope(env)
				return nil, false
			}

			inflightMu.Lock()
			entry, found := inflight[idKey]
			if found {
				delete(inflight, idKey)
			}
			inflightMu.Unlock()

			if found {
				if len(bytes.TrimSpace(env.Error)) == 0 && len(bytes.TrimSpace(env.Result)) > 0 {
					switch entry.meta.method {
					case "initialize":
						var initRes struct {
							ProtocolVersion string `json:"protocolVersion"`
						}
						if uerr := json.Unmarshal(env.Result, &initRes); uerr == nil && initRes.ProtocolVersion != "" {
							sm.SetNegotiatedVersion(initRes.ProtocolVersion)
						}
					case "tools/list":
						vres, verr := validateAndProcessToolsListFull(
							ctx, opts.ServerID, pinServerID, env.Result,
							cfg, srv, pinStore, policyEngine, nsMapper, sm, validator,
							false, true, entry.epoch, true,
						)
						if verr != nil {
							code, msg := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
							recordInboundDenialAudit(ctx, clients.audit, opts.Standalone, sessionID, opts.ServerID, entry.meta.method, entry.meta.method, nil, "low", 0, false, env.ID, code, entry.meta.startTime)
							errResp, merr := protocol.MarshalErrorResponse(env.ID, code, msg)
							if merr == nil {
								if entry.batch != nil {
									if out, ready := completeBatchSlot(entry.batch, entry.slotIdx, errResp); ready {
										return out, true
									}
									return nil, false
								}
								return errResp, true
							}
						} else {
							catalogState.SetTools(vres.pins, vres.pinStatuses, vres.toolAnnotations)
							env.Result = vres.rewritten
							if postCatalogFreed.CompareAndSwap(false, true) {
								runtime.GC()
								debug.FreeOSMemory()
							}
						}
					case "resources/list", "resources/templates/list":
						pins, statuses, verr := validateAndProcessResourceCatalog(ctx, opts.ServerID, pinServerID, env.Result, cfg, srv, pinStore)
						if verr != nil {
							if pe, ok := protocol.AsProtocolError(verr); ok && pe.Code == protocol.ErrRugPullDetected {
								catalogState.ApplyResourcesCatalog(entry.meta.method, pins, statuses, true, true, entry.resEpoch, true)
							}
							code, msg := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
							recordInboundDenialAudit(ctx, clients.audit, opts.Standalone, sessionID, opts.ServerID, entry.meta.method, entry.meta.method, nil, "low", 0, false, env.ID, code, entry.meta.startTime)
							errResp, merr := protocol.MarshalErrorResponse(env.ID, code, msg)
							if merr == nil {
								if entry.batch != nil {
									if out, ready := completeBatchSlot(entry.batch, entry.slotIdx, errResp); ready {
										return out, true
									}
									return nil, false
								}
								return errResp, true
							}
						} else {
							catalogState.ApplyResourcesCatalog(entry.meta.method, pins, statuses, false, true, entry.resEpoch, true)
						}
					case "prompts/list":
						pins, statuses, verr := validateAndProcessPromptCatalog(ctx, opts.ServerID, pinServerID, env.Result, cfg, srv, pinStore)
						if verr != nil {
							if pe, ok := protocol.AsProtocolError(verr); ok && pe.Code == protocol.ErrRugPullDetected {
								catalogState.ApplyPromptsList(pins, statuses, true, true, entry.promptEpoch, true)
							}
							code, msg := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
							recordInboundDenialAudit(ctx, clients.audit, opts.Standalone, sessionID, opts.ServerID, entry.meta.method, entry.meta.method, nil, "low", 0, false, env.ID, code, entry.meta.startTime)
							errResp, merr := protocol.MarshalErrorResponse(env.ID, code, msg)
							if merr == nil {
								if entry.batch != nil {
									if out, ready := completeBatchSlot(entry.batch, entry.slotIdx, errResp); ready {
										return out, true
									}
									return nil, false
								}
								return errResp, true
							}
						} else {
							catalogState.ApplyPromptsList(pins, statuses, false, true, entry.promptEpoch, true)
						}
					}
				}

				if oerr := processOutboundEnvelope(ctx, outboundPipelineInput{
					ServerID:        opts.ServerID,
					SessionID:       sessionID,
					Config:          cfg,
					Server:          srv,
					Redactor:        redactor,
					TaintClient:     clients.taint,
					LocalTaintCache: localTaintCache,
					AuditClient:     clients.audit,
					TaskTracker:     taskTracker,
					StrictDaemon:    strictDaemon,
					Standalone:      opts.Standalone,
					Envelope:        env,
					Meta:            entry.meta,
				}); oerr != nil {
					code, msg := extractProtoErr(oerr, protocol.ErrControlPlaneUnavailable)
					errResp, merr := protocol.MarshalErrorResponse(env.ID, code, msg)
					if merr == nil {
						if entry.batch != nil {
							if out, ready := completeBatchSlot(entry.batch, entry.slotIdx, errResp); ready {
								return out, true
							}
							return nil, false
						}
						return errResp, true
					}
					return nil, false
				}

				if entry.meta.method == "tools/call" {
					if postFirstCallFreed.CompareAndSwap(false, true) {
						runtime.GC()
						debug.FreeOSMemory()
					} else if callsSinceTrim.Add(1) >= 4 {
						inflightMu.Lock()
						empty := len(inflight) == 0
						inflightMu.Unlock()
						if empty && !stdioClosed.Load() {
							scheduleIdleTrim()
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

		if _, rerr := redactor.RedactEnvelope(opts.ServerID, sessionID, env.Method, env); rerr != nil {
			return nil, false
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
		defer wakeInternalInflight()
		br := bufio.NewReaderSize(childStdout, 16*1024)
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
						trimmedOut := bytes.TrimSpace(out)
						if len(trimmedOut) > 0 && trimmedOut[0] == '[' {
							_ = writeOut(trimmedOut)
						} else {
							outItems = append(outItems, out)
						}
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

	// Synchronously re-fetch tools/list via reserved internal ID namespace when STALE_REVALIDATING.
	revalidateCatalogStdio := func(callCtx context.Context) error {
		revalMu.Lock()
		defer revalMu.Unlock()

		const maxRevalAttempts = 5
		for attempt := 0; attempt < maxRevalAttempts; attempt++ {
			if sm.ToolCatalogState() != protocol.ToolCatalogStaleRevalidating {
				return nil
			}

			expectedEpoch := sm.CatalogEpoch()
			revalIDStr := fmt.Sprintf("%s%d", reservedRevalIDPrefix, revalSeq.Add(1))
			revalIDRaw, _ := json.Marshal(revalIDStr)
			idKey := canonicalIDKey(revalIDRaw)

			respCh := make(chan *protocol.JSONRPCEnvelope, 1)
			internalMu.Lock()
			internalInflight[idKey] = respCh
			internalMu.Unlock()

			cleanupInternal := func() {
				internalMu.Lock()
				delete(internalInflight, idKey)
				internalMu.Unlock()
			}

			reqBytes, err := json.Marshal(struct {
				JSONRPC string `json:"jsonrpc"`
				ID      string `json:"id"`
				Method  string `json:"method"`
			}{
				JSONRPC: "2.0",
				ID:      revalIDStr,
				Method:  "tools/list",
			})
			if err != nil {
				cleanupInternal()
				return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "failed to construct revalidation request"}
			}

			if werr := writeChild(reqBytes); werr != nil {
				cleanupInternal()
				return &protocol.ProtocolError{Code: protocol.ErrControlPlaneUnavailable, Message: "failed to send tools/list revalidation"}
			}

			timeoutMs := srv.TimeoutMs
			if timeoutMs <= 0 {
				timeoutMs = config.DefaultServerTimeoutMs
			}
			timer := time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)

			var respEnv *protocol.JSONRPCEnvelope
			select {
			case env, ok := <-respCh:
				timer.Stop()
				if !ok || env == nil {
					return &protocol.ProtocolError{Code: protocol.ErrControlPlaneUnavailable, Message: "tools/list revalidation aborted"}
				}
				respEnv = env
			case <-childOutDone:
				timer.Stop()
				cleanupInternal()
				return &protocol.ProtocolError{Code: protocol.ErrControlPlaneUnavailable, Message: "child exited during tools/list revalidation"}
			case <-timer.C:
				cleanupInternal()
				return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "tools/list revalidation timed out"}
			case <-callCtx.Done():
				timer.Stop()
				cleanupInternal()
				return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "tools/list revalidation canceled"}
			}

			if len(bytes.TrimSpace(respEnv.Error)) > 0 || len(bytes.TrimSpace(respEnv.Result)) == 0 {
				return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "upstream returned error during tools/list revalidation"}
			}

			vres, verr := validateAndProcessToolsListFull(
				callCtx, opts.ServerID, pinServerID, respEnv.Result,
				cfg, srv, pinStore, policyEngine, nsMapper, sm, validator,
				false, true, expectedEpoch, false,
			)
			if verr != nil {
				return verr
			}
			catalogState.SetTools(vres.pins, vres.pinStatuses, vres.toolAnnotations)
			if postCatalogFreed.CompareAndSwap(false, true) {
				runtime.GC()
				debug.FreeOSMemory()
			}

			if sm.ToolCatalogState() != protocol.ToolCatalogStaleRevalidating {
				return nil
			}
		}

		if sm.ToolCatalogState() == protocol.ToolCatalogStaleRevalidating {
			return &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: "tools/list revalidation exceeded max attempts due to concurrent list_changed",
			}
		}
		return nil
	}

	sendInternalListRequest := func(callCtx context.Context, method string) (*protocol.JSONRPCEnvelope, error) {
		revalIDStr := fmt.Sprintf("%s%d", reservedRevalIDPrefix, revalSeq.Add(1))
		revalIDRaw, _ := json.Marshal(revalIDStr)
		idKey := canonicalIDKey(revalIDRaw)

		respCh := make(chan *protocol.JSONRPCEnvelope, 1)
		internalMu.Lock()
		internalInflight[idKey] = respCh
		internalMu.Unlock()

		cleanupInternal := func() {
			internalMu.Lock()
			delete(internalInflight, idKey)
			internalMu.Unlock()
		}

		reqBytes, err := json.Marshal(struct {
			JSONRPC string `json:"jsonrpc"`
			ID      string `json:"id"`
			Method  string `json:"method"`
		}{
			JSONRPC: "2.0",
			ID:      revalIDStr,
			Method:  method,
		})
		if err != nil {
			cleanupInternal()
			return nil, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "failed to construct revalidation request"}
		}

		if werr := writeChild(reqBytes); werr != nil {
			cleanupInternal()
			return nil, &protocol.ProtocolError{Code: protocol.ErrControlPlaneUnavailable, Message: fmt.Sprintf("failed to send %s revalidation", method)}
		}

		timeoutMs := srv.TimeoutMs
		if timeoutMs <= 0 {
			timeoutMs = config.DefaultServerTimeoutMs
		}
		timer := time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)

		var respEnv *protocol.JSONRPCEnvelope
		select {
		case env, ok := <-respCh:
			timer.Stop()
			if !ok || env == nil {
				return nil, &protocol.ProtocolError{Code: protocol.ErrControlPlaneUnavailable, Message: fmt.Sprintf("%s revalidation aborted", method)}
			}
			respEnv = env
		case <-childOutDone:
			timer.Stop()
			cleanupInternal()
			return nil, &protocol.ProtocolError{Code: protocol.ErrControlPlaneUnavailable, Message: fmt.Sprintf("child exited during %s revalidation", method)}
		case <-timer.C:
			cleanupInternal()
			return nil, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("%s revalidation timed out", method)}
		case <-callCtx.Done():
			timer.Stop()
			cleanupInternal()
			return nil, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("%s revalidation canceled", method)}
		}

		if len(bytes.TrimSpace(respEnv.Error)) > 0 || len(bytes.TrimSpace(respEnv.Result)) == 0 {
			return nil, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("upstream returned error during %s revalidation", method)}
		}
		return respEnv, nil
	}

	revalidateResourcesStdio := func(callCtx context.Context) error {
		resRevalMu.Lock()
		defer resRevalMu.Unlock()

		const maxRevalAttempts = 5
		for attempt := 0; attempt < maxRevalAttempts; attempt++ {
			if catalogState.IsResourceDriftBlocked() {
				return &protocol.ProtocolError{Code: protocol.ErrRugPullDetected, Message: "resource catalog drift detected"}
			}
			if !catalogState.IsResourceStale() {
				return nil
			}
			expectedEpoch := catalogState.ResourceEpoch()
			for _, method := range catalogState.ResourceCatalogMethods() {
				if !catalogState.IsResourceMethodStale(method) {
					continue
				}
				respEnv, rerr := sendInternalListRequest(callCtx, method)
				if rerr != nil {
					return rerr
				}
				pins, statuses, verr := validateAndProcessResourceCatalog(callCtx, opts.ServerID, pinServerID, respEnv.Result, cfg, srv, pinStore)
				if verr != nil {
					if pe, ok := protocol.AsProtocolError(verr); ok && pe.Code == protocol.ErrRugPullDetected {
						catalogState.ApplyResourcesCatalog(method, pins, statuses, true, true, expectedEpoch, false)
					}
					return verr
				}
				catalogState.ApplyResourcesCatalog(method, pins, statuses, false, true, expectedEpoch, false)
			}
			if !catalogState.IsResourceStale() {
				return nil
			}
		}
		if catalogState.IsResourceStale() {
			return &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: "resources/list revalidation exceeded max attempts due to concurrent list_changed",
			}
		}
		return nil
	}

	revalidatePromptsStdio := func(callCtx context.Context) error {
		promptRevalMu.Lock()
		defer promptRevalMu.Unlock()

		const maxRevalAttempts = 5
		for attempt := 0; attempt < maxRevalAttempts; attempt++ {
			if catalogState.IsPromptDriftBlocked() {
				return &protocol.ProtocolError{Code: protocol.ErrRugPullDetected, Message: "prompt catalog drift detected"}
			}
			if !catalogState.IsPromptStale() {
				return nil
			}
			expectedEpoch := catalogState.PromptEpoch()
			respEnv, rerr := sendInternalListRequest(callCtx, "prompts/list")
			if rerr != nil {
				return rerr
			}
			pins, statuses, verr := validateAndProcessPromptCatalog(callCtx, opts.ServerID, pinServerID, respEnv.Result, cfg, srv, pinStore)
			if verr != nil {
				if pe, ok := protocol.AsProtocolError(verr); ok && pe.Code == protocol.ErrRugPullDetected {
					catalogState.ApplyPromptsList(pins, statuses, true, true, expectedEpoch, false)
				}
				return verr
			}
			catalogState.ApplyPromptsList(pins, statuses, false, true, expectedEpoch, false)
			if !catalogState.IsPromptStale() {
				return nil
			}
		}
		if catalogState.IsPromptStale() {
			return &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: "prompts/list revalidation exceeded max attempts due to concurrent list_changed",
			}
		}
		return nil
	}

	var inboundWg sync.WaitGroup
	var activeWorkersMu sync.Mutex
	activeWorkers := make(map[string]chan struct{})

	cancelInboundHITLByRequestID := func(reqID json.RawMessage) {
		if hitlReg.cancelByRequestID(sessionID, reqID) {
			return
		}
		idKey := canonicalIDKey(reqID)
		if idKey == "" {
			return
		}
		activeWorkersMu.Lock()
		doneCh, active := activeWorkers[idKey]
		activeWorkersMu.Unlock()
		if !active {
			return
		}
		// Handle pipelined notifications/cancelled arriving before the worker reaches registerForRequest.
		go func(rawID json.RawMessage, ch <-chan struct{}) {
			ticker := time.NewTicker(2 * time.Millisecond)
			defer ticker.Stop()
			deadline := time.NewTimer(500 * time.Millisecond)
			defer deadline.Stop()
			for {
				if hitlReg.cancelByRequestID(sessionID, rawID) {
					return
				}
				select {
				case <-ch:
					_ = hitlReg.cancelByRequestID(sessionID, rawID)
					return
				case <-ctx.Done():
					return
				case <-deadline.C:
					return
				case <-ticker.C:
				}
			}
		}(append(json.RawMessage(nil), reqID...), doneCh)
	}

	// Process a single inbound JSON-RPC item (for both single frames and batch array items).
	prepareInboundItem := func(rawItem json.RawMessage) (env protocol.JSONRPCEnvelope, canon []byte, meta outboundCallMeta, trackInflight bool, immediateResp json.RawMessage) {
		startTime := time.Now()
		if uerr := json.Unmarshal(rawItem, &env); uerr != nil || !env.HasValidVersion() {
			resp, _ := protocol.MarshalErrorResponse(extractTopLevelID(rawItem), protocol.ErrInvalidRequest, "invalid json-rpc 2.0 request")
			return env, nil, meta, false, resp
		}
		meta = outboundCallMeta{
			method:     env.Method,
			toolName:   env.Method,
			riskLevel:  "low",
			argsSHA256: sha256Hex(env.Params),
			rawID:      append(json.RawMessage(nil), env.ID...),
			startTime:  startTime,
		}

		if sm.SessionState() == protocol.SessionStateKilled {
			if !env.IsNotification() && !env.IsResponse() {
				recordInboundDenialAudit(ctx, clients.audit, opts.Standalone, sessionID, opts.ServerID, env.Method, env.Method, env.Params, "low", 0, false, env.ID, protocol.ErrKillSwitchActive, startTime)
				resp, _ := protocol.MarshalErrorResponse(env.ID, protocol.ErrKillSwitchActive, "kill switch active")
				return env, nil, meta, false, resp
			}
			return env, nil, meta, false, nil
		}
		if controlPlaneLost.Load() {
			if !env.IsNotification() && !env.IsResponse() {
				recordInboundDenialAudit(ctx, clients.audit, opts.Standalone, sessionID, opts.ServerID, env.Method, env.Method, env.Params, "low", 0, false, env.ID, protocol.ErrControlPlaneUnavailable, startTime)
				resp, _ := protocol.MarshalErrorResponse(env.ID, protocol.ErrControlPlaneUnavailable, "control plane unavailable")
				return env, nil, meta, false, resp
			}
			return env, nil, meta, false, nil
		}

		// Handle client -> child response to a HITL-approved reverse request.
		if env.IsResponse() {
			idKey := canonicalIDKey(env.ID)
			if idKey != "" {
				reverseMu.Lock()
				_, matched := pendingReverseReqs[idKey]
				if matched {
					delete(pendingReverseReqs, idKey)
				}
				reverseMu.Unlock()
				if matched {
					if _, rerr := redactor.RedactEnvelope(opts.ServerID, sessionID, "", &env); rerr != nil {
						return env, nil, meta, false, nil
					}
					marshaled, merr := env.MarshalJSON()
					if merr != nil {
						return env, nil, meta, false, nil
					}
					c, cerr := protocol.CanonicalizeJSON(marshaled, maxJSONDepth)
					if cerr != nil {
						return env, nil, meta, false, nil
					}
					return env, c, meta, false, nil
				}
			}
			resp, _ := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "json-rpc object must specify method")
			return env, nil, meta, false, resp
		}

		if !env.IsRequest() && !env.IsNotification() {
			resp, _ := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "json-rpc object must specify method")
			return env, nil, meta, false, resp
		}

		if isReservedRevalID(env.ID) {
			resp, _ := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "reserved internal request id namespace")
			return env, nil, meta, false, resp
		}

		forwardRaw := rawItem
		switch env.Method {
		case "tools/call":
			recheckFn := func(cctx context.Context) error {
				pinsCopy := catalogState.ToolPinsCopy()
				if len(pinsCopy) == 0 {
					return nil
				}
				updatedStatuses, rerr := recheckCachedPinsWithMode(cctx, pinServerID, cfg, srv, pinStore, sm, pinsCopy)
				if rerr != nil {
					return rerr
				}
				if updatedStatuses != nil {
					catalogState.SetToolStatuses(updatedStatuses)
				}
				return nil
			}
			res, perr := executeToolsCallPipeline(ctx, toolsCallPipelineInput{
				ServerID:          opts.ServerID,
				SessionID:         sessionID,
				Config:            cfg,
				Server:            srv,
				IsMultiServer:     false,
				WorkspaceRoot:     opts.WorkspaceRoot,
				ServerArgs:        opts.Args,
				ToolPinStatusFn:   catalogState.ToolStatus,
				ToolAnnotationsFn: catalogState.ToolAnnotation,
				SM:                sm,
				NSMapper:          nsMapper,
				PolicyEngine:      policyEngine,
				Redactor:          redactor,
				Clients:           clients,
				HITLApprover:      opts.HITLApprover,
				HITLRegistry:      hitlReg,
				ClassifierHook:    classifierHook,
				LocalTaintCache:   localTaintCache,
				StrictDaemon:      strictDaemon,
				Standalone:        opts.Standalone,
				RequestID:         env.ID,
				StartTime:         startTime,
				RawItem:           rawItem,
				RawParams:         env.Params,
				RevalidateFn:      revalidateCatalogStdio,
				RecheckPinsFn:     recheckFn,
			})
			if perr != nil {
				if !env.IsNotification() {
					code, msg := extractProtoErr(perr, protocol.ErrPolicyDenied)
					resp, _ := protocol.MarshalErrorResponse(env.ID, code, msg)
					return env, nil, meta, false, resp
				}
				return env, nil, meta, false, nil
			}
			meta.toolName = res.ToolName
			meta.tags = res.Tags
			meta.riskLevel = res.RiskLevel
			meta.decision = res.Decision
			meta.argsSHA256 = res.ArgsSHA256
			meta.taintFlags = res.TaintFlags
			meta.sensitiveRead = res.SensitiveRead
			meta.classifierTimedOut = res.ClassifierTimedOut
			meta.preAudited = res.PreAudited

			if len(res.SyntheticResult) > 0 {
				if env.IsNotification() {
					if !res.PreAudited {
						decision := res.Decision
						if decision == "" {
							decision = "ALLOW"
						}
						_ = emitAuditRecord(ctx, clients.audit, opts.Standalone, ipc.AuditRecord{
							SessionID:         sessionID,
							ServerID:          opts.ServerID,
							ToolName:          res.ToolName,
							ArgsSHA256:        res.ArgsSHA256,
							Decision:          decision,
							RiskLevel:         res.RiskLevel,
							TaintFlags:        res.TaintFlags,
							LatencyUs:         time.Since(startTime).Microseconds(),
							ClassifierTimeout: res.ClassifierTimedOut,
							OperationName:     "execute_tool",
						}, false)
					}
					return env, nil, meta, false, nil
				}
				synthEnv := protocol.JSONRPCEnvelope{
					JSONRPC: "2.0",
					ID:      env.ID,
					Result:  res.SyntheticResult,
				}
				if oerr := processOutboundEnvelope(ctx, outboundPipelineInput{
					ServerID:        opts.ServerID,
					SessionID:       sessionID,
					Config:          cfg,
					Server:          srv,
					Redactor:        redactor,
					TaintClient:     clients.taint,
					LocalTaintCache: localTaintCache,
					AuditClient:     clients.audit,
					TaskTracker:     taskTracker,
					StrictDaemon:    strictDaemon,
					Standalone:      opts.Standalone,
					Envelope:        &synthEnv,
					Meta:            meta,
				}); oerr != nil {
					code, msg := extractProtoErr(oerr, protocol.ErrControlPlaneUnavailable)
					resp, _ := protocol.MarshalErrorResponse(env.ID, code, msg)
					return env, nil, meta, false, resp
				}
				marshaled, merr := synthEnv.MarshalJSON()
				if merr != nil {
					resp, _ := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "failed to marshal synthetic result")
					return env, nil, meta, false, resp
				}
				return env, nil, meta, false, marshaled
			}
			if env.IsNotification() && !res.PreAudited {
				decision := res.Decision
				if decision == "" {
					decision = "ALLOW"
				}
				_ = emitAuditRecord(ctx, clients.audit, opts.Standalone, ipc.AuditRecord{
					SessionID:         sessionID,
					ServerID:          opts.ServerID,
					ToolName:          res.ToolName,
					ArgsSHA256:        res.ArgsSHA256,
					Decision:          decision,
					RiskLevel:         res.RiskLevel,
					TaintFlags:        res.TaintFlags,
					LatencyUs:         time.Since(startTime).Microseconds(),
					ClassifierTimeout: res.ClassifierTimedOut,
					OperationName:     "execute_tool",
				}, false)
			}
			forwardRaw = res.ForwardRaw

		case "resources/read":
			rres, rerr := evaluateResourcesReadPipeline(ctx, resourcesReadPipelineInput{
				ServerID:             opts.ServerID,
				SessionID:            sessionID,
				Config:               cfg,
				Server:               srv,
				SM:                   sm,
				Clients:              clients,
				HITLApprover:         opts.HITLApprover,
				HITLRegistry:         hitlReg,
				LocalTaintCache:      localTaintCache,
				StrictDaemon:         strictDaemon,
				Standalone:           opts.Standalone,
				RequestID:            env.ID,
				StartTime:            startTime,
				RawParams:            env.Params,
				ResourcePinStatusFn:  catalogState.ResourceStatus,
				RevalidateResourceFn: revalidateResourcesStdio,
				RecheckResourcePinsFn: func(cctx context.Context) error {
					return catalogState.RecheckResourcePins(cctx, pinServerID, cfg, srv, pinStore)
				},
			})
			if rerr != nil {
				if !env.IsNotification() {
					code, msg := extractProtoErr(rerr, protocol.ErrPolicyDenied)
					resp, _ := protocol.MarshalErrorResponse(env.ID, code, msg)
					return env, nil, meta, false, resp
				}
				return env, nil, meta, false, nil
			}
			meta.resourceURI = rres.URI
			meta.riskLevel = rres.RiskLevel
			meta.decision = rres.Decision
			meta.taintFlags = rres.TaintFlags
			meta.argsSHA256 = rres.ArgsSHA256
			meta.preAudited = rres.PreAudited

		case "prompts/get":
			pres, perr := evaluatePromptsGetPipeline(ctx, promptsGetPipelineInput{
				ServerID:           opts.ServerID,
				SessionID:          sessionID,
				Config:             cfg,
				Server:             srv,
				SM:                 sm,
				Clients:            clients,
				HITLApprover:       opts.HITLApprover,
				HITLRegistry:       hitlReg,
				LocalTaintCache:    localTaintCache,
				StrictDaemon:       strictDaemon,
				Standalone:         opts.Standalone,
				RequestID:          env.ID,
				StartTime:          startTime,
				RawParams:          env.Params,
				PromptPinStatusFn:  catalogState.PromptStatus,
				RevalidatePromptFn: revalidatePromptsStdio,
				RecheckPromptPinsFn: func(cctx context.Context) error {
					return catalogState.RecheckPromptPins(cctx, pinServerID, cfg, srv, pinStore)
				},
			})
			if perr != nil {
				if !env.IsNotification() {
					code, msg := extractProtoErr(perr, protocol.ErrPolicyDenied)
					resp, _ := protocol.MarshalErrorResponse(env.ID, code, msg)
					return env, nil, meta, false, resp
				}
				return env, nil, meta, false, nil
			}
			meta.promptTaints = pres.PromptTaints
			meta.riskLevel = pres.RiskLevel
			meta.decision = pres.Decision
			meta.taintFlags = pres.TaintFlags
			meta.argsSHA256 = pres.ArgsSHA256
			meta.preAudited = pres.PreAudited

		case "notifications/cancelled":
			if err := checkAndTransitionInbound(sm, &env); err != nil {
				if !env.IsNotification() {
					code, msg := extractProtoErr(err, protocol.ErrPolicyDenied)
					recordInboundDenialAudit(ctx, clients.audit, opts.Standalone, sessionID, opts.ServerID, env.Method, env.Method, env.Params, "low", 0, false, env.ID, code, startTime)
					resp, _ := protocol.MarshalErrorResponse(env.ID, code, msg)
					return env, nil, meta, false, resp
				}
				return env, nil, meta, false, nil
			}
			var cancelParams struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			if len(bytes.TrimSpace(env.Params)) > 0 {
				if uerr := json.Unmarshal(env.Params, &cancelParams); uerr == nil && len(bytes.TrimSpace(cancelParams.RequestID)) > 0 {
					cancelInboundHITLByRequestID(cancelParams.RequestID)
				}
			}

		case "tasks/get", "tasks/result":
			if err := checkAndTransitionInbound(sm, &env); err != nil {
				if !env.IsNotification() {
					code, msg := extractProtoErr(err, protocol.ErrPolicyDenied)
					recordInboundDenialAudit(ctx, clients.audit, opts.Standalone, sessionID, opts.ServerID, env.Method, env.Method, env.Params, "low", 0, false, env.ID, code, startTime)
					resp, _ := protocol.MarshalErrorResponse(env.ID, code, msg)
					return env, nil, meta, false, resp
				}
				return env, nil, meta, false, nil
			}
			meta.taskID = extractTaskIDFromParams(env.Params)

		default:
			if err := checkAndTransitionInbound(sm, &env); err != nil {
				if !env.IsNotification() {
					code, msg := extractProtoErr(err, protocol.ErrPolicyDenied)
					recordInboundDenialAudit(ctx, clients.audit, opts.Standalone, sessionID, opts.ServerID, env.Method, env.Method, env.Params, "low", 0, false, env.ID, code, startTime)
					resp, _ := protocol.MarshalErrorResponse(env.ID, code, msg)
					return env, nil, meta, false, resp
				}
				return env, nil, meta, false, nil
			}
		}

		c, cerr := protocol.CanonicalizeJSON(forwardRaw, maxJSONDepth)
		if cerr != nil {
			if !env.IsNotification() {
				code, msg := extractProtoErr(cerr, protocol.ErrInvalidRequest)
				resp, _ := protocol.MarshalErrorResponse(env.ID, code, msg)
				return env, nil, meta, false, resp
			}
			return env, nil, meta, false, nil
		}
		return env, c, meta, env.IsRequest(), nil
	}

	processSingleItem := func(rawItem json.RawMessage) {
		env, canon, meta, trackInflight, immResp := prepareInboundItem(rawItem)
		if immResp != nil {
			_ = writeOut(immResp)
			return
		}
		if canon == nil {
			return
		}

		if trackInflight {
			idKey := canonicalIDKey(env.ID)
			if idKey != "" {
				inflightMu.Lock()
				inflight[idKey] = inflightEntry{
					meta:        meta,
					epoch:       sm.CatalogEpoch(),
					resEpoch:    catalogState.ResourceEpoch(),
					promptEpoch: catalogState.PromptEpoch(),
				}
				inflightMu.Unlock()
			}
		}

		if werr := writeChild(canon); werr != nil && trackInflight {
			idKey := canonicalIDKey(env.ID)
			removed := false
			if idKey != "" {
				inflightMu.Lock()
				if _, exists := inflight[idKey]; exists {
					delete(inflight, idKey)
					removed = true
				}
				inflightMu.Unlock()
			}
			if removed {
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
	}

	processBatchItems := func(items []json.RawMessage) {
		tracker := &batchTracker{
			slots: make([]json.RawMessage, len(items)),
		}
		type forwardItem struct {
			slotIdx       int
			env           protocol.JSONRPCEnvelope
			canon         []byte
			meta          outboundCallMeta
			trackInflight bool
		}
		var toForward []forwardItem

		for idx, rawItem := range items {
			env, canon, meta, trackInflight, immResp := prepareInboundItem(rawItem)
			if immResp != nil {
				tracker.slots[idx] = immResp
				continue
			}
			if canon == nil {
				continue
			}
			if trackInflight {
				tracker.pending++
			}
			toForward = append(toForward, forwardItem{
				slotIdx:       idx,
				env:           env,
				canon:         canon,
				meta:          meta,
				trackInflight: trackInflight,
			})
		}

		if len(toForward) == 0 || tracker.pending == 0 {
			for _, fw := range toForward {
				_ = writeChild(fw.canon)
			}
			if out, ok := marshalBatchResponses(tracker.slots); ok {
				_ = writeOut(out)
			}
			return
		}

		for _, fw := range toForward {
			if fw.trackInflight {
				idKey := canonicalIDKey(fw.env.ID)
				if idKey != "" {
					inflightMu.Lock()
					inflight[idKey] = inflightEntry{
						meta:        fw.meta,
						epoch:       sm.CatalogEpoch(),
						resEpoch:    catalogState.ResourceEpoch(),
						promptEpoch: catalogState.PromptEpoch(),
						batch:       tracker,
						slotIdx:     fw.slotIdx,
					}
					inflightMu.Unlock()
				}
			}
			if werr := writeChild(fw.canon); werr != nil && fw.trackInflight {
				idKey := canonicalIDKey(fw.env.ID)
				removed := false
				if idKey != "" {
					inflightMu.Lock()
					if _, exists := inflight[idKey]; exists {
						delete(inflight, idKey)
						removed = true
					}
					inflightMu.Unlock()
				}
				if removed {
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
	}

	// Read client stdin frames until EOF or ctx cancellation.
	stdinReader := bufio.NewReaderSize(stdin, 16*1024)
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
		lastInboundNano.Store(time.Now().UnixNano())
		cancelIdleTrim()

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

		smState := sm.SessionState()
		canAsyncDispatch := smState == protocol.SessionStateActive || smState == protocol.SessionStateSuspendedHITL

		if !isBatch {
			if canAsyncDispatch && isBlockingInboundItem(items[0]) {
				rawCopy := append(json.RawMessage(nil), items[0]...)
				idKey := canonicalIDKey(extractTopLevelID(rawCopy))
				var doneCh chan struct{}
				if idKey != "" {
					doneCh = make(chan struct{})
					activeWorkersMu.Lock()
					activeWorkers[idKey] = doneCh
					activeWorkersMu.Unlock()
				}
				inboundWg.Add(1)
				go func(item json.RawMessage, reqKey string, ch chan struct{}) {
					defer inboundWg.Done()
					if ch != nil {
						defer func() {
							activeWorkersMu.Lock()
							if activeWorkers[reqKey] == ch {
								delete(activeWorkers, reqKey)
							}
							activeWorkersMu.Unlock()
							close(ch)
						}()
					}
					processSingleItem(item)
				}(rawCopy, idKey, doneCh)
				continue
			}
			processSingleItem(items[0])
			continue
		}

		// Batch array (< 2025-06-18).
		if canAsyncDispatch && batchHasBlockingItem(items) {
			batchCopy := make([]json.RawMessage, len(items))
			type workerSlot struct {
				key string
				ch  chan struct{}
			}
			var slots []workerSlot
			for i, it := range items {
				batchCopy[i] = append(json.RawMessage(nil), it...)
				if isBlockingInboundItem(batchCopy[i]) {
					if idKey := canonicalIDKey(extractTopLevelID(batchCopy[i])); idKey != "" {
						ch := make(chan struct{})
						activeWorkersMu.Lock()
						activeWorkers[idKey] = ch
						activeWorkersMu.Unlock()
						slots = append(slots, workerSlot{key: idKey, ch: ch})
					}
				}
			}
			inboundWg.Add(1)
			go func(batch []json.RawMessage, tracked []workerSlot) {
				defer inboundWg.Done()
				if len(tracked) > 0 {
					defer func() {
						activeWorkersMu.Lock()
						for _, s := range tracked {
							if activeWorkers[s.key] == s.ch {
								delete(activeWorkers, s.key)
							}
							close(s.ch)
						}
						activeWorkersMu.Unlock()
					}()
				}
				processBatchItems(batch)
			}(batchCopy, slots)
			continue
		}
		processBatchItems(items)
	}

	shuttingDown.Store(true)
	revRootCancel()

	inboundDone := make(chan struct{})
	go func() {
		inboundWg.Wait()
		close(inboundDone)
	}()
	select {
	case <-inboundDone:
	case <-ctx.Done():
		hitlReg.cancelAll()
		_ = procHandle.Kill()
		select {
		case <-inboundDone:
		case <-time.After(500 * time.Millisecond):
		}
	}

	_ = childStdin.Close()
	if ctx.Err() != nil {
		_ = procHandle.Kill()
	}

	<-childOutDone
	reverseWg.Wait()
	if sm.SessionState() == protocol.SessionStateKilled {
		failAllPending(protocol.ErrKillSwitchActive, "kill switch active")
	} else if controlPlaneLost.Load() {
		failAllPending(protocol.ErrControlPlaneUnavailable, "control plane unavailable")
	}

	if subCancel != nil {
		subCancel()
	}
	<-monitorDone

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- procHandle.Wait()
	}()

	var waitErr error
	graceTimer := time.NewTimer(defaultChildExitGrace)
	select {
	case waitErr = <-waitDone:
		graceTimer.Stop()
	case <-graceTimer.C:
		_ = procHandle.Kill()
		waitErr = <-waitDone
	}

	if sm.SessionState() == protocol.SessionStateKilled || controlPlaneLost.Load() || ctx.Err() != nil {
		return ctx.Err()
	}
	if waitErr != nil {
		return waitErr
	}
	sm.Close()
	return nil
}

func isBlockingInboundItem(rawItem json.RawMessage) bool {
	var peek struct {
		Method string `json:"method"`
	}
	if err := json.Unmarshal(rawItem, &peek); err != nil {
		return false
	}
	switch peek.Method {
	case "tools/call", "resources/read", "prompts/get":
		return true
	default:
		return false
	}
}

func batchHasBlockingItem(items []json.RawMessage) bool {
	for _, it := range items {
		if isBlockingInboundItem(it) {
			return true
		}
	}
	return false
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

var readLineScratchPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 16*1024)
		return &b
	},
}

// readBoundedLine reads one '\n'-terminated line up to maxBytes without unbounded memory growth.
// If a line exceeds maxBytes, it drains until '\n' or EOF and returns -32002 (ErrFrameLimitExceeded).
// The returned slice is always independently owned by the caller.
func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = config.DefaultMaxFrameBytes
	}
	frag, err := r.ReadSlice('\n')
	if err == nil {
		if len(frag) > maxBytes {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrFrameLimitExceeded,
				Message: fmt.Sprintf("frame exceeds max_frame_bytes (%d)", maxBytes),
			}
		}
		trimmed := bytes.TrimRight(frag, "\r\n")
		out := make([]byte, len(trimmed))
		copy(out, trimmed)
		return out, nil
	}
	if errors.Is(err, io.EOF) {
		if len(frag) == 0 {
			return nil, io.EOF
		}
		if len(frag) > maxBytes {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrFrameLimitExceeded,
				Message: fmt.Sprintf("frame exceeds max_frame_bytes (%d)", maxBytes),
			}
		}
		trimmed := bytes.TrimRight(frag, "\r\n")
		out := make([]byte, len(trimmed))
		copy(out, trimmed)
		return out, nil
	}
	if !errors.Is(err, bufio.ErrBufferFull) {
		return nil, err
	}

	exceeded := len(frag) > maxBytes
	var (
		scratchPtr *[]byte
		buf        []byte
	)
	if !exceeded {
		scratchPtr = readLineScratchPool.Get().(*[]byte)
		buf = (*scratchPtr)[:0]
		buf = append(buf, frag...)
		defer func() {
			if cap(buf) <= 1<<20 {
				*scratchPtr = buf[:0]
				readLineScratchPool.Put(scratchPtr)
			}
		}()
	}

	for {
		frag, err = r.ReadSlice('\n')
		if !exceeded {
			if len(buf)+len(frag) > maxBytes {
				exceeded = true
				buf = buf[:0]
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
			trimmed := bytes.TrimRight(buf, "\r\n")
			out := make([]byte, len(trimmed))
			copy(out, trimmed)
			return out, nil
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
			trimmed := bytes.TrimRight(buf, "\r\n")
			out := make([]byte, len(trimmed))
			copy(out, trimmed)
			return out, nil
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

func validateAndProcessToolsList(
	ctx context.Context,
	serverID string,
	pinServerID string,
	rawResult json.RawMessage,
	cfg *config.Config,
	srv config.ServerConfig,
	pinStore scanner.PinStore,
	policyEngine *policy.Engine,
	nsMapper *scanner.NamespaceMapper,
	sm *protocol.SessionStateMachine,
	customValidator protocol.ToolCatalogValidator,
) (json.RawMessage, []scanner.PinVerifyInput, error) {
	return validateAndProcessToolsListWithEpoch(
		ctx, serverID, pinServerID, rawResult,
		cfg, srv, pinStore, policyEngine, nsMapper, sm, customValidator,
		false, 0, true,
	)
}

type toolsListValidationResult struct {
	rewritten       json.RawMessage
	pins            []scanner.PinVerifyInput
	pinStatuses     map[string]string
	toolAnnotations map[string]string
}

func validateAndProcessToolsListWithEpoch(
	ctx context.Context,
	serverID string,
	pinServerID string,
	rawResult json.RawMessage,
	cfg *config.Config,
	srv config.ServerConfig,
	pinStore scanner.PinStore,
	policyEngine *policy.Engine,
	nsMapper *scanner.NamespaceMapper,
	sm *protocol.SessionStateMachine,
	customValidator protocol.ToolCatalogValidator,
	checkEpoch bool,
	expectedEpoch uint64,
	allowClearDrift bool,
) (json.RawMessage, []scanner.PinVerifyInput, error) {
	vres, err := validateAndProcessToolsListFull(
		ctx, serverID, pinServerID, rawResult,
		cfg, srv, pinStore, policyEngine, nsMapper, sm, customValidator,
		false, checkEpoch, expectedEpoch, allowClearDrift,
	)
	if err != nil {
		return nil, nil, err
	}
	return vres.rewritten, vres.pins, nil
}

func validateAndProcessToolsListFull(
	ctx context.Context,
	serverID string,
	pinServerID string,
	rawResult json.RawMessage,
	cfg *config.Config,
	srv config.ServerConfig,
	pinStore scanner.PinStore,
	policyEngine *policy.Engine,
	nsMapper *scanner.NamespaceMapper,
	sm *protocol.SessionStateMachine,
	customValidator protocol.ToolCatalogValidator,
	isMultiServer bool,
	checkEpoch bool,
	expectedEpoch uint64,
	allowClearDrift bool,
) (toolsListValidationResult, error) {
	setCatalogState := func(next protocol.ToolCatalogState) {
		if !checkEpoch {
			sm.SetToolCatalogState(next)
			return
		}
		if !sm.SetToolCatalogStateIfEpoch(next, expectedEpoch) &&
			allowClearDrift &&
			sm.ToolCatalogState() == protocol.ToolCatalogDriftBlocked &&
			sm.CatalogEpoch() == expectedEpoch {
			sm.SetToolCatalogState(next)
		}
	}

	if customValidator != nil {
		if err := customValidator.ValidateToolsList(ctx, serverID, rawResult); err != nil {
			return toolsListValidationResult{}, err
		}
	}

	// 1. Static poisoning & cross-server shadowing scan (-32011 / -32018).
	if findings := scanner.ScanToolsList(serverID, rawResult); len(findings) > 0 {
		code := findings[0].ErrorCode
		if code == 0 {
			code = protocol.ErrToolPoisoningDetected
		}
		return toolsListValidationResult{}, &protocol.ProtocolError{
			Code:    code,
			Message: fmt.Sprintf("%s: %s (at %s)", findings[0].RuleID, findings[0].Description, findings[0].JSONPath),
		}
	}

	// 2. ASCII whitelist, case-collision check, and namespace rewrite (<server_id>__<tool_name>).
	prefixEnabled := cfg != nil && cfg.Security.ShouldPrefixNamespace(isMultiServer) && serverID != ""
	if nsMapper == nil {
		nsMapper = scanner.NewNamespaceMapper()
	}
	rewritten, err := nsMapper.RewriteToolsList(serverID, rawResult, prefixEnabled)
	if err != nil {
		return toolsListValidationResult{}, err
	}

	// 3. JCS canonicalization & pin_hash verification against PinStore.
	extracted, err := scanner.ExtractToolsListPins(pinServerID, rawResult)
	if err != nil {
		return toolsListValidationResult{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: err.Error(),
		}
	}

	pinInputs := make([]scanner.PinVerifyInput, len(extracted))
	toolAnnotations := make(map[string]string, len(extracted))
	for i, ex := range extracted {
		pinInputs[i] = ex.PinInput
		if trimmedAnn := strings.TrimSpace(string(ex.Annotations)); trimmedAnn != "" && trimmedAnn != "null" {
			toolAnnotations[ex.RawName] = trimmedAnn
		}
	}

	pinStatuses := make(map[string]string, len(extracted))
	profile := "strict"
	tofu := srv.TrustOnFirstUse
	if cfg != nil {
		profile = cfg.EffectiveProfile()
		tofu = cfg.EffectiveTrustOnFirstUse(srv)
	}
	tieredProfile := profile == "guarded" || profile == "observe"

	if pinStore != nil {
		var (
			results []scanner.PinVerifyResult
			verr    error
		)
		if pStore, ok := pinStore.(scanner.ProfilePinStore); ok {
			results, verr = pStore.VerifyBatchWithMode(ctx, pinServerID, tofu, profile, pinInputs)
		} else {
			results, verr = pinStore.VerifyBatch(ctx, pinServerID, tofu, pinInputs)
		}
		if verr != nil {
			return toolsListValidationResult{}, &protocol.ProtocolError{
				Code:    protocol.ErrControlPlaneUnavailable,
				Message: fmt.Sprintf("pin store verify failed: %v", verr),
			}
		}

		var anyDrifted, anyPending bool
		var driftedNames []string
		for _, rec := range results {
			pinStatuses[rec.ToolName] = rec.Status
			if rec.Drifted || rec.Status == scanner.PinStatusDriftBlocked {
				anyDrifted = true
				driftedNames = append(driftedNames, rec.ToolName)
			} else if rec.Status == scanner.PinStatusPendingTrust {
				anyPending = true
			}
		}
		if anyDrifted {
			sm.SetToolCatalogState(protocol.ToolCatalogDriftBlocked)
			return toolsListValidationResult{}, &protocol.ProtocolError{
				Code:    protocol.ErrRugPullDetected,
				Message: fmt.Sprintf("tool catalog drift detected (DRIFT_BLOCKED): %s", strings.Join(driftedNames, ", ")),
			}
		}

		if policyEngine != nil {
			for _, ex := range extracted {
				if serr := policyEngine.RegisterToolSchema(serverID, ex.RawName, ex.InputSchema); serr != nil {
					return toolsListValidationResult{}, &protocol.ProtocolError{
						Code:    protocol.ErrPolicyDenied,
						Message: serr.Error(),
					}
				}
				if aerr := policyEngine.RegisterToolAnnotations(serverID, ex.RawName, ex.Annotations); aerr != nil {
					return toolsListValidationResult{}, &protocol.ProtocolError{
						Code:    protocol.ErrPolicyDenied,
						Message: aerr.Error(),
					}
				}
			}
		}

		if anyPending && !tieredProfile {
			setCatalogState(protocol.ToolCatalogUnverified)
		} else {
			setCatalogState(protocol.ToolCatalogPinVerified)
		}
		return toolsListValidationResult{
			rewritten:       rewritten,
			pins:            pinInputs,
			pinStatuses:     pinStatuses,
			toolAnnotations: toolAnnotations,
		}, nil
	}

	if policyEngine != nil {
		for _, ex := range extracted {
			if serr := policyEngine.RegisterToolSchema(serverID, ex.RawName, ex.InputSchema); serr != nil {
				return toolsListValidationResult{}, &protocol.ProtocolError{
					Code:    protocol.ErrPolicyDenied,
					Message: serr.Error(),
				}
			}
			if aerr := policyEngine.RegisterToolAnnotations(serverID, ex.RawName, ex.Annotations); aerr != nil {
				return toolsListValidationResult{}, &protocol.ProtocolError{
					Code:    protocol.ErrPolicyDenied,
					Message: aerr.Error(),
				}
			}
		}
	}
	setCatalogState(protocol.ToolCatalogPinVerified)
	return toolsListValidationResult{
		rewritten:       rewritten,
		pins:            pinInputs,
		pinStatuses:     pinStatuses,
		toolAnnotations: toolAnnotations,
	}, nil
}

func validateListScanResult(serverID, method string, rawResult json.RawMessage) error {
	var findings []scanner.ScanFinding
	switch method {
	case "resources/list", "resources/templates/list":
		findings = scanner.ScanResourcesList(serverID, rawResult)
	case "prompts/list":
		findings = scanner.ScanPromptsList(serverID, rawResult)
	default:
		return nil
	}
	if len(findings) == 0 {
		return nil
	}
	code := findings[0].ErrorCode
	if code == 0 {
		code = protocol.ErrToolPoisoningDetected
	}
	return &protocol.ProtocolError{
		Code:    code,
		Message: fmt.Sprintf("%s: %s (at %s)", findings[0].RuleID, findings[0].Description, findings[0].JSONPath),
	}
}

func recheckCachedPins(
	ctx context.Context,
	pinServerID string,
	srv config.ServerConfig,
	pinStore scanner.PinStore,
	sm *protocol.SessionStateMachine,
	cachedPins []scanner.PinVerifyInput,
) error {
	_, err := recheckCachedPinsWithMode(ctx, pinServerID, nil, srv, pinStore, sm, cachedPins)
	return err
}

func recheckCachedPinsWithMode(
	ctx context.Context,
	pinServerID string,
	cfg *config.Config,
	srv config.ServerConfig,
	pinStore scanner.PinStore,
	sm *protocol.SessionStateMachine,
	cachedPins []scanner.PinVerifyInput,
) (map[string]string, error) {
	if pinStore == nil || len(cachedPins) == 0 {
		return nil, nil
	}
	profile := "strict"
	tofu := srv.TrustOnFirstUse
	if cfg != nil {
		profile = cfg.EffectiveProfile()
		tofu = cfg.EffectiveTrustOnFirstUse(srv)
	}
	tieredProfile := profile == "guarded" || profile == "observe"

	var (
		results []scanner.PinVerifyResult
		err     error
	)
	if pStore, ok := pinStore.(scanner.ProfilePinStore); ok {
		results, err = pStore.VerifyBatchWithMode(ctx, pinServerID, tofu, profile, cachedPins)
	} else {
		results, err = pinStore.VerifyBatch(ctx, pinServerID, tofu, cachedPins)
	}
	if err != nil {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrControlPlaneUnavailable,
			Message: fmt.Sprintf("pin store verify failed: %v", err),
		}
	}
	statuses := make(map[string]string, len(results))
	var anyDrifted, anyPending bool
	for _, rec := range results {
		statuses[rec.ToolName] = rec.Status
		if rec.Drifted || rec.Status == scanner.PinStatusDriftBlocked {
			anyDrifted = true
		} else if rec.Status == scanner.PinStatusPendingTrust {
			anyPending = true
		}
	}
	if anyDrifted {
		sm.SetToolCatalogState(protocol.ToolCatalogDriftBlocked)
		return statuses, nil
	}
	if !anyPending || tieredProfile {
		sm.SetToolCatalogState(protocol.ToolCatalogPinVerified)
	}
	return statuses, nil
}

func rewriteToolCallParamsName(rawItem []byte, rawToolName string) ([]byte, error) {
	var topObj map[string]json.RawMessage
	if err := json.Unmarshal(rawItem, &topObj); err != nil || topObj == nil {
		return nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "invalid json-rpc request object"}
	}
	var paramsObj map[string]json.RawMessage
	if err := json.Unmarshal(topObj["params"], &paramsObj); err != nil || paramsObj == nil {
		return nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "tools/call params must be an object"}
	}

	var nameBuf bytes.Buffer
	enc := json.NewEncoder(&nameBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rawToolName); err != nil {
		return nil, err
	}
	paramsObj["name"] = bytes.TrimSuffix(nameBuf.Bytes(), []byte("\n"))

	var paramsBuf bytes.Buffer
	pEnc := json.NewEncoder(&paramsBuf)
	pEnc.SetEscapeHTML(false)
	if err := pEnc.Encode(paramsObj); err != nil {
		return nil, err
	}
	topObj["params"] = bytes.TrimSuffix(paramsBuf.Bytes(), []byte("\n"))

	var outBuf bytes.Buffer
	tEnc := json.NewEncoder(&outBuf)
	tEnc.SetEscapeHTML(false)
	if err := tEnc.Encode(topObj); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(outBuf.Bytes(), []byte("\n")), nil
}

func isReservedRevalID(id json.RawMessage) bool {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return false
	}
	return strings.HasPrefix(s, reservedRevalIDPrefix)
}

func cloneEnvelope(env *protocol.JSONRPCEnvelope) *protocol.JSONRPCEnvelope {
	if env == nil {
		return nil
	}
	cp := &protocol.JSONRPCEnvelope{
		JSONRPC: env.JSONRPC,
		Method:  env.Method,
	}
	if len(env.ID) > 0 {
		cp.ID = append(json.RawMessage(nil), env.ID...)
	}
	if len(env.Params) > 0 {
		cp.Params = append(json.RawMessage(nil), env.Params...)
	}
	if len(env.Result) > 0 {
		cp.Result = append(json.RawMessage(nil), env.Result...)
	}
	if len(env.Error) > 0 {
		cp.Error = append(json.RawMessage(nil), env.Error...)
	}
	if len(env.Extra) > 0 {
		cp.Extra = make(map[string]json.RawMessage, len(env.Extra))
		for k, v := range env.Extra {
			cp.Extra[k] = append(json.RawMessage(nil), v...)
		}
	}
	return cp
}

func isSingleConnPipe(c *ipc.Client) bool {
	if c == nil || c.Conn() == nil {
		return false
	}
	addr := c.Conn().LocalAddr()
	return addr != nil && addr.Network() == "pipe" && addr.String() == "pipe"
}

func buildLayer2Config(cfg *config.Config, srv config.ServerConfig, stateDir string) sandbox.Layer2Config {
	var writeToken bool
	var allowedRoots []string
	if cfg != nil {
		writeToken = cfg.Daemon.WriteTokenFile
		allowedRoots = append([]string(nil), cfg.Security.AllowedWorkspaceRoots...)
	}
	enableSeatbelt := srv.Sandbox.RequireDirIsolation
	if srv.Sandbox.EnableSeatbelt != nil {
		enableSeatbelt = *srv.Sandbox.EnableSeatbelt
	}
	restrictNetwork := srv.Sandbox.RequireDirIsolation
	if srv.Sandbox.RestrictNetwork != nil {
		restrictNetwork = *srv.Sandbox.RestrictNetwork
	}
	requireNetIsolation := srv.Sandbox.RequireDirIsolation && restrictNetwork
	return sandbox.Layer2Config{
		Mode:                srv.Sandbox.Mode,
		WriteTokenFile:      writeToken,
		RequireDirIsolation: srv.Sandbox.RequireDirIsolation,
		AllowedRoots:        allowedRoots,
		StateDir:            stateDir,
		EnableSeatbelt:      enableSeatbelt,
		RestrictNetwork:     restrictNetwork,
		RequireNetIsolation: requireNetIsolation,
		AllowedNetPorts:     append([]uint16(nil), srv.Sandbox.AllowedNetPorts...),
		CPULimitSec:         srv.Sandbox.CPULimitSec,
	}
}
