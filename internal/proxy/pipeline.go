package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/policy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
	"github.com/yingzhongshuoqi/mcp-guard/internal/sandbox"
	"github.com/yingzhongshuoqi/mcp-guard/internal/scanner"
)

// TaintClient reads and updates per-session taint state.
type TaintClient interface {
	GetSessionTaint(ctx context.Context, sessionID string) (policy.TaintState, error)
	SetSessionTaint(ctx context.Context, sessionID string, addFlags uint32, addTaints []string, reason string, clear bool) (policy.TaintState, error)
}

// LeaseClient atomically consumes matching scoped HITL leases.
type LeaseClient interface {
	ConsumeScopedLease(ctx context.Context, sessionID, serverID, toolName, argScopeHash string, resolvedPaths map[string][]string, taintEpoch int64) (consumed bool, leaseID string, remainingCalls int, err error)
}

// HITLClient dispatches out-of-band human-in-the-loop approval requests.
type HITLClient interface {
	RequestHITL(ctx context.Context, card policy.HITLCard, timeoutSec int) (approved bool, decision string, err error)
}

// DockerClient executes workloads inside Layer 3 Docker sandboxes.
type DockerClient interface {
	ExecDockerSandbox(ctx context.Context, sessionID, serverID string, req ipc.DockerExecRequest) (*ipc.DockerExecResult, error)
}

type pipelineClients struct {
	taint  TaintClient
	lease  LeaseClient
	hitl   HITLClient
	docker DockerClient
}

func resolvePipelineClients(
	standalone bool,
	ipcClient *ipc.Client,
	taint TaintClient,
	lease LeaseClient,
	hitl HITLClient,
	docker DockerClient,
	approver policy.HITLApprover,
	hitlTimeoutSec int,
) (pipelineClients, policy.HITLApprover) {
	var c pipelineClients
	c.taint = taint
	c.lease = lease
	c.hitl = hitl
	c.docker = docker

	if !standalone && ipcClient != nil {
		if c.taint == nil {
			c.taint = NewIPCTaintClient(ipcClient)
		}
		if c.lease == nil {
			c.lease = NewIPCLeaseClient(ipcClient)
		}
		if c.hitl == nil {
			c.hitl = NewIPCHITLClient(ipcClient)
		}
		if c.docker == nil {
			c.docker = NewIPCDockerClient(ipcClient)
		}
	}

	if c.taint == nil {
		c.taint = NewMemoryTaintClient()
	}

	effectiveApprover := approver
	if effectiveApprover == nil && c.hitl != nil {
		effectiveApprover = &hitlClientApprover{
			client:     c.hitl,
			timeoutSec: hitlTimeoutSec,
		}
	}

	return c, effectiveApprover
}

// NewIPCTaintClient adapts an *ipc.Client to TaintClient.
func NewIPCTaintClient(client *ipc.Client) TaintClient {
	if client == nil {
		return nil
	}
	return &ipcTaintClient{client: client}
}

// NewIPCLeaseClient adapts an *ipc.Client to LeaseClient.
func NewIPCLeaseClient(client *ipc.Client) LeaseClient {
	if client == nil {
		return nil
	}
	return &ipcLeaseClient{client: client}
}

// NewIPCHITLClient adapts an *ipc.Client to HITLClient.
func NewIPCHITLClient(client *ipc.Client) HITLClient {
	if client == nil {
		return nil
	}
	return &ipcHITLClient{client: client}
}

// NewIPCDockerClient adapts an *ipc.Client to DockerClient.
func NewIPCDockerClient(client *ipc.Client) DockerClient {
	if client == nil {
		return nil
	}
	return &ipcDockerClient{client: client}
}

type ipcTaintClient struct {
	client *ipc.Client
}

func (c *ipcTaintClient) GetSessionTaint(ctx context.Context, sessionID string) (policy.TaintState, error) {
	st, err := c.client.GetSessionTaint(ctx, sessionID)
	if err != nil {
		return policy.TaintState{}, err
	}
	return ipcTaintToPolicy(st), nil
}

func (c *ipcTaintClient) SetSessionTaint(ctx context.Context, sessionID string, addFlags uint32, addTaints []string, reason string, clear bool) (policy.TaintState, error) {
	st, err := c.client.SetSessionTaint(ctx, sessionID, addFlags, addTaints, reason, clear)
	if err != nil {
		return policy.TaintState{}, err
	}
	return ipcTaintToPolicy(st), nil
}

type ipcLeaseClient struct {
	client *ipc.Client
}

func (c *ipcLeaseClient) ConsumeScopedLease(ctx context.Context, sessionID, serverID, toolName, argScopeHash string, resolvedPaths map[string][]string, taintEpoch int64) (bool, string, int, error) {
	return c.client.ConsumeScopedLease(ctx, sessionID, serverID, toolName, argScopeHash, resolvedPaths, taintEpoch)
}

type ipcHITLClient struct {
	client *ipc.Client
}

func (c *ipcHITLClient) RequestHITL(ctx context.Context, card policy.HITLCard, timeoutSec int) (bool, string, error) {
	resp, err := c.client.RequestHITL(ctx, policyHITLCardToIPC(card), timeoutSec)
	if resp != nil && (resp.Killed || strings.EqualFold(resp.Decision, "killed")) {
		return false, "killed", &protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
		}
	}
	if err != nil {
		var remErr *ipc.RemoteError
		if errors.As(err, &remErr) && strings.Contains(strings.ToLower(remErr.Message), "kill") {
			return false, "killed", &protocol.ProtocolError{
				Code:    protocol.ErrKillSwitchActive,
				Message: remErr.Message,
			}
		}
		return false, "", err
	}
	return resp.Approved, resp.Decision, nil
}

type ipcDockerClient struct {
	client *ipc.Client
}

func (c *ipcDockerClient) ExecDockerSandbox(ctx context.Context, sessionID, serverID string, req ipc.DockerExecRequest) (*ipc.DockerExecResult, error) {
	return c.client.ExecDockerSandbox(ctx, sessionID, serverID, req)
}

// memoryTaintClient provides thread-safe per-session taint tracking for --standalone mode.
type memoryTaintClient struct {
	mu       sync.Mutex
	sessions map[string]policy.TaintState
}

// NewMemoryTaintClient creates an in-memory TaintClient for standalone execution.
func NewMemoryTaintClient() TaintClient {
	return &memoryTaintClient{
		sessions: make(map[string]policy.TaintState),
	}
}

func (m *memoryTaintClient) GetSessionTaint(_ context.Context, sessionID string) (policy.TaintState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	st, ok := m.sessions[sessionID]
	if !ok {
		return policy.TaintState{SessionID: sessionID}, nil
	}
	return cloneTaintState(st), nil
}

func (m *memoryTaintClient) SetSessionTaint(_ context.Context, sessionID string, addFlags uint32, addTaints []string, reason string, clear bool) (policy.TaintState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	st := m.sessions[sessionID]
	st.SessionID = sessionID
	if clear {
		st.TaintFlags = 0
		st.ActiveTaints = nil
		st.TaintReason = ""
		st.TaintEpoch++
		m.sessions[sessionID] = st
		return cloneTaintState(st), nil
	}

	st.TaintFlags |= addFlags
	merged := policy.ActiveTaintNames(policy.TaintState{
		SessionID:    sessionID,
		TaintFlags:   st.TaintFlags,
		ActiveTaints: append(append([]string(nil), st.ActiveTaints...), addTaints...),
	})
	st.ActiveTaints = merged
	if strings.TrimSpace(reason) != "" {
		st.TaintReason = policy.SanitizeCardString(reason)
	}
	st.TaintEpoch++
	m.sessions[sessionID] = st
	return cloneTaintState(st), nil
}

func cloneTaintState(st policy.TaintState) policy.TaintState {
	cp := st
	if len(st.ActiveTaints) > 0 {
		cp.ActiveTaints = append([]string(nil), st.ActiveTaints...)
	}
	return cp
}

type hitlClientApprover struct {
	client     HITLClient
	timeoutSec int
}

func (a *hitlClientApprover) ApproveReverseRequest(ctx context.Context, req policy.ReverseRequestInfo) (bool, error) {
	if a == nil || a.client == nil {
		return false, &protocol.ProtocolError{
			Code:    protocol.ErrHITLTimeoutOrRejected,
			Message: "HITL client unavailable",
		}
	}
	timeoutSec := a.timeoutSec
	if timeoutSec <= 0 {
		timeoutSec = config.DefaultHitlTimeoutSec
	}
	card := policy.BuildSanitizedHITLCard(policy.HITLCardInput{
		SessionID: req.SessionID,
		ServerID:  req.ServerID,
		ToolName:  "reverse:" + req.Method,
		RiskLevel: "high",
		Arguments: req.Params,
		TTLSec:    timeoutSec,
	})
	card.AllowMultiCallLease = false
	card.SuggestedLeaseScope = nil

	approved, decision, err := a.client.RequestHITL(ctx, card, timeoutSec)
	if err != nil {
		return false, err
	}
	if strings.EqualFold(decision, "killed") {
		return false, &protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
		}
	}
	return approved, nil
}

type hitlCancelRegistry struct {
	mu      sync.Mutex
	cancels map[uint64]context.CancelFunc
	nextID  uint64
	killed  bool
}

func newHITLCancelRegistry() *hitlCancelRegistry {
	return &hitlCancelRegistry{
		cancels: make(map[uint64]context.CancelFunc),
	}
}

func (r *hitlCancelRegistry) register(cancel context.CancelFunc) (uint64, bool) {
	if r == nil {
		return 0, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.killed {
		return 0, true
	}
	r.nextID++
	id := r.nextID
	r.cancels[id] = cancel
	return id, false
}

func (r *hitlCancelRegistry) unregister(id uint64) {
	if r == nil || id == 0 {
		return
	}
	r.mu.Lock()
	delete(r.cancels, id)
	r.mu.Unlock()
}

func (r *hitlCancelRegistry) killAll() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.killed = true
	cancels := make([]context.CancelFunc, 0, len(r.cancels))
	for id, fn := range r.cancels {
		cancels = append(cancels, fn)
		delete(r.cancels, id)
	}
	r.mu.Unlock()

	for _, fn := range cancels {
		if fn != nil {
			fn()
		}
	}
}

func ipcTaintToPolicy(st ipc.TaintState) policy.TaintState {
	var active []string
	if len(st.ActiveTaints) > 0 {
		active = append([]string(nil), st.ActiveTaints...)
	}
	return policy.TaintState{
		SessionID:    st.SessionID,
		TaintFlags:   st.TaintFlags,
		ActiveTaints: active,
		TaintEpoch:   st.TaintEpoch,
		TaintReason:  st.TaintReason,
	}
}

func policyHITLCardToIPC(c policy.HITLCard) ipc.HITLCard {
	out := ipc.HITLCard{
		ApprovalID:          c.ApprovalID,
		SessionID:           c.SessionID,
		ServerID:            c.ServerID,
		ToolName:            c.ToolName,
		RiskLevel:           c.RiskLevel,
		TaintEpoch:          c.TaintEpoch,
		TaintReason:         c.TaintReason,
		AllowMultiCallLease: c.AllowMultiCallLease,
		CreatedAtMs:         c.CreatedAtMs,
		ExpiresAtMs:         c.ExpiresAtMs,
	}
	if len(c.ActiveTaints) > 0 {
		out.ActiveTaints = append([]string(nil), c.ActiveTaints...)
	}
	if len(c.NormalizedArgs.ResolvedPaths) > 0 {
		out.NormalizedArgs.ResolvedPaths = clonePathMap(c.NormalizedArgs.ResolvedPaths)
	}
	if c.NormalizedArgs.ContentBytes != nil {
		v := *c.NormalizedArgs.ContentBytes
		out.NormalizedArgs.ContentBytes = &v
	}
	out.NormalizedArgs.ContentSHA256 = c.NormalizedArgs.ContentSHA256
	if len(c.NormalizedArgs.SafeSummary) > 0 {
		out.NormalizedArgs.SafeSummary = make(map[string]string, len(c.NormalizedArgs.SafeSummary))
		for k, v := range c.NormalizedArgs.SafeSummary {
			out.NormalizedArgs.SafeSummary[k] = v
		}
	}
	if len(c.SuggestedLeaseScope) > 0 {
		out.SuggestedLeaseScope = clonePathMap(c.SuggestedLeaseScope)
	}
	return out
}

func clonePathMap(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, vals := range in {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

type toolsCallPipelineInput struct {
	ServerID      string
	SessionID     string
	Config        *config.Config
	Server        config.ServerConfig
	SM            *protocol.SessionStateMachine
	NSMapper      *scanner.NamespaceMapper
	PolicyEngine  *policy.Engine
	Clients       pipelineClients
	HITLApprover  policy.HITLApprover
	HITLRegistry  *hitlCancelRegistry
	IsKilled      func() bool
	StrictDaemon  bool
	Standalone    bool
	RawItem       []byte
	RawParams     json.RawMessage
	RevalidateFn  func(context.Context) error
	RecheckPinsFn func(context.Context) error
}

type toolsCallPipelineOutput struct {
	ForwardRaw      []byte
	SyntheticResult json.RawMessage
}

// executeToolsCallPipeline runs the 7-step serial zero-trust pipeline for tools/call:
//
//	Step 1: Kill Switch (-32014)
//	Step 2: Tool Pin / Poison / Shadow + NamespaceMapper (-32010 / -32012)
//	Step 3: Session Taint check (-32016 / requireFreshHITL)
//	Step 4: Default-Deny + Schema + CEL (-32012) + Layer 1 Path Gate (-32015)
//	Step 5: Scoped Lease atomic consumption (skipped when tainted / requireFreshHITL)
//	Step 6: Out-of-Band HITL (-32013 / -32014 on Kill Switch)
//	Step 7: M4 Sandbox Execution (Layer 3 Docker when sandbox.mode == "docker")
func executeToolsCallPipeline(ctx context.Context, in toolsCallPipelineInput) (toolsCallPipelineOutput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	isKilled := func() bool {
		if in.SM != nil && in.SM.SessionState() == protocol.SessionStateKilled {
			return true
		}
		if in.IsKilled != nil && in.IsKilled() {
			return true
		}
		return false
	}

	// Step 1: Kill Switch (-32014).
	if isKilled() {
		return toolsCallPipelineOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
		}
	}

	// Step 2: Session lifecycle + Tool Catalog Pin state + Namespace resolution.
	if in.SM != nil {
		if in.SM.SessionState() != protocol.SessionStateActive {
			if err := in.SM.CheckRequestAllowed("tools/call"); err != nil {
				return toolsCallPipelineOutput{}, err
			}
		}
		if in.SM.ToolCatalogState() == protocol.ToolCatalogDriftBlocked {
			return toolsCallPipelineOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrRugPullDetected,
				Message: "tool catalog drift detected",
			}
		}
		if in.SM.ToolCatalogState() == protocol.ToolCatalogStaleRevalidating {
			if in.RevalidateFn != nil {
				if err := in.RevalidateFn(ctx); err != nil {
					return toolsCallPipelineOutput{}, err
				}
			}
		} else if in.SM.ToolCatalogState() == protocol.ToolCatalogUnverified {
			if in.RecheckPinsFn != nil {
				if err := in.RecheckPinsFn(ctx); err != nil {
					return toolsCallPipelineOutput{}, err
				}
			}
		}
		if err := in.SM.CheckRequestAllowed("tools/call"); err != nil {
			return toolsCallPipelineOutput{}, err
		}
	}

	if len(bytes.TrimSpace(in.RawParams)) == 0 {
		return toolsCallPipelineOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "tools/call requires params object",
		}
	}
	var callParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(in.RawParams, &callParams); err != nil || strings.TrimSpace(callParams.Name) == "" {
		return toolsCallPipelineOutput{}, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "tools/call requires non-empty params.name",
		}
	}

	rawToolName := callParams.Name
	if in.Config != nil && in.Config.Security.NamespacePrefix && in.ServerID != "" {
		if in.NSMapper == nil {
			return toolsCallPipelineOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: tool %q not registered for server %q", callParams.Name, in.ServerID),
			}
		}
		resolved, ok := in.NSMapper.Resolve(in.ServerID, callParams.Name)
		if !ok {
			return toolsCallPipelineOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: unmapped or forged tool name %q for server %q", callParams.Name, in.ServerID),
			}
		}
		rawToolName = resolved
	}

	// Step 3: Taint Check Hook (-32016 / requireFreshHITL).
	var taint policy.TaintState
	if in.Clients.taint != nil {
		var terr error
		taint, terr = in.Clients.taint.GetSessionTaint(ctx, in.SessionID)
		if terr != nil {
			if in.StrictDaemon && !in.Standalone {
				return toolsCallPipelineOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrControlPlaneUnavailable,
					Message: fmt.Sprintf("get session taint failed: %v", terr),
				}
			}
			taint = policy.TaintState{SessionID: in.SessionID}
		}
	}

	var taintCfg config.TaintPolicyConfig
	if in.Config != nil {
		taintCfg = in.Config.Security.TaintPolicy
	}

	var requireFreshHITL bool
	if preCfg, listed := findAllowToolConfig(in.Server.AllowTools, rawToolName); listed {
		preEval := &policy.EvalResult{
			Allowed:   true,
			ServerID:  in.ServerID,
			ToolName:  rawToolName,
			RiskLevel: preCfg.RiskLevel,
			Tags:      preCfg.Tags,
		}
		var terr error
		requireFreshHITL, terr = policy.EvaluateTaintForTool(taint, taintCfg, preEval)
		if terr != nil {
			return toolsCallPipelineOutput{}, terr
		}
	}

	// Step 4: Default-Deny + Schema + CEL (-32012) + Layer 1 Path Pre-Forward Check (-32015).
	var evalRes *policy.EvalResult
	if in.PolicyEngine != nil {
		var err error
		evalRes, err = in.PolicyEngine.EvaluateToolCall(ctx, in.ServerID, rawToolName, callParams.Arguments)
		if err != nil {
			return toolsCallPipelineOutput{}, err
		}
	} else {
		evalRes = &policy.EvalResult{
			Allowed:  true,
			ServerID: in.ServerID,
			ToolName: rawToolName,
		}
	}

	// Re-evaluate taint against full EvalResult so both tag blocks and high/critical risk rules apply.
	if reqFresh, terr := policy.EvaluateTaintForTool(taint, taintCfg, evalRes); terr != nil {
		return toolsCallPipelineOutput{}, terr
	} else if reqFresh {
		requireFreshHITL = true
	}

	var allowedRoots []string
	if in.Config != nil {
		allowedRoots = in.Config.Security.AllowedWorkspaceRoots
	}

	var resolvedPaths map[string][]string
	if len(evalRes.PathArgFields) > 0 {
		if len(allowedRoots) == 0 {
			return toolsCallPipelineOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrPathTraversalOrSymlink,
				Message: "no allowed_workspace_roots configured for path-scoped tool",
			}
		}

		extractedPaths, perr := policy.ExtractPathFields(evalRes.PathArgFields, callParams.Arguments)
		if perr != nil {
			return toolsCallPipelineOutput{}, perr
		}

		fieldNames := make([]string, 0, len(extractedPaths))
		for field := range extractedPaths {
			fieldNames = append(fieldNames, field)
		}
		sort.Strings(fieldNames)

		resolvedPaths = make(map[string][]string, len(extractedPaths))
		for _, field := range fieldNames {
			rawPaths := extractedPaths[field]
			checked := make([]string, 0, len(rawPaths))
			for _, rawPath := range rawPaths {
				// NEVER percent-decode local tools/call paths: ValidateLocalPath preserves literal filenames.
				cleanPath, _, verr := sandbox.ValidateLocalPath(allowedRoots, rawPath)
				if verr != nil {
					code, msg := extractProtoErr(verr, protocol.ErrPathTraversalOrSymlink)
					return toolsCallPipelineOutput{}, &protocol.ProtocolError{Code: code, Message: msg}
				}
				physPath, perr := sandbox.PreForwardCheck(allowedRoots, rawPath)
				if perr != nil {
					code, msg := extractProtoErr(perr, protocol.ErrPathTraversalOrSymlink)
					return toolsCallPipelineOutput{}, &protocol.ProtocolError{Code: code, Message: msg}
				}
				if len(evalRes.PathPrefixes) > 0 {
					if !matchesAnyPathPrefix(evalRes.PathPrefixes, cleanPath) {
						return toolsCallPipelineOutput{}, &protocol.ProtocolError{
							Code:    protocol.ErrPolicyDenied,
							Message: fmt.Sprintf("policy denied: path %q outside tool path_prefixes", cleanPath),
						}
					}
				}
				checked = append(checked, physPath)
			}
			resolvedPaths[field] = checked
		}
	}

	// Step 5: Scoped Lease Atomic Consumption.
	needsHITL := evalRes.RequireHITL ||
		strings.EqualFold(evalRes.RiskLevel, "high") ||
		strings.EqualFold(evalRes.RiskLevel, "critical") ||
		requireFreshHITL

	leaseConsumed := false
	if needsHITL {
		tainted := requireFreshHITL || taint.IsTainted() || len(taint.ActiveTaints) > 0
		if !tainted && in.Clients.lease != nil {
			_, argScopeHash, serr := policy.CanonicalScopeDescriptor(resolvedPaths)
			if serr != nil {
				return toolsCallPipelineOutput{}, serr
			}
			consumed, _, _, lerr := in.Clients.lease.ConsumeScopedLease(
				ctx,
				in.SessionID,
				in.ServerID,
				rawToolName,
				argScopeHash,
				resolvedPaths,
				taint.TaintEpoch,
			)
			if lerr != nil {
				if in.StrictDaemon && !in.Standalone {
					return toolsCallPipelineOutput{}, &protocol.ProtocolError{
						Code:    protocol.ErrControlPlaneUnavailable,
						Message: fmt.Sprintf("consume scoped lease failed: %v", lerr),
					}
				}
			} else if consumed {
				leaseConsumed = true
			}
		}
	}

	// Step 6: Out-of-Band HITL (-32013 / -32014).
	if needsHITL && !leaseConsumed {
		if isKilled() {
			return toolsCallPipelineOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrKillSwitchActive,
				Message: "kill switch active",
			}
		}
		if in.HITLApprover == nil && in.Clients.hitl == nil {
			return toolsCallPipelineOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrHITLTimeoutOrRejected,
				Message: fmt.Sprintf("tool %q requires HITL approval, but no HITL handler is configured", rawToolName),
			}
		}
		if in.SM != nil {
			if serr := in.SM.SetSuspendedHITL(); serr != nil {
				return toolsCallPipelineOutput{}, serr
			}
			defer func() { _ = in.SM.ResumeFromHITL() }()
		}

		hitlTimeoutSec := config.DefaultHitlTimeoutSec
		if in.Config != nil && in.Config.Daemon.HitlTimeoutSec > 0 {
			hitlTimeoutSec = in.Config.Daemon.HitlTimeoutSec
		}

		card := policy.BuildSanitizedHITLCard(policy.HITLCardInput{
			SessionID:     in.SessionID,
			ServerID:      in.ServerID,
			ToolName:      rawToolName,
			RiskLevel:     evalRes.RiskLevel,
			Taint:         taint,
			PathArgFields: evalRes.PathArgFields,
			ResolvedPaths: resolvedPaths,
			Arguments:     callParams.Arguments,
			TTLSec:        hitlTimeoutSec,
		})

		hitlCtx, hitlCancel := context.WithTimeout(ctx, time.Duration(hitlTimeoutSec)*time.Second)
		regID, alreadyKilled := in.HITLRegistry.register(hitlCancel)
		if alreadyKilled {
			hitlCancel()
			return toolsCallPipelineOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrKillSwitchActive,
				Message: "kill switch active",
			}
		}
		defer func() {
			in.HITLRegistry.unregister(regID)
			hitlCancel()
		}()

		if in.HITLApprover != nil {
			cardBytes, merr := json.Marshal(card)
			if merr != nil {
				return toolsCallPipelineOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrHITLTimeoutOrRejected,
					Message: fmt.Sprintf("marshal HITL card: %v", merr),
				}
			}
			approved, aerr := in.HITLApprover.ApproveReverseRequest(hitlCtx, policy.ReverseRequestInfo{
				ServerID:  in.ServerID,
				SessionID: in.SessionID,
				Method:    "tools/call:" + rawToolName,
				Params:    cardBytes,
			})
			if isKilled() {
				return toolsCallPipelineOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrKillSwitchActive,
					Message: "kill switch active",
				}
			}
			if aerr != nil || !approved {
				return toolsCallPipelineOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrHITLTimeoutOrRejected,
					Message: fmt.Sprintf("HITL approval rejected or timed out for tool %q", rawToolName),
				}
			}
		} else {
			approved, decision, herr := in.Clients.hitl.RequestHITL(hitlCtx, card, hitlTimeoutSec)
			if strings.EqualFold(decision, "killed") || isKilled() {
				return toolsCallPipelineOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrKillSwitchActive,
					Message: "kill switch active",
				}
			}
			if pe, ok := protocol.AsProtocolError(herr); ok && pe.Code == protocol.ErrKillSwitchActive {
				return toolsCallPipelineOutput{}, pe
			}
			if herr != nil {
				if in.StrictDaemon && !in.Standalone && errors.Is(herr, ipc.ErrUnavailable) {
					return toolsCallPipelineOutput{}, &protocol.ProtocolError{
						Code:    protocol.ErrControlPlaneUnavailable,
						Message: fmt.Sprintf("HITL control plane unavailable: %v", herr),
					}
				}
				return toolsCallPipelineOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrHITLTimeoutOrRejected,
					Message: fmt.Sprintf("HITL approval failed or timed out for tool %q: %v", rawToolName, herr),
				}
			}
			if !approved {
				return toolsCallPipelineOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrHITLTimeoutOrRejected,
					Message: fmt.Sprintf("HITL approval denied for tool %q", rawToolName),
				}
			}
		}
	}

	// Step 7: M4 Sandbox Execution (Docker when sandbox.mode == "docker").
	if strings.EqualFold(strings.TrimSpace(in.Server.Sandbox.Mode), "docker") {
		if in.Clients.docker == nil {
			return toolsCallPipelineOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrControlPlaneUnavailable,
				Message: "docker sandbox client unavailable",
			}
		}
		if dreq, isDockerCmd, derr := buildDockerExecRequestIfCommand(rawToolName, callParams.Arguments, in.Server, allowedRoots); derr != nil {
			return toolsCallPipelineOutput{}, derr
		} else if isDockerCmd {
			dres, execErr := in.Clients.docker.ExecDockerSandbox(ctx, in.SessionID, in.ServerID, dreq)
			if execErr != nil {
				return toolsCallPipelineOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrControlPlaneUnavailable,
					Message: fmt.Sprintf("docker sandbox execution failed: %v", execErr),
				}
			}
			if dres != nil && dres.TimedOut {
				return toolsCallPipelineOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrPolicyDenied,
					Message: fmt.Sprintf("docker sandbox execution timed out for tool %q", rawToolName),
				}
			}
			synth, merr := marshalDockerToolResult(dres)
			if merr != nil {
				return toolsCallPipelineOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrControlPlaneUnavailable,
					Message: fmt.Sprintf("encode docker sandbox result: %v", merr),
				}
			}
			return toolsCallPipelineOutput{SyntheticResult: synth}, nil
		}
	}

	forwardRaw := in.RawItem
	if rawToolName != callParams.Name {
		rewritten, rerr := rewriteToolCallParamsName(in.RawItem, rawToolName)
		if rerr != nil {
			return toolsCallPipelineOutput{}, rerr
		}
		forwardRaw = rewritten
	}
	return toolsCallPipelineOutput{ForwardRaw: forwardRaw}, nil
}

func findAllowToolConfig(tools []config.AllowToolConfig, name string) (config.AllowToolConfig, bool) {
	for _, t := range tools {
		if t.Name == name {
			return t, true
		}
	}
	return config.AllowToolConfig{}, false
}

func matchesAnyPathPrefix(prefixes []string, cleanTarget string) bool {
	for _, p := range prefixes {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if err := policy.CheckSegmentBoundary(p, cleanTarget); err == nil {
			return true
		}
	}
	return false
}

func buildDockerExecRequestIfCommand(rawToolName string, rawArgs json.RawMessage, srv config.ServerConfig, allowedRoots []string) (ipc.DockerExecRequest, bool, error) {
	var argsMap map[string]any
	if len(bytes.TrimSpace(rawArgs)) > 0 && !bytes.Equal(bytes.TrimSpace(rawArgs), []byte("null")) {
		if err := json.Unmarshal(rawArgs, &argsMap); err != nil {
			return ipc.DockerExecRequest{}, false, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("invalid docker tool arguments: %v", err),
			}
		}
	}

	lowerName := strings.ToLower(strings.TrimSpace(rawToolName))
	isCommandTool := lowerName == "exec" || lowerName == "run_in_sandbox" || lowerName == "docker_exec"
	_, hasCommand := argsMap["command"]
	_, hasCmd := argsMap["cmd"]
	if !isCommandTool && !hasCommand && !hasCmd {
		return ipc.DockerExecRequest{}, false, nil
	}

	var cmdSlice []string
	rawCmdVal, ok := argsMap["command"]
	if !ok {
		rawCmdVal = argsMap["cmd"]
	}
	switch v := rawCmdVal.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed != "" {
			if extraArgs := extractStringSlice(argsMap["args"]); len(extraArgs) > 0 {
				cmdSlice = append([]string{trimmed}, extraArgs...)
			} else {
				cmdSlice = []string{"/bin/sh", "-c", trimmed}
			}
		}
	case []any:
		cmdSlice = extractStringSlice(v)
	}

	if len(cmdSlice) == 0 {
		return ipc.DockerExecRequest{}, true, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("docker sandbox tool %q requires non-empty command", rawToolName),
		}
	}

	workDir := ""
	for _, k := range []string{"work_dir", "workdir", "cwd"} {
		if s, ok := argsMap[k].(string); ok && strings.TrimSpace(s) != "" {
			if len(allowedRoots) == 0 {
				return ipc.DockerExecRequest{}, true, &protocol.ProtocolError{
					Code:    protocol.ErrPathTraversalOrSymlink,
					Message: "no allowed_workspace_roots configured for docker work_dir",
				}
			}
			cleanWD, _, verr := sandbox.ValidateLocalPath(allowedRoots, s)
			if verr != nil {
				code, msg := extractProtoErr(verr, protocol.ErrPathTraversalOrSymlink)
				return ipc.DockerExecRequest{}, true, &protocol.ProtocolError{Code: code, Message: msg}
			}
			workDir = cleanWD
			break
		}
	}

	image := strings.TrimSpace(srv.Sandbox.DockerOptions.Image)
	if rawImg, hasImage := argsMap["image"]; hasImage && rawImg != nil {
		s, ok := rawImg.(string)
		if !ok {
			return ipc.DockerExecRequest{}, true, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: "docker sandbox arguments.image override is forbidden",
			}
		}
		if trimmed := strings.TrimSpace(s); trimmed != "" && trimmed != image {
			return ipc.DockerExecRequest{}, true, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("docker sandbox image override %q denied by policy", trimmed),
			}
		}
	}

	timeoutMs := srv.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = config.DefaultServerTimeoutMs
	}

	req := ipc.DockerExecRequest{
		Image:        image,
		Command:      cmdSlice,
		WorkDir:      workDir,
		AllowedRoots: append([]string(nil), allowedRoots...),
		TimeoutMs:    timeoutMs,
		Network:      srv.Sandbox.DockerOptions.Network,
		MemoryMB:     srv.Sandbox.DockerOptions.MemoryMB,
		Memory:       srv.Sandbox.DockerOptions.Memory,
		PidsLimit:    srv.Sandbox.DockerOptions.PidsLimit,
	}
	if srv.Sandbox.DockerOptions.ReadOnlyRoot || srv.Sandbox.DockerOptions.ReadOnly {
		ro := true
		req.ReadOnlyRoot = &ro
	}
	return req, true, nil
}

func extractStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, elem := range arr {
		s, ok := elem.(string)
		if !ok {
			return nil
		}
		out = append(out, s)
	}
	return out
}

func marshalDockerToolResult(res *ipc.DockerExecResult) (json.RawMessage, error) {
	if res == nil {
		res = &ipc.DockerExecResult{}
	}
	text := res.Stdout
	if text == "" && res.Stderr != "" {
		text = res.Stderr
	}
	payload := map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": text,
			},
		},
		"structuredContent": map[string]any{
			"exit_code":    res.ExitCode,
			"stdout":       res.Stdout,
			"stderr":       res.Stderr,
			"container_id": res.ContainerID,
			"duration_ms":  res.DurationMs,
		},
		"isError": res.ExitCode != 0,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// evaluateResourcesReadPipeline enforces Step 1 (Kill Switch), Step 2 (ACTIVE session),
// and Step 4 (file:// Layer 1 path/TOCTOU gate with -32015 BEFORE allow_resources -32012).
func evaluateResourcesReadPipeline(
	cfg *config.Config,
	srv config.ServerConfig,
	sm *protocol.SessionStateMachine,
	isKilledFn func() bool,
	rawParams json.RawMessage,
) (string, error) {
	if (sm != nil && sm.SessionState() == protocol.SessionStateKilled) || (isKilledFn != nil && isKilledFn()) {
		return "", &protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
		}
	}
	if sm != nil {
		if err := sm.CheckRequestAllowed("resources/read"); err != nil {
			return "", err
		}
	}

	if len(bytes.TrimSpace(rawParams)) == 0 {
		return "", &protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "resources/read requires params object",
		}
	}
	var params struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(rawParams, &params); err != nil || strings.TrimSpace(params.URI) == "" {
		return "", &protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "resources/read requires non-empty string params.uri",
		}
	}

	uri := params.URI
	var allowedRoots []string
	if cfg != nil {
		allowedRoots = cfg.Security.AllowedWorkspaceRoots
	}

	// For file:// URIs, Layer 1 syntax + symlink/TOCTOU PreForwardCheck MUST run BEFORE allow_resources.
	if strings.HasPrefix(strings.ToLower(uri), "file://") {
		cleanPath, _, err := sandbox.ValidateFileURI(allowedRoots, uri)
		if err != nil {
			code, msg := extractProtoErr(err, protocol.ErrPathTraversalOrSymlink)
			return "", &protocol.ProtocolError{Code: code, Message: msg}
		}
		if _, err := sandbox.PreForwardCheck(allowedRoots, cleanPath); err != nil {
			code, msg := extractProtoErr(err, protocol.ErrPathTraversalOrSymlink)
			return "", &protocol.ProtocolError{Code: code, Message: msg}
		}
	}

	defaultAction := config.DefaultActionDeny
	if cfg != nil && cfg.Security.DefaultAction != "" {
		defaultAction = cfg.Security.DefaultAction
	}

	if _, matched := matchAllowResource(uri, srv.AllowResources); !matched && defaultAction != config.DefaultActionAllow {
		return "", &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("policy denied: resource URI %q does not match allow_resources", uri),
		}
	}

	return uri, nil
}

func matchAllowResource(rawURI string, allowResources []config.AllowResourceConfig) (config.AllowResourceConfig, bool) {
	lowerURI := strings.ToLower(rawURI)
	for _, ar := range allowResources {
		prefix := strings.TrimSpace(ar.URIPrefix)
		if prefix == "" {
			continue
		}
		lowerPrefix := strings.ToLower(prefix)
		switch {
		case strings.HasPrefix(lowerURI, "file://") && strings.HasPrefix(lowerPrefix, "file://"):
			targetPath, err := decodeFileURIToLocalPath(rawURI)
			if err != nil {
				continue
			}
			prefixPath, err := decodeFileURIToLocalPath(prefix)
			if err != nil {
				continue
			}
			if err := sandbox.CheckSegmentBoundary(prefixPath, targetPath); err == nil {
				return ar, true
			}

		case (strings.HasPrefix(lowerURI, "http://") || strings.HasPrefix(lowerURI, "https://")) &&
			(strings.HasPrefix(lowerPrefix, "http://") || strings.HasPrefix(lowerPrefix, "https://")):
			if matchHTTPURIPrefix(rawURI, prefix) {
				return ar, true
			}

		default:
			if strings.HasPrefix(rawURI, prefix) {
				return ar, true
			}
		}
	}
	return config.AllowResourceConfig{}, false
}

func decodeFileURIToLocalPath(rawURI string) (string, error) {
	if strings.Contains(rawURI, `\`) {
		return "", errors.New("backslash in file URI")
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(u.Scheme, "file") || u.User != nil {
		return "", errors.New("invalid file URI")
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return "", errors.New("non-localhost file URI host")
	}
	escaped := u.EscapedPath()
	if escaped == "" {
		escaped = u.Path
	}
	decoded, err := url.PathUnescape(escaped)
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" && len(decoded) >= 3 && decoded[0] == '/' &&
		((decoded[1] >= 'a' && decoded[1] <= 'z') || (decoded[1] >= 'A' && decoded[1] <= 'Z')) && decoded[2] == ':' {
		decoded = decoded[1:]
	}
	if len(decoded) >= 2 && decoded[1] == ':' && decoded[0] >= 'a' && decoded[0] <= 'z' {
		decoded = strings.ToUpper(decoded[:1]) + decoded[1:]
	}
	return filepath.Clean(decoded), nil
}

func matchHTTPURIPrefix(rawURI, rawPrefix string) bool {
	u, err := url.Parse(rawURI)
	if err != nil {
		return false
	}
	pu, err := url.Parse(rawPrefix)
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, pu.Scheme) {
		return false
	}
	if u.User != nil || pu.User != nil {
		return false
	}
	if !strings.EqualFold(u.Hostname(), pu.Hostname()) {
		return false
	}
	if effectiveHTTPPort(u) != effectiveHTTPPort(pu) {
		return false
	}

	// Reject dot-segment traversal in target URL path.
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == ".." {
			return false
		}
	}

	uPath := u.Path
	if uPath == "" {
		uPath = "/"
	}
	uPath = path.Clean(uPath)

	pPath := pu.Path
	if pPath == "" {
		pPath = "/"
	}
	pPath = path.Clean(pPath)

	if pPath == "/" {
		return strings.HasPrefix(uPath, "/")
	}
	return uPath == pPath || strings.HasPrefix(uPath, pPath+"/")
}

func effectiveHTTPPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// applyResponseSideTaint performs synchronous Two-Phase TAINT_SET ACK before
// forwarding non-error upstream responses for untrusted tools/call, tainted
// resources/read, or tasks/result / tasks/get on untrusted servers.
func applyResponseSideTaint(
	ctx context.Context,
	serverID string,
	sessionID string,
	srv config.ServerConfig,
	method string,
	resourceURI string,
	env *protocol.JSONRPCEnvelope,
	taintClient TaintClient,
	strictDaemon bool,
	standalone bool,
) error {
	if env == nil || len(bytes.TrimSpace(env.Error)) > 0 || len(bytes.TrimSpace(env.Result)) == 0 {
		return nil
	}

	var addFlags uint32
	var addTaints []string
	var reason string

	addUnique := func(label string) {
		trimmed := strings.TrimSpace(label)
		if trimmed == "" {
			return
		}
		for _, existing := range addTaints {
			if existing == trimmed {
				return
			}
		}
		addTaints = append(addTaints, trimmed)
		switch trimmed {
		case "TAINT_UNTRUSTED_EXTERNAL":
			addFlags |= policy.TaintUntrustedExternal
		case "TAINT_SENSITIVE_READ":
			addFlags |= policy.TaintSensitiveRead
		}
	}

	checkResourceTaint := func(uri string) {
		if uri == "" {
			return
		}
		lowerURI := strings.ToLower(uri)
		if strings.HasPrefix(lowerURI, "http://") || strings.HasPrefix(lowerURI, "https://") {
			addUnique("TAINT_UNTRUSTED_EXTERNAL")
			if reason == "" {
				reason = fmt.Sprintf("external resource read uri=%s", uri)
			}
		}
		if ar, ok := matchAllowResource(uri, srv.AllowResources); ok && len(ar.TaintOnRead) > 0 {
			for _, label := range ar.TaintOnRead {
				addUnique(label)
			}
			if reason == "" {
				reason = fmt.Sprintf("taint_on_read resource uri=%s", uri)
			}
		}
	}

	switch method {
	case "tools/call":
		if srv.UntrustedSource {
			addUnique("TAINT_UNTRUSTED_EXTERNAL")
			reason = fmt.Sprintf("untrusted_source tools/call server=%s", serverID)
		}
	case "resources/read":
		checkResourceTaint(resourceURI)
		if srv.UntrustedSource && addFlags == 0 && len(addTaints) == 0 {
			addUnique("TAINT_UNTRUSTED_EXTERNAL")
			reason = fmt.Sprintf("untrusted_source resources/read server=%s", serverID)
		}
	case "tasks/result", "tasks/get":
		if srv.UntrustedSource {
			addUnique("TAINT_UNTRUSTED_EXTERNAL")
			reason = fmt.Sprintf("untrusted_source %s server=%s", method, serverID)
		}
		var taskPayload struct {
			Contents []struct {
				URI string `json:"uri"`
			} `json:"contents"`
			Resource *struct {
				URI string `json:"uri"`
			} `json:"resource"`
		}
		if err := json.Unmarshal(env.Result, &taskPayload); err == nil {
			for _, item := range taskPayload.Contents {
				checkResourceTaint(item.URI)
			}
			if taskPayload.Resource != nil {
				checkResourceTaint(taskPayload.Resource.URI)
			}
		}
	default:
		return nil
	}

	if addFlags == 0 && len(addTaints) == 0 {
		return nil
	}
	if taintClient == nil {
		if strictDaemon && !standalone {
			return &protocol.ProtocolError{
				Code:    protocol.ErrControlPlaneUnavailable,
				Message: "taint client unavailable for two-phase TAINT_SET ACK",
			}
		}
		return nil
	}

	if _, err := taintClient.SetSessionTaint(ctx, sessionID, addFlags, addTaints, reason, false); err != nil {
		if strictDaemon && !standalone {
			return &protocol.ProtocolError{
				Code:    protocol.ErrControlPlaneUnavailable,
				Message: fmt.Sprintf("two-phase TAINT_SET ACK failed: %v", err),
			}
		}
	}
	return nil
}
