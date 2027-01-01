package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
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

// ObservationRecorder records runtime tool call observations for policy learning.
type ObservationRecorder interface {
	RecordObservation(ctx context.Context, obs ipc.ObservationInput) error
}

type pipelineClients struct {
	taint       TaintClient
	lease       LeaseClient
	hitl        HITLClient
	docker      DockerClient
	audit       AuditClient
	observation ObservationRecorder
}

func resolvePipelineClients(
	standalone bool,
	ipcClient *ipc.Client,
	taint TaintClient,
	lease LeaseClient,
	hitl HITLClient,
	docker DockerClient,
	audit AuditClient,
	approver policy.HITLApprover,
	hitlTimeoutSec int,
) (pipelineClients, policy.HITLApprover) {
	return resolvePipelineClientsWithStateDir(standalone, ipcClient, "", taint, lease, hitl, docker, audit, approver, hitlTimeoutSec)
}

func resolvePipelineClientsWithStateDir(
	standalone bool,
	ipcClient *ipc.Client,
	stateDir string,
	taint TaintClient,
	lease LeaseClient,
	hitl HITLClient,
	docker DockerClient,
	audit AuditClient,
	approver policy.HITLApprover,
	hitlTimeoutSec int,
) (pipelineClients, policy.HITLApprover) {
	var c pipelineClients
	c.taint = taint
	c.lease = lease
	c.hitl = hitl
	c.docker = docker
	c.audit = audit

	if !standalone && ipcClient != nil {
		if c.taint == nil {
			c.taint = NewIPCTaintClient(ipcClient)
		}
		if c.lease == nil {
			c.lease = NewIPCLeaseClient(ipcClient)
		}
		if c.hitl == nil {
			c.hitl = NewIPCHITLClientWithStateDir(ipcClient, stateDir)
		}
		if c.docker == nil {
			c.docker = NewIPCDockerClient(ipcClient)
		}
		if c.audit == nil {
			c.audit = NewIPCAuditClient(ipcClient)
		}
		if c.observation == nil {
			c.observation = NewIPCObservationRecorder(ipcClient)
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
	return NewIPCHITLClientWithStateDir(client, "")
}

// NewIPCHITLClientWithStateDir adapts an *ipc.Client to HITLClient and records
// stateDir so RequestHITL dials a dedicated per-call IPC connection when backed
// by a real daemon transport (not an in-memory net.Pipe mock), preventing a
// canceled/late HITL response from poisoning the shared *ipc.Client socket.
func NewIPCHITLClientWithStateDir(client *ipc.Client, stateDir string) HITLClient {
	trimmedStateDir := strings.TrimSpace(stateDir)
	if client == nil && trimmedStateDir == "" {
		return nil
	}
	return &ipcHITLClient{
		client:   client,
		stateDir: trimmedStateDir,
	}
}

// NewIPCDockerClient adapts an *ipc.Client to DockerClient.
func NewIPCDockerClient(client *ipc.Client) DockerClient {
	if client == nil {
		return nil
	}
	return &ipcDockerClient{client: client}
}

// NewIPCObservationRecorder adapts an *ipc.Client to a non-blocking, bounded ObservationRecorder.
func NewIPCObservationRecorder(client *ipc.Client) ObservationRecorder {
	if client == nil {
		return nil
	}
	return &ipcObservationRecorder{
		client: client,
		sem:    make(chan struct{}, 8),
	}
}

type ipcObservationRecorder struct {
	client *ipc.Client
	sem    chan struct{}
}

func (r *ipcObservationRecorder) RecordObservation(_ context.Context, obs ipc.ObservationInput) error {
	if r == nil || r.client == nil {
		return nil
	}
	select {
	case r.sem <- struct{}{}:
		go func(input ipc.ObservationInput) {
			defer func() { <-r.sem }()
			obsCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			defer cancel()
			_ = r.client.RecordObservation(obsCtx, input)
		}(obs)
	default:
		// Best-effort drop when observation queue is saturated so proxy latency stays unaffected.
	}
	return nil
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
	client   *ipc.Client
	stateDir string
}

func (c *ipcHITLClient) RequestHITL(ctx context.Context, card policy.HITLCard, timeoutSec int) (bool, string, error) {
	if c == nil {
		return false, "", &protocol.ProtocolError{
			Code:    protocol.ErrControlPlaneUnavailable,
			Message: "HITL ipc client unavailable",
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	targetClient := c.client
	if c.stateDir != "" && !isSingleConnPipe(c.client) {
		dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		dedicated, derr := ipc.Dial(dialCtx, c.stateDir)
		cancel()
		if derr != nil {
			return false, "", derr
		}
		defer func() { _ = dedicated.Close() }()
		targetClient = dedicated
	}
	if targetClient == nil {
		return false, "", &protocol.ProtocolError{
			Code:    protocol.ErrControlPlaneUnavailable,
			Message: "HITL ipc client unavailable",
		}
	}

	resp, err := targetClient.RequestHITL(ctx, policyHITLCardToIPC(card), timeoutSec)
	if resp != nil && (resp.Killed || strings.EqualFold(resp.Decision, "killed")) {
		return false, "killed", &protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
		}
	}
	if resp != nil && strings.EqualFold(resp.Decision, "no_subscriber") {
		return false, "no_subscriber", err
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
	ttl      time.Duration
	sessions map[string]policy.TaintState
}

// NewMemoryTaintClient creates an in-memory TaintClient for standalone execution.
func NewMemoryTaintClient() TaintClient {
	return &memoryTaintClient{
		sessions: make(map[string]policy.TaintState),
	}
}

func (m *memoryTaintClient) SetTTL(ttl time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.ttl = ttl
	m.mu.Unlock()
}

func (m *memoryTaintClient) GetSessionTaint(_ context.Context, sessionID string) (policy.TaintState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	st, ok := m.sessions[sessionID]
	if !ok {
		return policy.TaintState{SessionID: sessionID}, nil
	}
	if st.IsExpiredAt(time.Now().UnixMilli()) {
		return policy.TaintState{
			SessionID:  sessionID,
			TaintEpoch: st.TaintEpoch,
		}, nil
	}
	return cloneTaintState(st), nil
}

func (m *memoryTaintClient) SetSessionTaint(_ context.Context, sessionID string, addFlags uint32, addTaints []string, reason string, clear bool) (policy.TaintState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	nowMs := time.Now().UnixMilli()
	st := m.sessions[sessionID]
	st.SessionID = sessionID
	if clear {
		st.TaintFlags = 0
		st.ActiveTaints = nil
		st.TaintReason = ""
		st.ExpiresAtMs = 0
		st.TaintEpoch++
		m.sessions[sessionID] = st
		return cloneTaintState(st), nil
	}
	if st.IsExpiredAt(nowMs) {
		st.TaintFlags = 0
		st.ActiveTaints = nil
		st.TaintReason = ""
		st.ExpiresAtMs = 0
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
	if m.ttl > 0 && (st.TaintFlags != 0 || len(st.ActiveTaints) > 0) {
		st.ExpiresAtMs = nowMs + m.ttl.Milliseconds()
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
	mu           sync.Mutex
	cancels      map[uint64]context.CancelFunc
	reqCancels   map[string]context.CancelFunc
	reqCancelIDs map[string]uint64
	nextID       uint64
	killed       bool
}

func newHITLCancelRegistry() *hitlCancelRegistry {
	return &hitlCancelRegistry{
		cancels:      make(map[uint64]context.CancelFunc),
		reqCancels:   make(map[string]context.CancelFunc),
		reqCancelIDs: make(map[string]uint64),
	}
}

func hitlRequestMapKey(sessionID string, reqID json.RawMessage) string {
	idKey := canonicalIDKey(reqID)
	if idKey == "" || idKey == "null" {
		return ""
	}
	return fmt.Sprintf("%d:%s:%s", len(sessionID), sessionID, idKey)
}

func (r *hitlCancelRegistry) register(cancel context.CancelFunc) (uint64, bool) {
	id, _, killed := r.registerForRequest("", nil, cancel)
	return id, killed
}

func (r *hitlCancelRegistry) registerForRequest(sessionID string, reqID json.RawMessage, cancel context.CancelFunc) (uint64, string, bool) {
	if r == nil {
		return 0, "", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.killed {
		return 0, "", true
	}
	if r.cancels == nil {
		r.cancels = make(map[uint64]context.CancelFunc)
	}
	r.nextID++
	id := r.nextID
	r.cancels[id] = cancel

	reqMapKey := hitlRequestMapKey(sessionID, reqID)
	if reqMapKey != "" {
		if r.reqCancels == nil {
			r.reqCancels = make(map[string]context.CancelFunc)
		}
		if r.reqCancelIDs == nil {
			r.reqCancelIDs = make(map[string]uint64)
		}
		r.reqCancels[reqMapKey] = cancel
		r.reqCancelIDs[reqMapKey] = id
	}
	return id, reqMapKey, false
}

func (r *hitlCancelRegistry) unregister(id uint64, reqMapKey string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if id != 0 && r.cancels != nil {
		delete(r.cancels, id)
	}
	if reqMapKey != "" && r.reqCancels != nil {
		if ownerID, ok := r.reqCancelIDs[reqMapKey]; !ok || ownerID == id || id == 0 {
			delete(r.reqCancels, reqMapKey)
			delete(r.reqCancelIDs, reqMapKey)
		}
	}
	r.mu.Unlock()
}

func (r *hitlCancelRegistry) cancelByRequestID(sessionID string, reqID json.RawMessage) bool {
	if r == nil {
		return false
	}
	reqMapKey := hitlRequestMapKey(sessionID, reqID)
	if reqMapKey == "" {
		return false
	}
	r.mu.Lock()
	fn, ok := r.reqCancels[reqMapKey]
	if ok {
		id := r.reqCancelIDs[reqMapKey]
		delete(r.reqCancels, reqMapKey)
		delete(r.reqCancelIDs, reqMapKey)
		if id != 0 && r.cancels != nil {
			delete(r.cancels, id)
		}
	}
	r.mu.Unlock()
	if ok && fn != nil {
		fn()
	}
	return ok
}

func (r *hitlCancelRegistry) cancelAll() {
	if r == nil {
		return
	}
	r.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(r.cancels))
	for id, fn := range r.cancels {
		cancels = append(cancels, fn)
		delete(r.cancels, id)
	}
	for k := range r.reqCancels {
		delete(r.reqCancels, k)
	}
	for k := range r.reqCancelIDs {
		delete(r.reqCancelIDs, k)
	}
	r.mu.Unlock()

	for _, fn := range cancels {
		if fn != nil {
			fn()
		}
	}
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
	for k := range r.reqCancels {
		delete(r.reqCancels, k)
	}
	for k := range r.reqCancelIDs {
		delete(r.reqCancelIDs, k)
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
		ExpiresAtMs:  st.ExpiresAtMs,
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
	ServerID            string
	SessionID           string
	Config              *config.Config
	Server              config.ServerConfig
	IsMultiServer       bool
	WorkspaceRoot       string
	ServerArgs          []string
	ToolPinStatuses     map[string]string
	ToolPinStatusFn     func(toolName string) string
	ToolAnnotationsJSON string
	ToolAnnotationsFn   func(toolName string) string
	ObservationRecorder ObservationRecorder
	SM                  *protocol.SessionStateMachine
	NSMapper            *scanner.NamespaceMapper
	PolicyEngine        *policy.Engine
	Redactor            *policy.Redactor
	Clients             pipelineClients
	HITLApprover        policy.HITLApprover
	HITLRegistry        *hitlCancelRegistry
	ClassifierHook      policy.ClassifierHook
	LocalTaintCache     *taint.LocalTaintCache
	IsKilled            func() bool
	StrictDaemon        bool
	Standalone          bool
	RequestID           json.RawMessage
	StartTime           time.Time
	RawItem             []byte
	RawParams           json.RawMessage
	RevalidateFn        func(context.Context) error
	RecheckPinsFn       func(context.Context) error
	DriftGate           *driftRecheckGate
}

type toolsCallPipelineOutput struct {
	ForwardRaw         []byte
	SyntheticResult    json.RawMessage
	ToolName           string
	Tags               []string
	RiskLevel          string
	Decision           string
	ReasonCode         string
	Detail             string
	ArgsSHA256         string
	TaintFlags         uint32
	SensitiveRead      bool
	OpenWorld          bool
	ClassifierTimedOut bool
	PreAudited         bool
}

const defaultDriftRecheckInterval = time.Second

type driftRecheckGate struct {
	lastCheckUnixNano atomic.Int64
}

func newDriftRecheckGate() *driftRecheckGate {
	return &driftRecheckGate{}
}

func (g *driftRecheckGate) Allow(now time.Time) bool {
	if g == nil {
		return true
	}
	nowNano := now.UnixNano()
	prev := g.lastCheckUnixNano.Load()
	if prev > 0 && nowNano-prev < int64(defaultDriftRecheckInterval) {
		return false
	}
	return g.lastCheckUnixNano.CompareAndSwap(prev, nowNano)
}

func (g *driftRecheckGate) Reset() {
	if g != nil {
		g.lastCheckUnixNano.Store(0)
	}
}

func canonicalRiskTag(tag string) string {
	trimmed := strings.TrimSpace(tag)
	switch {
	case strings.EqualFold(trimmed, "shell"):
		return "shell_exec"
	case strings.EqualFold(trimmed, "filesystem_write"):
		return "write_fs"
	default:
		return strings.ToLower(trimmed)
	}
}

func requiresSyncTaintCheck(riskLevel string, tags []string, taintCfg config.TaintPolicyConfig) bool {
	risk := strings.ToLower(strings.TrimSpace(riskLevel))
	if risk == "high" || risk == "critical" {
		return true
	}
	checkSet := make(map[string]struct{}, 3+len(taintCfg.BlockTagsWhenTainted)+len(taintCfg.RequireHitlTagsWhenTainted))
	checkSet["network_egress"] = struct{}{}
	checkSet["shell_exec"] = struct{}{}
	checkSet["write_fs"] = struct{}{}
	for _, t := range taintCfg.BlockTagsWhenTainted {
		if norm := canonicalRiskTag(t); norm != "" {
			checkSet[norm] = struct{}{}
		}
	}
	for _, t := range taintCfg.RequireHitlTagsWhenTainted {
		if norm := canonicalRiskTag(t); norm != "" {
			checkSet[norm] = struct{}{}
		}
	}
	for _, tag := range tags {
		if _, ok := checkSet[canonicalRiskTag(tag)]; ok {
			return true
		}
	}
	return false
}

// executeToolsCallPipeline runs the 7-step serial zero-trust pipeline for tools/call:
//
//	Step 1: Kill Switch (-32014)
//	Step 2: Tool Pin / Poison / Shadow + NamespaceMapper (-32010 / -32012)
//	Step 3: Session Taint check (-32016 / requireFreshHITL)
//	Step 4: Default-Deny + Schema + CEL (-32012) + Layer 1 Path Gate (-32015) + 150ms Classifier
//	Step 5: Scoped Lease atomic consumption (skipped when tainted / requireFreshHITL)
//	Step 6: Out-of-Band HITL (-32013 / -32014 on Kill Switch)
//	Pre-Forward Gate: Sync Audit Ledger check (-32019 Fail-Closed)
//	Step 7: M4 Sandbox Execution (Layer 3 Docker when sandbox.mode == "docker")
func executeToolsCallPipeline(ctx context.Context, in toolsCallPipelineInput) (toolsCallPipelineOutput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	startTime := in.StartTime
	if startTime.IsZero() {
		startTime = time.Now()
	}

	resolvedToolName := "tools/call"
	resolvedRiskLevel := "low"
	var resolvedTags []string
	rawArgsForAudit := in.RawParams
	var currentTaintFlags uint32
	var classifierTimedOut bool

	auditFail := func(err error) error {
		code, _ := extractProtoErr(err, protocol.ErrPolicyDenied)
		if code != protocol.ErrAuditLedgerUnavailable {
			rc, detail := extractReasonCodeAndDetail(err, code)
			recordInboundDenialAuditWithDetail(
				ctx,
				in.Clients.audit,
				in.Standalone,
				in.SessionID,
				in.ServerID,
				"tools/call",
				resolvedToolName,
				rawArgsForAudit,
				resolvedRiskLevel,
				currentTaintFlags,
				classifierTimedOut,
				in.RequestID,
				code,
				rc,
				detail,
				startTime,
			)
		}
		return err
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
		return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
			Data: &protocol.ProtocolErrorData{
				RuleID:      "RULE_KILL_SWITCH",
				ServerID:    in.ServerID,
				ToolName:    resolvedToolName,
				Remediation: "Clear kill switch with `wardcage daemon resume` after incident review",
			},
		})
	}

	// Step 2: Session lifecycle + Tool Catalog Pin state + Namespace resolution.
	if in.SM != nil {
		if in.SM.SessionState() != protocol.SessionStateActive {
			if err := in.SM.CheckRequestAllowed("tools/call"); err != nil {
				return toolsCallPipelineOutput{}, auditFail(err)
			}
		}
		if in.SM.ToolCatalogState() == protocol.ToolCatalogDriftBlocked {
			if in.RecheckPinsFn != nil && (in.DriftGate == nil || in.DriftGate.Allow(time.Now())) {
				if rerr := in.RecheckPinsFn(ctx); rerr != nil {
					return toolsCallPipelineOutput{}, auditFail(rerr)
				}
			}
			if in.SM.ToolCatalogState() == protocol.ToolCatalogDriftBlocked {
				return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    protocol.ErrRugPullDetected,
					Message: "tool catalog drift detected",
					Data: &protocol.ProtocolErrorData{
						RuleID:      "RULE_DRIFT_BLOCKED",
						ServerID:    in.ServerID,
						ToolName:    resolvedToolName,
						Remediation: fmt.Sprintf("Inspect schema diff and run `wardcage trust --server-id %s --force` to approve", in.ServerID),
					},
				})
			}
		}
		if in.SM.ToolCatalogState() == protocol.ToolCatalogStaleRevalidating {
			if in.RevalidateFn != nil {
				if err := in.RevalidateFn(ctx); err != nil {
					return toolsCallPipelineOutput{}, auditFail(err)
				}
			}
		} else if in.SM.ToolCatalogState() == protocol.ToolCatalogUnverified {
			if in.RecheckPinsFn != nil {
				if err := in.RecheckPinsFn(ctx); err != nil {
					return toolsCallPipelineOutput{}, auditFail(err)
				}
			}
		}
		if err := in.SM.CheckRequestAllowed("tools/call"); err != nil {
			return toolsCallPipelineOutput{}, auditFail(err)
		}
	}

	if len(bytes.TrimSpace(in.RawParams)) == 0 {
		return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "tools/call requires params object",
		})
	}
	var callParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(in.RawParams, &callParams); err != nil || strings.TrimSpace(callParams.Name) == "" {
		return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "tools/call requires non-empty params.name",
		})
	}
	rawArgsForAudit = callParams.Arguments

	rawToolName := callParams.Name
	resolvedToolName = rawToolName
	if in.Config != nil && in.Config.Security.ShouldPrefixNamespace(in.IsMultiServer) && in.ServerID != "" {
		if in.NSMapper == nil {
			return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: tool %q not registered for server %q", callParams.Name, in.ServerID),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_UNMAPPED_TOOL",
					ServerID:    in.ServerID,
					ToolName:    callParams.Name,
					Remediation: "Call tools/list first to register server tool mappings",
				},
			})
		}
		resolved, ok := in.NSMapper.Resolve(in.ServerID, callParams.Name)
		if !ok {
			return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("policy denied: unmapped or forged tool name %q for server %q", callParams.Name, in.ServerID),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_UNMAPPED_TOOL",
					ServerID:    in.ServerID,
					ToolName:    callParams.Name,
					Remediation: "Use a tool name exposed by tools/list for this server",
				},
			})
		}
		rawToolName = resolved
		resolvedToolName = rawToolName
	}

	// Per-tool pin isolation (Level 1 PENDING_TRUST / DRIFT_BLOCKED under guarded/observe).
	if in.SM != nil && in.SM.ToolCatalogState() == protocol.ToolCatalogPinVerified {
		lookupPinStatus := func(name string) string {
			if in.ToolPinStatusFn != nil {
				if s := in.ToolPinStatusFn(name); s != "" {
					return s
				}
			}
			if len(in.ToolPinStatuses) > 0 {
				return in.ToolPinStatuses[name]
			}
			return ""
		}
		pinStatus := lookupPinStatus(rawToolName)
		if pinStatus == scanner.PinStatusPendingTrust && in.RecheckPinsFn != nil {
			if rerr := in.RecheckPinsFn(ctx); rerr != nil {
				return toolsCallPipelineOutput{}, auditFail(rerr)
			}
			pinStatus = lookupPinStatus(rawToolName)
		}
		switch pinStatus {
		case scanner.PinStatusDriftBlocked:
			return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrRugPullDetected,
				Message: fmt.Sprintf("tool %q on server %q is DRIFT_BLOCKED; run 'wardcage trust --server-id %s --tool %s --force' after reviewing schema diff", rawToolName, in.ServerID, in.ServerID, rawToolName),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_DRIFT_BLOCKED",
					ServerID:    in.ServerID,
					ToolName:    rawToolName,
					Remediation: fmt.Sprintf("Run `wardcage trust --server-id %s --tool %s --force` after reviewing schema diff", in.ServerID, rawToolName),
				},
			})
		case scanner.PinStatusPendingTrust:
			return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("tool %q on server %q is PENDING_TRUST after compatible schema change; run 'wardcage trust --server-id %s --tool %s' to approve", rawToolName, in.ServerID, in.ServerID, rawToolName),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_PENDING_TRUST",
					ServerID:    in.ServerID,
					ToolName:    rawToolName,
					Remediation: fmt.Sprintf("Run `wardcage trust --server-id %s --tool %s` to approve", in.ServerID, rawToolName),
				},
			})
		}
	}

	// Step 3: Phase B Two-Phase Taint Check Hook (-32016 / requireFreshHITL).
	var taintCfg config.TaintPolicyConfig
	if in.Config != nil {
		taintCfg = in.Config.Security.TaintPolicy
	}
	defaultAction := config.DefaultActionDeny
	if in.Config != nil && in.Config.Security.DefaultAction != "" {
		defaultAction = in.Config.Security.DefaultAction
	}
	effectiveProfile := "strict"
	if in.Config != nil {
		effectiveProfile = in.Config.EffectiveProfile()
	}

	preCfg, listed := findAllowToolConfig(in.Server.AllowTools, rawToolName)
	if listed {
		resolvedRiskLevel = normalizeAuditRiskLevel(preCfg.RiskLevel)
		resolvedTags = append([]string(nil), preCfg.Tags...)
	}

	needSyncTaint := (listed && requiresSyncTaintCheck(preCfg.RiskLevel, preCfg.Tags, taintCfg)) ||
		(!listed && (effectiveProfile == "guarded" || effectiveProfile == "observe" || defaultAction == config.DefaultActionAllow))

	var taintState policy.TaintState
	nowMs := time.Now().UnixMilli()
	if !needSyncTaint && in.LocalTaintCache != nil {
		if snap, ok := in.LocalTaintCache.GetAt(in.SessionID, nowMs); ok {
			taintState = policy.TaintState{
				SessionID:    snap.SessionID,
				TaintFlags:   snap.TaintFlags,
				ActiveTaints: append([]string(nil), snap.ActiveTaints...),
				TaintEpoch:   snap.TaintEpoch,
				TaintReason:  snap.TaintReason,
				ExpiresAtMs:  snap.ExpiresAtMs,
			}
		} else {
			taintState = policy.TaintState{SessionID: in.SessionID}
		}
	} else if in.Clients.taint != nil {
		var terr error
		taintState, terr = in.Clients.taint.GetSessionTaint(ctx, in.SessionID)
		if terr != nil {
			if in.StrictDaemon && !in.Standalone {
				return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    protocol.ErrControlPlaneUnavailable,
					Message: fmt.Sprintf("get session taint failed: %v", terr),
				})
			}
			taintState = policy.TaintState{SessionID: in.SessionID}
		} else if in.LocalTaintCache != nil {
			if taintState.ExpiresAtMs == 0 {
				if snap, ok := in.LocalTaintCache.Get(in.SessionID); ok && snap.TaintEpoch == taintState.TaintEpoch && snap.ExpiresAtMs > 0 {
					taintState.ExpiresAtMs = snap.ExpiresAtMs
				}
			}
			if taintState.IsTaintedAt(nowMs) {
				in.LocalTaintCache.ApplyUpdate(taint.Snapshot{
					SessionID:    taintState.SessionID,
					TaintFlags:   taintState.TaintFlags,
					ActiveTaints: append([]string(nil), taintState.ActiveTaints...),
					TaintEpoch:   taintState.TaintEpoch,
					TaintReason:  taintState.TaintReason,
					ExpiresAtMs:  taintState.ExpiresAtMs,
				})
			}
		}
	}
	if taintState.IsExpiredAt(nowMs) {
		taintState.TaintFlags = 0
		taintState.ActiveTaints = nil
		taintState.TaintReason = ""
	}
	currentTaintFlags = taintState.TaintFlags

	obsRecorder := in.ObservationRecorder
	if obsRecorder == nil {
		obsRecorder = in.Clients.observation
	}
	emitObservation := func(obsDecision, risk string, tags []string, resPaths map[string][]string, effRoots []string, wsRoot string) {
		if obsRecorder == nil || in.Standalone || in.ServerID == "" {
			return
		}
		serverKind := "remote_api"
		if config.IsLocalResourceServer(in.ServerID, in.Server) {
			serverKind = "local_resource"
		}
		argKeys := extractSortedArgKeys(callParams.Arguments)
		argShape := "none"
		if len(argKeys) > 0 {
			argShape = strings.Join(argKeys, ",")
		}
		var pathRoots []string
		if serverKind == "local_resource" {
			pathRoots = deriveObservedPathRoots(resPaths, effRoots, wsRoot)
		}
		annJSON := strings.TrimSpace(in.ToolAnnotationsJSON)
		if annJSON == "" && in.ToolAnnotationsFn != nil {
			annJSON = strings.TrimSpace(in.ToolAnnotationsFn(rawToolName))
		}
		if annJSON == "" || !json.Valid([]byte(annJSON)) {
			annJSON = "{}"
		}
		_ = obsRecorder.RecordObservation(ctx, ipc.ObservationInput{
			ServerID:        in.ServerID,
			ToolName:        rawToolName,
			ArgShape:        argShape,
			ServerKind:      serverKind,
			LastDecision:    obsDecision,
			InferredRisk:    normalizeAuditRiskLevel(risk),
			InferredTags:    append([]string(nil), tags...),
			ArgKeys:         argKeys,
			PathRoots:       pathRoots,
			AnnotationsJSON: annJSON,
		})
	}

	var requireFreshHITL bool
	if listed {
		preEval := &policy.EvalResult{
			Allowed:   true,
			ServerID:  in.ServerID,
			ToolName:  rawToolName,
			RiskLevel: preCfg.RiskLevel,
			Tags:      preCfg.Tags,
		}
		var terr error
		requireFreshHITL, terr = policy.EvaluateTaintForTool(taintState, taintCfg, preEval)
		if terr != nil {
			return toolsCallPipelineOutput{}, auditFail(terr)
		}
	}

	// Step 4: Default-Deny + Schema + CEL (-32012) + Layer 1 Path Pre-Forward Check (-32015) + 150ms Classifier.
	var evalRes *policy.EvalResult
	if in.PolicyEngine != nil {
		var err error
		evalRes, err = in.PolicyEngine.EvaluateToolCall(ctx, in.ServerID, rawToolName, callParams.Arguments)
		if err != nil {
			if pe, ok := protocol.AsProtocolError(err); ok && pe.Code == protocol.ErrPolicyDenied && strings.Contains(pe.Message, "is not in allow_tools") {
				emitObservation("DENIED_DEFAULT", resolvedRiskLevel, resolvedTags, nil, nil, "")
			}
			return toolsCallPipelineOutput{}, auditFail(err)
		}
	} else {
		evalRes = &policy.EvalResult{
			Allowed:  true,
			ServerID: in.ServerID,
			ToolName: rawToolName,
		}
	}

	resolvedRiskLevel = normalizeAuditRiskLevel(evalRes.RiskLevel)
	resolvedTags = append([]string(nil), evalRes.Tags...)

	// Re-evaluate taint against full EvalResult so both tag blocks and high/critical risk rules apply.
	if reqFresh, terr := policy.EvaluateTaintForTool(taintState, taintCfg, evalRes); terr != nil {
		return toolsCallPipelineOutput{}, auditFail(terr)
	} else if reqFresh {
		requireFreshHITL = true
	}

	var allowedRoots []string
	if in.Config != nil {
		allowedRoots = in.Config.Security.AllowedWorkspaceRoots
	}
	isGuardedOrObserve := effectiveProfile == "guarded" || effectiveProfile == "observe"
	workspaceRoot := resolveEffectiveWorkspaceRoot(in.Config, in.Server, in.WorkspaceRoot, in.ServerArgs)
	effectiveRoots := allowedRoots
	if len(effectiveRoots) == 0 && workspaceRoot != "" && isGuardedOrObserve {
		effectiveRoots = []string{workspaceRoot}
	}

	isWriteOp := isWriteToolOp(evalRes, rawToolName)
	allowIntraSymlinks := in.Config != nil && in.Config.EffectiveAllowIntraWorkspaceSymlinks()
	var sensitiveReadDetected bool

	var resolvedPaths map[string][]string
	if len(evalRes.PathArgFields) > 0 || len(evalRes.OptionalPathArgFields) > 0 {
		extractedPaths, perr := policy.ExtractPathFieldsWithOptional(evalRes.PathArgFields, evalRes.OptionalPathArgFields, callParams.Arguments)
		if perr != nil {
			return toolsCallPipelineOutput{}, auditFail(perr)
		}
		if (len(evalRes.PathArgFields) > 0 || len(extractedPaths) > 0) && len(effectiveRoots) == 0 {
			return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrPathTraversalOrSymlink,
				Message: "no allowed_workspace_roots configured for path-scoped tool",
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_PATH_BOUNDARY",
					ServerID:    in.ServerID,
					ToolName:    rawToolName,
					Remediation: "Configure security.allowed_workspace_roots in wardcage.yaml",
				},
			})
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
				var (
					cleanPath string
					physPath  string
					verr      error
					perr      error
				)
				if isGuardedOrObserve {
					if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rawPath)), "file://") {
						cleanPath, _, verr = sandbox.ValidateFileURI(effectiveRoots, rawPath)
					} else {
						cleanPath, verr = sandbox.NormalizeWorkspaceRelativePath(effectiveRoots, workspaceRoot, rawPath)
					}
					if verr != nil {
						code, msg := extractProtoErr(verr, protocol.ErrPathTraversalOrSymlink)
						return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
							Code:    code,
							Message: msg,
							Data: &protocol.ProtocolErrorData{
								RuleID:      "RULE_PATH_BOUNDARY",
								ServerID:    in.ServerID,
								ToolName:    rawToolName,
								Field:       field,
								Remediation: "Ensure target path stays within configured allowed_workspace_roots",
							},
						})
					}
					physPath, perr = sandbox.PreForwardCheckWithOptions(effectiveRoots, cleanPath, sandbox.PathCheckOptions{
						AllowIntraWorkspaceSymlinks:  allowIntraSymlinks,
						AllowIntraWorkspaceHardlinks: !isWriteOp,
						BlockSensitiveWrites:         isWriteOp,
					})
				} else {
					// NEVER percent-decode local tools/call paths: ValidateLocalPath preserves literal filenames.
					cleanPath, _, verr = sandbox.ValidateLocalPath(effectiveRoots, rawPath)
					if verr != nil {
						code, msg := extractProtoErr(verr, protocol.ErrPathTraversalOrSymlink)
						return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
							Code:    code,
							Message: msg,
							Data: &protocol.ProtocolErrorData{
								RuleID:      "RULE_PATH_BOUNDARY",
								ServerID:    in.ServerID,
								ToolName:    rawToolName,
								Field:       field,
								Remediation: "Ensure target path stays within configured allowed_workspace_roots",
							},
						})
					}
					physPath, perr = sandbox.PreForwardCheck(effectiveRoots, rawPath)
				}
				if perr != nil {
					code, msg := extractProtoErr(perr, protocol.ErrPathTraversalOrSymlink)
					return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
						Code:    code,
						Message: msg,
						Data: &protocol.ProtocolErrorData{
							RuleID:      "RULE_PATH_BOUNDARY",
							ServerID:    in.ServerID,
							ToolName:    rawToolName,
							Field:       field,
							Remediation: "Ensure path is not a forbidden symlink, hardlink, or sensitive host file",
						},
					})
				}
				if len(evalRes.PathPrefixes) > 0 {
					if !matchesAnyPathPrefix(evalRes.PathPrefixes, cleanPath) {
						return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
							Code:    protocol.ErrPolicyDenied,
							Message: fmt.Sprintf("policy denied: path %q outside tool path_prefixes", cleanPath),
							Data: &protocol.ProtocolErrorData{
								RuleID:      "RULE_PATH_BOUNDARY",
								ServerID:    in.ServerID,
								ToolName:    rawToolName,
								Field:       field,
								Remediation: "Target path must match declared tool path_prefixes",
							},
						})
					}
				}
				if !isWriteOp && isSensitiveLocalPathOrURIWithProfile(physPath, effectiveProfile) {
					sensitiveReadDetected = true
				}
				checked = append(checked, physPath)
			}
			resolvedPaths[field] = checked
		}
	} else if isGuardedOrObserve && config.IsLocalResourceServer(in.ServerID, in.Server) {
		extractedCommon, perr := extractCommonLocalPathFields(callParams.Arguments)
		if perr != nil {
			return toolsCallPipelineOutput{}, auditFail(perr)
		}
		if len(extractedCommon) > 0 {
			fieldNames := make([]string, 0, len(extractedCommon))
			for field := range extractedCommon {
				fieldNames = append(fieldNames, field)
			}
			sort.Strings(fieldNames)
			resolvedPaths = make(map[string][]string, len(extractedCommon))
			for _, field := range fieldNames {
				rawPaths := extractedCommon[field]
				checked := make([]string, 0, len(rawPaths))
				for _, rawPath := range rawPaths {
					if serr := sandbox.CheckSensitiveHostPath(rawPath); serr != nil {
						code, msg := extractProtoErr(serr, protocol.ErrPathTraversalOrSymlink)
						return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
							Code:    code,
							Message: msg,
							Data: &protocol.ProtocolErrorData{
								RuleID:      "RULE_PATH_BOUNDARY",
								ServerID:    in.ServerID,
								ToolName:    rawToolName,
								Field:       field,
								Remediation: "Access to sensitive host paths is blocked",
							},
						})
					}
					if isWriteOp {
						if werr := sandbox.CheckSensitiveWriteTarget(rawPath); werr != nil {
							code, msg := extractProtoErr(werr, protocol.ErrPathTraversalOrSymlink)
							return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
								Code:    code,
								Message: msg,
								Data: &protocol.ProtocolErrorData{
									RuleID:      "RULE_PATH_BOUNDARY",
									ServerID:    in.ServerID,
									ToolName:    rawToolName,
									Field:       field,
									Remediation: "Writing to sensitive configuration or credential files is blocked",
								},
							})
						}
					}
					if len(effectiveRoots) > 0 {
						var cleanPath string
						var verr error
						if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rawPath)), "file://") {
							cleanPath, _, verr = sandbox.ValidateFileURI(effectiveRoots, rawPath)
						} else {
							cleanPath, verr = sandbox.NormalizeWorkspaceRelativePath(effectiveRoots, workspaceRoot, rawPath)
						}
						if verr != nil {
							code, msg := extractProtoErr(verr, protocol.ErrPathTraversalOrSymlink)
							return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
								Code:    code,
								Message: msg,
								Data: &protocol.ProtocolErrorData{
									RuleID:      "RULE_PATH_BOUNDARY",
									ServerID:    in.ServerID,
									ToolName:    rawToolName,
									Field:       field,
									Remediation: "Ensure target path stays within configured allowed_workspace_roots",
								},
							})
						}
						physPath, perr := sandbox.PreForwardCheckWithOptions(effectiveRoots, cleanPath, sandbox.PathCheckOptions{
							AllowIntraWorkspaceSymlinks:  allowIntraSymlinks,
							AllowIntraWorkspaceHardlinks: !isWriteOp,
							BlockSensitiveWrites:         isWriteOp,
						})
						if perr != nil {
							code, msg := extractProtoErr(perr, protocol.ErrPathTraversalOrSymlink)
							return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
								Code:    code,
								Message: msg,
								Data: &protocol.ProtocolErrorData{
									RuleID:      "RULE_PATH_BOUNDARY",
									ServerID:    in.ServerID,
									ToolName:    rawToolName,
									Field:       field,
									Remediation: "Ensure path is not a forbidden symlink, hardlink, or sensitive host file",
								},
							})
						}
						if !isWriteOp && isSensitiveLocalPathOrURIWithProfile(physPath, effectiveProfile) {
							sensitiveReadDetected = true
						}
						checked = append(checked, physPath)
					} else {
						if !isWriteOp && isSensitiveLocalPathOrURIWithProfile(rawPath, effectiveProfile) {
							sensitiveReadDetected = true
						}
						checked = append(checked, rawPath)
					}
				}
				resolvedPaths[field] = checked
			}
		}
	}

	var forceHITL bool
	decision := "ALLOW"
	if in.Config != nil && in.Config.Security.ClassifierHook.Enabled && in.ClassifierHook != nil {
		var toolCfgPtr *config.AllowToolConfig
		if in.PolicyEngine != nil {
			if tc, ok := in.PolicyEngine.AllowToolConfig(in.ServerID, rawToolName); ok {
				toolCfgPtr = &tc
			}
		}
		outcome := policy.EvaluateClassifierWithTool(ctx, in.ClassifierHook, in.Config.Security.ClassifierHook.TimeoutMs, policy.ClassifyInput{
			ServerID:      in.ServerID,
			SessionID:     in.SessionID,
			ToolName:      rawToolName,
			RiskLevel:     resolvedRiskLevel,
			Tags:          append([]string(nil), resolvedTags...),
			Arguments:     callParams.Arguments,
			FieldRoles:    evalRes.FieldRoles,
			SuppressRules: append([]string(nil), evalRes.SuppressRules...),
		}, toolCfgPtr)
		if !outcome.Allowed && !outcome.EscalateToHITL {
			msg := "policy denied by classifier"
			code := protocol.ErrPolicyDenied
			ruleID := "RULE_CLASSIFIER_DENY"
			if strings.TrimSpace(outcome.Reason) != "" {
				msg = fmt.Sprintf("policy denied by classifier: %s", outcome.Reason)
				lowerReason := strings.ToLower(outcome.Reason)
				if strings.Contains(lowerReason, "ssrf blocked") || strings.Contains(lowerReason, "network_url") {
					code = protocol.ErrSSRFBlocked
					ruleID = "RULE_SSRF_BLOCKED"
				}
			}
			return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    code,
				Message: msg,
				Data: &protocol.ProtocolErrorData{
					RuleID:      ruleID,
					ServerID:    in.ServerID,
					ToolName:    rawToolName,
					Remediation: "Review tool arguments against contextual security rules",
				},
			})
		}
		if outcome.EscalateToHITL {
			forceHITL = true
			if outcome.TimedOut {
				classifierTimedOut = true
			}
		} else if outcome.AuditDecision == "CLASSIFIER_TIMEOUT" {
			classifierTimedOut = true
			decision = "CLASSIFIER_TIMEOUT"
		}
	}

	// Post-Step-4 / Pre-HITL & Pre-Step-7 Inbound Secret Guard (SEC-07).
	forwardRaw := in.RawItem
	if in.Config != nil && (in.Config.Security.BlockInboundSecrets || in.Config.Security.RedactInboundSecrets) && len(bytes.TrimSpace(callParams.Arguments)) > 0 {
		redactor := in.Redactor
		if redactor == nil {
			redactor = policy.NewRedactor(nil, nil)
		}
		redactedArgs, changed, rerr := redactor.RedactJSONAtPath(in.ServerID, in.SessionID, "tools/call", "$.params.arguments", callParams.Arguments)
		if rerr != nil {
			return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrInvalidRequest,
				Message: fmt.Sprintf("failed to scan inbound arguments: %v", rerr),
			})
		}
		if changed {
			if in.Config.Security.BlockInboundSecrets {
				_ = emitAuditRecord(ctx, in.Clients.audit, in.Standalone, ipc.AuditRecord{
					SessionID:         in.SessionID,
					ServerID:          in.ServerID,
					ToolName:          rawToolName,
					ArgsSHA256:        sha256Hex(callParams.Arguments),
					Decision:          "SECRET_LEAK_ATTEMPT",
					ErrorCode:         protocol.ErrPolicyDenied,
					RiskLevel:         resolvedRiskLevel,
					TaintFlags:        taintState.TaintFlags,
					LatencyUs:         time.Since(startTime).Microseconds(),
					ClassifierTimeout: classifierTimedOut,
					OperationName:     "execute_tool",
					ToolCallID:        canonicalIDKey(in.RequestID),
					ReasonCode:        "RULE_INBOUND_SECRET",
					Detail:            "inbound secret detected in tool arguments",
				}, true)
				return toolsCallPipelineOutput{}, &protocol.ProtocolError{
					Code:    protocol.ErrPolicyDenied,
					Message: fmt.Sprintf("policy denied: inbound secret detected in arguments for tool %q", rawToolName),
					Data: &protocol.ProtocolErrorData{
						RuleID:      "RULE_INBOUND_SECRET",
						ServerID:    in.ServerID,
						ToolName:    rawToolName,
						Field:       "arguments",
						Remediation: "Remove literal secrets from arguments or configure server injected_secrets",
					},
				}
			}
			_ = emitAuditRecord(ctx, in.Clients.audit, in.Standalone, ipc.AuditRecord{
				SessionID:         in.SessionID,
				ServerID:          in.ServerID,
				ToolName:          rawToolName,
				ArgsSHA256:        sha256Hex(callParams.Arguments),
				Decision:          "SECRET_LEAK_ATTEMPT",
				ErrorCode:         0,
				RiskLevel:         resolvedRiskLevel,
				TaintFlags:        taintState.TaintFlags,
				LatencyUs:         time.Since(startTime).Microseconds(),
				ClassifierTimeout: classifierTimedOut,
				OperationName:     "execute_tool",
				ToolCallID:        canonicalIDKey(in.RequestID),
				ReasonCode:        "RULE_INBOUND_SECRET",
				Detail:            "inbound secret redacted from tool arguments",
			}, true)
			if len(bytes.TrimSpace(forwardRaw)) > 0 {
				rewrittenArgs, werr := rewriteToolCallParamsArguments(forwardRaw, redactedArgs)
				if werr != nil {
					return toolsCallPipelineOutput{}, auditFail(werr)
				}
				forwardRaw = rewrittenArgs
			}
			callParams.Arguments = redactedArgs
			rawArgsForAudit = redactedArgs
		}
	}

	// Step 5: Scoped Lease Atomic Consumption.
	needsHITL := evalRes.RequireHITL ||
		strings.EqualFold(evalRes.RiskLevel, "high") ||
		strings.EqualFold(evalRes.RiskLevel, "critical") ||
		requireFreshHITL ||
		forceHITL

	leaseConsumed := false
	if needsHITL {
		tainted := requireFreshHITL || forceHITL || taintState.IsTainted() || len(taintState.ActiveTaints) > 0
		if !tainted && in.Clients.lease != nil {
			_, argScopeHash, serr := policy.CanonicalScopeDescriptor(resolvedPaths)
			if serr != nil {
				return toolsCallPipelineOutput{}, auditFail(serr)
			}
			consumed, _, _, lerr := in.Clients.lease.ConsumeScopedLease(
				ctx,
				in.SessionID,
				in.ServerID,
				rawToolName,
				argScopeHash,
				resolvedPaths,
				taintState.TaintEpoch,
			)
			if lerr != nil {
				if in.StrictDaemon && !in.Standalone {
					return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
						Code:    protocol.ErrControlPlaneUnavailable,
						Message: fmt.Sprintf("consume scoped lease failed: %v", lerr),
					})
				}
			} else if consumed {
				leaseConsumed = true
			}
		}
	}

	// Step 6: Out-of-Band HITL (-32013 / -32014).
	if needsHITL && !leaseConsumed {
		if isKilled() {
			return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrKillSwitchActive,
				Message: "kill switch active",
				Data: &protocol.ProtocolErrorData{
					RuleID:   "RULE_KILL_SWITCH",
					ServerID: in.ServerID,
					ToolName: rawToolName,
				},
			})
		}
		if in.HITLApprover == nil && in.Clients.hitl == nil {
			return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrHITLTimeoutOrRejected,
				Message: fmt.Sprintf("tool %q requires HITL approval, but no HITL handler is configured", rawToolName),
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_HITL_REJECTED",
					ServerID:    in.ServerID,
					ToolName:    rawToolName,
					TaintReason: sanitizeAuditDetail(taintState.TaintReason, 160),
					Remediation: "Configure HITL handler or run with daemon control plane",
				},
			})
		}
		if in.SM != nil {
			if serr := in.SM.SetSuspendedHITL(); serr != nil {
				return toolsCallPipelineOutput{}, auditFail(serr)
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
			Taint:         taintState,
			PathArgFields: evalRes.PathArgFields,
			ResolvedPaths: resolvedPaths,
			Arguments:     callParams.Arguments,
			TTLSec:        hitlTimeoutSec,
		})
		if forceHITL {
			card.AllowMultiCallLease = false
			card.SuggestedLeaseScope = nil
		}

		hitlCtx, hitlCancel := context.WithTimeout(ctx, time.Duration(hitlTimeoutSec)*time.Second)
		regID, reqMapKey, alreadyKilled := in.HITLRegistry.registerForRequest(in.SessionID, in.RequestID, hitlCancel)
		if alreadyKilled {
			hitlCancel()
			return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrKillSwitchActive,
				Message: "kill switch active",
				Data: &protocol.ProtocolErrorData{
					RuleID:   "RULE_KILL_SWITCH",
					ServerID: in.ServerID,
					ToolName: rawToolName,
				},
			})
		}
		defer func() {
			in.HITLRegistry.unregister(regID, reqMapKey)
			hitlCancel()
		}()

		if in.HITLApprover != nil {
			cardBytes, merr := json.Marshal(card)
			if merr != nil {
				return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    protocol.ErrHITLTimeoutOrRejected,
					Message: fmt.Sprintf("marshal HITL card: %v", merr),
				})
			}
			approved, aerr := in.HITLApprover.ApproveReverseRequest(hitlCtx, policy.ReverseRequestInfo{
				ServerID:  in.ServerID,
				SessionID: in.SessionID,
				Method:    "tools/call:" + rawToolName,
				Params:    cardBytes,
			})
			if isKilled() {
				return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    protocol.ErrKillSwitchActive,
					Message: "kill switch active",
				})
			}
			if aerr != nil || !approved {
				return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    protocol.ErrHITLTimeoutOrRejected,
					Message: fmt.Sprintf("HITL approval rejected or timed out for tool %q", rawToolName),
					Data: &protocol.ProtocolErrorData{
						RuleID:      "RULE_HITL_REJECTED",
						ServerID:    in.ServerID,
						ToolName:    rawToolName,
						TaintReason: sanitizeAuditDetail(taintState.TaintReason, 160),
						Remediation: "Approve pending HITL request via `wardcage hitl watch` or `wardcage hitl approve <id>`",
					},
				})
			}
		} else {
			approved, hitlDecision, herr := in.Clients.hitl.RequestHITL(hitlCtx, card, hitlTimeoutSec)
			if strings.EqualFold(hitlDecision, "killed") || isKilled() {
				return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    protocol.ErrKillSwitchActive,
					Message: "kill switch active",
				})
			}
			if pe, ok := protocol.AsProtocolError(herr); ok && pe.Code == protocol.ErrKillSwitchActive {
				return toolsCallPipelineOutput{}, auditFail(pe)
			}
			if isNoSubscriberHITL(hitlDecision, herr) {
				return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    protocol.ErrHITLTimeoutOrRejected,
					Message: formatNoSubscriberHITLMessage(card.ApprovalID, herr),
					Data: &protocol.ProtocolErrorData{
						RuleID:      "RULE_HITL_REJECTED",
						ServerID:    in.ServerID,
						ToolName:    rawToolName,
						TaintReason: sanitizeAuditDetail(taintState.TaintReason, 160),
						Remediation: fmt.Sprintf("Run `wardcage hitl watch` or `wardcage hitl approve %s`", card.ApprovalID),
					},
				})
			}
			if herr != nil {
				if in.StrictDaemon && !in.Standalone && errors.Is(herr, ipc.ErrUnavailable) {
					return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
						Code:    protocol.ErrControlPlaneUnavailable,
						Message: fmt.Sprintf("HITL control plane unavailable: %v", herr),
					})
				}
				return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    protocol.ErrHITLTimeoutOrRejected,
					Message: fmt.Sprintf("HITL approval failed or timed out for tool %q: %v", rawToolName, herr),
					Data: &protocol.ProtocolErrorData{
						RuleID:      "RULE_HITL_REJECTED",
						ServerID:    in.ServerID,
						ToolName:    rawToolName,
						TaintReason: sanitizeAuditDetail(taintState.TaintReason, 160),
						Remediation: fmt.Sprintf("Run `wardcage hitl watch` or `wardcage hitl approve %s`", card.ApprovalID),
					},
				})
			}
			if !approved {
				return toolsCallPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    protocol.ErrHITLTimeoutOrRejected,
					Message: fmt.Sprintf("HITL approval denied for tool %q", rawToolName),
					Data: &protocol.ProtocolErrorData{
						RuleID:      "RULE_HITL_REJECTED",
						ServerID:    in.ServerID,
						ToolName:    rawToolName,
						TaintReason: sanitizeAuditDetail(taintState.TaintReason, 160),
						Remediation: fmt.Sprintf("Run `wardcage hitl watch` or `wardcage hitl approve %s`", card.ApprovalID),
					},
				})
			}
		}
		decision = "HITL_APPROVE"
	}

	reasonCode := evalRes.ReasonCode
	if decision == "HITL_APPROVE" {
		reasonCode = "RULE_HITL_APPROVED"
	} else if decision == "CLASSIFIER_TIMEOUT" {
		reasonCode = "RULE_CLASSIFIER_TIMEOUT"
	} else if reasonCode == "" {
		reasonCode = "RULE_ALLOW"
	}
	var detail string
	if evalRes.OpenWorld {
		detail = "openWorldHint=true"
	}

	// Pre-Forward Sync Audit Gate (-32019 Fail-Closed BEFORE Step 7 / downstream forwarding).
	argsSHA256 := sha256Hex(callParams.Arguments)
	preAudited := false
	requiresSyncPreAudit := resolvedRiskLevel == "medium" ||
		resolvedRiskLevel == "high" ||
		resolvedRiskLevel == "critical" ||
		decision == "HITL_APPROVE"

	if requiresSyncPreAudit && !in.Standalone && in.Clients.audit != nil {
		aerr := emitAuditRecord(ctx, in.Clients.audit, in.Standalone, ipc.AuditRecord{
			SessionID:         in.SessionID,
			ServerID:          in.ServerID,
			ToolName:          rawToolName,
			ArgsSHA256:        argsSHA256,
			Decision:          decision,
			ErrorCode:         0,
			RiskLevel:         resolvedRiskLevel,
			TaintFlags:        taintState.TaintFlags,
			LatencyUs:         time.Since(startTime).Microseconds(),
			ClassifierTimeout: classifierTimedOut,
			OperationName:     "execute_tool",
			ToolCallID:        canonicalIDKey(in.RequestID),
			ReasonCode:        reasonCode,
			Detail:            detail,
		}, true)
		if aerr != nil {
			if pe, ok := protocol.AsProtocolError(aerr); ok && pe.Code == protocol.ErrControlPlaneUnavailable && in.StrictDaemon {
				return toolsCallPipelineOutput{}, pe
			}
			return toolsCallPipelineOutput{}, &protocol.ProtocolError{
				Code:    protocol.ErrAuditLedgerUnavailable,
				Message: fmt.Sprintf("audit ledger unavailable: %v", aerr),
			}
		}
		preAudited = true
	}

	// Step 7: M4 Sandbox Execution (Docker when sandbox.mode == "docker").
	if strings.EqualFold(strings.TrimSpace(in.Server.Sandbox.Mode), "docker") {
		if in.Clients.docker == nil {
			err := &protocol.ProtocolError{
				Code:    protocol.ErrControlPlaneUnavailable,
				Message: "docker sandbox client unavailable",
			}
			if !preAudited {
				_ = auditFail(err)
			}
			return toolsCallPipelineOutput{}, err
		}
		if dreq, isDockerCmd, derr := buildDockerExecRequestIfCommand(rawToolName, callParams.Arguments, in.Server, allowedRoots); derr != nil {
			if !preAudited {
				_ = auditFail(derr)
			}
			return toolsCallPipelineOutput{}, derr
		} else if isDockerCmd {
			dres, execErr := in.Clients.docker.ExecDockerSandbox(ctx, in.SessionID, in.ServerID, dreq)
			if execErr != nil {
				err := &protocol.ProtocolError{
					Code:    protocol.ErrControlPlaneUnavailable,
					Message: fmt.Sprintf("docker sandbox execution failed: %v", execErr),
				}
				if !preAudited {
					_ = auditFail(err)
				}
				return toolsCallPipelineOutput{}, err
			}
			if dres != nil && dres.TimedOut {
				err := &protocol.ProtocolError{
					Code:    protocol.ErrPolicyDenied,
					Message: fmt.Sprintf("docker sandbox execution timed out for tool %q", rawToolName),
				}
				if !preAudited {
					_ = auditFail(err)
				}
				return toolsCallPipelineOutput{}, err
			}
			synth, merr := marshalDockerToolResult(dres)
			if merr != nil {
				err := &protocol.ProtocolError{
					Code:    protocol.ErrControlPlaneUnavailable,
					Message: fmt.Sprintf("encode docker sandbox result: %v", merr),
				}
				if !preAudited {
					_ = auditFail(err)
				}
				return toolsCallPipelineOutput{}, err
			}
			emitObservation(decision, resolvedRiskLevel, resolvedTags, resolvedPaths, effectiveRoots, workspaceRoot)
			return toolsCallPipelineOutput{
				SyntheticResult:    synth,
				ToolName:           rawToolName,
				Tags:               append([]string(nil), resolvedTags...),
				RiskLevel:          resolvedRiskLevel,
				Decision:           decision,
				ReasonCode:         reasonCode,
				Detail:             detail,
				ArgsSHA256:         argsSHA256,
				TaintFlags:         taintState.TaintFlags,
				SensitiveRead:      sensitiveReadDetected,
				OpenWorld:          evalRes.OpenWorld,
				ClassifierTimedOut: classifierTimedOut,
				PreAudited:         preAudited,
			}, nil
		}
	}

	if rawToolName != callParams.Name {
		rewritten, rerr := rewriteToolCallParamsName(forwardRaw, rawToolName)
		if rerr != nil {
			if !preAudited {
				_ = auditFail(rerr)
			}
			return toolsCallPipelineOutput{}, rerr
		}
		forwardRaw = rewritten
	}
	emitObservation(decision, resolvedRiskLevel, resolvedTags, resolvedPaths, effectiveRoots, workspaceRoot)
	return toolsCallPipelineOutput{
		ForwardRaw:         forwardRaw,
		ToolName:           rawToolName,
		Tags:               append([]string(nil), resolvedTags...),
		RiskLevel:          resolvedRiskLevel,
		Decision:           decision,
		ReasonCode:         reasonCode,
		Detail:             detail,
		ArgsSHA256:         argsSHA256,
		TaintFlags:         taintState.TaintFlags,
		SensitiveRead:      sensitiveReadDetected,
		OpenWorld:          evalRes.OpenWorld,
		ClassifierTimedOut: classifierTimedOut,
		PreAudited:         preAudited,
	}, nil
}

func isNoSubscriberHITL(decision string, err error) bool {
	if strings.EqualFold(strings.TrimSpace(decision), "no_subscriber") {
		return true
	}
	if err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "no_subscriber") || strings.Contains(lower, "wardcage ui --open") {
			return true
		}
	}
	return false
}

func formatNoSubscriberHITLMessage(approvalID string, err error) string {
	if err != nil && strings.Contains(err.Error(), "wardcage ui --open") {
		return err.Error()
	}
	if strings.TrimSpace(approvalID) != "" {
		return fmt.Sprintf("HITL requires human approval (no console subscriber connected): run 'wardcage ui --open' and retry (approval_id=%s)", approvalID)
	}
	return "HITL requires human approval (no console subscriber connected): run 'wardcage ui --open' and retry"
}

func isWriteToolOp(evalRes *policy.EvalResult, rawToolName string) bool {
	if evalRes != nil {
		for _, tag := range evalRes.Tags {
			switch canonicalRiskTag(tag) {
			case "write_fs", "git_write", "external_write":
				return true
			}
		}
	}
	lower := strings.ToLower(rawToolName)
	for _, tok := range []string{"write", "edit", "patch", "delete", "remove", "mkdir", "rename", "move", "copy", "chmod", "chown", "create", "put", "append"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func resolveEffectiveWorkspaceRoot(cfg *config.Config, srv config.ServerConfig, explicitWorkspace string, serverArgs []string) string {
	if ws := strings.TrimSpace(srv.WorkspaceRoot); ws != "" {
		return filepath.Clean(ws)
	}
	if ws := strings.TrimSpace(explicitWorkspace); ws != "" {
		return filepath.Clean(ws)
	}
	if cfg != nil && cfg.Security.AutoWorkspaceFromArgs && len(serverArgs) > 0 {
		for _, arg := range serverArgs {
			trimmed := strings.TrimSpace(arg)
			if trimmed == "" || strings.HasPrefix(trimmed, "-") {
				continue
			}
			if !filepath.IsAbs(trimmed) {
				continue
			}
			if fi, err := os.Stat(trimmed); err == nil && fi.IsDir() {
				return filepath.Clean(trimmed)
			}
		}
	}
	if cfg != nil && len(cfg.Security.AllowedWorkspaceRoots) == 1 {
		if root := strings.TrimSpace(cfg.Security.AllowedWorkspaceRoots[0]); root != "" {
			return filepath.Clean(root)
		}
	}
	return ""
}

var commonLocalPathKeys = map[string]bool{
	"path":      true,
	"file_path": true,
	"filepath":  true,
	"file":      true,
	"dir":       true,
	"directory": true,
	"target":    true,
	"uri":       true,
	"repo_path": true,
}

func isNonFileURIScheme(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "file://") || strings.HasPrefix(lower, "file:") {
		return false
	}
	if idx := strings.Index(lower, "://"); idx > 0 {
		scheme := lower[:idx]
		valid := true
		for i := 0; i < len(scheme); i++ {
			c := scheme[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
				valid = false
				break
			}
		}
		if valid {
			return true
		}
	}
	return strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "urn:") ||
		strings.HasPrefix(lower, "data:")
}

func extractCommonLocalPathFields(rawArgs json.RawMessage) (map[string][]string, error) {
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var argsMap map[string]any
	if err := json.Unmarshal(trimmed, &argsMap); err != nil || len(argsMap) == 0 {
		return nil, nil
	}
	out := make(map[string][]string)
	for k, v := range argsMap {
		if v == nil || !commonLocalPathKeys[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		isURI := strings.EqualFold(strings.TrimSpace(k), "uri")
		switch tv := v.(type) {
		case string:
			if strings.TrimSpace(tv) == "" {
				return nil, &protocol.ProtocolError{
					Code:    protocol.ErrPathTraversalOrSymlink,
					Message: fmt.Sprintf("path argument %q cannot be empty", k),
				}
			}
			if isURI && isNonFileURIScheme(tv) {
				continue
			}
			out[k] = []string{tv}
		case []any:
			var vals []string
			for idx, elem := range tv {
				s, isStr := elem.(string)
				if !isStr {
					continue
				}
				if strings.TrimSpace(s) == "" {
					return nil, &protocol.ProtocolError{
						Code:    protocol.ErrPathTraversalOrSymlink,
						Message: fmt.Sprintf("path argument %q[%d] cannot be empty", k, idx),
					}
				}
				if isURI && isNonFileURIScheme(s) {
					continue
				}
				vals = append(vals, s)
			}
			if len(vals) > 0 {
				out[k] = vals
			}
		}
	}
	return out, nil
}

func extractSortedArgKeys(rawArgs json.RawMessage) []string {
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var argsMap map[string]any
	if err := json.Unmarshal(trimmed, &argsMap); err != nil || len(argsMap) == 0 {
		return nil
	}
	keys := make([]string, 0, len(argsMap))
	for k := range argsMap {
		if trimmedKey := strings.TrimSpace(k); trimmedKey != "" {
			keys = append(keys, trimmedKey)
		}
	}
	sort.Strings(keys)
	return keys
}

func deriveObservedPathRoots(resolvedPaths map[string][]string, effectiveRoots []string, workspaceRoot string) []string {
	if len(resolvedPaths) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	addRoot := func(r string) {
		clean := filepath.Clean(strings.TrimSpace(r))
		if clean == "" || clean == "." {
			return
		}
		if _, ok := seen[clean]; !ok {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	for _, paths := range resolvedPaths {
		for _, p := range paths {
			matched := false
			for _, root := range effectiveRoots {
				if strings.TrimSpace(root) == "" {
					continue
				}
				if err := policy.CheckSegmentBoundary(root, p); err == nil {
					addRoot(root)
					matched = true
					break
				}
			}
			if !matched {
				if workspaceRoot != "" && policy.CheckSegmentBoundary(workspaceRoot, p) == nil {
					addRoot(workspaceRoot)
				} else {
					addRoot(filepath.Dir(p))
				}
			}
		}
	}
	sort.Strings(out)
	return out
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

	effectiveDockerRoots := allowedRoots
	if len(srv.Sandbox.DockerOptions.AllowedRoots) > 0 {
		effectiveDockerRoots = srv.Sandbox.DockerOptions.AllowedRoots
	}

	workDir := ""
	for _, k := range []string{"work_dir", "workdir", "cwd"} {
		if s, ok := argsMap[k].(string); ok && strings.TrimSpace(s) != "" {
			if len(effectiveDockerRoots) == 0 {
				return ipc.DockerExecRequest{}, true, &protocol.ProtocolError{
					Code:    protocol.ErrPathTraversalOrSymlink,
					Message: "no allowed_workspace_roots configured for docker work_dir",
				}
			}
			cleanWD, _, verr := sandbox.ValidateLocalPath(effectiveDockerRoots, s)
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

	nanoCPUs := srv.Sandbox.DockerOptions.NanoCPUs
	if nanoCPUs == 0 && srv.Sandbox.DockerOptions.CPUs > 0 {
		nanoCPUs = int64(math.Round(srv.Sandbox.DockerOptions.CPUs * 1_000_000_000))
	}

	req := ipc.DockerExecRequest{
		Image:        image,
		Command:      cmdSlice,
		WorkDir:      workDir,
		AllowedRoots: append([]string(nil), effectiveDockerRoots...),
		TimeoutMs:    timeoutMs,
		Network:      srv.Sandbox.DockerOptions.Network,
		MemoryMB:     srv.Sandbox.DockerOptions.MemoryMB,
		Memory:       srv.Sandbox.DockerOptions.Memory,
		PidsLimit:    srv.Sandbox.DockerOptions.PidsLimit,
		NanoCPUs:     nanoCPUs,
		MemorySwap:   srv.Sandbox.DockerOptions.MemorySwap,
		NofileLimit:  srv.Sandbox.DockerOptions.NofileLimit,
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

type resourcesReadPipelineInput struct {
	ServerID              string
	SessionID             string
	Config                *config.Config
	Server                config.ServerConfig
	SM                    *protocol.SessionStateMachine
	Clients               pipelineClients
	HITLApprover          policy.HITLApprover
	HITLRegistry          *hitlCancelRegistry
	LocalTaintCache       *taint.LocalTaintCache
	IsKilled              func() bool
	StrictDaemon          bool
	Standalone            bool
	RequestID             json.RawMessage
	StartTime             time.Time
	RawParams             json.RawMessage
	ResourceDriftBlocked  bool
	ResourceStale         bool
	ResourcePinStatusFn   func(uri string) (status string, driftBlocked bool, stale bool)
	RevalidateResourceFn  func(context.Context) error
	RecheckResourcePinsFn func(context.Context) error
}

type resourcesReadPipelineOutput struct {
	URI        string
	RiskLevel  string
	Decision   string
	ReasonCode string
	Detail     string
	TaintFlags uint32
	ArgsSHA256 string
	PreAudited bool
}

type promptsGetPipelineInput struct {
	ServerID            string
	SessionID           string
	Config              *config.Config
	Server              config.ServerConfig
	SM                  *protocol.SessionStateMachine
	Clients             pipelineClients
	HITLApprover        policy.HITLApprover
	HITLRegistry        *hitlCancelRegistry
	LocalTaintCache     *taint.LocalTaintCache
	IsKilled            func() bool
	StrictDaemon        bool
	Standalone          bool
	RequestID           json.RawMessage
	StartTime           time.Time
	RawParams           json.RawMessage
	PromptDriftBlocked  bool
	PromptStale         bool
	PromptPinStatusFn   func(name string) (status string, driftBlocked bool, stale bool)
	RevalidatePromptFn  func(context.Context) error
	RecheckPromptPinsFn func(context.Context) error
}

type promptsGetPipelineOutput struct {
	PromptName   string
	PromptTaints []string
	RiskLevel    string
	Decision     string
	ReasonCode   string
	Detail       string
	TaintFlags   uint32
	ArgsSHA256   string
	PreAudited   bool
}

// evaluateResourcesReadPipeline enforces Step 1 (Kill Switch), Step 2 (ACTIVE session &
// DRIFT_BLOCKED), Step 4 (file:// Layer 1 path/TOCTOU gate with -32015 BEFORE
// allow_resources -32012), optional session taint & HITL governance, and synchronous
// pre-forward audit (-32019 fail-closed).
//
// Ownership invariant: evaluateResourcesReadPipeline emits recordInboundDenialAudit
// internally on all failures except ErrAuditLedgerUnavailable (-32019). Callers
// (stdio.go, http_proxy.go) MUST NOT double-audit errors returned by this function.
func evaluateResourcesReadPipeline(ctx context.Context, in resourcesReadPipelineInput) (resourcesReadPipelineOutput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	startTime := in.StartTime
	if startTime.IsZero() {
		startTime = time.Now()
	}

	resolvedRiskLevel := "low"
	var currentTaintFlags uint32
	if in.LocalTaintCache != nil {
		if snap, ok := in.LocalTaintCache.GetAt(in.SessionID, time.Now().UnixMilli()); ok {
			currentTaintFlags = snap.TaintFlags
		}
	}
	argsSHA256 := sha256Hex(in.RawParams)

	auditFail := func(err error) error {
		code, _ := extractProtoErr(err, protocol.ErrPolicyDenied)
		if code != protocol.ErrAuditLedgerUnavailable {
			rc, detail := extractReasonCodeAndDetail(err, code)
			recordInboundDenialAuditWithDetail(
				ctx,
				in.Clients.audit,
				in.Standalone,
				in.SessionID,
				in.ServerID,
				"resources/read",
				"resources/read",
				in.RawParams,
				resolvedRiskLevel,
				currentTaintFlags,
				false,
				in.RequestID,
				code,
				rc,
				detail,
				startTime,
			)
		}
		return err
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

	// 1. Kill Switch (-32014) + Session/Drift state check (-32010).
	if isKilled() {
		return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
		})
	}
	if in.SM != nil {
		if err := in.SM.CheckRequestAllowed("resources/read"); err != nil {
			return resourcesReadPipelineOutput{}, auditFail(err)
		}
	}

	checkResourceCatalogState := func() (driftBlocked bool, stale bool) {
		if in.ResourcePinStatusFn != nil {
			_, d, st := in.ResourcePinStatusFn("")
			return d || in.ResourceDriftBlocked, st || in.ResourceStale
		}
		return in.ResourceDriftBlocked, in.ResourceStale
	}
	resDriftBlocked, resStale := checkResourceCatalogState()
	if resDriftBlocked {
		return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrRugPullDetected,
			Message: "resource catalog drift detected",
		})
	}
	if resStale {
		if in.RevalidateResourceFn != nil {
			if err := in.RevalidateResourceFn(ctx); err != nil {
				return resourcesReadPipelineOutput{}, auditFail(err)
			}
		} else {
			return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: "resource catalog is stale; call resources/list to revalidate",
			})
		}
		resDriftBlocked, _ = checkResourceCatalogState()
		if resDriftBlocked {
			return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrRugPullDetected,
				Message: "resource catalog drift detected",
			})
		}
	}

	// 2. Parse & validate non-empty params.uri (-32600).
	if len(bytes.TrimSpace(in.RawParams)) == 0 {
		return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "resources/read requires params object",
		})
	}
	var params struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(in.RawParams, &params); err != nil || strings.TrimSpace(params.URI) == "" {
		return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "resources/read requires non-empty string params.uri",
		})
	}

	uri := params.URI
	if in.ResourcePinStatusFn != nil {
		pinStatus, _, _ := in.ResourcePinStatusFn(uri)
		if pinStatus == scanner.PinStatusPendingTrust && in.RecheckResourcePinsFn != nil {
			if rerr := in.RecheckResourcePinsFn(ctx); rerr != nil {
				return resourcesReadPipelineOutput{}, auditFail(rerr)
			}
			var driftNow bool
			pinStatus, driftNow, _ = in.ResourcePinStatusFn(uri)
			if driftNow {
				return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    protocol.ErrRugPullDetected,
					Message: "resource catalog drift detected",
				})
			}
		}
		switch pinStatus {
		case scanner.PinStatusDriftBlocked:
			return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrRugPullDetected,
				Message: fmt.Sprintf("resource %q on server %q is DRIFT_BLOCKED; run 'wardcage trust --server-id %s --tool %s --force' after reviewing diff", uri, in.ServerID, in.ServerID, "resource:"+uri),
			})
		case scanner.PinStatusPendingTrust:
			return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("resource %q on server %q is PENDING_TRUST; run 'wardcage trust --server-id %s --tool %s' to approve", uri, in.ServerID, in.ServerID, "resource:"+uri),
			})
		}
	}
	var allowedRoots []string
	if in.Config != nil {
		allowedRoots = in.Config.Security.AllowedWorkspaceRoots
	}

	// 3. For file:// URIs, Layer 1 syntax + symlink/TOCTOU PreForwardCheck MUST run BEFORE allow_resources.
	if strings.HasPrefix(strings.ToLower(uri), "file://") {
		cleanPath, _, err := sandbox.ValidateFileURI(allowedRoots, uri)
		if err != nil {
			code, msg := extractProtoErr(err, protocol.ErrPathTraversalOrSymlink)
			return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{Code: code, Message: msg})
		}
		if in.Config != nil && (in.Config.EffectiveProfile() == "guarded" || in.Config.EffectiveProfile() == "observe") {
			if _, err := sandbox.PreForwardCheckWithOptions(allowedRoots, cleanPath, sandbox.PathCheckOptions{
				AllowIntraWorkspaceSymlinks:  in.Config.EffectiveAllowIntraWorkspaceSymlinks(),
				AllowIntraWorkspaceHardlinks: true,
			}); err != nil {
				code, msg := extractProtoErr(err, protocol.ErrPathTraversalOrSymlink)
				return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    code,
					Message: msg,
					Data: &protocol.ProtocolErrorData{
						RuleID:      "RULE_PATH_BOUNDARY",
						ServerID:    in.ServerID,
						ToolName:    "resources/read",
						Field:       "uri",
						Remediation: "Ensure file:// URI stays within configured allowed_workspace_roots",
					},
				})
			}
		} else {
			if _, err := sandbox.PreForwardCheck(allowedRoots, cleanPath); err != nil {
				code, msg := extractProtoErr(err, protocol.ErrPathTraversalOrSymlink)
				return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    code,
					Message: msg,
					Data: &protocol.ProtocolErrorData{
						RuleID:      "RULE_PATH_BOUNDARY",
						ServerID:    in.ServerID,
						ToolName:    "resources/read",
						Field:       "uri",
						Remediation: "Ensure file:// URI stays within configured allowed_workspace_roots",
					},
				})
			}
		}
	}

	// 4. Match allow_resources.
	defaultAction := config.DefaultActionDeny
	if in.Config != nil && in.Config.Security.DefaultAction != "" {
		defaultAction = in.Config.Security.DefaultAction
	}

	matchedAR, matched := matchAllowResource(uri, in.Server.AllowResources)
	if !matched && defaultAction != config.DefaultActionAllow {
		return resourcesReadPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("policy denied: resource URI %q does not match allow_resources", uri),
			Data: &protocol.ProtocolErrorData{
				RuleID:      "RULE_RESOURCE_DENIED",
				ServerID:    in.ServerID,
				ToolName:    "resources/read",
				Field:       "uri",
				Remediation: fmt.Sprintf("Declare matching uri_prefix under servers.%s.allow_resources", in.ServerID),
			},
		})
	}

	// 5. Risk / Taint / HITL governance when require_hitl or risk_level is high/critical.
	resolvedRiskLevel = normalizeAuditRiskLevel(matchedAR.RiskLevel)
	decision := "ALLOW"
	if matchedAR.RequireHitl || resolvedRiskLevel == "high" || resolvedRiskLevel == "critical" {
		taintState, terr := fetchLiveSessionTaint(ctx, in.Clients.taint, in.LocalTaintCache, in.SessionID, in.StrictDaemon, in.Standalone)
		if terr != nil {
			return resourcesReadPipelineOutput{}, auditFail(terr)
		}
		currentTaintFlags = taintState.TaintFlags

		var taintCfg config.TaintPolicyConfig
		if in.Config != nil {
			taintCfg = in.Config.Security.TaintPolicy
		}
		synthEval := &policy.EvalResult{
			Allowed:   true,
			ServerID:  in.ServerID,
			ToolName:  "resources/read",
			RiskLevel: resolvedRiskLevel,
		}
		if _, terr := policy.EvaluateTaintForTool(taintState, taintCfg, synthEval); terr != nil {
			return resourcesReadPipelineOutput{}, auditFail(terr)
		}

		if herr := runNonToolHITLApproval(ctx, nonToolHITLInput{
			ServerID:     in.ServerID,
			SessionID:    in.SessionID,
			Config:       in.Config,
			SM:           in.SM,
			Clients:      in.Clients,
			HITLApprover: in.HITLApprover,
			HITLRegistry: in.HITLRegistry,
			IsKilled:     isKilled,
			StrictDaemon: in.StrictDaemon,
			Standalone:   in.Standalone,
			RequestID:    in.RequestID,
			ToolName:     "resources/read",
			RiskLevel:    resolvedRiskLevel,
			Taint:        taintState,
			RawParams:    in.RawParams,
		}); herr != nil {
			return resourcesReadPipelineOutput{}, auditFail(herr)
		}
		decision = "HITL_APPROVE"
	}

	reasonCode := "RULE_ALLOW"
	if decision == "HITL_APPROVE" {
		reasonCode = "RULE_HITL_APPROVED"
	}

	// 6. Synchronous pre-audit (-32019 fail-closed).
	preAudited := false
	requiresSyncPreAudit := resolvedRiskLevel == "medium" ||
		resolvedRiskLevel == "high" ||
		resolvedRiskLevel == "critical" ||
		decision == "HITL_APPROVE"
	if requiresSyncPreAudit && !in.Standalone && in.Clients.audit != nil {
		if aerr := emitPreForwardSyncAudit(ctx, in.Clients.audit, in.Standalone, in.StrictDaemon, ipc.AuditRecord{
			SessionID:     in.SessionID,
			ServerID:      in.ServerID,
			ToolName:      "resources/read",
			ArgsSHA256:    argsSHA256,
			Decision:      decision,
			ErrorCode:     0,
			RiskLevel:     resolvedRiskLevel,
			TaintFlags:    currentTaintFlags,
			LatencyUs:     time.Since(startTime).Microseconds(),
			OperationName: "resources/read",
			ToolCallID:    canonicalIDKey(in.RequestID),
			ReasonCode:    reasonCode,
		}); aerr != nil {
			return resourcesReadPipelineOutput{}, aerr
		}
		preAudited = true
	}

	return resourcesReadPipelineOutput{
		URI:        uri,
		RiskLevel:  resolvedRiskLevel,
		Decision:   decision,
		ReasonCode: reasonCode,
		TaintFlags: currentTaintFlags,
		ArgsSHA256: argsSHA256,
		PreAudited: preAudited,
	}, nil
}

// evaluatePromptsGetPipeline enforces Step 1 (Kill Switch & DRIFT_BLOCKED),
// Step 2 (params.name validation), and optional allow_prompts allowlist, taint,
// HITL, and synchronous pre-audit (-32019) governance. When len(srv.AllowPrompts) == 0,
// existing M3 backward compatibility is preserved while still enforcing DRIFT_BLOCKED
// (-32010) and Kill Switch (-32014).
//
// Ownership invariant: evaluatePromptsGetPipeline emits recordInboundDenialAudit
// internally on all failures except ErrAuditLedgerUnavailable (-32019). Callers
// (stdio.go, http_proxy.go) MUST NOT double-audit errors returned by this function.
func evaluatePromptsGetPipeline(ctx context.Context, in promptsGetPipelineInput) (promptsGetPipelineOutput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	startTime := in.StartTime
	if startTime.IsZero() {
		startTime = time.Now()
	}

	resolvedRiskLevel := "low"
	var currentTaintFlags uint32
	if in.LocalTaintCache != nil {
		if snap, ok := in.LocalTaintCache.GetAt(in.SessionID, time.Now().UnixMilli()); ok {
			currentTaintFlags = snap.TaintFlags
		}
	}
	argsSHA256 := sha256Hex(in.RawParams)

	auditFail := func(err error) error {
		code, _ := extractProtoErr(err, protocol.ErrPolicyDenied)
		if code != protocol.ErrAuditLedgerUnavailable {
			rc, detail := extractReasonCodeAndDetail(err, code)
			recordInboundDenialAuditWithDetail(
				ctx,
				in.Clients.audit,
				in.Standalone,
				in.SessionID,
				in.ServerID,
				"prompts/get",
				"prompts/get",
				in.RawParams,
				resolvedRiskLevel,
				currentTaintFlags,
				false,
				in.RequestID,
				code,
				rc,
				detail,
				startTime,
			)
		}
		return err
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

	// 1. Kill Switch (-32014) + Session/Drift state check (-32010).
	if isKilled() {
		return promptsGetPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
		})
	}
	if in.SM != nil {
		if err := in.SM.CheckRequestAllowed("prompts/get"); err != nil {
			return promptsGetPipelineOutput{}, auditFail(err)
		}
	}

	checkPromptCatalogState := func() (driftBlocked bool, stale bool) {
		if in.PromptPinStatusFn != nil {
			_, d, st := in.PromptPinStatusFn("")
			return d || in.PromptDriftBlocked, st || in.PromptStale
		}
		return in.PromptDriftBlocked, in.PromptStale
	}
	promptDriftBlocked, promptStale := checkPromptCatalogState()
	if promptDriftBlocked {
		return promptsGetPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrRugPullDetected,
			Message: "prompt catalog drift detected",
		})
	}
	if promptStale {
		if in.RevalidatePromptFn != nil {
			if err := in.RevalidatePromptFn(ctx); err != nil {
				return promptsGetPipelineOutput{}, auditFail(err)
			}
		} else {
			return promptsGetPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: "prompt catalog is stale; call prompts/list to revalidate",
			})
		}
		promptDriftBlocked, _ = checkPromptCatalogState()
		if promptDriftBlocked {
			return promptsGetPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrRugPullDetected,
				Message: "prompt catalog drift detected",
			})
		}
	}

	// 2. Parse & validate non-empty params.name (-32600).
	if len(bytes.TrimSpace(in.RawParams)) == 0 {
		return promptsGetPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "prompts/get requires params object",
		})
	}
	var params struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(in.RawParams, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		return promptsGetPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "prompts/get requires non-empty string params.name",
		})
	}
	promptName := params.Name

	if in.PromptPinStatusFn != nil {
		pinStatus, _, _ := in.PromptPinStatusFn(promptName)
		if pinStatus == scanner.PinStatusPendingTrust && in.RecheckPromptPinsFn != nil {
			if rerr := in.RecheckPromptPinsFn(ctx); rerr != nil {
				return promptsGetPipelineOutput{}, auditFail(rerr)
			}
			var driftNow bool
			pinStatus, driftNow, _ = in.PromptPinStatusFn(promptName)
			if driftNow {
				return promptsGetPipelineOutput{}, auditFail(&protocol.ProtocolError{
					Code:    protocol.ErrRugPullDetected,
					Message: "prompt catalog drift detected",
				})
			}
		}
		switch pinStatus {
		case scanner.PinStatusDriftBlocked:
			return promptsGetPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrRugPullDetected,
				Message: fmt.Sprintf("prompt %q on server %q is DRIFT_BLOCKED; run 'wardcage trust --server-id %s --tool %s --force' after reviewing diff", promptName, in.ServerID, in.ServerID, "prompt:"+promptName),
			})
		case scanner.PinStatusPendingTrust:
			return promptsGetPipelineOutput{}, auditFail(&protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("prompt %q on server %q is PENDING_TRUST; run 'wardcage trust --server-id %s --tool %s' to approve", promptName, in.ServerID, in.ServerID, "prompt:"+promptName),
			})
		}
	}

	// 4. Backward compatibility when allow_prompts is unconfigured.
	if len(in.Server.AllowPrompts) == 0 {
		return promptsGetPipelineOutput{
			PromptName:   promptName,
			PromptTaints: nil,
			RiskLevel:    "low",
			Decision:     "ALLOW",
			TaintFlags:   currentTaintFlags,
			ArgsSHA256:   argsSHA256,
			PreAudited:   false,
		}, nil
	}

	// 3. Enforce allow_prompts matching, risk/taint/HITL, and sync pre-audit.
	defaultAction := config.DefaultActionDeny
	if in.Config != nil && in.Config.Security.DefaultAction != "" {
		defaultAction = in.Config.Security.DefaultAction
	}
	matchedAP, matched := findAllowPromptConfig(in.Server.AllowPrompts, promptName)
	if !matched && defaultAction != config.DefaultActionAllow {
		return promptsGetPipelineOutput{}, auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("policy denied: prompt %q does not match allow_prompts", promptName),
			Data: &protocol.ProtocolErrorData{
				RuleID:      "RULE_PROMPT_DENIED",
				ServerID:    in.ServerID,
				ToolName:    "prompts/get",
				Field:       "name",
				Remediation: fmt.Sprintf("Declare prompt %q under servers.%s.allow_prompts", promptName, in.ServerID),
			},
		})
	}

	resolvedRiskLevel = normalizeAuditRiskLevel(matchedAP.RiskLevel)
	decision := "ALLOW"
	if matchedAP.RequireHitl || resolvedRiskLevel == "high" || resolvedRiskLevel == "critical" {
		taintState, terr := fetchLiveSessionTaint(ctx, in.Clients.taint, in.LocalTaintCache, in.SessionID, in.StrictDaemon, in.Standalone)
		if terr != nil {
			return promptsGetPipelineOutput{}, auditFail(terr)
		}
		currentTaintFlags = taintState.TaintFlags

		var taintCfg config.TaintPolicyConfig
		if in.Config != nil {
			taintCfg = in.Config.Security.TaintPolicy
		}
		synthEval := &policy.EvalResult{
			Allowed:   true,
			ServerID:  in.ServerID,
			ToolName:  "prompts/get",
			RiskLevel: resolvedRiskLevel,
		}
		if _, terr := policy.EvaluateTaintForTool(taintState, taintCfg, synthEval); terr != nil {
			return promptsGetPipelineOutput{}, auditFail(terr)
		}

		if herr := runNonToolHITLApproval(ctx, nonToolHITLInput{
			ServerID:     in.ServerID,
			SessionID:    in.SessionID,
			Config:       in.Config,
			SM:           in.SM,
			Clients:      in.Clients,
			HITLApprover: in.HITLApprover,
			HITLRegistry: in.HITLRegistry,
			IsKilled:     isKilled,
			StrictDaemon: in.StrictDaemon,
			Standalone:   in.Standalone,
			RequestID:    in.RequestID,
			ToolName:     "prompts/get",
			RiskLevel:    resolvedRiskLevel,
			Taint:        taintState,
			RawParams:    in.RawParams,
		}); herr != nil {
			return promptsGetPipelineOutput{}, auditFail(herr)
		}
		decision = "HITL_APPROVE"
	}

	reasonCode := "RULE_ALLOW"
	if decision == "HITL_APPROVE" {
		reasonCode = "RULE_HITL_APPROVED"
	}

	preAudited := false
	requiresSyncPreAudit := resolvedRiskLevel == "medium" ||
		resolvedRiskLevel == "high" ||
		resolvedRiskLevel == "critical" ||
		decision == "HITL_APPROVE"
	if requiresSyncPreAudit && !in.Standalone && in.Clients.audit != nil {
		if aerr := emitPreForwardSyncAudit(ctx, in.Clients.audit, in.Standalone, in.StrictDaemon, ipc.AuditRecord{
			SessionID:     in.SessionID,
			ServerID:      in.ServerID,
			ToolName:      "prompts/get",
			ArgsSHA256:    argsSHA256,
			Decision:      decision,
			ErrorCode:     0,
			RiskLevel:     resolvedRiskLevel,
			TaintFlags:    currentTaintFlags,
			LatencyUs:     time.Since(startTime).Microseconds(),
			OperationName: "prompts/get",
			ToolCallID:    canonicalIDKey(in.RequestID),
			ReasonCode:    reasonCode,
		}); aerr != nil {
			return promptsGetPipelineOutput{}, aerr
		}
		preAudited = true
	}

	var promptTaints []string
	if len(matchedAP.TaintOnRead) > 0 {
		promptTaints = append([]string(nil), matchedAP.TaintOnRead...)
	}
	return promptsGetPipelineOutput{
		PromptName:   promptName,
		PromptTaints: promptTaints,
		RiskLevel:    resolvedRiskLevel,
		Decision:     decision,
		ReasonCode:   reasonCode,
		TaintFlags:   currentTaintFlags,
		ArgsSHA256:   argsSHA256,
		PreAudited:   preAudited,
	}, nil
}

func findAllowPromptConfig(prompts []config.AllowPromptConfig, name string) (config.AllowPromptConfig, bool) {
	for _, p := range prompts {
		if p.Name == name {
			return p, true
		}
	}
	return config.AllowPromptConfig{}, false
}

func fetchLiveSessionTaint(
	ctx context.Context,
	taintClient TaintClient,
	localCache *taint.LocalTaintCache,
	sessionID string,
	strictDaemon bool,
	standalone bool,
) (policy.TaintState, error) {
	if taintClient == nil {
		return policy.TaintState{SessionID: sessionID}, nil
	}
	taintState, terr := taintClient.GetSessionTaint(ctx, sessionID)
	if terr != nil {
		if strictDaemon && !standalone {
			return policy.TaintState{}, &protocol.ProtocolError{
				Code:    protocol.ErrControlPlaneUnavailable,
				Message: fmt.Sprintf("get session taint failed: %v", terr),
			}
		}
		return policy.TaintState{SessionID: sessionID}, nil
	}
	nowMs := time.Now().UnixMilli()
	if localCache != nil {
		if taintState.ExpiresAtMs == 0 {
			if snap, ok := localCache.Get(sessionID); ok && snap.TaintEpoch == taintState.TaintEpoch && snap.ExpiresAtMs > 0 {
				taintState.ExpiresAtMs = snap.ExpiresAtMs
			}
		}
		if taintState.IsTaintedAt(nowMs) {
			localCache.ApplyUpdate(taint.Snapshot{
				SessionID:    taintState.SessionID,
				TaintFlags:   taintState.TaintFlags,
				ActiveTaints: append([]string(nil), taintState.ActiveTaints...),
				TaintEpoch:   taintState.TaintEpoch,
				TaintReason:  taintState.TaintReason,
				ExpiresAtMs:  taintState.ExpiresAtMs,
			})
		}
	}
	if taintState.IsExpiredAt(nowMs) {
		taintState.TaintFlags = 0
		taintState.ActiveTaints = nil
		taintState.TaintReason = ""
	}
	return taintState, nil
}

type nonToolHITLInput struct {
	ServerID     string
	SessionID    string
	Config       *config.Config
	SM           *protocol.SessionStateMachine
	Clients      pipelineClients
	HITLApprover policy.HITLApprover
	HITLRegistry *hitlCancelRegistry
	IsKilled     func() bool
	StrictDaemon bool
	Standalone   bool
	RequestID    json.RawMessage
	ToolName     string
	RiskLevel    string
	Taint        policy.TaintState
	RawParams    json.RawMessage
}

func runNonToolHITLApproval(ctx context.Context, in nonToolHITLInput) error {
	if in.IsKilled != nil && in.IsKilled() {
		return &protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
		}
	}
	if in.HITLApprover == nil && in.Clients.hitl == nil {
		return &protocol.ProtocolError{
			Code:    protocol.ErrHITLTimeoutOrRejected,
			Message: fmt.Sprintf("%s requires HITL approval, but no HITL handler is configured", in.ToolName),
		}
	}
	if in.SM != nil {
		if serr := in.SM.SetSuspendedHITL(); serr != nil {
			return serr
		}
		defer func() { _ = in.SM.ResumeFromHITL() }()
	}

	hitlTimeoutSec := config.DefaultHitlTimeoutSec
	if in.Config != nil && in.Config.Daemon.HitlTimeoutSec > 0 {
		hitlTimeoutSec = in.Config.Daemon.HitlTimeoutSec
	}

	card := policy.BuildSanitizedHITLCard(policy.HITLCardInput{
		SessionID: in.SessionID,
		ServerID:  in.ServerID,
		ToolName:  in.ToolName,
		RiskLevel: in.RiskLevel,
		Taint:     in.Taint,
		Arguments: in.RawParams,
		TTLSec:    hitlTimeoutSec,
	})
	card.AllowMultiCallLease = false
	card.SuggestedLeaseScope = nil

	hitlCtx, hitlCancel := context.WithTimeout(ctx, time.Duration(hitlTimeoutSec)*time.Second)
	regID, reqMapKey, alreadyKilled := in.HITLRegistry.registerForRequest(in.SessionID, in.RequestID, hitlCancel)
	if alreadyKilled {
		hitlCancel()
		return &protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
		}
	}
	defer func() {
		in.HITLRegistry.unregister(regID, reqMapKey)
		hitlCancel()
	}()

	if in.HITLApprover != nil {
		cardBytes, merr := json.Marshal(card)
		if merr != nil {
			return &protocol.ProtocolError{
				Code:    protocol.ErrHITLTimeoutOrRejected,
				Message: fmt.Sprintf("marshal HITL card: %v", merr),
			}
		}
		approved, aerr := in.HITLApprover.ApproveReverseRequest(hitlCtx, policy.ReverseRequestInfo{
			ServerID:  in.ServerID,
			SessionID: in.SessionID,
			Method:    in.ToolName,
			Params:    cardBytes,
		})
		if in.IsKilled != nil && in.IsKilled() {
			return &protocol.ProtocolError{
				Code:    protocol.ErrKillSwitchActive,
				Message: "kill switch active",
			}
		}
		if aerr != nil || !approved {
			return &protocol.ProtocolError{
				Code:    protocol.ErrHITLTimeoutOrRejected,
				Message: fmt.Sprintf("HITL approval rejected or timed out for %s", in.ToolName),
			}
		}
		return nil
	}

	approved, hitlDecision, herr := in.Clients.hitl.RequestHITL(hitlCtx, card, hitlTimeoutSec)
	if strings.EqualFold(hitlDecision, "killed") || (in.IsKilled != nil && in.IsKilled()) {
		return &protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
		}
	}
	if pe, ok := protocol.AsProtocolError(herr); ok && pe.Code == protocol.ErrKillSwitchActive {
		return pe
	}
	if isNoSubscriberHITL(hitlDecision, herr) {
		return &protocol.ProtocolError{
			Code:    protocol.ErrHITLTimeoutOrRejected,
			Message: formatNoSubscriberHITLMessage(card.ApprovalID, herr),
		}
	}
	if herr != nil {
		if in.StrictDaemon && !in.Standalone && errors.Is(herr, ipc.ErrUnavailable) {
			return &protocol.ProtocolError{
				Code:    protocol.ErrControlPlaneUnavailable,
				Message: fmt.Sprintf("HITL control plane unavailable: %v", herr),
			}
		}
		return &protocol.ProtocolError{
			Code:    protocol.ErrHITLTimeoutOrRejected,
			Message: fmt.Sprintf("HITL approval failed or timed out for %s: %v", in.ToolName, herr),
		}
	}
	if !approved {
		return &protocol.ProtocolError{
			Code:    protocol.ErrHITLTimeoutOrRejected,
			Message: fmt.Sprintf("HITL approval denied for %s", in.ToolName),
		}
	}
	return nil
}

func emitPreForwardSyncAudit(
	ctx context.Context,
	auditClient AuditClient,
	standalone bool,
	strictDaemon bool,
	rec ipc.AuditRecord,
) error {
	aerr := emitAuditRecord(ctx, auditClient, standalone, rec, true)
	if aerr != nil {
		if pe, ok := protocol.AsProtocolError(aerr); ok && pe.Code == protocol.ErrControlPlaneUnavailable && strictDaemon {
			return pe
		}
		return &protocol.ProtocolError{
			Code:    protocol.ErrAuditLedgerUnavailable,
			Message: fmt.Sprintf("audit ledger unavailable: %v", aerr),
		}
	}
	return nil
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

func rewriteToolCallParamsArguments(rawItem []byte, redactedArgs json.RawMessage) ([]byte, error) {
	var topObj map[string]json.RawMessage
	if err := json.Unmarshal(rawItem, &topObj); err != nil || topObj == nil {
		return nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "invalid json-rpc request object"}
	}
	var paramsObj map[string]json.RawMessage
	if err := json.Unmarshal(topObj["params"], &paramsObj); err != nil || paramsObj == nil {
		return nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "tools/call params must be an object"}
	}
	trimmedArgs := bytes.TrimSpace(redactedArgs)
	if len(trimmedArgs) == 0 {
		trimmedArgs = []byte("null")
	}
	paramsObj["arguments"] = trimmedArgs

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

type catalogPinState struct {
	mu sync.Mutex

	toolPins        []scanner.PinVerifyInput
	toolStatuses    map[string]string
	toolAnnotations map[string]string
	toolSchemas     map[string]json.RawMessage
	driftGate       *driftRecheckGate

	resVerified          bool
	resListVerified      bool
	resTemplatesVerified bool
	resListStale         bool
	resTemplatesStale    bool
	resDriftBlocked      bool
	resEpoch             uint64
	resPins              []scanner.PinVerifyInput
	resStatuses          map[string]string

	promptVerified     bool
	promptStale        bool
	promptDriftBlocked bool
	promptEpoch        uint64
	promptPins         []scanner.PinVerifyInput
	promptStatuses     map[string]string
}

func newCatalogPinState() *catalogPinState {
	return &catalogPinState{
		toolStatuses:    make(map[string]string),
		toolAnnotations: make(map[string]string),
		toolSchemas:     make(map[string]json.RawMessage),
		driftGate:       newDriftRecheckGate(),
		resStatuses:     make(map[string]string),
		promptStatuses:  make(map[string]string),
	}
}

func (s *catalogPinState) DriftGate() *driftRecheckGate {
	if s == nil {
		return nil
	}
	return s.driftGate
}

func (s *catalogPinState) SetTools(pins []scanner.PinVerifyInput, statuses map[string]string, annotations map[string]string) {
	s.SetToolsWithSchemas(pins, statuses, annotations, nil, false)
}

func (s *catalogPinState) SetToolsWithSchemas(pins []scanner.PinVerifyInput, statuses map[string]string, annotations map[string]string, schemas map[string]json.RawMessage, merge bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !merge {
		s.toolPins = append([]scanner.PinVerifyInput(nil), pins...)
		s.toolStatuses = cloneStringMap(statuses)
		s.toolAnnotations = cloneStringMap(annotations)
		s.toolSchemas = cloneRawMessageMap(schemas)
		return
	}
	idxByName := make(map[string]int, len(s.toolPins))
	for i, p := range s.toolPins {
		idxByName[p.ToolName] = i
	}
	for _, p := range pins {
		if idx, ok := idxByName[p.ToolName]; ok {
			s.toolPins[idx] = p
		} else {
			idxByName[p.ToolName] = len(s.toolPins)
			s.toolPins = append(s.toolPins, p)
		}
	}
	if s.toolStatuses == nil {
		s.toolStatuses = make(map[string]string, len(statuses))
	}
	for k, v := range statuses {
		s.toolStatuses[k] = v
	}
	if s.toolAnnotations == nil {
		s.toolAnnotations = make(map[string]string, len(annotations))
	}
	for k, v := range annotations {
		s.toolAnnotations[k] = v
	}
	if s.toolSchemas == nil {
		s.toolSchemas = make(map[string]json.RawMessage, len(schemas))
	}
	for k, v := range schemas {
		s.toolSchemas[k] = append(json.RawMessage(nil), v...)
	}
}

func (s *catalogPinState) SnapshotSchemasAndAnnotations() (map[string]json.RawMessage, map[string]string) {
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneRawMessageMap(s.toolSchemas), cloneStringMap(s.toolAnnotations)
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneRawMessageMap(in map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(in))
	for k, v := range in {
		out[k] = append(json.RawMessage(nil), v...)
	}
	return out
}

func (s *catalogPinState) ToolPinsCopy() []scanner.PinVerifyInput {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]scanner.PinVerifyInput(nil), s.toolPins...)
}

func (s *catalogPinState) SetToolStatuses(statuses map[string]string) {
	s.mu.Lock()
	s.toolStatuses = statuses
	s.mu.Unlock()
}

func (s *catalogPinState) ToolStatus(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.toolStatuses[name]
}

func (s *catalogPinState) ToolAnnotation(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.toolAnnotations[name]
}

func (s *catalogPinState) ResourceEpoch() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resEpoch
}

func (s *catalogPinState) PromptEpoch() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.promptEpoch
}

func (s *catalogPinState) IsResourceStale() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resListStale || s.resTemplatesStale
}

func (s *catalogPinState) IsResourceMethodStale(method string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if method == "resources/templates/list" {
		return s.resTemplatesStale
	}
	return s.resListStale
}

func (s *catalogPinState) IsResourceDriftBlocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resDriftBlocked
}

func (s *catalogPinState) IsPromptStale() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.promptStale
}

func (s *catalogPinState) IsPromptDriftBlocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.promptDriftBlocked
}

func (s *catalogPinState) OnResourcesListChanged() {
	s.mu.Lock()
	if !s.resDriftBlocked {
		s.resEpoch++
		if s.resListVerified {
			s.resListStale = true
		}
		if s.resTemplatesVerified {
			s.resTemplatesStale = true
		}
	}
	s.mu.Unlock()
}

func (s *catalogPinState) OnPromptsListChanged() {
	s.mu.Lock()
	if !s.promptDriftBlocked {
		s.promptEpoch++
		if s.promptVerified {
			s.promptStale = true
		}
	}
	s.mu.Unlock()
}

func (s *catalogPinState) ResourceCatalogMethods() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var methods []string
	if s.resListVerified || s.resListStale || !s.resTemplatesVerified {
		methods = append(methods, "resources/list")
	}
	if s.resTemplatesVerified || s.resTemplatesStale {
		methods = append(methods, "resources/templates/list")
	}
	if len(methods) == 0 {
		return []string{"resources/list"}
	}
	return methods
}

func (s *catalogPinState) ApplyResourcesList(pins []scanner.PinVerifyInput, statuses map[string]string, drifted, checkEpoch bool, expectedEpoch uint64, allowClearDrift bool) {
	s.ApplyResourcesCatalog("resources/list", pins, statuses, drifted, checkEpoch, expectedEpoch, allowClearDrift)
}

func (s *catalogPinState) ApplyResourcesCatalog(method string, pins []scanner.PinVerifyInput, statuses map[string]string, drifted, checkEpoch bool, expectedEpoch uint64, allowClearDrift bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	isTemplatesMethod := method == "resources/templates/list"
	if isTemplatesMethod {
		s.resTemplatesVerified = true
	} else {
		s.resListVerified = true
	}

	mergePinsAndStatuses := func() {
		hasTemplatePin := false
		for _, p := range pins {
			if strings.HasPrefix(p.ToolName, "resourceTemplate:") {
				hasTemplatePin = true
				break
			}
		}
		keepPrefix := ""
		if isTemplatesMethod {
			keepPrefix = "resource:"
		} else if !hasTemplatePin {
			keepPrefix = "resourceTemplate:"
		}

		mergedPins := make([]scanner.PinVerifyInput, 0, len(s.resPins)+len(pins))
		mergedStatuses := make(map[string]string, len(s.resStatuses)+len(statuses))
		if keepPrefix != "" {
			for _, p := range s.resPins {
				if strings.HasPrefix(p.ToolName, keepPrefix) {
					mergedPins = append(mergedPins, p)
				}
			}
			for k, v := range s.resStatuses {
				if strings.HasPrefix(k, keepPrefix) {
					mergedStatuses[k] = v
				}
			}
		}
		mergedPins = append(mergedPins, pins...)
		for k, v := range statuses {
			mergedStatuses[k] = v
		}
		s.resPins = mergedPins
		s.resStatuses = mergedStatuses
	}

	if drifted {
		s.resDriftBlocked = true
		s.resVerified = true
		if isTemplatesMethod {
			s.resTemplatesStale = false
		} else {
			s.resListStale = false
		}
		if len(pins) > 0 || len(statuses) > 0 {
			mergePinsAndStatuses()
		}
		return
	}
	if s.resDriftBlocked && !allowClearDrift {
		return
	}
	s.resDriftBlocked = false
	s.resVerified = true
	mergePinsAndStatuses()
	stale := checkEpoch && s.resEpoch != expectedEpoch
	if isTemplatesMethod {
		s.resTemplatesStale = stale
	} else {
		s.resListStale = stale
	}
}

func (s *catalogPinState) ApplyPromptsList(pins []scanner.PinVerifyInput, statuses map[string]string, drifted, checkEpoch bool, expectedEpoch uint64, allowClearDrift bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if drifted {
		s.promptDriftBlocked = true
		s.promptVerified = true
		s.promptStale = false
		if len(pins) > 0 {
			s.promptPins = pins
		}
		if len(statuses) > 0 {
			s.promptStatuses = statuses
		}
		return
	}
	if s.promptDriftBlocked && !allowClearDrift {
		return
	}
	s.promptDriftBlocked = false
	s.promptVerified = true
	s.promptPins = pins
	s.promptStatuses = statuses
	if checkEpoch && s.promptEpoch != expectedEpoch {
		s.promptStale = true
	} else {
		s.promptStale = false
	}
}

func (s *catalogPinState) ResourceStatus(uri string) (status string, driftBlocked bool, stale bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return lookupResourcePinStatusLocked(s.resStatuses, uri), s.resDriftBlocked, s.resListStale || s.resTemplatesStale
}

func (s *catalogPinState) PromptStatus(name string) (status string, driftBlocked bool, stale bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if name == "" {
		return "", s.promptDriftBlocked, s.promptStale
	}
	return s.promptStatuses["prompt:"+name], s.promptDriftBlocked, s.promptStale
}

func (s *catalogPinState) RecheckResourcePins(ctx context.Context, pinServerID string, cfg *config.Config, srv config.ServerConfig, pinStore scanner.PinStore) error {
	s.mu.Lock()
	pinsCopy := append([]scanner.PinVerifyInput(nil), s.resPins...)
	s.mu.Unlock()
	if pinStore == nil || len(pinsCopy) == 0 {
		return nil
	}
	statuses, anyDrifted, err := verifyCatalogPinsWithMode(ctx, pinServerID, cfg, srv, pinStore, pinsCopy)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.resStatuses = statuses
	s.resDriftBlocked = anyDrifted
	s.mu.Unlock()
	return nil
}

func (s *catalogPinState) RecheckPromptPins(ctx context.Context, pinServerID string, cfg *config.Config, srv config.ServerConfig, pinStore scanner.PinStore) error {
	s.mu.Lock()
	pinsCopy := append([]scanner.PinVerifyInput(nil), s.promptPins...)
	s.mu.Unlock()
	if pinStore == nil || len(pinsCopy) == 0 {
		return nil
	}
	statuses, anyDrifted, err := verifyCatalogPinsWithMode(ctx, pinServerID, cfg, srv, pinStore, pinsCopy)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.promptStatuses = statuses
	s.promptDriftBlocked = anyDrifted
	s.mu.Unlock()
	return nil
}

func lookupResourcePinStatusLocked(statuses map[string]string, uri string) string {
	if uri == "" || len(statuses) == 0 {
		return ""
	}
	if st, ok := statuses["resource:"+uri]; ok {
		return st
	}
	var keys []string
	for k := range statuses {
		if strings.HasPrefix(k, "resourceTemplate:") {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	best := ""
	for _, k := range keys {
		tmpl := strings.TrimPrefix(k, "resourceTemplate:")
		if !matchURITemplate(tmpl, uri) {
			continue
		}
		st := statuses[k]
		if st == scanner.PinStatusDriftBlocked {
			return st
		}
		if st == scanner.PinStatusPendingTrust {
			best = st
		} else if best == "" {
			best = st
		}
	}
	return best
}

func matchURITemplate(tmpl, uri string) bool {
	if tmpl == "" || uri == "" {
		return false
	}
	if !strings.Contains(tmpl, "{") {
		return tmpl == uri
	}
	var literals []string
	rest := tmpl
	hasNonEmptyLiteral := false
	for {
		openIdx := strings.IndexByte(rest, '{')
		if openIdx < 0 {
			literals = append(literals, rest)
			if rest != "" {
				hasNonEmptyLiteral = true
			}
			break
		}
		lit := rest[:openIdx]
		literals = append(literals, lit)
		if lit != "" {
			hasNonEmptyLiteral = true
		}
		afterOpen := rest[openIdx+1:]
		closeIdx := strings.IndexByte(afterOpen, '}')
		if closeIdx <= 0 || strings.ContainsRune(afterOpen[:closeIdx], '{') {
			return false
		}
		rest = afterOpen[closeIdx+1:]
	}
	if !hasNonEmptyLiteral || len(literals) < 2 {
		return false
	}
	cur := uri
	first := literals[0]
	if !strings.HasPrefix(cur, first) {
		return false
	}
	cur = cur[len(first):]
	last := literals[len(literals)-1]
	if !strings.HasSuffix(cur, last) {
		return false
	}
	cur = cur[:len(cur)-len(last)]
	for i := 1; i < len(literals)-1; i++ {
		mid := literals[i]
		if mid == "" {
			continue
		}
		idx := strings.Index(cur, mid)
		if idx < 0 {
			return false
		}
		cur = cur[idx+len(mid):]
	}
	return true
}

func verifyCatalogPinsWithMode(
	ctx context.Context,
	pinServerID string,
	cfg *config.Config,
	srv config.ServerConfig,
	pinStore scanner.PinStore,
	pins []scanner.PinVerifyInput,
) (map[string]string, bool, error) {
	if pinStore == nil || len(pins) == 0 {
		return map[string]string{}, false, nil
	}
	profile := "strict"
	tofu := srv.TrustOnFirstUse
	if cfg != nil {
		profile = cfg.EffectiveProfile()
		tofu = cfg.EffectiveTrustOnFirstUse(srv)
	}
	var (
		results []scanner.PinVerifyResult
		err     error
	)
	if pStore, ok := pinStore.(scanner.ProfilePinStore); ok {
		results, err = pStore.VerifyBatchWithMode(ctx, pinServerID, tofu, profile, pins)
	} else {
		results, err = pinStore.VerifyBatch(ctx, pinServerID, tofu, pins)
	}
	if err != nil {
		return nil, false, &protocol.ProtocolError{
			Code:    protocol.ErrControlPlaneUnavailable,
			Message: fmt.Sprintf("pin store verify failed: %v", err),
		}
	}
	statuses := make(map[string]string, len(results))
	anyDrifted := false
	for _, rec := range results {
		statuses[rec.ToolName] = rec.Status
		if rec.Drifted || rec.Status == scanner.PinStatusDriftBlocked {
			anyDrifted = true
		}
	}
	return statuses, anyDrifted, nil
}

func validateAndProcessResourceCatalog(
	ctx context.Context,
	serverID string,
	pinServerID string,
	rawResult json.RawMessage,
	cfg *config.Config,
	srv config.ServerConfig,
	pinStore scanner.PinStore,
) ([]scanner.PinVerifyInput, map[string]string, error) {
	if err := validateListScanResult(serverID, "resources/list", rawResult); err != nil {
		return nil, nil, err
	}
	pins, err := scanner.ExtractResourcesListPins(pinServerID, rawResult)
	if err != nil {
		return nil, nil, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: err.Error(),
		}
	}
	statuses, anyDrifted, verr := verifyCatalogPinsWithMode(ctx, pinServerID, cfg, srv, pinStore, pins)
	if verr != nil {
		return nil, nil, verr
	}
	if anyDrifted {
		var drifted []string
		for _, p := range pins {
			if statuses[p.ToolName] == scanner.PinStatusDriftBlocked {
				drifted = append(drifted, p.ToolName)
			}
		}
		return pins, statuses, &protocol.ProtocolError{
			Code:    protocol.ErrRugPullDetected,
			Message: fmt.Sprintf("resource catalog drift detected (DRIFT_BLOCKED): %s", strings.Join(drifted, ", ")),
		}
	}
	return pins, statuses, nil
}

func validateAndProcessPromptCatalog(
	ctx context.Context,
	serverID string,
	pinServerID string,
	rawResult json.RawMessage,
	cfg *config.Config,
	srv config.ServerConfig,
	pinStore scanner.PinStore,
) ([]scanner.PinVerifyInput, map[string]string, error) {
	if err := validateListScanResult(serverID, "prompts/list", rawResult); err != nil {
		return nil, nil, err
	}
	pins, err := scanner.ExtractPromptsListPins(pinServerID, rawResult)
	if err != nil {
		return nil, nil, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: err.Error(),
		}
	}
	statuses, anyDrifted, verr := verifyCatalogPinsWithMode(ctx, pinServerID, cfg, srv, pinStore, pins)
	if verr != nil {
		return nil, nil, verr
	}
	if anyDrifted {
		var drifted []string
		for _, p := range pins {
			if statuses[p.ToolName] == scanner.PinStatusDriftBlocked {
				drifted = append(drifted, p.ToolName)
			}
		}
		return pins, statuses, &protocol.ProtocolError{
			Code:    protocol.ErrRugPullDetected,
			Message: fmt.Sprintf("prompt catalog drift detected (DRIFT_BLOCKED): %s", strings.Join(drifted, ", ")),
		}
	}
	return pins, statuses, nil
}

type resourceCheckPipelineInput struct {
	ServerID     string
	SessionID    string
	Method       string
	Config       *config.Config
	Server       config.ServerConfig
	SM           *protocol.SessionStateMachine
	Clients      pipelineClients
	IsKilled     func() bool
	Standalone   bool
	RequestID    json.RawMessage
	StartTime    time.Time
	RawParams    json.RawMessage
}

func evaluateResourceURIByPolicy(
	ctx context.Context,
	in resourceCheckPipelineInput,
	uri string,
	field string,
	auditFail func(error) error,
) error {
	if strings.TrimSpace(uri) == "" {
		return auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: fmt.Sprintf("%s requires non-empty %s", in.Method, field),
		})
	}
	var allowedRoots []string
	if in.Config != nil {
		allowedRoots = in.Config.Security.AllowedWorkspaceRoots
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(uri)), "file://") {
		cleanPath, _, err := sandbox.ValidateFileURI(allowedRoots, uri)
		if err != nil {
			code, msg := extractProtoErr(err, protocol.ErrPathTraversalOrSymlink)
			return auditFail(&protocol.ProtocolError{
				Code:    code,
				Message: msg,
				Data: &protocol.ProtocolErrorData{
					RuleID:      "RULE_PATH_BOUNDARY",
					ServerID:    in.ServerID,
					ToolName:    in.Method,
					Field:       field,
					Remediation: "Ensure file:// URI stays within configured allowed_workspace_roots",
				},
			})
		}
		if in.Config != nil && (in.Config.EffectiveProfile() == "guarded" || in.Config.EffectiveProfile() == "observe") {
			if _, err := sandbox.PreForwardCheckWithOptions(allowedRoots, cleanPath, sandbox.PathCheckOptions{
				AllowIntraWorkspaceSymlinks:  in.Config.EffectiveAllowIntraWorkspaceSymlinks(),
				AllowIntraWorkspaceHardlinks: true,
			}); err != nil {
				code, msg := extractProtoErr(err, protocol.ErrPathTraversalOrSymlink)
				return auditFail(&protocol.ProtocolError{
					Code:    code,
					Message: msg,
					Data: &protocol.ProtocolErrorData{
						RuleID:      "RULE_PATH_BOUNDARY",
						ServerID:    in.ServerID,
						ToolName:    in.Method,
						Field:       field,
						Remediation: "Ensure file:// URI is not a forbidden symlink or sensitive host file",
					},
				})
			}
		} else {
			if _, err := sandbox.PreForwardCheck(allowedRoots, cleanPath); err != nil {
				code, msg := extractProtoErr(err, protocol.ErrPathTraversalOrSymlink)
				return auditFail(&protocol.ProtocolError{
					Code:    code,
					Message: msg,
					Data: &protocol.ProtocolErrorData{
						RuleID:      "RULE_PATH_BOUNDARY",
						ServerID:    in.ServerID,
						ToolName:    in.Method,
						Field:       field,
						Remediation: "Ensure file:// URI is not a forbidden symlink or sensitive host file",
					},
				})
			}
		}
	}

	defaultAction := config.DefaultActionDeny
	if in.Config != nil && in.Config.Security.DefaultAction != "" {
		defaultAction = in.Config.Security.DefaultAction
	}
	if _, matched := matchAllowResource(uri, in.Server.AllowResources); !matched && defaultAction != config.DefaultActionAllow {
		return auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("policy denied: resource URI %q does not match allow_resources", uri),
			Data: &protocol.ProtocolErrorData{
				RuleID:      "RULE_RESOURCE_DENIED",
				ServerID:    in.ServerID,
				ToolName:    in.Method,
				Field:       field,
				Remediation: fmt.Sprintf("Declare matching uri_prefix under servers.%s.allow_resources", in.ServerID),
			},
		})
	}
	return nil
}

func evaluateResourceSubscriptionPipeline(ctx context.Context, in resourceCheckPipelineInput) error {
	if ctx == nil {
		ctx = context.Background()
	}
	startTime := in.StartTime
	if startTime.IsZero() {
		startTime = time.Now()
	}
	auditFail := func(err error) error {
		code, _ := extractProtoErr(err, protocol.ErrPolicyDenied)
		if code != protocol.ErrAuditLedgerUnavailable {
			rc, detail := extractReasonCodeAndDetail(err, code)
			recordInboundDenialAuditWithDetail(
				ctx, in.Clients.audit, in.Standalone, in.SessionID, in.ServerID,
				in.Method, in.Method, in.RawParams, "low", 0, false,
				in.RequestID, code, rc, detail, startTime,
			)
		}
		return err
	}
	if in.IsKilled != nil && in.IsKilled() || (in.SM != nil && in.SM.SessionState() == protocol.SessionStateKilled) {
		return auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
			Data:    &protocol.ProtocolErrorData{RuleID: "RULE_KILL_SWITCH", ServerID: in.ServerID, ToolName: in.Method},
		})
	}
	if in.SM != nil {
		if err := in.SM.CheckRequestAllowed(in.Method); err != nil {
			return auditFail(err)
		}
	}
	var params struct {
		URI string `json:"uri"`
	}
	if len(bytes.TrimSpace(in.RawParams)) == 0 || json.Unmarshal(in.RawParams, &params) != nil {
		return auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: fmt.Sprintf("%s requires params object with uri", in.Method),
		})
	}
	return evaluateResourceURIByPolicy(ctx, in, params.URI, "uri", auditFail)
}

func evaluateCompletionCompletePipeline(ctx context.Context, in resourceCheckPipelineInput) error {
	if ctx == nil {
		ctx = context.Background()
	}
	startTime := in.StartTime
	if startTime.IsZero() {
		startTime = time.Now()
	}
	auditFail := func(err error) error {
		code, _ := extractProtoErr(err, protocol.ErrPolicyDenied)
		if code != protocol.ErrAuditLedgerUnavailable {
			rc, detail := extractReasonCodeAndDetail(err, code)
			recordInboundDenialAuditWithDetail(
				ctx, in.Clients.audit, in.Standalone, in.SessionID, in.ServerID,
				in.Method, in.Method, in.RawParams, "low", 0, false,
				in.RequestID, code, rc, detail, startTime,
			)
		}
		return err
	}
	if in.IsKilled != nil && in.IsKilled() || (in.SM != nil && in.SM.SessionState() == protocol.SessionStateKilled) {
		return auditFail(&protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
			Data:    &protocol.ProtocolErrorData{RuleID: "RULE_KILL_SWITCH", ServerID: in.ServerID, ToolName: in.Method},
		})
	}
	if in.SM != nil {
		if err := in.SM.CheckRequestAllowed(in.Method); err != nil {
			return auditFail(err)
		}
	}
	var params struct {
		Ref struct {
			Type string `json:"type"`
			URI  string `json:"uri"`
		} `json:"ref"`
	}
	if len(bytes.TrimSpace(in.RawParams)) == 0 || json.Unmarshal(in.RawParams, &params) != nil {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(params.Ref.Type), "ref/resource") {
		return evaluateResourceURIByPolicy(ctx, in, params.Ref.URI, "ref.uri", auditFail)
	}
	return nil
}

// filterRootsListResult 仅保留工作区（allowed_workspace_roots）内的合法 file:// URI。
func filterRootsListResult(rawResult json.RawMessage, allowedRoots []string) json.RawMessage {
	if len(allowedRoots) == 0 || len(bytes.TrimSpace(rawResult)) == 0 {
		return rawResult
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(rawResult, &obj); err != nil || obj == nil {
		return rawResult
	}
	rootsRaw, ok := obj["roots"]
	if !ok {
		return rawResult
	}
	var items []json.RawMessage
	if err := json.Unmarshal(rootsRaw, &items); err != nil {
		return rawResult
	}
	filtered := make([]json.RawMessage, 0, len(items))
	for _, it := range items {
		var entry struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(it, &entry); err != nil {
			continue
		}
		if _, _, verr := sandbox.ValidateFileURI(allowedRoots, entry.URI); verr == nil {
			filtered = append(filtered, it)
		}
	}
	rootsBytes, err := encodeJSONCompact(filtered)
	if err != nil {
		return rawResult
	}
	obj["roots"] = rootsBytes
	out, err := encodeJSONCompact(obj)
	if err != nil {
		return rawResult
	}
	return out
}

func marshalProtoErrorResponse(id json.RawMessage, err error, fallbackCode int) ([]byte, error) {
	if pe, ok := protocol.AsProtocolError(err); ok {
		return protocol.MarshalErrorResponseWithData(id, pe.Code, pe.Message, pe.Data)
	}
	msg := "unknown error"
	if err != nil {
		msg = err.Error()
	}
	return protocol.MarshalErrorResponse(id, fallbackCode, msg)
}

func extractParamsCursor(rawParams json.RawMessage) string {
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}
	var p struct {
		Cursor string `json:"cursor"`
	}
	if json.Unmarshal(trimmed, &p) != nil {
		return ""
	}
	return strings.TrimSpace(p.Cursor)
}

func extractNextCursor(rawResult json.RawMessage) string {
	trimmed := bytes.TrimSpace(rawResult)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}
	var res struct {
		NextCursor string `json:"nextCursor"`
	}
	if json.Unmarshal(trimmed, &res) != nil {
		return ""
	}
	return strings.TrimSpace(res.NextCursor)
}

func mergePaginatedToolsResults(pages []json.RawMessage) (json.RawMessage, error) {
	if len(pages) == 0 {
		return nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "empty tools/list pages"}
	}
	if len(pages) == 1 {
		return pages[0], nil
	}
	var firstObj map[string]json.RawMessage
	if err := json.Unmarshal(pages[0], &firstObj); err != nil || firstObj == nil {
		return nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "tools/list result must be a JSON object"}
	}
	delete(firstObj, "nextCursor")

	var mergedTools []json.RawMessage
	for _, page := range pages {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(page, &obj); err != nil || obj == nil {
			return nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "tools/list page result must be a JSON object"}
		}
		if toolsRaw, ok := obj["tools"]; ok {
			var arr []json.RawMessage
			if err := json.Unmarshal(toolsRaw, &arr); err != nil || arr == nil {
				return nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "tools/list page result.tools must be an array"}
			}
			mergedTools = append(mergedTools, arr...)
		}
	}
	if mergedTools == nil {
		mergedTools = []json.RawMessage{}
	}
	toolsBytes, err := encodeJSONCompact(mergedTools)
	if err != nil {
		return nil, err
	}
	firstObj["tools"] = toolsBytes
	return encodeJSONCompact(firstObj)
}
