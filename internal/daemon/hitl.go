package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/dockersandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

const (
	defaultHITLTTLSec     = 60
	defaultLeaseTTLSec    = 300
	sseSubscriberBufSize  = 64
)

type taintTracker struct {
	mu       sync.Mutex
	sessions map[string]ipc.TaintState
}

func newTaintTracker() *taintTracker {
	return &taintTracker{
		sessions: make(map[string]ipc.TaintState),
	}
}

func cloneTaintState(st ipc.TaintState) ipc.TaintState {
	out := st
	if st.ActiveTaints != nil {
		out.ActiveTaints = append([]string(nil), st.ActiveTaints...)
	} else {
		out.ActiveTaints = []string{}
	}
	return out
}

func (t *taintTracker) Get(sessionID string) ipc.TaintState {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.sessions[sessionID]; ok {
		return cloneTaintState(st)
	}
	return ipc.TaintState{
		SessionID:    sessionID,
		ActiveTaints: []string{},
	}
}

func (t *taintTracker) Set(sessionID string, addFlags uint32, addTaints []string, reason string, clear bool) ipc.TaintState {
	t.mu.Lock()
	defer t.mu.Unlock()

	st := t.sessions[sessionID]
	st.SessionID = sessionID
	st.TaintEpoch++

	if clear {
		st.TaintFlags = 0
		st.ActiveTaints = []string{}
		st.TaintReason = policy.SanitizeCardString(reason)
	} else {
		st.TaintFlags |= addFlags
		merged := make([]string, 0, len(st.ActiveTaints)+len(addTaints))
		merged = append(merged, st.ActiveTaints...)
		merged = append(merged, addTaints...)
		st.ActiveTaints = policy.ActiveTaintNames(policy.TaintState{
			SessionID:    sessionID,
			TaintFlags:   st.TaintFlags,
			ActiveTaints: merged,
			TaintEpoch:   st.TaintEpoch,
		})
		if sanitizedReason := policy.SanitizeCardString(reason); sanitizedReason != "" {
			st.TaintReason = sanitizedReason
		}
	}

	t.sessions[sessionID] = st
	return cloneTaintState(st)
}

func (t *taintTracker) ClearWithAudit(sessionID, reason string, auditFn func(next ipc.TaintState) error) (ipc.TaintState, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	st := t.sessions[sessionID]
	st.SessionID = sessionID
	st.TaintEpoch++
	st.TaintFlags = 0
	st.ActiveTaints = []string{}
	st.TaintReason = policy.SanitizeCardString(reason)

	next := cloneTaintState(st)
	if auditFn != nil {
		if err := auditFn(next); err != nil {
			return ipc.TaintState{}, err
		}
	}

	t.sessions[sessionID] = st
	return next, nil
}

type sseEvent struct {
	Event string
	Data  []byte
}

type hitlWaitResult struct {
	Approved          bool
	Decision          string
	EffectiveMaxCalls int
	Killed            bool
	LeaseID           string
	RemainingCalls    int
}

type hitlPending struct {
	card      ipc.HITLCard
	ch        chan hitlWaitResult
	resolving bool
	resolved  bool
}

type hitlBroker struct {
	mu        sync.Mutex
	killed    bool
	pending   map[string]*hitlPending
	subs      map[uint64]chan sseEvent
	nextSubID uint64
	subNotify chan struct{}
}

func newHITLBroker() *hitlBroker {
	return &hitlBroker{
		pending:   make(map[string]*hitlPending),
		subs:      make(map[uint64]chan sseEvent),
		subNotify: make(chan struct{}),
	}
}

func generateHITLApprovalID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("hitl_%d", time.Now().UnixNano())
	}
	return "hitl_" + hex.EncodeToString(raw[:])
}

func cloneHITLCard(c ipc.HITLCard) ipc.HITLCard {
	out := c
	if c.ActiveTaints != nil {
		out.ActiveTaints = append([]string(nil), c.ActiveTaints...)
	} else {
		out.ActiveTaints = []string{}
	}
	if len(c.NormalizedArgs.ResolvedPaths) > 0 {
		out.NormalizedArgs.ResolvedPaths = cloneScopeMap(c.NormalizedArgs.ResolvedPaths)
	}
	if c.NormalizedArgs.ContentBytes != nil {
		v := *c.NormalizedArgs.ContentBytes
		out.NormalizedArgs.ContentBytes = &v
	}
	if len(c.NormalizedArgs.SafeSummary) > 0 {
		out.NormalizedArgs.SafeSummary = make(map[string]string, len(c.NormalizedArgs.SafeSummary))
		for k, v := range c.NormalizedArgs.SafeSummary {
			out.NormalizedArgs.SafeSummary[k] = v
		}
	}
	if len(c.SuggestedLeaseScope) > 0 {
		out.SuggestedLeaseScope = cloneScopeMap(c.SuggestedLeaseScope)
	}
	return out
}

func cloneScopeMap(src map[string][]string) map[string][]string {
	if src == nil {
		return nil
	}
	out := make(map[string][]string, len(src))
	for k, vals := range src {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

func (b *hitlBroker) broadcastLocked(eventName string, payload any) {
	if len(b.subs) == 0 {
		return
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	ev := sseEvent{
		Event: eventName,
		Data:  data,
	}
	for _, ch := range b.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (b *hitlBroker) pendingCardsLocked() []ipc.HITLCard {
	cards := make([]ipc.HITLCard, 0, len(b.pending))
	for _, p := range b.pending {
		if !p.resolved {
			cards = append(cards, cloneHITLCard(p.card))
		}
	}
	sort.Slice(cards, func(i, j int) bool {
		if cards[i].CreatedAtMs != cards[j].CreatedAtMs {
			return cards[i].CreatedAtMs < cards[j].CreatedAtMs
		}
		return cards[i].ApprovalID < cards[j].ApprovalID
	})
	return cards
}

func (b *hitlBroker) PendingCards() []ipc.HITLCard {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pendingCardsLocked()
}

func (b *hitlBroker) SubscriberCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}

func (b *hitlBroker) ResumeKilled() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.killed = false
}

func (b *hitlBroker) Subscribe() ([]ipc.HITLCard, <-chan sseEvent, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.nextSubID++
	subID := b.nextSubID
	ch := make(chan sseEvent, sseSubscriberBufSize)
	b.subs[subID] = ch
	if b.subNotify != nil {
		close(b.subNotify)
	}
	b.subNotify = make(chan struct{})

	snapshot := b.pendingCardsLocked()
	unsub := func() {
		b.mu.Lock()
		if existing, ok := b.subs[subID]; ok {
			delete(b.subs, subID)
			close(existing)
		}
		b.mu.Unlock()
	}
	return snapshot, ch, unsub
}

func (b *hitlBroker) SubmitAndWait(ctx context.Context, shutdownCh <-chan struct{}, card ipc.HITLCard, timeoutSec int) (hitlWaitResult, error) {
	return b.SubmitAndWaitWithNoSub(ctx, shutdownCh, card, timeoutSec, 0)
}

func (b *hitlBroker) SubmitAndWaitWithNoSub(ctx context.Context, shutdownCh <-chan struct{}, card ipc.HITLCard, timeoutSec int, noSubWait time.Duration) (hitlWaitResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeoutSec <= 0 {
		timeoutSec = defaultHITLTTLSec
	}

	normalized := cloneHITLCard(card)
	normalized.ApprovalID = strings.TrimSpace(normalized.ApprovalID)
	if normalized.ApprovalID == "" {
		normalized.ApprovalID = generateHITLApprovalID()
	}
	nowMs := time.Now().UnixMilli()
	if normalized.CreatedAtMs <= 0 {
		normalized.CreatedAtMs = nowMs
	}
	if normalized.ExpiresAtMs <= normalized.CreatedAtMs {
		normalized.ExpiresAtMs = normalized.CreatedAtMs + int64(timeoutSec)*1000
	}
	if len(normalized.ActiveTaints) > 0 {
		normalized.AllowMultiCallLease = false
		normalized.SuggestedLeaseScope = nil
	}

	entry := &hitlPending{
		card: normalized,
		ch:   make(chan hitlWaitResult, 1),
	}

	b.mu.Lock()
	if b.killed {
		b.mu.Unlock()
		return hitlWaitResult{
			Approved:          false,
			Decision:          "killed",
			EffectiveMaxCalls: 0,
			Killed:            true,
		}, nil
	}
	if _, exists := b.pending[normalized.ApprovalID]; exists {
		b.mu.Unlock()
		return hitlWaitResult{}, fmt.Errorf("duplicate hitl approval_id %q", normalized.ApprovalID)
	}
	b.pending[normalized.ApprovalID] = entry
	hasSub := len(b.subs) > 0
	subCh := b.subNotify
	b.broadcastLocked("hitl_request", normalized)
	b.mu.Unlock()

	timer := time.NewTimer(time.Duration(timeoutSec) * time.Second)
	defer timer.Stop()

	var noSubTimer *time.Timer
	var noSubC <-chan time.Time
	if noSubWait > 0 && !hasSub {
		noSubTimer = time.NewTimer(noSubWait)
		defer noSubTimer.Stop()
		noSubC = noSubTimer.C
	} else {
		subCh = nil
	}

	for {
		select {
		case res := <-entry.ch:
			return res, nil

		case <-subCh:
			if noSubTimer != nil {
				noSubTimer.Stop()
			}
			noSubC = nil
			subCh = nil

		case <-noSubC:
			noSubC = nil
			if b.SubscriberCount() > 0 {
				continue
			}
			if res, ok := b.finishEntry(normalized.ApprovalID, entry, hitlWaitResult{
				Approved:          false,
				Decision:          "no_subscriber",
				EffectiveMaxCalls: 0,
			}); ok {
				return res, nil
			}
			return <-entry.ch, nil

		case <-timer.C:
			if res, ok := b.finishEntry(normalized.ApprovalID, entry, hitlWaitResult{
				Approved:          false,
				Decision:          "timeout",
				EffectiveMaxCalls: 0,
			}); ok {
				return res, nil
			}
			return <-entry.ch, nil

		case <-shutdownCh:
			if res, ok := b.finishEntry(normalized.ApprovalID, entry, hitlWaitResult{
				Approved:          false,
				Decision:          "killed",
				EffectiveMaxCalls: 0,
				Killed:            true,
			}); ok {
				return res, nil
			}
			return <-entry.ch, nil

		case <-ctx.Done():
			if _, ok := b.finishEntry(normalized.ApprovalID, entry, hitlWaitResult{
				Approved:          false,
				Decision:          "canceled",
				EffectiveMaxCalls: 0,
			}); ok {
				return hitlWaitResult{}, ctx.Err()
			}
			return <-entry.ch, nil
		}
	}
}

func (b *hitlBroker) finishEntry(approvalID string, entry *hitlPending, res hitlWaitResult) (hitlWaitResult, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if entry.resolved {
		return hitlWaitResult{}, false
	}
	entry.resolved = true
	entry.resolving = false
	delete(b.pending, approvalID)
	entry.ch <- res
	b.broadcastLocked("hitl_resolved", map[string]any{
		"approval_id": approvalID,
		"decision":    res.Decision,
		"approved":    res.Approved,
		"killed":      res.Killed,
	})
	return res, true
}

func (b *hitlBroker) beginResolve(approvalID string) (ipc.HITLCard, *hitlPending, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	p, ok := b.pending[approvalID]
	if !ok || p.resolved || p.resolving {
		return ipc.HITLCard{}, nil, false
	}
	p.resolving = true
	return cloneHITLCard(p.card), p, true
}

func (b *hitlBroker) abortResolve(p *hitlPending) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !p.resolved {
		p.resolving = false
	}
}

func (b *hitlBroker) commitResolve(approvalID string, p *hitlPending, res hitlWaitResult) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p.resolved {
		return false
	}
	p.resolved = true
	p.resolving = false
	delete(b.pending, approvalID)
	p.ch <- res
	b.broadcastLocked("hitl_resolved", map[string]any{
		"approval_id":         approvalID,
		"decision":            res.Decision,
		"approved":            res.Approved,
		"effective_max_calls": res.EffectiveMaxCalls,
		"lease_id":            res.LeaseID,
		"remaining_calls":     res.RemainingCalls,
	})
	return true
}

func (b *hitlBroker) CancelAllKilled() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.killed = true
	for id, p := range b.pending {
		if p.resolved {
			continue
		}
		p.resolved = true
		p.resolving = false
		p.ch <- hitlWaitResult{
			Approved:          false,
			Decision:          "killed",
			EffectiveMaxCalls: 0,
			Killed:            true,
		}
		b.broadcastLocked("hitl_resolved", map[string]any{
			"approval_id": id,
			"decision":    "killed",
			"approved":    false,
			"killed":      true,
		})
	}
	clear(b.pending)
}

// ConsumeScopedLease attempts to atomically consume one call from an active scoped lease.
// It first attempts an exact argScopeHash lookup and falls back to segment-boundary scope
// matching across active candidate leases for the same (session, server, tool, taintEpoch).
func (d *Daemon) ConsumeScopedLease(ctx context.Context, sessionID, serverID, toolName, argScopeHash string, resolvedPaths map[string][]string, taintEpoch int64) (consumed bool, leaseID string, remainingCalls int, err error) {
	if d == nil {
		return false, "", 0, errors.New("daemon: nil daemon")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sessionID = strings.TrimSpace(sessionID)
	serverID = strings.TrimSpace(serverID)
	toolName = strings.TrimSpace(toolName)
	argScopeHash = strings.TrimSpace(argScopeHash)
	if sessionID == "" || serverID == "" || toolName == "" {
		return false, "", 0, errors.New("daemon: session_id, server_id, and tool_name are required")
	}
	if d.IsKilled() {
		return false, "", 0, nil
	}

	st := d.getStore()
	if st == nil {
		return false, "", 0, errors.New("daemon: lease store unavailable")
	}

	taint := d.taint.Get(sessionID)
	if taint.TaintFlags != 0 || len(taint.ActiveTaints) > 0 {
		return false, "", 0, nil
	}
	effectiveEpoch := taintEpoch
	if taint.TaintEpoch > effectiveEpoch {
		effectiveEpoch = taint.TaintEpoch
	}

	if argScopeHash == "" && len(resolvedPaths) > 0 {
		if _, computedHash, cerr := policy.CanonicalScopeDescriptor(resolvedPaths); cerr == nil {
			argScopeHash = computedHash
		}
	}

	nowMs := time.Now().UnixMilli()
	if argScopeHash != "" {
		lid, rem, ok, cerr := st.ConsumeScopedLease(ctx, sessionID, serverID, toolName, argScopeHash, nowMs, effectiveEpoch)
		if cerr != nil {
			return false, "", 0, cerr
		}
		if ok {
			return true, lid, rem, nil
		}
	}

	if len(resolvedPaths) == 0 {
		return false, "", 0, nil
	}

	candidates, err := st.FindActiveLeasesForTool(ctx, sessionID, serverID, toolName, nowMs, effectiveEpoch)
	if err != nil {
		return false, "", 0, err
	}
	for _, cand := range candidates {
		if !policy.MatchesLeaseScope(cand.ScopeDescJSON, resolvedPaths) {
			continue
		}
		rem, ok, cerr := st.ConsumeScopedLeaseByID(ctx, cand.LeaseID, nowMs, effectiveEpoch)
		if cerr != nil {
			return false, "", 0, cerr
		}
		if ok {
			return true, cand.LeaseID, rem, nil
		}
	}
	return false, "", 0, nil
}

// RequestHITL submits an out-of-band approval card to the Web console SSE stream and waits
// until an operator resolves it, timeoutSec elapses, or the global kill switch activates.
func (d *Daemon) RequestHITL(ctx context.Context, card ipc.HITLCard, timeoutSec int) (*ipc.Response, error) {
	if d == nil {
		return nil, errors.New("daemon: nil daemon")
	}
	if strings.TrimSpace(card.SessionID) == "" || strings.TrimSpace(card.ServerID) == "" || strings.TrimSpace(card.ToolName) == "" {
		return nil, errors.New("daemon: hitl card requires session_id, server_id, and tool_name")
	}
	if timeoutSec <= 0 {
		if d.cfg != nil && d.cfg.Daemon.HitlTimeoutSec > 0 {
			timeoutSec = d.cfg.Daemon.HitlTimeoutSec
		} else {
			timeoutSec = defaultHITLTTLSec
		}
	}
	if strings.TrimSpace(card.ApprovalID) == "" {
		card.ApprovalID = generateHITLApprovalID()
	}
	if d.IsKilled() {
		return &ipc.Response{
			OK:                true,
			Approved:          false,
			Decision:          "killed",
			Killed:            true,
			ApprovalID:        card.ApprovalID,
			EffectiveMaxCalls: 0,
		}, nil
	}

	var noSubWait time.Duration
	if d.hitl.SubscriberCount() == 0 {
		noSubWait = d.effectiveNoSubWaitTimeout(timeoutSec)
	}

	res, err := d.hitl.SubmitAndWaitWithNoSub(ctx, d.shutdownCh, card, timeoutSec, noSubWait)
	if err != nil {
		return nil, err
	}
	resp := &ipc.Response{
		OK:                true,
		Approved:          res.Approved,
		Decision:          res.Decision,
		Killed:            res.Killed,
		ApprovalID:        card.ApprovalID,
		EffectiveMaxCalls: res.EffectiveMaxCalls,
		LeaseID:           res.LeaseID,
		RemainingCalls:    res.RemainingCalls,
	}
	if res.Decision == "no_subscriber" {
		resp.Error = fmt.Sprintf("HITL requires human approval (no console subscriber connected): run 'wardcage ui --open' and retry (approval_id=%s)", card.ApprovalID)
	}
	return resp, nil
}

// ExecDockerSandbox executes a command inside a hardened ephemeral Layer 3 Docker container.
func (d *Daemon) ExecDockerSandbox(ctx context.Context, sessionID, serverID string, req ipc.DockerExecRequest) (*ipc.DockerExecResult, error) {
	if d == nil {
		return nil, errors.New("daemon: nil daemon")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if d.IsKilled() {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "ERR_KILL_SWITCH_ACTIVE: global kill switch active",
		}
	}
	if len(req.Command) == 0 || strings.TrimSpace(req.Command[0]) == "" {
		return nil, errors.New("daemon: docker_request.command must be non-empty")
	}

	runner, err := d.getOrCreateDockerRunner()
	if err != nil {
		return nil, err
	}

	var allowedRoots []string
	if len(req.AllowedRoots) > 0 {
		allowedRoots = append([]string(nil), req.AllowedRoots...)
	} else if d.cfg != nil && len(d.cfg.Security.AllowedWorkspaceRoots) > 0 {
		allowedRoots = append([]string(nil), d.cfg.Security.AllowedWorkspaceRoots...)
	}

	var dockerOpts config.DockerOptionsConfig
	if d.cfg != nil {
		if srvCfg, ok := d.cfg.Servers[serverID]; ok {
			dockerOpts = srvCfg.Sandbox.DockerOptions
		}
	}

	sbReq := dockersandbox.SandboxRequest{
		Image:         req.Image,
		Command:       req.Command,
		Env:           req.Env,
		WorkDir:       req.WorkDir,
		AllowedRoots:  allowedRoots,
		TimeoutMs:     req.TimeoutMs,
		ReadOnlyRoot:  req.ReadOnlyRoot,
		Network:       req.Network,
		MemoryMB:      req.MemoryMB,
		Memory:        req.Memory,
		PidsLimit:     req.PidsLimit,
		DockerOptions: dockerOpts,
	}

	res, err := runner.Run(ctx, sbReq)
	if err != nil {
		return nil, err
	}
	return &ipc.DockerExecResult{
		ExitCode:    res.ExitCode,
		Stdout:      res.Stdout,
		Stderr:      res.Stderr,
		ContainerID: res.ContainerID,
		TimedOut:    res.TimedOut,
		DurationMs:  res.DurationMs,
	}, nil
}

func (d *Daemon) getOrCreateDockerRunner() (*dockersandbox.Runner, error) {
	d.dockerMu.Lock()
	defer d.dockerMu.Unlock()

	if d.dockerRunner != nil {
		return d.dockerRunner, nil
	}
	client, err := dockersandbox.NewClient("")
	if err != nil {
		return nil, err
	}
	d.dockerClient = client
	d.dockerRunner = dockersandbox.NewRunner(client)
	return d.dockerRunner, nil
}

// GetSessionTaint returns the current taint state and epoch for sessionID.
func (d *Daemon) GetSessionTaint(ctx context.Context, sessionID string) (ipc.TaintState, error) {
	if d == nil {
		return ipc.TaintState{}, errors.New("daemon: nil daemon")
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return ipc.TaintState{}, errors.New("daemon: session_id is required")
	}
	return d.taint.Get(sessionID), nil
}

// SetSessionTaint sets or clears taint state for sessionID, monotonically increments taint_epoch,
// and broadcasts taint_updated to all subscribed IPC clients.
// Clearing taint requires synchronous TAINT_CLEARED persistence in audit_ledger (fail-closed).
func (d *Daemon) SetSessionTaint(ctx context.Context, sessionID string, addFlags uint32, addTaints []string, reason string, clear bool) (ipc.TaintState, error) {
	if d == nil {
		return ipc.TaintState{}, errors.New("daemon: nil daemon")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return ipc.TaintState{}, errors.New("daemon: session_id is required")
	}

	var ts ipc.TaintState
	if clear {
		if d.getAuditWriter() != nil {
			var err error
			ts, err = d.taint.ClearWithAudit(sessionID, reason, func(next ipc.TaintState) error {
				_, _, rerr := d.RecordAudit(ctx, ipc.AuditRecord{
					TimestampUTC:  time.Now().UTC().Format(time.RFC3339Nano),
					SessionID:     next.SessionID,
					ServerID:      "daemon",
					ToolName:      "clear-taint",
					Decision:      store.DecisionTaintCleared,
					RiskLevel:     "high",
					TaintFlags:    0,
					OperationName: "clear_taint",
				}, true)
				return rerr
			})
			if err != nil {
				return ipc.TaintState{}, err
			}
		} else {
			ts = d.taint.Set(sessionID, 0, nil, reason, true)
		}
	} else {
		ts = d.taint.Set(sessionID, addFlags, addTaints, reason, false)
	}

	d.broadcastTaintUpdated(ts)
	return ts, nil
}

func (d *Daemon) broadcastTaintUpdated(ts ipc.TaintState) {
	d.mu.Lock()
	if d.closed || len(d.subs) == 0 {
		d.mu.Unlock()
		return
	}
	subs := make([]ipc.Conn, 0, len(d.subs))
	for sub := range d.subs {
		subs = append(subs, sub)
	}
	d.mu.Unlock()

	tsCopy := cloneTaintState(ts)
	ev := ipc.Event{
		Type:       ipc.EventTypeEvent,
		Event:      ipc.EventTaintUpdated,
		SessionID:  tsCopy.SessionID,
		TaintState: &tsCopy,
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return
	}
	payload = append(payload, '\n')

	var wg sync.WaitGroup
	for _, sub := range subs {
		wg.Add(1)
		go func(c ipc.Conn) {
			defer wg.Done()
			_ = c.SetWriteDeadline(time.Now().Add(subWriteTimeout))
			_ = writeIPCBytes(c, payload)
			_ = c.SetWriteDeadline(time.Time{})
		}(sub)
	}
	wg.Wait()
}

func (d *Daemon) findAllowToolConfig(serverID, toolName string) (config.AllowToolConfig, bool) {
	if d == nil || d.cfg == nil {
		return config.AllowToolConfig{}, false
	}
	srv, ok := d.cfg.Servers[serverID]
	if !ok {
		return config.AllowToolConfig{}, false
	}
	for _, t := range srv.AllowTools {
		if t.Name == toolName {
			return t, true
		}
	}
	return config.AllowToolConfig{}, false
}

func (d *Daemon) validateLeaseScope(card ipc.HITLCard, scope map[string][]string) error {
	toolCfg, hasToolCfg := d.findAllowToolConfig(card.ServerID, card.ToolName)
	if len(scope) == 0 {
		if len(card.NormalizedArgs.ResolvedPaths) > 0 || (hasToolCfg && len(toolCfg.PathArgFields) > 0) {
			return errors.New("lease_scope cannot be empty for path-scoped tool")
		}
		return nil
	}

	var allowedRoots []string
	if d.cfg != nil {
		allowedRoots = d.cfg.Security.AllowedWorkspaceRoots
	}
	if len(allowedRoots) == 0 {
		return errors.New("allowed_workspace_roots is empty; scoped lease path validation failed closed")
	}

	for field, paths := range scope {
		if strings.TrimSpace(field) == "" {
			return errors.New("lease_scope contains empty field name")
		}
		if len(paths) == 0 {
			return fmt.Errorf("lease_scope field %q cannot be empty", field)
		}
		for _, p := range paths {
			if strings.TrimSpace(p) == "" {
				return fmt.Errorf("lease_scope field %q contains empty path", field)
			}
			cleanPath := filepath.Clean(p)

			withinWorkspace := false
			for _, root := range allowedRoots {
				if strings.TrimSpace(root) == "" {
					continue
				}
				if err := policy.CheckSegmentBoundary(root, cleanPath); err == nil {
					withinWorkspace = true
					break
				}
			}
			if !withinWorkspace {
				return fmt.Errorf("lease_scope path %q escapes allowed_workspace_roots", p)
			}

			if hasToolCfg && len(toolCfg.PathPrefixes) > 0 {
				withinPrefix := false
				for _, prefix := range toolCfg.PathPrefixes {
					if strings.TrimSpace(prefix) == "" {
						continue
					}
					if err := policy.CheckSegmentBoundary(prefix, cleanPath); err == nil {
						withinPrefix = true
						break
					}
				}
				if !withinPrefix {
					return fmt.Errorf("lease_scope path %q escapes tool path_prefixes", p)
				}
			}
		}
	}

	if len(card.NormalizedArgs.ResolvedPaths) > 0 {
		scopeDesc, _, err := policy.CanonicalScopeDescriptor(scope)
		if err != nil {
			return err
		}
		if !policy.MatchesLeaseScope(scopeDesc, card.NormalizedArgs.ResolvedPaths) {
			return errors.New("lease_scope does not cover the pending call resolved_paths")
		}
	}

	return nil
}

func (d *Daemon) revokeAllActiveLeases() {
	st := d.getStore()
	if st == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	leases, err := st.ListScopedLeases(ctx, "")
	if err != nil || len(leases) == 0 {
		return
	}
	seenSessions := make(map[string]struct{})
	for _, l := range leases {
		if l.RemainingCalls > 0 {
			seenSessions[l.SessionID] = struct{}{}
		}
	}
	for sid := range seenSessions {
		_, _ = st.RevokeSessionLeases(ctx, sid)
	}
}
