package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/dockersandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/observability"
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

func (t *taintTracker) normalizeExpiredLocked(st ipc.TaintState, nowMs int64) (ipc.TaintState, bool) {
	if st.ExpiresAtMs > 0 && nowMs >= st.ExpiresAtMs {
		st.TaintFlags = 0
		st.ActiveTaints = []string{}
		st.TaintReason = ""
		st.ExpiresAtMs = 0
		return st, true
	}
	return st, false
}

func (t *taintTracker) Get(sessionID string) ipc.TaintState {
	return t.GetAt(sessionID, time.Now().UnixMilli())
}

func (t *taintTracker) GetAt(sessionID string, nowMs int64) ipc.TaintState {
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.sessions[sessionID]; ok {
		if normalized, expired := t.normalizeExpiredLocked(st, nowMs); expired {
			t.sessions[sessionID] = normalized
			st = normalized
		}
		return cloneTaintState(st)
	}
	return ipc.TaintState{
		SessionID:    sessionID,
		ActiveTaints: []string{},
	}
}

func (t *taintTracker) Set(sessionID string, addFlags uint32, addTaints []string, reason string, clear bool) ipc.TaintState {
	return t.SetAt(sessionID, time.Now().UnixMilli(), addFlags, addTaints, reason, clear, 0)
}

func (t *taintTracker) SetAt(sessionID string, nowMs int64, addFlags uint32, addTaints []string, reason string, clear bool, ttlSec int) ipc.TaintState {
	st, _ := t.UpdateWithPersist(sessionID, nowMs, addFlags, addTaints, reason, clear, ttlSec, nil)
	return st
}

func (t *taintTracker) UpdateWithPersist(
	sessionID string,
	nowMs int64,
	addFlags uint32,
	addTaints []string,
	reason string,
	clear bool,
	ttlSec int,
	persistFn func(next ipc.TaintState) error,
) (ipc.TaintState, error) {
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	st := t.sessions[sessionID]
	st.SessionID = sessionID
	st, _ = t.normalizeExpiredLocked(st, nowMs)
	st.TaintEpoch++

	if clear {
		st.TaintFlags = 0
		st.ActiveTaints = []string{}
		st.TaintReason = policy.SanitizeCardString(reason)
		st.ExpiresAtMs = 0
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
		if ttlSec > 0 {
			st.ExpiresAtMs = nowMs + int64(ttlSec)*1000
		} else {
			st.ExpiresAtMs = 0
		}
	}

	next := cloneTaintState(st)
	if persistFn != nil {
		if err := persistFn(next); err != nil {
			return ipc.TaintState{}, err
		}
	}

	t.sessions[sessionID] = st
	return next, nil
}

func (t *taintTracker) ClearWithAudit(sessionID, reason string, auditFn func(next ipc.TaintState) error) (ipc.TaintState, error) {
	return t.UpdateWithPersist(sessionID, time.Now().UnixMilli(), 0, nil, reason, true, 0, auditFn)
}

func (t *taintTracker) Restore(states []ipc.TaintState, nowMs int64) {
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, st := range states {
		if strings.TrimSpace(st.SessionID) == "" {
			continue
		}
		st, _ = t.normalizeExpiredLocked(st, nowMs)
		if st.TaintFlags != 0 || len(st.ActiveTaints) > 0 {
			st.ActiveTaints = policy.ActiveTaintNames(policy.TaintState{
				SessionID:    st.SessionID,
				TaintFlags:   st.TaintFlags,
				ActiveTaints: st.ActiveTaints,
				TaintEpoch:   st.TaintEpoch,
			})
		} else {
			st.ActiveTaints = []string{}
		}
		if existing, ok := t.sessions[st.SessionID]; ok && st.TaintEpoch < existing.TaintEpoch {
			continue
		}
		t.sessions[st.SessionID] = cloneTaintState(st)
	}
}

func (t *taintTracker) EvictExpired(nowMs int64) int {
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	evicted := 0
	for sid, st := range t.sessions {
		if normalized, expired := t.normalizeExpiredLocked(st, nowMs); expired {
			t.sessions[sid] = normalized
			evicted++
		}
	}
	return evicted
}

func (t *taintTracker) ActiveTaintedCount(nowMs int64) int {
	if t == nil {
		return 0
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	count := 0
	for sid, st := range t.sessions {
		if normalized, expired := t.normalizeExpiredLocked(st, nowMs); expired {
			t.sessions[sid] = normalized
			st = normalized
		}
		if st.TaintFlags != 0 || len(st.ActiveTaints) > 0 {
			count++
		}
	}
	return count
}

// ListTainted 返回当前所有仍存在非零污点状态的会话列表（按 session_id 排序）。
func (t *taintTracker) ListTainted(nowMs int64) []ipc.TaintState {
	if t == nil {
		return []ipc.TaintState{}
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]ipc.TaintState, 0)
	for sid, st := range t.sessions {
		if normalized, expired := t.normalizeExpiredLocked(st, nowMs); expired {
			t.sessions[sid] = normalized
			st = normalized
		}
		if st.TaintFlags != 0 || len(st.ActiveTaints) > 0 {
			out = append(out, cloneTaintState(st))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].SessionID < out[j].SessionID
	})
	return out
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
		if cfg := d.getConfig(); cfg != nil && cfg.Daemon.HitlTimeoutSec > 0 {
			timeoutSec = cfg.Daemon.HitlTimeoutSec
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

	if ad := d.getAlertDispatcher(); ad != nil {
		sev := strings.TrimSpace(card.RiskLevel)
		if sev == "" {
			sev = "high"
		}
		ad.Enqueue(observability.SecurityAlert{
			EventType: observability.AlertEventHITLRequired,
			Severity:  sev,
			ServerID:  card.ServerID,
			SessionID: card.SessionID,
			ToolName:  card.ToolName,
			Decision:  observability.AlertEventHITLRequired,
			ErrorCode: protocol.ErrHITLTimeoutOrRejected,
			Reason:    card.TaintReason,
		})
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
	switch res.Decision {
	case "no_subscriber":
		resp.Error = fmt.Sprintf(
			"HITL requires human approval (no console subscriber connected): run 'wardcage hitl approve %s' or 'wardcage hitl watch' (or 'wardcage ui --open') and retry (approval_id=%s)",
			card.ApprovalID, card.ApprovalID,
		)
	case "timeout":
		resp.Error = fmt.Sprintf(
			"HITL approval timed out (approval_id=%s): run 'wardcage hitl approve %s' or 'wardcage hitl watch' and retry",
			card.ApprovalID, card.ApprovalID,
		)
	}
	return resp, nil
}

type hitlDecisionResult struct {
	ApprovalID         string
	Decision           string
	EffectiveDecision  string
	EffectiveMaxCalls  int
	LeaseCreated       bool
	LeaseID            string
	RemainingCalls     int
	HasRemainingCalls  bool
	ExpiresAt          int64
	ClampedToSingleUse bool
}

// resolveHITL 执行审批决策校验、污点降级钳位、作用域租约签发与审计落盘（供 HTTP 与 IPC 共用）。
func (d *Daemon) resolveHITL(ctx context.Context, approvalID, decision string, maxCalls, ttlSec int, parsedScope map[string][]string) (*hitlDecisionResult, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	approvalID = strings.TrimSpace(approvalID)
	if approvalID == "" {
		return nil, 400, errors.New("approval_id is required")
	}

	switch decision {
	case "approve_once", "approve_lease", "deny":
	default:
		return nil, 400, fmt.Errorf("invalid decision %q: must be approve_once, approve_lease, or deny", decision)
	}

	if decision == "approve_lease" {
		if maxCalls <= 0 {
			return nil, 400, errors.New("max_calls must be > 0 for approve_lease")
		}
		if ttlSec < 0 {
			return nil, 400, errors.New("ttl_sec must be >= 0 for approve_lease")
		}
		if ttlSec == 0 {
			ttlSec = defaultLeaseTTLSec
		}
	}

	card, pendingEntry, found := d.hitl.beginResolve(approvalID)
	if !found {
		return nil, 404, fmt.Errorf("hitl approval %q not found or already resolved", approvalID)
	}

	committed := false
	defer func() {
		if !committed {
			d.hitl.abortResolve(pendingEntry)
		}
	}()

	if decision == "deny" {
		res := hitlWaitResult{
			Approved:          false,
			Decision:          "deny",
			EffectiveMaxCalls: 0,
		}
		if !d.hitl.commitResolve(approvalID, pendingEntry, res) {
			return nil, 404, fmt.Errorf("hitl approval %q already resolved", approvalID)
		}
		committed = true
		d.recordHITLAudit(card, store.DecisionHITLDeny, protocol.ErrHITLTimeoutOrRejected)
		return &hitlDecisionResult{
			ApprovalID:        approvalID,
			Decision:          "deny",
			EffectiveDecision: "deny",
			EffectiveMaxCalls: 0,
			LeaseCreated:      false,
		}, 200, nil
	}

	// 受污点会话强降级：仅允许单次批准，禁止生成多调用租约。
	liveTaint := d.taint.Get(card.SessionID)
	isTainted := !card.AllowMultiCallLease || len(card.ActiveTaints) > 0 ||
		liveTaint.TaintFlags != 0 || len(liveTaint.ActiveTaints) > 0 || liveTaint.TaintEpoch > card.TaintEpoch
	if isTainted && (decision == "approve_lease" || maxCalls > 1) {
		res := hitlWaitResult{
			Approved:          true,
			Decision:          "approve_once",
			EffectiveMaxCalls: 1,
		}
		if !d.hitl.commitResolve(approvalID, pendingEntry, res) {
			return nil, 404, fmt.Errorf("hitl approval %q already resolved", approvalID)
		}
		committed = true
		d.recordHITLAudit(card, store.DecisionHITLApprove, 0)
		return &hitlDecisionResult{
			ApprovalID:         approvalID,
			Decision:           "approve_once",
			EffectiveDecision:  "approve_once",
			EffectiveMaxCalls:  1,
			LeaseCreated:       false,
			ClampedToSingleUse: true,
		}, 200, nil
	}

	if decision == "approve_once" || (decision == "approve_lease" && maxCalls == 1) {
		res := hitlWaitResult{
			Approved:          true,
			Decision:          decision,
			EffectiveMaxCalls: 1,
		}
		if !d.hitl.commitResolve(approvalID, pendingEntry, res) {
			return nil, 404, fmt.Errorf("hitl approval %q already resolved", approvalID)
		}
		committed = true
		d.recordHITLAudit(card, store.DecisionHITLApprove, 0)
		return &hitlDecisionResult{
			ApprovalID:        approvalID,
			Decision:          decision,
			EffectiveDecision: decision,
			EffectiveMaxCalls: 1,
			LeaseCreated:      false,
			HasRemainingCalls: decision == "approve_lease",
		}, 200, nil
	}

	scopeMap := parsedScope
	if len(scopeMap) == 0 {
		if len(card.SuggestedLeaseScope) > 0 {
			scopeMap = cloneScopeMap(card.SuggestedLeaseScope)
		} else if len(card.NormalizedArgs.ResolvedPaths) > 0 {
			scopeMap = cloneScopeMap(card.NormalizedArgs.ResolvedPaths)
		} else {
			scopeMap = map[string][]string{}
		}
	}

	if err := d.validateLeaseScope(card, scopeMap); err != nil {
		return nil, 403, err
	}

	scopeDescJSON, argScopeHash, err := policy.CanonicalScopeDescriptor(scopeMap)
	if err != nil {
		return nil, 400, err
	}

	st := d.getStore()
	if st == nil {
		return nil, 500, errors.New("lease store unavailable")
	}

	nowMs := time.Now().UnixMilli()
	expiresAt := nowMs + int64(ttlSec)*1000
	createdLease, err := st.CreateScopedLease(ctx, store.ScopedLease{
		SessionID:         card.SessionID,
		ServerID:          card.ServerID,
		ToolName:          card.ToolName,
		ArgScopeHash:      argScopeHash,
		ScopeDescJSON:     scopeDescJSON,
		TaintEpochAtIssue: card.TaintEpoch,
		RemainingCalls:    maxCalls - 1,
		ExpiresAt:         expiresAt,
		CreatedAt:         nowMs,
	})
	if err != nil {
		return nil, 500, fmt.Errorf("create scoped lease: %w", err)
	}

	res := hitlWaitResult{
		Approved:          true,
		Decision:          "approve_lease",
		EffectiveMaxCalls: maxCalls,
		LeaseID:           createdLease.LeaseID,
		RemainingCalls:    createdLease.RemainingCalls,
	}
	if !d.hitl.commitResolve(approvalID, pendingEntry, res) {
		_, _ = st.RevokeSessionLeases(ctx, card.SessionID)
		return nil, 404, fmt.Errorf("hitl approval %q already resolved", approvalID)
	}
	committed = true
	d.recordHITLAudit(card, store.DecisionHITLApprove, 0)

	return &hitlDecisionResult{
		ApprovalID:        approvalID,
		Decision:          "approve_lease",
		EffectiveDecision: "approve_lease",
		EffectiveMaxCalls: maxCalls,
		LeaseCreated:      true,
		LeaseID:           createdLease.LeaseID,
		RemainingCalls:    createdLease.RemainingCalls,
		HasRemainingCalls: true,
		ExpiresAt:         createdLease.ExpiresAt,
	}, 200, nil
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

	var wsRoots []string
	var dockerOpts config.DockerOptionsConfig
	if cfg := d.getConfig(); cfg != nil {
		wsRoots = cfg.Security.AllowedWorkspaceRoots
		srvCfg, ok := cfg.Servers[serverID]
		if !ok || srvCfg.Sandbox.Mode != "docker" {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("docker sandbox is not enabled for server %q", serverID),
			}
		}
		dockerOpts = srvCfg.Sandbox.DockerOptions
	}

	var authRoots []string
	if len(dockerOpts.AllowedRoots) > 0 {
		if len(wsRoots) > 0 && !dockerRootsSubsetOf(dockerOpts.AllowedRoots, wsRoots) {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: "docker sandbox server allowed_roots exceeds security.allowed_workspace_roots",
			}
		}
		authRoots = append([]string(nil), dockerOpts.AllowedRoots...)
	} else if len(wsRoots) > 0 {
		authRoots = append([]string(nil), wsRoots...)
	}

	if len(req.AllowedRoots) > 0 {
		if len(authRoots) == 0 || !dockerRootsSubsetOf(req.AllowedRoots, authRoots) {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: "docker sandbox allowed_roots exceeds authoritative daemon workspace roots",
			}
		}
	}

	authNetwork := strings.TrimSpace(dockerOpts.Network)
	if authNetwork == "" {
		authNetwork = dockersandbox.DefaultNetworkMode
	}
	if reqNet := strings.TrimSpace(req.Network); reqNet != "" && !strings.EqualFold(reqNet, authNetwork) {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("docker sandbox network %q denied by authoritative policy %q", reqNet, authNetwork),
		}
	}

	if req.ReadOnlyRoot != nil && !*req.ReadOnlyRoot {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: "docker sandbox read_only_root=false override is forbidden",
		}
	}
	ro := true

	runner, err := d.getOrCreateDockerRunner()
	if err != nil {
		return nil, err
	}

	sbReq := dockersandbox.SandboxRequest{
		Image:         dockerOpts.Image,
		Command:       req.Command,
		Env:           req.Env,
		WorkDir:       req.WorkDir,
		AllowedRoots:  authRoots,
		TimeoutMs:     req.TimeoutMs,
		ReadOnlyRoot:  &ro,
		Network:       authNetwork,
		MemoryMB:      dockerOpts.MemoryMB,
		Memory:        dockerOpts.Memory,
		PidsLimit:     dockerOpts.PidsLimit,
		NanoCPUs:      dockerOpts.NanoCPUs,
		MemorySwap:    dockerOpts.MemorySwap,
		NofileLimit:   dockerOpts.NofileLimit,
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

func dockerRootsSubsetOf(candidates, bases []string) bool {
	for _, cand := range candidates {
		if strings.TrimSpace(cand) == "" {
			return false
		}
		matched := false
		for _, base := range bases {
			if strings.TrimSpace(base) == "" {
				continue
			}
			if isDockerRootContained(cand, base) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func isDockerRootContained(candidate, base string) bool {
	candNorm, candWin, candIsRoot := normalizeDockerRootPath(candidate)
	baseNorm, baseWin, baseIsRoot := normalizeDockerRootPath(base)
	if candNorm == "" || baseNorm == "" || candWin != baseWin || candIsRoot || baseIsRoot {
		return false
	}
	if candNorm == baseNorm {
		return true
	}
	return strings.HasPrefix(candNorm, baseNorm+"/")
}

func normalizeDockerRootPath(raw string) (norm string, isWin bool, isRoot bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, false
	}
	if len(s) >= 2 && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) && s[1] == ':' {
		drive := strings.ToLower(s[:2])
		rest := strings.ReplaceAll(s[2:], `\`, "/")
		if rest == "" || rest[0] != '/' {
			return "", true, false
		}
		cleaned := path.Clean(rest)
		if cleaned == "/" {
			return drive + "/", true, true
		}
		return drive + strings.ToLower(cleaned), true, false
	}
	if strings.Contains(s, `\`) || !strings.HasPrefix(s, "/") {
		return "", false, false
	}
	cleaned := path.Clean(s)
	if cleaned == "/" {
		return "/", false, true
	}
	return cleaned, false, false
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
// persists session_taint to SQLite BEFORE mutating in-memory state, and broadcasts taint_updated
// to all subscribed IPC clients.
// Clearing taint requires synchronous TAINT_CLEARED persistence in audit_ledger and SQLite (fail-closed).
// Adding taint (!clear) attempts SQLite persistence and falls back to enforcing
// the taint in memory with a stderr warning if the database is read-only/unavailable.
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

	nowMs := time.Now().UnixMilli()
	ttlSec := 0
	if !clear {
		if cfg := d.getConfig(); cfg != nil && cfg.Security.TaintPolicy.TTLSec > 0 {
			ttlSec = cfg.Security.TaintPolicy.TTLSec
		}
	}

	stStore := d.getStore()
	persistTaint := func(next ipc.TaintState) error {
		if stStore == nil {
			return nil
		}
		return stStore.SaveSessionTaint(ctx, store.SessionTaintRecord{
			SessionID:   next.SessionID,
			TaintLevel:  next.TaintFlags,
			TaintEpoch:  next.TaintEpoch,
			Sources:     append([]string(nil), next.ActiveTaints...),
			TaintReason: next.TaintReason,
			UpdatedAt:   nowMs,
			ExpiresAt:   next.ExpiresAtMs,
		})
	}

	var (
		ts  ipc.TaintState
		err error
	)
	if clear {
		ts, err = d.taint.UpdateWithPersist(sessionID, nowMs, 0, nil, reason, true, 0, func(next ipc.TaintState) error {
			aw := d.getAuditWriter()
			if stStore == nil || aw == nil {
				return errors.New("daemon: clear-taint requires persistent SQLite store and audit writer")
			}
			if _, _, rerr := d.RecordAudit(ctx, ipc.AuditRecord{
				TimestampUTC:  time.Now().UTC().Format(time.RFC3339Nano),
				SessionID:     next.SessionID,
				ServerID:      "daemon",
				ToolName:      "clear-taint",
				Decision:      store.DecisionTaintCleared,
				RiskLevel:     "high",
				TaintFlags:    0,
				OperationName: "clear_taint",
			}, true); rerr != nil {
				return rerr
			}
			return persistTaint(next)
		})
	} else {
		ts, err = d.taint.UpdateWithPersist(sessionID, nowMs, addFlags, addTaints, reason, false, ttlSec, func(next ipc.TaintState) error {
			if perr := persistTaint(next); perr != nil {
				_, _ = fmt.Fprintf(os.Stderr, "[wardcage] warning: persist session taint for %q failed (enforcing in-memory): %v\n", sessionID, perr)
			}
			return nil
		})
	}
	if err != nil {
		return ipc.TaintState{}, err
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
	cfg := d.getConfig()
	if cfg == nil {
		return config.AllowToolConfig{}, false
	}
	srv, ok := cfg.Servers[serverID]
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
	if cfg := d.getConfig(); cfg != nil {
		allowedRoots = cfg.Security.AllowedWorkspaceRoots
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

	_, _ = st.RevokeAllActiveLeases(ctx)
}
