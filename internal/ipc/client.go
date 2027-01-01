package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxIPCFrameBytes       = 1024 * 1024 // 1 MiB safety cap for control-plane line JSON
	defaultIPCTimeout      = 5 * time.Second
	longOpTransportMargin  = 10 * time.Second
	defaultHITLTimeoutSec  = 60
	defaultDockerTimeoutMs = 60000
)

// ErrAuditUnavailable indicates the daemon audit ledger cannot persist records.
var ErrAuditUnavailable = errors.New("ipc: audit ledger unavailable")

// Client is a thread-safe line-JSON IPC client for communicating with the daemon.
type Client struct {
	conn     Conn
	reader   *bufio.Reader
	stateDir string

	mu     sync.Mutex
	subMu  sync.Mutex
	subs   map[io.Closer]struct{}
	closed atomic.Bool
	nextID atomic.Uint64
}

// Dial connects to the daemon control-plane endpoint for the given state directory.
func Dial(ctx context.Context, stateDir string) (*Client, error) {
	resolved, err := resolveOrDefaultStateDir(stateDir)
	if err != nil {
		return nil, err
	}
	conn, err := dialTransport(ctx, resolved)
	if err != nil {
		return nil, err
	}
	c := NewClient(conn)
	c.stateDir = resolved
	return c, nil
}

// NewClient wraps an established IPC Conn in a thread-safe Client.
func NewClient(conn Conn) *Client {
	return &Client{
		conn:   conn,
		reader: bufio.NewReaderSize(conn, 8192),
		subs:   make(map[io.Closer]struct{}),
	}
}

func resolveOrDefaultStateDir(stateDir string) (string, error) {
	if strings.TrimSpace(stateDir) != "" {
		return ResolveStateDir(stateDir)
	}
	return ResolveStateDir("")
}

// Conn returns the underlying primary IPC connection.
func (c *Client) Conn() Conn {
	return c.conn
}

// Close closes the client connection and any active subscription connections.
func (c *Client) Close() error {
	c.closed.Store(true)

	var firstErr error
	if c.conn != nil {
		if err := c.conn.Close(); err != nil && !errors.Is(err, io.EOF) {
			firstErr = err
		}
	}

	c.subMu.Lock()
	for s := range c.subs {
		if err := s.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(c.subs, s)
	}
	c.subMu.Unlock()

	return firstErr
}

func (c *Client) genID() string {
	n := c.nextID.Add(1)
	return fmt.Sprintf("req-%d", n)
}

func (c *Client) call(ctx context.Context, req Request) (*Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultIPCTimeout)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.closed.Load() {
		return nil, ErrUnavailable
	}

	if req.ID == "" {
		req.ID = c.genID()
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal ipc request: %w", err)
	}
	payload = append(payload, '\n')

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed.Load() {
		return nil, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = c.conn.SetDeadline(deadline)
	}

	// Cancel blocked I/O promptly if ctx is canceled mid-call, and wait for the watcher
	// goroutine to exit BEFORE clearing the deadline so a caller canceling ctx right
	// after call() returns can never poison a subsequent RPC on the same connection.
	done := make(chan struct{})
	watchExited := make(chan struct{})
	go func() {
		defer close(watchExited)
		select {
		case <-ctx.Done():
			_ = c.conn.SetDeadline(time.Now())
		case <-done:
		}
	}()
	defer func() {
		close(done)
		<-watchExited
		_ = c.conn.SetDeadline(time.Time{})
	}()

	if err := writeFull(c.conn, payload); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if _, ok := ctx.Deadline(); ok {
				return nil, context.DeadlineExceeded
			}
			return nil, fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}

	line, err := readLineBounded(c.reader, maxIPCFrameBytes)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if _, ok := ctx.Deadline(); ok {
				return nil, context.DeadlineExceeded
			}
			return nil, fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}

	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("%w: invalid response json: %v", ErrProtocol, err)
	}
	if resp.ID != "" && resp.ID != req.ID {
		return nil, fmt.Errorf("%w: mismatched response id %q (expected %q)", ErrProtocol, resp.ID, req.ID)
	}
	if !resp.OK {
		return &resp, &RemoteError{Code: resp.Code, Message: resp.Error}
	}
	return &resp, nil
}

// isSingleConnPipe 判断当前 Client 是否处于无 stateDir 或 net.Pipe 单连接测试模式。
func isSingleConnPipe(c *Client) bool {
	if c == nil || strings.TrimSpace(c.stateDir) == "" || c.conn == nil {
		return true
	}
	if la := c.conn.LocalAddr(); la != nil && la.Network() == "pipe" && la.String() == "pipe" {
		return true
	}
	return false
}

// callDetached 在非单连接模式下按需拨号独立连接执行慢操作或控制面 RPC，防止持住 c.mu 造成队头阻塞。
func (c *Client) callDetached(ctx context.Context, req Request) (*Response, error) {
	if isSingleConnPipe(c) {
		return c.call(ctx, req)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultIPCTimeout)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.closed.Load() {
		return nil, ErrUnavailable
	}

	if req.ID == "" {
		req.ID = c.genID()
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal ipc request: %w", err)
	}
	payload = append(payload, '\n')

	conn, err := dialTransport(ctx, c.stateDir)
	if err != nil {
		return nil, err
	}

	c.subMu.Lock()
	if c.closed.Load() {
		c.subMu.Unlock()
		_ = conn.Close()
		return nil, ErrUnavailable
	}
	c.subs[conn] = struct{}{}
	c.subMu.Unlock()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	done := make(chan struct{})
	watchExited := make(chan struct{})
	go func() {
		defer close(watchExited)
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
			_ = conn.Close()
		case <-done:
		}
	}()
	defer func() {
		close(done)
		<-watchExited
		c.removeSub(conn)
		_ = conn.Close()
	}()

	if err := writeFull(conn, payload); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if c.closed.Load() {
			return nil, ErrUnavailable
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if _, ok := ctx.Deadline(); ok {
				return nil, context.DeadlineExceeded
			}
			return nil, fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}

	reader := bufio.NewReaderSize(conn, 8192)
	line, err := readLineBounded(reader, maxIPCFrameBytes)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if c.closed.Load() {
			return nil, ErrUnavailable
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if _, ok := ctx.Deadline(); ok {
				return nil, context.DeadlineExceeded
			}
			return nil, fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}

	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("%w: invalid response json: %v", ErrProtocol, err)
	}
	if resp.ID != "" && resp.ID != req.ID {
		return nil, fmt.Errorf("%w: mismatched response id %q (expected %q)", ErrProtocol, resp.ID, req.ID)
	}
	if !resp.OK {
		return &resp, &RemoteError{Code: resp.Code, Message: resp.Error}
	}
	return &resp, nil
}

// Ping checks daemon liveness and returns whether the global kill switch is active.
func (c *Client) Ping(ctx context.Context) (*Response, error) {
	return c.call(ctx, Request{Op: OpPing})
}

// RegisterPIDTree registers a spawned MCP child PID/PGID with the daemon.
func (c *Client) RegisterPIDTree(ctx context.Context, pid, pgid int, serverID, sessionID string) (*Response, error) {
	return c.call(ctx, Request{
		Op:        OpRegisterPIDTree,
		PID:       pid,
		PGID:      pgid,
		ServerID:  serverID,
		SessionID: sessionID,
	})
}

// UnregisterPIDTree removes a previously registered MCP child PID tree from the daemon.
func (c *Client) UnregisterPIDTree(ctx context.Context, pid int, serverID, sessionID string) (*Response, error) {
	return c.call(ctx, Request{
		Op:        OpUnregisterPIDTree,
		PID:       pid,
		ServerID:  serverID,
		SessionID: sessionID,
	})
}

// GetUILaunchURL requests the localhost UI launch URL containing the in-memory control token.
func (c *Client) GetUILaunchURL(ctx context.Context) (string, error) {
	resp, err := c.call(ctx, Request{Op: OpGetUILaunchURL})
	if err != nil {
		return "", err
	}
	return resp.LaunchURL, nil
}

// KillAll triggers the global kill switch over IPC.
func (c *Client) KillAll(ctx context.Context) (*Response, error) {
	return c.call(ctx, Request{Op: OpKillAll})
}

// DaemonStop requests graceful daemon shutdown without engaging the kill switch.
func (c *Client) DaemonStop(ctx context.Context) (*Response, error) {
	return c.call(ctx, Request{Op: OpDaemonStop})
}

// DaemonResume clears the daemon kill-switch state over IPC.
func (c *Client) DaemonResume(ctx context.Context) (*Response, error) {
	return c.call(ctx, Request{Op: OpDaemonResume})
}

// VerifyToolPins atomically verifies and persists tool pin hashes via the daemon.
func (c *Client) VerifyToolPins(ctx context.Context, serverID string, trustOnFirstUse bool, items []PinVerifyInput) ([]PinRecord, error) {
	return c.VerifyToolPinsWithMode(ctx, serverID, trustOnFirstUse, "", items)
}

// VerifyToolPinsWithMode atomically verifies and persists tool pin hashes via the daemon
// using the given posture profile (e.g. "guarded", "observe", "strict", or "").
func (c *Client) VerifyToolPinsWithMode(ctx context.Context, serverID string, trustOnFirstUse bool, profile string, items []PinVerifyInput) ([]PinRecord, error) {
	resp, err := c.call(ctx, Request{
		Op:              OpVerifyToolPin,
		ServerID:        serverID,
		TrustOnFirstUse: trustOnFirstUse,
		Profile:         profile,
		Pins:            items,
	})
	if err != nil {
		return nil, err
	}
	return resp.PinResults, nil
}

// TrustToolPin promotes matching tool pins to TRUSTED via the daemon.
func (c *Client) TrustToolPin(ctx context.Context, serverID, toolName string, force bool) (int, error) {
	resp, err := c.call(ctx, Request{
		Op:       OpTrustToolPin,
		ServerID: serverID,
		ToolName: toolName,
		Force:    force,
	})
	if err != nil {
		return 0, err
	}
	return resp.UpdatedCount, nil
}

// ListToolPins retrieves stored tool pin records from the daemon.
func (c *Client) ListToolPins(ctx context.Context, serverID string) ([]PinRecord, error) {
	resp, err := c.call(ctx, Request{
		Op:       OpListToolPins,
		ServerID: serverID,
	})
	if err != nil {
		return nil, err
	}
	return resp.PinResults, nil
}

// ConsumeScopedLease atomically consumes a single call from a matching scoped lease via the daemon.
func (c *Client) ConsumeScopedLease(ctx context.Context, sessionID, serverID, toolName, argScopeHash string, resolvedPaths map[string][]string, taintEpoch int64) (consumed bool, leaseID string, remainingCalls int, err error) {
	resp, err := c.call(ctx, Request{
		Op:            OpConsumeScopedLease,
		SessionID:     sessionID,
		ServerID:      serverID,
		ToolName:      toolName,
		ArgScopeHash:  argScopeHash,
		ResolvedPaths: resolvedPaths,
		TaintEpoch:    taintEpoch,
	})
	if err != nil {
		return false, "", 0, err
	}
	return resp.Consumed, resp.LeaseID, resp.RemainingCalls, nil
}

// RequestHITL submits an out-of-band human-in-the-loop approval request and waits for a decision.
// It preserves any earlier caller deadline while ensuring the transport deadline accommodates
// timeoutSec plus a transport margin so blocking HITL waits do not trip defaultIPCTimeout.
func (c *Client) RequestHITL(ctx context.Context, card HITLCard, timeoutSec int) (*Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	effectiveSec := timeoutSec
	if effectiveSec <= 0 {
		effectiveSec = defaultHITLTimeoutSec
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(effectiveSec)*time.Second+longOpTransportMargin)
	defer cancel()

	return c.call(callCtx, Request{
		Op:         OpRequestHITL,
		SessionID:  card.SessionID,
		ServerID:   card.ServerID,
		ToolName:   card.ToolName,
		HITLCard:   &card,
		TimeoutSec: timeoutSec,
	})
}

// ExecDockerSandbox dispatches a Layer 3 Docker sandbox execution workload to the daemon.
// It preserves any earlier caller deadline while ensuring the transport deadline accommodates
// req.TimeoutMs plus a container lifecycle margin.
func (c *Client) ExecDockerSandbox(ctx context.Context, sessionID, serverID string, req DockerExecRequest) (*DockerExecResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	effectiveMs := req.TimeoutMs
	if effectiveMs <= 0 {
		effectiveMs = defaultDockerTimeoutMs
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(effectiveMs)*time.Millisecond+longOpTransportMargin)
	defer cancel()

	resp, err := c.callDetached(callCtx, Request{
		Op:            OpExecDockerSandbox,
		SessionID:     sessionID,
		ServerID:      serverID,
		DockerRequest: &req,
	})
	if err != nil {
		return nil, err
	}
	if resp.DockerResult == nil {
		return nil, fmt.Errorf("%w: missing docker_result in response", ErrProtocol)
	}
	return resp.DockerResult, nil
}

// GetSessionTaint retrieves the current taint state for sessionID from the daemon.
func (c *Client) GetSessionTaint(ctx context.Context, sessionID string) (TaintState, error) {
	resp, err := c.call(ctx, Request{
		Op:        OpGetSessionTaint,
		SessionID: sessionID,
	})
	if err != nil {
		return TaintState{}, err
	}
	if resp.TaintState == nil {
		return TaintState{}, fmt.Errorf("%w: missing taint_state in response", ErrProtocol)
	}
	return *resp.TaintState, nil
}

// SetSessionTaint updates or clears taint flags for sessionID via the daemon.
func (c *Client) SetSessionTaint(ctx context.Context, sessionID string, addFlags uint32, addTaints []string, reason string, clear bool) (TaintState, error) {
	resp, err := c.call(ctx, Request{
		Op:           OpSetSessionTaint,
		SessionID:    sessionID,
		TaintFlags:   addFlags,
		ActiveTaints: addTaints,
		TaintReason:  reason,
		ClearTaint:   clear,
	})
	if err != nil {
		return TaintState{}, err
	}
	if resp.TaintState == nil {
		return TaintState{}, fmt.Errorf("%w: missing taint_state in response", ErrProtocol)
	}
	return *resp.TaintState, nil
}

// RecordAudit submits an audit ledger record to the daemon over IPC.
func (c *Client) RecordAudit(ctx context.Context, rec AuditRecord, sync bool) (*Response, error) {
	return c.call(ctx, Request{
		Op:        OpRecordAudit,
		Audit:     &rec,
		AuditSync: sync,
	})
}

// RecordObservation persists a policy observation record via the daemon over IPC.
func (c *Client) RecordObservation(ctx context.Context, obs ObservationInput) error {
	_, err := c.call(ctx, Request{
		Op:          OpRecordObservation,
		Observation: &obs,
	})
	return err
}

// ListObservations retrieves persisted policy observations via the daemon over IPC.
func (c *Client) ListObservations(ctx context.Context, serverID string, sinceUnixMs int64) ([]ObservationRecord, error) {
	resp, err := c.call(ctx, Request{
		Op:          OpListObservations,
		ServerID:    serverID,
		SinceUnixMs: sinceUnixMs,
	})
	if err != nil {
		return nil, err
	}
	return resp.Observations, nil
}

// ReloadConfig 触发 Daemon 与已订阅代理重新加载配置文件。
func (c *Client) ReloadConfig(ctx context.Context) (*Response, error) {
	return c.callDetached(ctx, Request{Op: OpReloadConfig})
}

// ListPendingHITL 查询当前待审批的 HITL 请求卡片列表。
func (c *Client) ListPendingHITL(ctx context.Context) ([]HITLCard, error) {
	resp, err := c.callDetached(ctx, Request{Op: OpListPendingHITL})
	if err != nil {
		return nil, err
	}
	return resp.PendingHITL, nil
}

// ResolveHITL 通过 IPC 批准（单次或租约）或拒绝指定的待审批 HITL 请求。
func (c *Client) ResolveHITL(ctx context.Context, approvalID, decision string, maxCalls, ttlSec int) (*Response, error) {
	return c.callDetached(ctx, Request{
		Op:         OpResolveHITL,
		ApprovalID: approvalID,
		Decision:   decision,
		MaxCalls:   maxCalls,
		TTLSec:     ttlSec,
	})
}

// ListTaintedSessions 查询当前所有存在污点状态的会话列表。
func (c *Client) ListTaintedSessions(ctx context.Context) ([]TaintState, error) {
	resp, err := c.callDetached(ctx, Request{Op: OpListTaintedSessions})
	if err != nil {
		return nil, err
	}
	return resp.TaintedSessions, nil
}

// QueryAudit 通过 IPC 在线分页检索 Daemon WAL 审计账本记录。
func (c *Client) QueryAudit(ctx context.Context, filter AuditQueryFilter) (*Response, error) {
	return c.callDetached(ctx, Request{
		Op:          OpQueryAudit,
		AuditFilter: &filter,
	})
}

// Subscribe opens a dedicated event subscription channel to receive kill broadcasts
// and detect unexpected control-plane disconnection.
//
// When the Client was created via Dial, Subscribe establishes a separate underlying
// connection so the primary Client remains usable for concurrent RPC calls (e.g.
// UnregisterPIDTree). When the Client was created via NewClient without a stateDir,
// Subscribe takes over the existing connection.
func (c *Client) Subscribe(ctx context.Context) (<-chan Event, <-chan error, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.closed.Load() {
		return nil, nil, ErrUnavailable
	}

	var subConn Conn
	var subReader *bufio.Reader
	var ownConn bool

	if c.stateDir != "" {
		conn, err := dialTransport(ctx, c.stateDir)
		if err != nil {
			return nil, nil, err
		}
		subConn = conn
		subReader = bufio.NewReaderSize(conn, 8192)
		ownConn = true
	} else {
		subConn = c.conn
		subReader = c.reader
	}

	if ownConn {
		c.subMu.Lock()
		if c.closed.Load() {
			c.subMu.Unlock()
			_ = subConn.Close()
			return nil, nil, ErrUnavailable
		}
		c.subs[subConn] = struct{}{}
		c.subMu.Unlock()
	}

	// Close subConn if ctx is canceled during handshake or active streaming.
	stopWatch := make(chan struct{})
	watchExited := make(chan struct{})
	go func() {
		defer close(watchExited)
		select {
		case <-ctx.Done():
			_ = subConn.Close()
		case <-stopWatch:
		}
	}()

	cleanupHandshake := func() {
		close(stopWatch)
		<-watchExited
		if ownConn {
			c.removeSub(subConn)
		}
		_ = subConn.Close()
	}

	req := Request{
		ID: c.genID(),
		Op: OpSubscribe,
	}
	payload, err := json.Marshal(req)
	if err != nil {
		cleanupHandshake()
		return nil, nil, fmt.Errorf("marshal subscribe request: %w", err)
	}
	payload = append(payload, '\n')

	if deadline, ok := ctx.Deadline(); ok {
		_ = subConn.SetDeadline(deadline)
	}
	if err := writeFull(subConn, payload); err != nil {
		cleanupHandshake()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}

	line, err := readLineBounded(subReader, maxIPCFrameBytes)
	if err != nil {
		cleanupHandshake()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	_ = subConn.SetDeadline(time.Time{})

	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		cleanupHandshake()
		return nil, nil, fmt.Errorf("%w: invalid subscribe response: %v", ErrProtocol, err)
	}
	if !resp.OK {
		cleanupHandshake()
		return nil, nil, &RemoteError{Code: resp.Code, Message: resp.Error}
	}

	eventsCh := make(chan Event, 4)
	errCh := make(chan error, 1)

	go func() {
		defer close(stopWatch)
		defer close(eventsCh)
		defer close(errCh)
		if ownConn {
			defer c.removeSub(subConn)
		}
		defer func() { _ = subConn.Close() }()

		if resp.Killed {
			select {
			case eventsCh <- Event{Type: EventTypeEvent, Event: EventKill, Reason: "daemon already killed"}:
			case <-ctx.Done():
				return
			}
		}

		for {
			evLine, rerr := readLineBounded(subReader, maxIPCFrameBytes)
			if rerr != nil {
				if ctx.Err() != nil || c.closed.Load() {
					return
				}
				errCh <- fmt.Errorf("%w: %v", ErrUnavailable, rerr)
				return
			}
			if len(evLine) == 0 {
				continue
			}
			var ev Event
			if jerr := json.Unmarshal(evLine, &ev); jerr != nil {
				errCh <- fmt.Errorf("%w: invalid event json: %v", ErrProtocol, jerr)
				return
			}
			// Avoid duplicating immediate kill if daemon already sent one after resp.Killed.
			if resp.Killed && ev.Event == EventKill {
				resp.Killed = false
				continue
			}
			select {
			case eventsCh <- ev:
			case <-ctx.Done():
				return
			}
		}
	}()

	return eventsCh, errCh, nil
}

// SubscribeEvents connects to the daemon for stateDir and subscribes to control-plane events.
func SubscribeEvents(ctx context.Context, stateDir string) (<-chan Event, <-chan error, error) {
	c, err := Dial(ctx, stateDir)
	if err != nil {
		return nil, nil, err
	}
	// Take over c.conn directly by clearing stateDir so we do not open two connections.
	c.stateDir = ""
	events, errs, err := c.Subscribe(ctx)
	if err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	return events, errs, nil
}

func (c *Client) removeSub(closer io.Closer) {
	c.subMu.Lock()
	delete(c.subs, closer)
	c.subMu.Unlock()
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n > 0 {
			data = data[n:]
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

func readLineBounded(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			if len(buf)+len(frag) > maxBytes {
				return nil, fmt.Errorf("ipc frame exceeds %d bytes", maxBytes)
			}
			buf = append(buf, frag...)
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(buf) > 0 {
			// Treat EOF without trailing newline only if incomplete vs valid? Require newline or return EOF.
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}

	line := strings.TrimRight(string(buf), "\r\n")
	return []byte(line), nil
}
