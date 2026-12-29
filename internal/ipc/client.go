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
	maxIPCFrameBytes = 1024 * 1024 // 1 MiB safety cap for control-plane line JSON
)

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

// VerifyToolPins atomically verifies and persists tool pin hashes via the daemon.
func (c *Client) VerifyToolPins(ctx context.Context, serverID string, trustOnFirstUse bool, items []PinVerifyInput) ([]PinRecord, error) {
	resp, err := c.call(ctx, Request{
		Op:              OpVerifyToolPin,
		ServerID:        serverID,
		TrustOnFirstUse: trustOnFirstUse,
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
