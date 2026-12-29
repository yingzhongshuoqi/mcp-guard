//go:build windows

package dockersandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const dockerPipeBufferSize = 64 * 1024

var (
	modKernel32        = windows.NewLazySystemDLL("kernel32.dll")
	procWaitNamedPipeW = modKernel32.NewProc("WaitNamedPipeW")
)

func defaultDockerEndpoint() string {
	return `npipe:////./pipe/docker_engine`
}

func dialUnixSocket(ctx context.Context, sockPath string) (net.Conn, error) {
	return nil, errors.New("dockersandbox: unix domain sockets are not supported on windows")
}

func waitNamedPipe(nameUTF16 *uint16, timeoutMs uint32) error {
	r1, _, e1 := procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(nameUTF16)), uintptr(timeoutMs))
	if r1 == 0 {
		if e1 != nil && e1 != windows.ERROR_SUCCESS {
			return e1
		}
		return errors.New("WaitNamedPipeW failed")
	}
	return nil
}

func dialNamedPipe(ctx context.Context, pipePath string) (net.Conn, error) {
	nameUTF16, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		return nil, fmt.Errorf("UTF16PtrFromString(%q): %w", pipePath, err)
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		h, err := windows.CreateFile(
			nameUTF16,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED,
			0,
		)
		if err == nil {
			conn, cerr := newWinPipeConn(h, pipePath)
			if cerr != nil {
				_ = windows.CloseHandle(h)
				return nil, cerr
			}
			return conn, nil
		}

		if errors.Is(err, windows.ERROR_PIPE_BUSY) {
			waitMs := uint32(100)
			if dl, ok := ctx.Deadline(); ok {
				rem := time.Until(dl)
				if rem <= 0 {
					return nil, context.DeadlineExceeded
				}
				if rem < 100*time.Millisecond {
					waitMs = uint32(rem.Milliseconds())
					if waitMs == 0 {
						waitMs = 1
					}
				}
			}
			_ = waitNamedPipe(nameUTF16, waitMs)
			continue
		}

		return nil, fmt.Errorf("open docker named pipe %q: %w", pipePath, err)
	}
}

type winPipeAddr string

func (a winPipeAddr) Network() string { return "npipe" }
func (a winPipeAddr) String() string  { return string(a) }

type winPipeConn struct {
	handle   windows.Handle
	pipeName string

	closeEvent       windows.Handle
	readCancelEvent  windows.Handle
	writeCancelEvent windows.Handle

	readDeadline  atomic.Int64
	writeDeadline atomic.Int64

	readMu  sync.Mutex
	writeMu sync.Mutex

	readOv   *windows.Overlapped
	readN    *uint32
	readBuf  []byte
	writeOv  *windows.Overlapped
	writeN   *uint32
	writeBuf []byte

	mu        sync.Mutex
	closed    bool
	opsWg     sync.WaitGroup
	closeOnce sync.Once
}

func newWinPipeConn(h windows.Handle, pipeName string) (*winPipeConn, error) {
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("CreateEvent close: %w", err)
	}
	readCancelEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		return nil, fmt.Errorf("CreateEvent readCancel: %w", err)
	}
	writeCancelEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(readCancelEv)
		return nil, fmt.Errorf("CreateEvent writeCancel: %w", err)
	}
	return &winPipeConn{
		handle:           h,
		pipeName:         pipeName,
		closeEvent:       closeEv,
		readCancelEvent:  readCancelEv,
		writeCancelEvent: writeCancelEv,
		readOv:           new(windows.Overlapped),
		readN:            new(uint32),
		readBuf:          make([]byte, dockerPipeBufferSize),
		writeOv:          new(windows.Overlapped),
		writeN:           new(uint32),
		writeBuf:         make([]byte, dockerPipeBufferSize),
	}, nil
}

func (c *winPipeConn) acquireHandle() (windows.Handle, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return windows.InvalidHandle, false
	}
	c.opsWg.Add(1)
	return c.handle, true
}

func (c *winPipeConn) releaseHandle() {
	c.opsWg.Done()
}

func (c *winPipeConn) isClosed() bool {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	return closed
}

func timeoutMillis(deadlineNano int64) (uint32, bool) {
	if deadlineNano == 0 {
		return windows.INFINITE, false
	}
	rem := time.Until(time.Unix(0, deadlineNano))
	if rem <= 0 {
		return 0, true
	}
	ms := (rem + time.Millisecond - 1).Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	return uint32(ms), false
}

func (c *winPipeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	h, ok := c.acquireHandle()
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.releaseHandle()

	waitMs, expired := timeoutMillis(c.readDeadline.Load())
	if expired {
		return 0, os.ErrDeadlineExceeded
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, fmt.Errorf("CreateEvent read: %w", err)
	}
	defer func() { _ = windows.CloseHandle(ev) }()

	readLen := len(p)
	if readLen > len(c.readBuf) {
		readLen = len(c.readBuf)
	}
	ioBuf := c.readBuf[:readLen]

	*c.readOv = windows.Overlapped{HEvent: ev}
	*c.readN = 0

	var pinner runtime.Pinner
	pinner.Pin(c.readOv)
	pinner.Pin(c.readN)
	pinner.Pin(&ioBuf[0])
	defer pinner.Unpin()

	err = windows.ReadFile(h, ioBuf, c.readN, c.readOv)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		res, werr := windows.WaitForMultipleObjects(
			[]windows.Handle{ev, c.closeEvent, c.readCancelEvent},
			false,
			waitMs,
		)
		if werr != nil {
			_ = windows.CancelIoEx(h, c.readOv)
			_ = windows.GetOverlappedResult(h, c.readOv, c.readN, true)
			return 0, fmt.Errorf("WaitForMultipleObjects read: %w", werr)
		}
		switch res {
		case windows.WAIT_OBJECT_0:
			err = windows.GetOverlappedResult(h, c.readOv, c.readN, true)
		case windows.WAIT_OBJECT_0 + 1:
			_ = windows.CancelIoEx(h, c.readOv)
			_ = windows.GetOverlappedResult(h, c.readOv, c.readN, true)
			return 0, net.ErrClosed
		case windows.WAIT_OBJECT_0 + 2, uint32(windows.WAIT_TIMEOUT):
			_ = windows.CancelIoEx(h, c.readOv)
			_ = windows.GetOverlappedResult(h, c.readOv, c.readN, true)
			return 0, os.ErrDeadlineExceeded
		default:
			_ = windows.CancelIoEx(h, c.readOv)
			_ = windows.GetOverlappedResult(h, c.readOv, c.readN, true)
			return 0, net.ErrClosed
		}
	}

	n := int(*c.readN)
	if n > 0 {
		copy(p, ioBuf[:n])
	}
	if err == nil {
		return n, nil
	}
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) ||
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) ||
		errors.Is(err, windows.ERROR_NO_DATA) {
		return n, io.EOF
	}
	if c.isClosed() || errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *winPipeConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	h, ok := c.acquireHandle()
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.releaseHandle()

	total := 0
	for total < len(p) {
		chunkLen := len(p) - total
		if chunkLen > len(c.writeBuf) {
			chunkLen = len(c.writeBuf)
		}
		written, err := c.writeChunk(h, p[total:total+chunkLen])
		total += written
		if err != nil {
			return total, err
		}
		if written == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (c *winPipeConn) writeChunk(h windows.Handle, chunk []byte) (int, error) {
	waitMs, expired := timeoutMillis(c.writeDeadline.Load())
	if expired {
		return 0, os.ErrDeadlineExceeded
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, fmt.Errorf("CreateEvent write: %w", err)
	}
	defer func() { _ = windows.CloseHandle(ev) }()

	ioBuf := c.writeBuf[:len(chunk)]
	copy(ioBuf, chunk)

	*c.writeOv = windows.Overlapped{HEvent: ev}
	*c.writeN = 0

	var pinner runtime.Pinner
	pinner.Pin(c.writeOv)
	pinner.Pin(c.writeN)
	pinner.Pin(&ioBuf[0])
	defer pinner.Unpin()

	err = windows.WriteFile(h, ioBuf, c.writeN, c.writeOv)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		res, werr := windows.WaitForMultipleObjects(
			[]windows.Handle{ev, c.closeEvent, c.writeCancelEvent},
			false,
			waitMs,
		)
		if werr != nil {
			_ = windows.CancelIoEx(h, c.writeOv)
			_ = windows.GetOverlappedResult(h, c.writeOv, c.writeN, true)
			return 0, fmt.Errorf("WaitForMultipleObjects write: %w", werr)
		}
		switch res {
		case windows.WAIT_OBJECT_0:
			err = windows.GetOverlappedResult(h, c.writeOv, c.writeN, true)
		case windows.WAIT_OBJECT_0 + 1:
			_ = windows.CancelIoEx(h, c.writeOv)
			_ = windows.GetOverlappedResult(h, c.writeOv, c.writeN, true)
			return 0, net.ErrClosed
		case windows.WAIT_OBJECT_0 + 2, uint32(windows.WAIT_TIMEOUT):
			_ = windows.CancelIoEx(h, c.writeOv)
			_ = windows.GetOverlappedResult(h, c.writeOv, c.writeN, true)
			return 0, os.ErrDeadlineExceeded
		default:
			_ = windows.CancelIoEx(h, c.writeOv)
			_ = windows.GetOverlappedResult(h, c.writeOv, c.writeN, true)
			return 0, net.ErrClosed
		}
	}

	if err != nil {
		if c.isClosed() || errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
			return int(*c.writeN), net.ErrClosed
		}
		return int(*c.writeN), err
	}
	return int(*c.writeN), nil
}

func (c *winPipeConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()

		_ = windows.SetEvent(c.closeEvent)
		c.opsWg.Wait()

		_ = windows.CloseHandle(c.handle)
		_ = windows.CloseHandle(c.closeEvent)
		_ = windows.CloseHandle(c.readCancelEvent)
		_ = windows.CloseHandle(c.writeCancelEvent)
	})
	return nil
}

func (c *winPipeConn) LocalAddr() net.Addr  { return winPipeAddr(c.pipeName) }
func (c *winPipeConn) RemoteAddr() net.Addr { return winPipeAddr(c.pipeName) }

func (c *winPipeConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *winPipeConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDeadline.Store(0)
		_ = windows.ResetEvent(c.readCancelEvent)
		return nil
	}
	c.readDeadline.Store(t.UnixNano())
	if !t.After(time.Now()) {
		_ = windows.SetEvent(c.readCancelEvent)
	} else {
		_ = windows.ResetEvent(c.readCancelEvent)
	}
	return nil
}

func (c *winPipeConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDeadline.Store(0)
		_ = windows.ResetEvent(c.writeCancelEvent)
		return nil
	}
	c.writeDeadline.Store(t.UnixNano())
	if !t.After(time.Now()) {
		_ = windows.SetEvent(c.writeCancelEvent)
	} else {
		_ = windows.ResetEvent(c.writeCancelEvent)
	}
	return nil
}
