//go:build windows

package ipc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	procGetNamedPipeClientProcessId = modKernel32.NewProc("GetNamedPipeClientProcessId")
	procGetNamedPipeServerProcessId = modKernel32.NewProc("GetNamedPipeServerProcessId")
	procWaitNamedPipeW              = modKernel32.NewProc("WaitNamedPipeW")

	modNtdll                  = windows.NewLazySystemDLL("ntdll.dll")
	procNtQuerySecurityObject = modNtdll.NewProc("NtQuerySecurityObject")
)

const (
	pipeBufferSize = 16 * 1024
)

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

func currentUserSID() (string, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return "", fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer func() { _ = token.Close() }()

	tu, err := token.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("GetTokenUser: %w", err)
	}
	if tu == nil || tu.User.Sid == nil {
		return "", errors.New("GetTokenUser returned nil SID")
	}
	return tu.User.Sid.String(), nil
}

// PipeSDDL returns the canonical SDDL string restricting named pipe access to the current user
// and LocalSystem while explicitly denying ANONYMOUS LOGON (AN).
// Remote network clients are rejected at the NPFS kernel layer via PIPE_REJECT_REMOTE_CLIENTS
// instead of a Deny ACE for NETWORK (NU), because local Windows OpenSSH / Remote-SSH / WinRM
// logon sessions include NT AUTHORITY\NETWORK (S-1-5-2) in their process token and would
// otherwise be blocked from dialing their own local daemon.
// Note: Placing a Deny ACE for Everyone (WD) before the Allow ACE would block the current user
// because every Windows user token includes Everyone; omitting an Allow ACE for WD enforces
// default-deny for all other principals under a protected DACL (D:P).
func PipeSDDL(userSID string) string {
	return fmt.Sprintf("D:P(D;;GA;;;AN)(A;;GA;;;%s)(A;;GA;;;SY)", userSID)
}

// PipeName returns the Windows named pipe path for stateDir.
// Default ~/.wardcage uses \\.\pipe\wardcage-control-<sid>; custom directories append -<sha256_8hex>.
func PipeName(stateDir string) (string, error) {
	sid, err := currentUserSID()
	if err != nil {
		return "", err
	}

	cleanDir := ""
	if strings.TrimSpace(stateDir) != "" {
		cleanDir = filepath.Clean(stateDir)
	} else {
		resolved, rerr := ResolveStateDir("")
		if rerr != nil {
			return "", rerr
		}
		cleanDir = resolved
	}

	defaultDir := ""
	if home, herr := os.UserHomeDir(); herr == nil {
		defaultDir = filepath.Clean(filepath.Join(home, ".wardcage"))
	}

	if defaultDir != "" && strings.EqualFold(cleanDir, defaultDir) {
		return fmt.Sprintf(`\\.\pipe\wardcage-control-%s`, sid), nil
	}

	sum := sha256.Sum256([]byte(cleanDir))
	return fmt.Sprintf(`\\.\pipe\wardcage-control-%s-%s`, sid, hex.EncodeToString(sum[:4])), nil
}

func buildPipeSecurityAttributes(sid string) (*windows.SecurityAttributes, error) {
	sd, err := windows.SecurityDescriptorFromString(PipeSDDL(sid))
	if err != nil {
		return nil, fmt.Errorf("SecurityDescriptorFromString: %w", err)
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}, nil
}

func createPipeInstance(nameUTF16 *uint16, sa *windows.SecurityAttributes, first bool) (windows.Handle, error) {
	openMode := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		openMode |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	pipeMode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | windows.PIPE_REJECT_REMOTE_CLIENTS)
	h, err := windows.CreateNamedPipe(
		nameUTF16,
		openMode,
		pipeMode,
		windows.PIPE_UNLIMITED_INSTANCES,
		pipeBufferSize,
		pipeBufferSize,
		0,
		sa,
	)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return h, nil
}

func getNamedPipeClientPID(h windows.Handle) (int, error) {
	var pid uint32
	r1, _, e1 := procGetNamedPipeClientProcessId.Call(uintptr(h), uintptr(unsafe.Pointer(&pid)))
	if r1 == 0 {
		if e1 != nil && e1 != windows.ERROR_SUCCESS {
			return 0, e1
		}
		return 0, errors.New("GetNamedPipeClientProcessId failed")
	}
	return int(pid), nil
}

func getNamedPipeServerPID(h windows.Handle) (int, error) {
	var pid uint32
	r1, _, e1 := procGetNamedPipeServerProcessId.Call(uintptr(h), uintptr(unsafe.Pointer(&pid)))
	if r1 == 0 {
		if e1 != nil && e1 != windows.ERROR_SUCCESS {
			return 0, e1
		}
		return 0, errors.New("GetNamedPipeServerProcessId failed")
	}
	return int(pid), nil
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

type pipeListener struct {
	pipeName      string
	pipeNameUTF16 *uint16
	sa            *windows.SecurityAttributes
	closeEvent    windows.Handle
	acceptEvent   windows.Handle

	acceptMu    sync.Mutex
	acceptOv    *windows.Overlapped
	acceptDummy *uint32

	mu        sync.Mutex
	closed    bool
	nextPipe  windows.Handle
	opsWg     sync.WaitGroup
	closeOnce sync.Once
}

// Listen creates a Windows Named Pipe server bound to the state directory with strict SDDL.
func Listen(stateDir string) (Listener, error) {
	resolved, err := resolveOrDefaultStateDir(stateDir)
	if err != nil {
		return nil, err
	}
	if err := EnsureStateDir(resolved); err != nil {
		return nil, err
	}

	sid, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	pipeName, err := PipeName(resolved)
	if err != nil {
		return nil, err
	}
	nameUTF16, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return nil, fmt.Errorf("UTF16PtrFromString: %w", err)
	}
	sa, err := buildPipeSecurityAttributes(sid)
	if err != nil {
		return nil, err
	}

	firstPipe, err := createPipeInstance(nameUTF16, sa, true)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, fmt.Errorf("%w: pipe %q already exists: %v", ErrUnavailable, pipeName, err)
		}
		return nil, fmt.Errorf("CreateNamedPipe %q: %w", pipeName, err)
	}

	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(firstPipe)
		return nil, fmt.Errorf("CreateEvent: %w", err)
	}
	acceptEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(firstPipe)
		_ = windows.CloseHandle(closeEv)
		return nil, fmt.Errorf("CreateEvent accept: %w", err)
	}

	return &pipeListener{
		pipeName:      pipeName,
		pipeNameUTF16: nameUTF16,
		sa:            sa,
		closeEvent:    closeEv,
		acceptEvent:   acceptEv,
		acceptOv:      new(windows.Overlapped),
		acceptDummy:   new(uint32),
		nextPipe:      firstPipe,
	}, nil
}

func isAbortedPipeClientErr(err error) bool {
	return errors.Is(err, windows.ERROR_NO_DATA) ||
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) ||
		errors.Is(err, windows.ERROR_BROKEN_PIPE)
}

func (l *pipeListener) connectPipeOverlapped(pipe windows.Handle) error {
	if err := windows.ResetEvent(l.acceptEvent); err != nil {
		return fmt.Errorf("ResetEvent accept: %w", err)
	}

	ov := l.acceptOv
	*ov = windows.Overlapped{HEvent: l.acceptEvent}
	dummy := l.acceptDummy
	*dummy = 0

	var pinner runtime.Pinner
	pinner.Pin(ov)
	pinner.Pin(dummy)
	defer pinner.Unpin()

	err := windows.ConnectNamedPipe(pipe, ov)
	switch {
	case err == nil || errors.Is(err, windows.ERROR_PIPE_CONNECTED):
		return nil
	case errors.Is(err, windows.ERROR_IO_PENDING):
		waitRes, werr := windows.WaitForMultipleObjects([]windows.Handle{l.acceptEvent, l.closeEvent}, false, windows.INFINITE)
		if werr != nil {
			_ = windows.CancelIoEx(pipe, ov)
			_ = windows.GetOverlappedResult(pipe, ov, dummy, true)
			return fmt.Errorf("WaitForMultipleObjects accept: %w", werr)
		}
		if waitRes != windows.WAIT_OBJECT_0 {
			_ = windows.CancelIoEx(pipe, ov)
			_ = windows.GetOverlappedResult(pipe, ov, dummy, true)
			return net.ErrClosed
		}
		if gerr := windows.GetOverlappedResult(pipe, ov, dummy, true); gerr != nil {
			if errors.Is(gerr, windows.ERROR_OPERATION_ABORTED) {
				return net.ErrClosed
			}
			return gerr
		}
		return nil
	default:
		return err
	}
}

func (l *pipeListener) Accept() (Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	l.opsWg.Add(1)
	l.mu.Unlock()
	defer l.opsWg.Done()

	l.acceptMu.Lock()
	defer l.acceptMu.Unlock()

	for {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return nil, net.ErrClosed
		}
		pipe := l.nextPipe
		l.nextPipe = windows.InvalidHandle
		l.mu.Unlock()

		if pipe == windows.InvalidHandle {
			var err error
			pipe, err = createPipeInstance(l.pipeNameUTF16, l.sa, false)
			if err != nil {
				l.mu.Lock()
				closed := l.closed
				l.mu.Unlock()
				if closed {
					return nil, net.ErrClosed
				}
				return nil, fmt.Errorf("CreateNamedPipe instance: %w", err)
			}
		}

		connectErr := l.connectPipeOverlapped(pipe)

		// Pre-create the next listening instance BEFORE closing a dead pipe or returning,
		// so concurrent dials never observe a zero-instance gap (ERROR_FILE_NOT_FOUND).
		l.mu.Lock()
		closed := l.closed
		if !closed && l.nextPipe == windows.InvalidHandle {
			if next, nerr := createPipeInstance(l.pipeNameUTF16, l.sa, false); nerr == nil {
				l.nextPipe = next
			}
		}
		l.mu.Unlock()

		if closed {
			_ = windows.CloseHandle(pipe)
			return nil, net.ErrClosed
		}

		if connectErr != nil {
			_ = windows.CloseHandle(pipe)
			if errors.Is(connectErr, net.ErrClosed) {
				return nil, net.ErrClosed
			}
			// A client that connected before Accept() ran and already closed its handle
			// causes ConnectNamedPipe / GetOverlappedResult to return ERROR_NO_DATA,
			// ERROR_PIPE_NOT_CONNECTED, or ERROR_BROKEN_PIPE. Discard that aborted
			// instance and continue accepting on the freshly pre-created nextPipe.
			if isAbortedPipeClientErr(connectErr) {
				continue
			}
			return nil, fmt.Errorf("ConnectNamedPipe: %w", connectErr)
		}

		pid, pidErr := getNamedPipeClientPID(pipe)
		if pidErr != nil {
			_ = windows.CloseHandle(pipe)
			if isAbortedPipeClientErr(pidErr) {
				continue
			}
			return nil, fmt.Errorf("%w: %v", ErrPermissionDenied, pidErr)
		}

		conn, cerr := newPipeConn(pipe, l.pipeName, PeerCred{PID: pid})
		if cerr != nil {
			_ = windows.CloseHandle(pipe)
			return nil, cerr
		}
		return conn, nil
	}
}

func (l *pipeListener) Close() error {
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		if l.nextPipe != windows.InvalidHandle {
			_ = windows.CloseHandle(l.nextPipe)
			l.nextPipe = windows.InvalidHandle
		}
		l.mu.Unlock()

		_ = windows.SetEvent(l.closeEvent)
		l.opsWg.Wait()
		_ = windows.CloseHandle(l.closeEvent)
		_ = windows.CloseHandle(l.acceptEvent)
	})
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return pipeAddr(l.pipeName)
}

type tokenOwnerInfo struct {
	Owner *windows.SID
}

var (
	processSIDOnce sync.Once
	cachedUserSID  *windows.SID
	cachedOwnerSID *windows.SID
	cachedSIDsErr  error
)

func currentProcessUserAndOwnerSIDs() (userSID, ownerSID *windows.SID, err error) {
	processSIDOnce.Do(func() {
		cachedUserSID, cachedOwnerSID, cachedSIDsErr = resolveCurrentProcessUserAndOwnerSIDs()
	})
	return cachedUserSID, cachedOwnerSID, cachedSIDsErr
}

func resolveCurrentProcessUserAndOwnerSIDs() (userSID, ownerSID *windows.SID, err error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return nil, nil, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer func() { _ = token.Close() }()

	tu, err := token.GetTokenUser()
	if err != nil {
		return nil, nil, fmt.Errorf("GetTokenUser: %w", err)
	}
	if tu == nil || tu.User.Sid == nil {
		return nil, nil, errors.New("GetTokenUser returned nil SID")
	}

	userCopy, cerr := tu.User.Sid.Copy()
	if cerr != nil {
		userCopy = tu.User.Sid
	}

	const ptrSize = unsafe.Sizeof(uintptr(0))
	n := uint32(64)
	for {
		words := (uintptr(n) + ptrSize - 1) / ptrSize
		if words == 0 {
			words = 1
		}
		buf := make([]uintptr, words)
		byteLen := uint32(len(buf)) * uint32(ptrSize)
		gerr := windows.GetTokenInformation(token, windows.TokenOwner, (*byte)(unsafe.Pointer(&buf[0])), byteLen, &n)
		if gerr == nil {
			to := (*tokenOwnerInfo)(unsafe.Pointer(&buf[0]))
			var ownerCopy *windows.SID
			if to.Owner != nil {
				ownerCopy, _ = to.Owner.Copy()
			}
			runtime.KeepAlive(buf)
			return userCopy, ownerCopy, nil
		}
		if !errors.Is(gerr, windows.ERROR_INSUFFICIENT_BUFFER) || n <= byteLen {
			return userCopy, nil, nil
		}
	}
}

func verifyPipeServerSecurity(h windows.Handle, expectedUserSID, expectedOwnerSID *windows.SID) error {
	if h == 0 || h == windows.InvalidHandle || expectedUserSID == nil {
		return fmt.Errorf("%w: invalid pipe handle or expected SID", ErrPermissionDenied)
	}

	const (
		statusSuccess        uint32 = 0x00000000
		statusBufferTooSmall uint32 = 0xC0000023
		maxSecDescBytes      uint32 = 64 * 1024
		ptrSize                     = unsafe.Sizeof(uintptr(0))
	)

	bufSize := uint32(256)
	var sdBuf []uintptr
	for {
		words := (uintptr(bufSize) + ptrSize - 1) / ptrSize
		if words == 0 {
			words = 1
		}
		sdBuf = make([]uintptr, words)
		actualBufSize := uint32(len(sdBuf)) * uint32(ptrSize)
		var needed uint32
		r1, _, _ := procNtQuerySecurityObject.Call(
			uintptr(h),
			uintptr(windows.OWNER_SECURITY_INFORMATION),
			uintptr(unsafe.Pointer(&sdBuf[0])),
			uintptr(actualBufSize),
			uintptr(unsafe.Pointer(&needed)),
		)
		status := uint32(r1)
		if status == statusSuccess {
			break
		}
		if status != statusBufferTooSmall || needed <= actualBufSize || needed > maxSecDescBytes {
			return fmt.Errorf("%w: NtQuerySecurityObject(owner): NTSTATUS 0x%08x", ErrPermissionDenied, status)
		}
		bufSize = needed
	}

	sd := (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&sdBuf[0]))
	pipeOwnerSID, _, err := sd.Owner()
	if err != nil || pipeOwnerSID == nil {
		runtime.KeepAlive(sdBuf)
		return fmt.Errorf("%w: pipe security descriptor owner unavailable: %v", ErrPermissionDenied, err)
	}
	ownerMatched := windows.EqualSid(pipeOwnerSID, expectedUserSID) ||
		(expectedOwnerSID != nil && windows.EqualSid(pipeOwnerSID, expectedOwnerSID))
	runtime.KeepAlive(sdBuf)
	if !ownerMatched {
		return fmt.Errorf("%w: pipe owner SID mismatch", ErrPermissionDenied)
	}

	pid, pidErr := getNamedPipeServerPID(h)
	if pidErr != nil || pid <= 0 {
		return fmt.Errorf("%w: GetNamedPipeServerProcessId failed: %v", ErrPermissionDenied, pidErr)
	}

	procH, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("%w: OpenProcess(server pid %d): %v", ErrPermissionDenied, pid, err)
	}
	defer func() { _ = windows.CloseHandle(procH) }()

	var srvTok windows.Token
	if err := windows.OpenProcessToken(procH, windows.TOKEN_QUERY, &srvTok); err != nil {
		return fmt.Errorf("%w: OpenProcessToken(server pid %d): %v", ErrPermissionDenied, pid, err)
	}
	defer func() { _ = srvTok.Close() }()

	srvTU, err := srvTok.GetTokenUser()
	if err != nil || srvTU == nil || srvTU.User.Sid == nil {
		return fmt.Errorf("%w: GetTokenUser(server pid %d): %v", ErrPermissionDenied, pid, err)
	}
	if !windows.EqualSid(srvTU.User.Sid, expectedUserSID) {
		return fmt.Errorf("%w: pipe server user SID mismatch", ErrPermissionDenied)
	}
	return nil
}

func dialTransport(ctx context.Context, stateDir string) (Conn, error) {
	pipeName, err := PipeName(stateDir)
	if err != nil {
		return nil, err
	}
	nameUTF16, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return nil, fmt.Errorf("UTF16PtrFromString: %w", err)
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
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION,
			0,
		)
		if err == nil {
			curUserSID, curOwnerSID, sidErr := currentProcessUserAndOwnerSIDs()
			if sidErr != nil {
				_ = windows.CloseHandle(h)
				return nil, fmt.Errorf("%w: resolve current user SID: %v", ErrPermissionDenied, sidErr)
			}
			if verr := verifyPipeServerSecurity(h, curUserSID, curOwnerSID); verr != nil {
				_ = windows.CloseHandle(h)
				return nil, verr
			}
			pid, pidErr := getNamedPipeServerPID(h)
			if pidErr != nil || pid <= 0 {
				_ = windows.CloseHandle(h)
				return nil, fmt.Errorf("%w: invalid named pipe server PID: %v", ErrPermissionDenied, pidErr)
			}
			conn, cerr := newPipeConn(h, pipeName, PeerCred{PID: pid})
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

		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("%w: %v", ErrPermissionDenied, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
}

type pipeConn struct {
	handle   windows.Handle
	pipeName string
	cred     PeerCred

	closeEvent       windows.Handle
	readCancelEvent  windows.Handle
	writeCancelEvent windows.Handle
	readEvent        windows.Handle
	writeEvent       windows.Handle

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

func newPipeConn(h windows.Handle, pipeName string, cred PeerCred) (*pipeConn, error) {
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
	readEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(readCancelEv)
		_ = windows.CloseHandle(writeCancelEv)
		return nil, fmt.Errorf("CreateEvent read: %w", err)
	}
	writeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(readCancelEv)
		_ = windows.CloseHandle(writeCancelEv)
		_ = windows.CloseHandle(readEv)
		return nil, fmt.Errorf("CreateEvent write: %w", err)
	}
	return &pipeConn{
		handle:           h,
		pipeName:         pipeName,
		cred:             cred,
		closeEvent:       closeEv,
		readCancelEvent:  readCancelEv,
		writeCancelEvent: writeCancelEv,
		readEvent:        readEv,
		writeEvent:       writeEv,
		readOv:           new(windows.Overlapped),
		readN:            new(uint32),
		readBuf:          make([]byte, pipeBufferSize),
		writeOv:          new(windows.Overlapped),
		writeN:           new(uint32),
		writeBuf:         make([]byte, pipeBufferSize),
	}, nil
}

func (c *pipeConn) PeerCred() PeerCred {
	return c.cred
}

func (c *pipeConn) acquireHandle() (windows.Handle, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return windows.InvalidHandle, false
	}
	c.opsWg.Add(1)
	return c.handle, true
}

func (c *pipeConn) releaseHandle() {
	c.opsWg.Done()
}

func (c *pipeConn) isClosed() bool {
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

func (c *pipeConn) Read(p []byte) (int, error) {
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

	if err := windows.ResetEvent(c.readEvent); err != nil {
		return 0, fmt.Errorf("ResetEvent read: %w", err)
	}

	readLen := len(p)
	if readLen > len(c.readBuf) {
		readLen = len(c.readBuf)
	}
	ioBuf := c.readBuf[:readLen]

	*c.readOv = windows.Overlapped{HEvent: c.readEvent}
	*c.readN = 0

	var pinner runtime.Pinner
	pinner.Pin(c.readOv)
	pinner.Pin(c.readN)
	pinner.Pin(&ioBuf[0])
	defer pinner.Unpin()

	err := windows.ReadFile(h, ioBuf, c.readN, c.readOv)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		res, werr := windows.WaitForMultipleObjects(
			[]windows.Handle{c.readEvent, c.closeEvent, c.readCancelEvent},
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

func (c *pipeConn) Write(p []byte) (int, error) {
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

func (c *pipeConn) writeChunk(h windows.Handle, chunk []byte) (int, error) {
	waitMs, expired := timeoutMillis(c.writeDeadline.Load())
	if expired {
		return 0, os.ErrDeadlineExceeded
	}

	if err := windows.ResetEvent(c.writeEvent); err != nil {
		return 0, fmt.Errorf("ResetEvent write: %w", err)
	}

	ioBuf := c.writeBuf[:len(chunk)]
	copy(ioBuf, chunk)

	*c.writeOv = windows.Overlapped{HEvent: c.writeEvent}
	*c.writeN = 0

	var pinner runtime.Pinner
	pinner.Pin(c.writeOv)
	pinner.Pin(c.writeN)
	pinner.Pin(&ioBuf[0])
	defer pinner.Unpin()

	err := windows.WriteFile(h, ioBuf, c.writeN, c.writeOv)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		res, werr := windows.WaitForMultipleObjects(
			[]windows.Handle{c.writeEvent, c.closeEvent, c.writeCancelEvent},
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

func (c *pipeConn) Close() error {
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
		_ = windows.CloseHandle(c.readEvent)
		_ = windows.CloseHandle(c.writeEvent)
	})
	return nil
}

func (c *pipeConn) LocalAddr() net.Addr  { return pipeAddr(c.pipeName) }
func (c *pipeConn) RemoteAddr() net.Addr { return pipeAddr(c.pipeName) }

func (c *pipeConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *pipeConn) SetReadDeadline(t time.Time) error {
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

func (c *pipeConn) SetWriteDeadline(t time.Time) error {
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
