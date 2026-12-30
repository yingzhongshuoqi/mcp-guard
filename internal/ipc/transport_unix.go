//go:build linux || darwin

package ipc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	socketFileName = "wardcage-control.sock"
	// maxUnixSocketPathLen stays safely below Linux (108) and macOS (104) sockaddr_un.sun_path limits.
	maxUnixSocketPathLen = 100
)

// SocketPath returns the Unix domain socket path for stateDir.
// When <stateDir>/wardcage-control.sock exceeds sockaddr_un.sun_path limits, it falls back to
// a deterministic, user-private short path under os.TempDir().
func SocketPath(stateDir string) string {
	clean := filepath.Clean(stateDir)
	direct := filepath.Join(clean, socketFileName)
	if len(direct) <= maxUnixSocketPathLen {
		return direct
	}
	sum := sha256.Sum256([]byte(clean))
	return filepath.Join(os.TempDir(), fmt.Sprintf("wardcage-%d", os.Getuid()), "c-"+hex.EncodeToString(sum[:8])+".sock")
}

func ensurePrivateSocketDir(dir string) error {
	clean := filepath.Clean(dir)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return fmt.Errorf("create socket dir %q: %w", clean, err)
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("lstat socket dir %q: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: socket dir %q is not a real directory", ErrPermissionDenied, clean)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Getuid()) {
		return fmt.Errorf("%w: socket dir %q owned by uid %d, want %d", ErrPermissionDenied, clean, st.Uid, os.Getuid())
	}
	if err := os.Chmod(clean, 0o700); err != nil {
		return fmt.Errorf("chmod socket dir %q: %w", clean, err)
	}
	return nil
}

type unixConn struct {
	*net.UnixConn
	cred PeerCred
}

func (c *unixConn) PeerCred() PeerCred {
	return c.cred
}

type unixListener struct {
	ln       net.Listener
	sockPath string
}

// Listen binds and listens on <stateDir>/wardcage-control.sock with 0700 directory and 0600 socket permissions.
func Listen(stateDir string) (Listener, error) {
	resolved, err := resolveOrDefaultStateDir(stateDir)
	if err != nil {
		return nil, err
	}
	if err := EnsureStateDir(resolved); err != nil {
		return nil, err
	}

	sockPath := SocketPath(resolved)
	if filepath.Dir(sockPath) != filepath.Clean(resolved) {
		if err := ensurePrivateSocketDir(filepath.Dir(sockPath)); err != nil {
			return nil, err
		}
	}
	if _, err := os.Lstat(sockPath); err == nil {
		probe, derr := net.DialTimeout("unix", sockPath, 200*time.Millisecond)
		if derr == nil {
			_ = probe.Close()
			return nil, fmt.Errorf("%w: control socket %q is already active", ErrUnavailable, sockPath)
		}
		if rerr := os.Remove(sockPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, fmt.Errorf("remove stale socket %q: %w", sockPath, rerr)
		}
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %q: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod socket %q: %w", sockPath, err)
	}

	return &unixListener{ln: ln, sockPath: sockPath}, nil
}

func (l *unixListener) Accept() (Conn, error) {
	c, err := l.ln.Accept()
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("%w: unexpected connection type %T", ErrProtocol, c)
	}

	cred, err := peerCredUnix(uc)
	if err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("%w: %v", ErrPermissionDenied, err)
	}
	if cred.UID != uint32(os.Getuid()) {
		_ = uc.Close()
		return nil, fmt.Errorf("%w: peer uid %d does not match process uid %d", ErrPermissionDenied, cred.UID, os.Getuid())
	}

	return &unixConn{UnixConn: uc, cred: cred}, nil
}

func (l *unixListener) Close() error {
	err := l.ln.Close()
	if rerr := os.Remove(l.sockPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && err == nil {
		err = rerr
	}
	return err
}

func (l *unixListener) Addr() net.Addr {
	return l.ln.Addr()
}

func dialTransport(ctx context.Context, stateDir string) (Conn, error) {
	sockPath := SocketPath(stateDir)
	if filepath.Dir(sockPath) != filepath.Clean(stateDir) {
		info, err := os.Lstat(filepath.Dir(sockPath))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("%w: socket dir %q is not a real directory", ErrPermissionDenied, filepath.Dir(sockPath))
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Getuid()) {
			return nil, fmt.Errorf("%w: socket dir %q owned by uid %d, want %d", ErrPermissionDenied, filepath.Dir(sockPath), st.Uid, os.Getuid())
		}
	}
	if _, err := os.Stat(sockPath); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}

	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("%w: unexpected connection type %T", ErrProtocol, c)
	}

	cred, err := peerCredUnix(uc)
	if err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("%w: %v", ErrPermissionDenied, err)
	}
	if cred.UID != uint32(os.Getuid()) {
		_ = uc.Close()
		return nil, fmt.Errorf("%w: server uid %d does not match process uid %d", ErrPermissionDenied, cred.UID, os.Getuid())
	}

	return &unixConn{UnixConn: uc, cred: cred}, nil
}
