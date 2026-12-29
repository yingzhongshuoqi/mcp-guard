//go:build linux || darwin

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

const socketFileName = "control.sock"

// SocketPath returns the Unix domain socket path inside stateDir.
func SocketPath(stateDir string) string {
	return filepath.Join(filepath.Clean(stateDir), socketFileName)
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

// Listen binds and listens on <stateDir>/control.sock with 0700 directory and 0600 socket permissions.
func Listen(stateDir string) (Listener, error) {
	resolved, err := resolveOrDefaultStateDir(stateDir)
	if err != nil {
		return nil, err
	}
	if err := EnsureStateDir(resolved); err != nil {
		return nil, err
	}

	sockPath := SocketPath(resolved)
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
