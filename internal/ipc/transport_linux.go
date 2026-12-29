//go:build linux

package ipc

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func peerCredUnix(uc *net.UnixConn) (PeerCred, error) {
	raw, err := uc.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("syscall conn: %w", err)
	}

	var ucred *unix.Ucred
	var sockErr error
	if ctrlErr := raw.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); ctrlErr != nil {
		return PeerCred{}, fmt.Errorf("raw control: %w", ctrlErr)
	}
	if sockErr != nil {
		return PeerCred{}, fmt.Errorf("SO_PEERCRED: %w", sockErr)
	}
	if ucred == nil {
		return PeerCred{}, fmt.Errorf("SO_PEERCRED returned nil")
	}

	return PeerCred{
		PID: int(ucred.Pid),
		UID: ucred.Uid,
	}, nil
}
