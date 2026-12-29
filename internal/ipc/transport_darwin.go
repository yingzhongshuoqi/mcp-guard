//go:build darwin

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

	var pid int
	var xucred *unix.Xucred
	var pidErr error
	var credErr error

	if ctrlErr := raw.Control(func(fd uintptr) {
		pid, pidErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		xucred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); ctrlErr != nil {
		return PeerCred{}, fmt.Errorf("raw control: %w", ctrlErr)
	}
	if pidErr != nil {
		return PeerCred{}, fmt.Errorf("LOCAL_PEERPID: %w", pidErr)
	}
	if credErr != nil {
		return PeerCred{}, fmt.Errorf("LOCAL_PEERCRED: %w", credErr)
	}
	if xucred == nil {
		return PeerCred{}, fmt.Errorf("LOCAL_PEERCRED returned nil")
	}

	return PeerCred{
		PID: pid,
		UID: xucred.Uid,
	}, nil
}
