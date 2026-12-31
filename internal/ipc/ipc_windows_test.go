//go:build windows

package ipc

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindows_PipeServerMutualAuth_Positive(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := newMockIPCServer(ln)
	go srv.serve()
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := client.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if !resp.OK || resp.DaemonPID != os.Getpid() {
		t.Fatalf("unexpected Ping response: %+v", resp)
	}
}

func TestWindows_PipeServerSecurity_NegativeMismatchSID(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	stopAccept := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr == nil {
			<-stopAccept
			_ = conn.Close()
		}
	}()
	defer func() {
		close(stopAccept)
		_ = ln.Close()
		<-done
	}()

	pipeName, err := PipeName(stateDir)
	if err != nil {
		t.Fatalf("PipeName: %v", err)
	}
	nameUTF16, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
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
	if err != nil {
		t.Fatalf("CreateFile(%q): %v", pipeName, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	curUserSID, curOwnerSID, err := currentProcessUserAndOwnerSIDs()
	if err != nil {
		t.Fatalf("currentProcessUserAndOwnerSIDs: %v", err)
	}

	// Positive verification against current process SIDs.
	if err := verifyPipeServerSecurity(h, curUserSID, curOwnerSID); err != nil {
		t.Fatalf("verifyPipeServerSecurity(current SIDs) failed: %v", err)
	}

	// Mismatched synthetic user SID must fail closed with ErrPermissionDenied.
	otherUserSID, err := windows.StringToSid("S-1-5-21-100-200-300-1001")
	if err != nil {
		t.Fatalf("StringToSid(otherUser): %v", err)
	}
	if err := verifyPipeServerSecurity(h, otherUserSID, nil); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for mismatched user SID, got: %v", err)
	}

	// Mismatched LocalSystem SID must fail closed with ErrPermissionDenied.
	systemSID, err := windows.StringToSid("S-1-5-18")
	if err != nil {
		t.Fatalf("StringToSid(S-1-5-18): %v", err)
	}
	if err := verifyPipeServerSecurity(h, systemSID, systemSID); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for LocalSystem SID mismatch, got: %v", err)
	}

	// Invalid handle (where GetSecurityInfo / getNamedPipeServerPID fail) must fail closed.
	if err := verifyPipeServerSecurity(windows.InvalidHandle, curUserSID, curOwnerSID); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied on invalid pipe handle, got: %v", err)
	}
}

func TestWindows_PipeListener_SurvivesEarlyClientDisconnectBeforeAccept(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	pipeName, err := PipeName(stateDir)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("PipeName: %v", err)
	}
	nameUTF16, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("UTF16PtrFromString: %v", err)
	}

	// Simulate a startup polling client connecting to the first pipe instance and
	// disconnecting (e.g. timing out) BEFORE serveIPC calls Accept().
	h, err := windows.CreateFile(
		nameUTF16,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION,
		0,
	)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("CreateFile(%q): %v", pipeName, err)
	}
	_ = windows.CloseHandle(h)

	srv := newMockIPCServer(ln)
	go srv.serve()
	defer srv.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Dial(ctx, stateDir)
	if err != nil {
		t.Fatalf("Dial after early client disconnect: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := client.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping after early client disconnect: %v", err)
	}
	if !resp.OK || resp.DaemonPID != os.Getpid() {
		t.Fatalf("unexpected Ping response: %+v", resp)
	}
}
