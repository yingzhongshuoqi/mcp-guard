//go:build windows

package ipc

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func TestWindows_PipeConnConcurrentReadWriteDeadlinesAndClose(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srvConnCh := make(chan Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			srvConnCh <- c
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := dialTransport(ctx, stateDir)
	if err != nil {
		t.Fatalf("dialTransport: %v", err)
	}
	srv := <-srvConnCh
	defer func() {
		_ = cli.Close()
		_ = srv.Close()
	}()

	// 1. Expired ReadDeadline returns os.ErrDeadlineExceeded without breaking subsequent reused readEvent reads.
	if err := cli.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 64)
	if _, rerr := cli.Read(buf); !errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded on read timeout, got %v", rerr)
	}

	// Clear deadline and verify reused readEvent/writeEvent work across multi-chunk payloads (>16 KiB pipeBufferSize).
	if err := cli.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear SetReadDeadline: %v", err)
	}

	const rounds = 64
	payload := make([]byte, 20*1024)
	for i := range payload {
		payload[i] = byte('A' + (i % 26))
	}

	errCh := make(chan error, 2)
	go func() {
		for i := 0; i < rounds; i++ {
			if _, werr := srv.Write(payload); werr != nil {
				errCh <- werr
				return
			}
		}
		errCh <- nil
	}()
	go func() {
		recv := make([]byte, len(payload))
		for i := 0; i < rounds; i++ {
			if _, rerr := io.ReadFull(cli, recv); rerr != nil {
				errCh <- rerr
				return
			}
		}
		errCh <- nil
	}()

	for i := 0; i < 2; i++ {
		if e := <-errCh; e != nil {
			t.Fatalf("multi-chunk pipe round-trip failed: %v", e)
		}
	}
}

func TestWindows_PipeConnCancelBlockedReadViaImmediateDeadline(t *testing.T) {
	stateDir := t.TempDir()
	ln, err := Listen(stateDir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srvConnCh := make(chan Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			srvConnCh <- c
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := dialTransport(ctx, stateDir)
	if err != nil {
		t.Fatalf("dialTransport: %v", err)
	}
	srv := <-srvConnCh
	defer func() {
		_ = cli.Close()
		_ = srv.Close()
	}()

	readErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 32)
		_, rerr := cli.Read(buf)
		readErrCh <- rerr
	}()

	// Cancel an already-blocked Read using immediate deadline (as used by ipc.Client).
	time.Sleep(30 * time.Millisecond)
	_ = cli.SetReadDeadline(time.Now())

	select {
	case rerr := <-readErrCh:
		if !errors.Is(rerr, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded on immediate cancel, got %v", rerr)
		}
	case <-time.After(500 * time.Millisecond):
		_ = cli.Close()
		<-readErrCh
		t.Fatal("SetReadDeadline(time.Now()) failed to wake blocked pipeConn.Read")
	}

	// Verify pipeConn remains usable after clearing deadline and ResetEvent(readEvent/readCancelEvent).
	if err := cli.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear SetReadDeadline: %v", err)
	}
	if _, err := srv.Write([]byte("after-cancel")); err != nil {
		t.Fatalf("srv.Write after cancel: %v", err)
	}
	out := make([]byte, len("after-cancel"))
	if _, err := io.ReadFull(cli, out); err != nil {
		t.Fatalf("ReadFull after cancel: %v", err)
	}
	if string(out) != "after-cancel" {
		t.Fatalf("got %q, want %q", string(out), "after-cancel")
	}
}

func TestWindows_PipeConnConcurrentDeadlinesAndCloseRace(t *testing.T) {
	for iter := 0; iter < 15; iter++ {
		stateDir := t.TempDir()
		ln, err := Listen(stateDir)
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}

		srvConnCh := make(chan Conn, 1)
		go func() {
			c, aerr := ln.Accept()
			if aerr == nil {
				srvConnCh <- c
			}
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cli, err := dialTransport(ctx, stateDir)
		cancel()
		if err != nil {
			_ = ln.Close()
			t.Fatalf("dialTransport: %v", err)
		}
		srv := <-srvConnCh

		var wg sync.WaitGroup
		wg.Add(4)
		go func() {
			defer wg.Done()
			buf := make([]byte, 128)
			for i := 0; i < 10; i++ {
				if _, rerr := cli.Read(buf); errors.Is(rerr, net.ErrClosed) {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			msg := []byte("ping\n")
			for i := 0; i < 10; i++ {
				if _, werr := cli.Write(msg); errors.Is(werr, net.ErrClosed) {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				_ = cli.SetReadDeadline(time.Now().Add(-time.Millisecond))
				_ = cli.SetWriteDeadline(time.Now().Add(-time.Millisecond))
				_ = cli.SetDeadline(time.Time{})
			}
		}()
		go func() {
			defer wg.Done()
			time.Sleep(5 * time.Millisecond)
			_ = cli.Close()
			_ = srv.Close()
			_ = ln.Close()
		}()
		wg.Wait()
	}
}
