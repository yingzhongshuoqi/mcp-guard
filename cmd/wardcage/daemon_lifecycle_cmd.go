package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
)

func runDaemonStop(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage daemon stop [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("daemon stop", flag.ContinueOnError)
	var (
		stateDirFlag   string
		langFlag       string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon stop",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage daemon stop"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage daemon stop: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon stop",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	if _, lerr := i18n.Resolve(langFlag); lerr != nil {
		fmt.Fprintf(stderr, "wardcage daemon stop: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon stop",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	stateDir, err := config.ResolveStateDir(stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon stop: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon stop",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	client, err := ipc.Dial(dialCtx, stateDir)
	cancel()
	if err != nil {
		if errors.Is(err, ipc.ErrUnavailable) {
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "daemon stop",
					OK:       true,
					ExitCode: 0,
					Daemon:   &agentDaemonStatus{Running: false},
					Data:     map[string]any{"status": "already_stopped"},
				})
				return 0
			}
			fmt.Fprintln(stdout, "wardcage daemon is not running.")
			return 0
		}
		fmt.Fprintf(stderr, "wardcage daemon stop: connect daemon: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon stop",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	callCtx, callCancel := context.WithTimeout(ctx, 2*time.Second)
	resp, stopErr := client.DaemonStop(callCtx)
	callCancel()
	_ = client.Close()

	if stopErr != nil {
		fmt.Fprintf(stderr, "wardcage daemon stop: %v\n", stopErr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon stop",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{stopErr.Error()},
			})
		}
		return 1
	}

	pid := 0
	if resp != nil {
		pid = resp.DaemonPID
	}

	// Wait briefly for runtime.json removal and IPC socket closure.
	waitDeadline := time.Now().Add(3 * time.Second)
	rtPath := ipc.RuntimeInfoPath(stateDir)
	for time.Now().Before(waitDeadline) {
		_, rtErr := os.Stat(rtPath)
		rtGone := errors.Is(rtErr, os.ErrNotExist)
		pCtx, pCancel := context.WithTimeout(ctx, 100*time.Millisecond)
		c, derr := ipc.Dial(pCtx, stateDir)
		pCancel()
		if derr == nil {
			_ = c.Close()
		}
		if rtGone && derr != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if jsonFlag {
		_ = writeAgentEnvelope(stdout, agentEnvelope{
			Command:  "daemon stop",
			OK:       true,
			ExitCode: 0,
			Daemon: &agentDaemonStatus{
				Running: false,
				PID:     pid,
			},
			Data: map[string]any{
				"status":     "stopped",
				"daemon_pid": pid,
			},
		})
		return 0
	}

	out, err := json.Marshal(struct {
		Status    string `json:"status"`
		DaemonPID int    `json:"daemon_pid,omitempty"`
	}{
		Status:    "stopped",
		DaemonPID: pid,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon stop: marshal output: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}

func runDaemonResume(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage daemon resume [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("daemon resume", flag.ContinueOnError)
	var (
		stateDirFlag   string
		langFlag       string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon resume",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage daemon resume"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage daemon resume: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon resume",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	if _, lerr := i18n.Resolve(langFlag); lerr != nil {
		fmt.Fprintf(stderr, "wardcage daemon resume: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon resume",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	stateDir, err := config.ResolveStateDir(stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon resume: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon resume",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	client, err := ipc.Dial(dialCtx, stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon resume: connect daemon: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon resume",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}
	defer func() { _ = client.Close() }()

	resp, err := client.DaemonResume(dialCtx)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon resume: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon resume",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	killed := false
	pid := 0
	if resp != nil {
		killed = resp.Killed
		pid = resp.DaemonPID
	}

	if jsonFlag {
		_ = writeAgentEnvelope(stdout, agentEnvelope{
			Command:  "daemon resume",
			OK:       true,
			ExitCode: 0,
			Daemon:   collectDaemonStatus(ctx, stateDir),
			Data: map[string]any{
				"status":     "resumed",
				"killed":     killed,
				"daemon_pid": pid,
			},
		})
		return 0
	}

	out, err := json.Marshal(struct {
		Status    string `json:"status"`
		Killed    bool   `json:"killed"`
		DaemonPID int    `json:"daemon_pid,omitempty"`
	}{
		Status:    "resumed",
		Killed:    killed,
		DaemonPID: pid,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon resume: marshal output: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}

func runDaemonReload(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage daemon reload [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("daemon reload", flag.ContinueOnError)
	var (
		stateDirFlag   string
		langFlag       string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon reload",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage daemon reload"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage daemon reload: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon reload",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	if _, lerr := i18n.Resolve(langFlag); lerr != nil {
		fmt.Fprintf(stderr, "wardcage daemon reload: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon reload",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	stateDir, err := config.ResolveStateDir(stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon reload: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon reload",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	client, err := ipc.Dial(dialCtx, stateDir)
	cancel()
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon reload: connect daemon: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon reload",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}
	defer func() { _ = client.Close() }()

	callCtx, callCancel := context.WithTimeout(ctx, 5*time.Second)
	resp, reloadErr := client.ReloadConfig(callCtx)
	callCancel()
	if reloadErr != nil {
		fmt.Fprintf(stderr, "wardcage daemon reload: %v\n", reloadErr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "daemon reload",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{reloadErr.Error()},
			})
		}
		return 1
	}

	reloaded := false
	pid := 0
	if resp != nil {
		reloaded = resp.Reloaded
		pid = resp.DaemonPID
	}

	if jsonFlag {
		_ = writeAgentEnvelope(stdout, agentEnvelope{
			Command:  "daemon reload",
			OK:       true,
			ExitCode: 0,
			Daemon:   collectDaemonStatus(ctx, stateDir),
			Data: map[string]any{
				"status":     "reloaded",
				"reloaded":   reloaded,
				"daemon_pid": pid,
			},
		})
		return 0
	}

	out, err := json.Marshal(struct {
		Status    string `json:"status"`
		Reloaded  bool   `json:"reloaded"`
		DaemonPID int    `json:"daemon_pid,omitempty"`
	}{
		Status:    "reloaded",
		Reloaded:  reloaded,
		DaemonPID: pid,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon reload: marshal output: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}
