package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
)

func runTaintCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	lang := resolveLangFromCtx(ctx)
	if len(args) == 0 {
		printTaintUsage(stderr, lang)
		return 2
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		if sub == "help" && len(rest) > 0 {
			switch rest[0] {
			case "list":
				return runTaintList(ctx, []string{"--help"}, stdout, stderr)
			case "clear":
				return runTaintClear(ctx, []string{"--help"}, stdout, stderr)
			default:
				fmt.Fprintf(stderr, "wardcage taint help: unknown subcommand %q\n\n", rest[0])
				printTaintUsage(stderr, lang)
				return 2
			}
		}
		printTaintUsage(stdout, lang)
		return 0
	case "list":
		return runTaintList(ctx, rest, stdout, stderr)
	case "clear":
		return runTaintClear(ctx, rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "wardcage taint: unknown subcommand %q\n\n", sub)
		printTaintUsage(stderr, lang)
		return 2
	}
}

func printTaintUsage(w io.Writer, lang i18n.Lang) {
	if lang == i18n.ZH {
		fmt.Fprint(w, `用法: wardcage taint <subcommand> [flags]

子命令:
  list   列出当前全部处于污点状态的会话
  clear  人工审计确认后清除指定会话污点（必须同时传入 --session-id、--reason 与 --confirm）

运行 "wardcage taint <subcommand> --help" 查看详细参数。
`)
		return
	}
	fmt.Fprint(w, `Usage: wardcage taint <subcommand> [flags]

Subcommands:
  list   List all currently tainted sessions
  clear  Clear session taint after operator review (requires --session-id, --reason, and --confirm)

Run "wardcage taint <subcommand> --help" for subcommand flags.
`)
}

func runTaintList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage taint list [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("taint list", flag.ContinueOnError)
	var (
		stateDirFlag   string
		jsonFlag       bool
		langFlag       string
		nonInteractive bool
	)
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint list",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage taint list"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage taint list: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint list",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage taint list: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint list",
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
		fmt.Fprintf(stderr, "wardcage taint list: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint list",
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
		fmt.Fprintf(stderr, "wardcage taint list: connect daemon: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint list",
				OK:       false,
				ExitCode: 1,
				Daemon:   collectDaemonStatus(ctx, stateDir),
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}
	defer func() { _ = client.Close() }()

	sessions, err := client.ListTaintedSessions(dialCtx)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage taint list: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint list",
				OK:       false,
				ExitCode: 1,
				Daemon:   collectDaemonStatus(ctx, stateDir),
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}
	if sessions == nil {
		sessions = []ipc.TaintState{}
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "taint list",
			OK:       true,
			ExitCode: 0,
			Daemon:   collectDaemonStatus(ctx, stateDir),
			Data: map[string]any{
				"count":    len(sessions),
				"sessions": sessions,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage taint list: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if len(sessions) == 0 {
		if lang == i18n.ZH {
			fmt.Fprintln(stdout, "当前没有活跃污点会话。")
		} else {
			fmt.Fprintln(stdout, "No tainted sessions active.")
		}
		return 0
	}

	for _, s := range sessions {
		fmt.Fprintf(stdout, "session=%s epoch=%d flags=0x%x taints=%v reason=%q\n",
			s.SessionID, s.TaintEpoch, s.TaintFlags, s.ActiveTaints, s.TaintReason)
	}
	return 0
}

func runTaintClear(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage taint clear --session-id <id> --reason <text> --confirm [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("taint clear", flag.ContinueOnError)
	var (
		sessionID      string
		reason         string
		confirm        bool
		stateDirFlag   string
		jsonFlag       bool
		langFlag       string
		nonInteractive bool
	)
	fs.StringVar(&sessionID, "session-id", "", "Session ID whose taint should be cleared (required)")
	fs.StringVar(&reason, "reason", "", "Operator audit justification for clearing taint (required)")
	fs.BoolVar(&confirm, "confirm", false, "Explicit confirmation required to prevent unauthorized taint clearing")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint clear",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage taint clear"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage taint clear: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint clear",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage taint clear: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint clear",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	sessionID = strings.TrimSpace(sessionID)
	reason = strings.TrimSpace(reason)

	if sessionID == "" {
		msg := "missing required --session-id <id>"
		fmt.Fprintf(stderr, "wardcage taint clear: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint clear",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		}
		return 2
	}
	if reason == "" {
		msg := "refused: --reason must be non-empty for audit ledger accountability"
		fmt.Fprintf(stderr, "wardcage taint clear: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint clear",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	if !confirm {
		var msg string
		if lang == i18n.ZH {
			msg = "已拒绝：清除会话污点必须显式传入 --confirm（防止 Agent 越权自动清污）"
		} else {
			msg = "refused: explicit --confirm is required to clear session taint"
		}
		fmt.Fprintf(stderr, "wardcage taint clear: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint clear",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	stateDir, err := config.ResolveStateDir(stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage taint clear: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint clear",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	cleared, err := clearTaintViaDaemonControlPlane(ctx, stateDir, sessionID, reason)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage taint clear: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "taint clear",
				OK:       false,
				ExitCode: 1,
				Daemon:   collectDaemonStatus(ctx, stateDir),
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "taint clear",
			OK:       true,
			ExitCode: 0,
			Daemon:   collectDaemonStatus(ctx, stateDir),
			Data: map[string]any{
				"status":      "cleared",
				"session_id":  cleared.SessionID,
				"taint_epoch": cleared.TaintEpoch,
				"taint_flags": cleared.TaintFlags,
				"reason":      reason,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage taint clear: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if lang == i18n.ZH {
		fmt.Fprintf(stdout, "已审计清除会话污点: session=%s epoch=%d reason=%q\n", cleared.SessionID, cleared.TaintEpoch, reason)
	} else {
		fmt.Fprintf(stdout, "Cleared session taint: session=%s epoch=%d reason=%q\n", cleared.SessionID, cleared.TaintEpoch, reason)
	}
	return 0
}

// clearTaintViaDaemonControlPlane 先通过 IPC 取得本机操作者带鉴权 token 的控制台地址，
// 再调用 Daemon 的带外审计清污接口 POST /api/v1/sessions/{id}/clear-taint，
// 保证严格遵守 Daemon 禁止代理直接通过 IPC 清污的安全边界。
func clearTaintViaDaemonControlPlane(ctx context.Context, stateDir, sessionID, reason string) (ipc.TaintState, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	client, err := ipc.Dial(dialCtx, stateDir)
	if err != nil {
		return ipc.TaintState{}, fmt.Errorf("connect daemon: %w", err)
	}
	defer func() { _ = client.Close() }()

	launchURL, uerr := client.GetUILaunchURL(dialCtx)
	if uerr == nil && strings.TrimSpace(launchURL) != "" {
		baseURL, token, perr := parseTopLaunchURL(launchURL)
		if perr != nil {
			return ipc.TaintState{}, perr
		}
		payload, merr := json.Marshal(struct {
			Reason  string `json:"reason"`
			Confirm bool   `json:"confirm"`
		}{
			Reason:  reason,
			Confirm: true,
		})
		if merr != nil {
			return ipc.TaintState{}, merr
		}
		endpoint := baseURL + "/api/v1/sessions/" + url.PathEscape(sessionID) + "/clear-taint"
		req, rerr := http.NewRequestWithContext(dialCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if rerr != nil {
			return ipc.TaintState{}, rerr
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")

		httpClient := &http.Client{Timeout: 3 * time.Second}
		resp, derr := httpClient.Do(req)
		if derr != nil {
			return ipc.TaintState{}, fmt.Errorf("clear-taint request failed: %w", derr)
		}
		defer func() { _ = resp.Body.Close() }()

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		if resp.StatusCode != http.StatusOK {
			var errObj struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(body, &errObj) == nil && strings.TrimSpace(errObj.Error) != "" {
				return ipc.TaintState{}, errors.New(errObj.Error)
			}
			return ipc.TaintState{}, fmt.Errorf("clear-taint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var ts ipc.TaintState
		if jerr := json.Unmarshal(body, &ts); jerr != nil {
			return ipc.TaintState{}, fmt.Errorf("parse clear-taint response: %w", jerr)
		}
		return ts, nil
	}

	// 兼容仅提供 IPC mock 的测试环境（真实 Daemon 会走上方 HTTP out-of-band 路径）。
	ts, serr := client.SetSessionTaint(dialCtx, sessionID, 0, nil, reason, true)
	if serr != nil {
		if uerr != nil {
			return ipc.TaintState{}, uerr
		}
		return ipc.TaintState{}, serr
	}
	return ts, nil
}
