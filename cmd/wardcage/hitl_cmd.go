package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
)

func runHITLCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	lang := resolveLangFromCtx(ctx)
	if len(args) == 0 {
		printHITLUsage(stderr, lang)
		return 2
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		if sub == "help" && len(rest) > 0 {
			switch rest[0] {
			case "list":
				return runHITLList(ctx, []string{"--help"}, stdout, stderr)
			case "watch":
				return runHITLWatch(ctx, []string{"--help"}, stdin, stdout, stderr)
			case "approve":
				return runHITLResolve(ctx, []string{"--help"}, true, stdout, stderr)
			case "deny":
				return runHITLResolve(ctx, []string{"--help"}, false, stdout, stderr)
			default:
				fmt.Fprintf(stderr, "wardcage hitl help: unknown subcommand %q\n\n", rest[0])
				printHITLUsage(stderr, lang)
				return 2
			}
		}
		printHITLUsage(stdout, lang)
		return 0
	case "list":
		return runHITLList(ctx, rest, stdout, stderr)
	case "watch":
		return runHITLWatch(ctx, rest, stdin, stdout, stderr)
	case "approve":
		return runHITLResolve(ctx, rest, true, stdout, stderr)
	case "deny":
		return runHITLResolve(ctx, rest, false, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "wardcage hitl: unknown subcommand %q\n\n", sub)
		printHITLUsage(stderr, lang)
		return 2
	}
}

func printHITLUsage(w io.Writer, lang i18n.Lang) {
	if lang == i18n.ZH {
		fmt.Fprint(w, `用法: wardcage hitl <subcommand> [flags]

子命令:
  list     列出当前全部待审批 HITL 请求卡片
  watch    持续监听待审批请求（非交互/--json 输出流式卡片；交互模式支持 y/l/n/k 单键审批）
  approve  批准指定 approval_id（带 --max-calls 或 --ttl-sec 时签发租约，否则单次批准）
  deny     拒绝指定 approval_id 的待审批请求

运行 "wardcage hitl <subcommand> --help" 查看详细参数。
`)
		return
	}
	fmt.Fprint(w, `Usage: wardcage hitl <subcommand> [flags]

Subcommands:
  list     List currently pending HITL approval cards
  watch    Stream pending HITL cards (interactive mode supports single-key [y]/[l]/[n]/[k])
  approve  Approve <approval_id> (single-use by default, or lease with --max-calls/--ttl-sec)
  deny     Deny <approval_id>

Run "wardcage hitl <subcommand> --help" for subcommand flags.
`)
}

func runHITLList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage hitl list [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("hitl list", flag.ContinueOnError)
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
				Command:  "hitl list",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage hitl list"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage hitl list: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "hitl list",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage hitl list: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "hitl list",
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
		fmt.Fprintf(stderr, "wardcage hitl list: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "hitl list",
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
		fmt.Fprintf(stderr, "wardcage hitl list: connect daemon: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "hitl list",
				OK:       false,
				ExitCode: 1,
				Daemon:   collectDaemonStatus(ctx, stateDir),
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}
	defer func() { _ = client.Close() }()

	cards, err := client.ListPendingHITL(dialCtx)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage hitl list: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "hitl list",
				OK:       false,
				ExitCode: 1,
				Daemon:   collectDaemonStatus(ctx, stateDir),
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}
	if cards == nil {
		cards = []ipc.HITLCard{}
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "hitl list",
			OK:       true,
			ExitCode: 0,
			Daemon:   collectDaemonStatus(ctx, stateDir),
			Data: map[string]any{
				"count": len(cards),
				"cards": cards,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage hitl list: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if len(cards) == 0 {
		if lang == i18n.ZH {
			fmt.Fprintln(stdout, "当前没有待审批的 HITL 请求。")
		} else {
			fmt.Fprintln(stdout, "No pending HITL approval requests.")
		}
		return 0
	}

	for _, c := range cards {
		fmt.Fprintln(stdout, formatHITLCardLine(c, lang))
	}
	return 0
}

func runHITLWatch(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage hitl watch [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("hitl watch", flag.ContinueOnError)
	var (
		stateDirFlag   string
		intervalFlag   time.Duration
		jsonFlag       bool
		langFlag       string
		nonInteractive bool
	)
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.DurationVar(&intervalFlag, "interval", time.Second, "Polling interval for pending HITL requests")
	fs.BoolVar(&jsonFlag, "json", false, "Emit NDJSON stream of pending HITL cards")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable interactive single-key prompt handling")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "hitl watch",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage hitl watch"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage hitl watch: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "hitl watch",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage hitl watch: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "hitl watch",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	if intervalFlag <= 0 {
		msg := fmt.Sprintf("invalid --interval %s (must be > 0)", intervalFlag)
		fmt.Fprintf(stderr, "wardcage hitl watch: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "hitl watch",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	stateDir, err := config.ResolveStateDir(stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage hitl watch: %v\n", err)
		return 1
	}

	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	client, err := ipc.Dial(dialCtx, stateDir)
	cancel()
	if err != nil {
		fmt.Fprintf(stderr, "wardcage hitl watch: connect daemon: %v\n", err)
		return 1
	}
	defer func() { _ = client.Close() }()

	interactive := !jsonFlag && !nonInteractive && stdin != nil
	keyCh := make(chan byte, 16)
	if interactive {
		go readHITLKeyStream(ctx, stdin, keyCh)
	}

	seen := make(map[string]bool)
	var activeQueue []ipc.HITLCard

	pollOnce := func() {
		callCtx, ccancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		cards, lerr := client.ListPendingHITL(callCtx)
		ccancel()
		if lerr != nil {
			return
		}
		currentIDs := make(map[string]bool, len(cards))
		for _, c := range cards {
			currentIDs[c.ApprovalID] = true
			if !seen[c.ApprovalID] {
				seen[c.ApprovalID] = true
				if jsonFlag {
					raw, merr := json.Marshal(c)
					if merr == nil {
						_, _ = fmt.Fprintln(stdout, scrubControlToken(string(raw)))
					}
				} else {
					fmt.Fprintln(stdout, formatHITLCardLine(c, lang))
					if interactive {
						if lang == i18n.ZH {
							fmt.Fprintln(stdout, "  操作按键: [y] 单次批准  [l] 租约批准  [n] 拒绝  [k] 全局 Kill Switch")
						} else {
							fmt.Fprintln(stdout, "  Actions: [y] approve once  [l] approve lease  [n] deny  [k] kill switch")
						}
					}
				}
			}
		}
		// 清理已解决卡片，保留当前活跃队列以供交互键精准响应最新/队首请求。
		for id := range seen {
			if !currentIDs[id] {
				delete(seen, id)
			}
		}
		activeQueue = cards
	}

	pollOnce()

	ticker := time.NewTicker(intervalFlag)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
			pollOnce()
		case key, ok := <-keyCh:
			if !ok {
				keyCh = nil
				continue
			}
			// 每次按键前刷新一次列表，避免队列过时。
			pollOnce()
			handleHITLWatchKey(ctx, client, key, activeQueue, lang, stdout, stderr)
			pollOnce()
		}
	}
}

func readHITLKeyStream(ctx context.Context, stdin io.Reader, out chan<- byte) {
	defer close(out)
	br := bufio.NewReader(stdin)
	for {
		b, err := br.ReadByte()
		if err != nil {
			return
		}
		switch b {
		case 'y', 'Y', 'l', 'L', 'n', 'N', 'k', 'K':
			lb := b
			if lb >= 'A' && lb <= 'Z' {
				lb += 'a' - 'A'
			}
			select {
			case out <- lb:
			case <-ctx.Done():
				return
			}
		}
	}
}

func handleHITLWatchKey(
	ctx context.Context,
	client *ipc.Client,
	key byte,
	activeQueue []ipc.HITLCard,
	lang i18n.Lang,
	stdout, stderr io.Writer,
) {
	if key == 'k' {
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		resp, err := client.KillAll(callCtx)
		cancel()
		if err != nil {
			fmt.Fprintf(stderr, "wardcage hitl watch: kill failed: %v\n", err)
			return
		}
		if lang == i18n.ZH {
			fmt.Fprintf(stdout, "已触发全局 Kill Switch (terminated_trees=%d)\n", resp.TerminatedTrees)
		} else {
			fmt.Fprintf(stdout, "Global Kill Switch activated (terminated_trees=%d)\n", resp.TerminatedTrees)
		}
		return
	}

	if len(activeQueue) == 0 {
		if lang == i18n.ZH {
			fmt.Fprintln(stderr, "wardcage hitl watch: 当前无待审批请求。")
		} else {
			fmt.Fprintln(stderr, "wardcage hitl watch: no pending HITL card to resolve.")
		}
		return
	}

	target := activeQueue[0]
	var decision string
	switch key {
	case 'y':
		decision = "approve_once"
	case 'l':
		decision = "approve_lease"
	case 'n':
		decision = "deny"
	default:
		return
	}

	callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	resp, err := client.ResolveHITL(callCtx, target.ApprovalID, decision, 0, 0)
	cancel()
	if err != nil {
		fmt.Fprintf(stderr, "wardcage hitl watch: resolve %s (%s): %v\n", target.ApprovalID, decision, err)
		return
	}
	if lang == i18n.ZH {
		fmt.Fprintf(stdout, "已处理 %s -> decision=%s (approved=%v)\n", target.ApprovalID, resp.Decision, resp.Approved)
	} else {
		fmt.Fprintf(stdout, "Resolved %s -> decision=%s (approved=%v)\n", target.ApprovalID, resp.Decision, resp.Approved)
	}
}

func runHITLResolve(ctx context.Context, args []string, approve bool, stdout, stderr io.Writer) int {
	cmdName := "hitl deny"
	usageHeader := "Usage: wardcage hitl deny <approval_id> [flags]"
	if approve {
		cmdName = "hitl approve"
		usageHeader = "Usage: wardcage hitl approve <approval_id> [flags]"
	}

	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	var (
		maxCallsFlag   int
		ttlSecFlag     int
		stateDirFlag   string
		jsonFlag       bool
		langFlag       string
		nonInteractive bool
	)
	if approve {
		fs.IntVar(&maxCallsFlag, "max-calls", 0, "Issue scoped lease with max call count (triggers approve_lease)")
		fs.IntVar(&ttlSecFlag, "ttl-sec", 0, "Issue scoped lease TTL in seconds (triggers approve_lease)")
	}
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")

	flagArgs, positional := reorderHITLResolveArgs(args)
	wantJSON := argsWantJSON(args)
	visited, code, ok := parseSubcommandFlags(fs, flagArgs, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  cmdName,
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage " + cmdName},
			})
		}
		return code
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage %s: %v\n", cmdName, lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  cmdName,
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	allPos := append(positional, fs.Args()...)
	if len(allPos) != 1 || strings.TrimSpace(allPos[0]) == "" {
		msg := "missing required <approval_id>"
		if len(allPos) > 1 {
			msg = fmt.Sprintf("expected exactly 1 <approval_id>, got %d (%s)", len(allPos), strings.Join(allPos, " "))
		}
		fmt.Fprintf(stderr, "wardcage %s: %s\n", cmdName, msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  cmdName,
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		}
		return 2
	}
	approvalID := strings.TrimSpace(allPos[0])

	decision := "deny"
	if approve {
		if maxCallsFlag < 0 || ttlSecFlag < 0 {
			msg := "--max-calls and --ttl-sec must be >= 0"
			fmt.Fprintf(stderr, "wardcage %s: %s\n", cmdName, msg)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  cmdName,
					OK:       false,
					ExitCode: 2,
					Errors:   []string{msg},
				})
			}
			return 2
		}
		if visited["max-calls"] || visited["ttl-sec"] || maxCallsFlag > 0 || ttlSecFlag > 0 {
			decision = "approve_lease"
		} else {
			decision = "approve_once"
		}
	}

	stateDir, err := config.ResolveStateDir(stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage %s: %v\n", cmdName, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  cmdName,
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
		fmt.Fprintf(stderr, "wardcage %s: connect daemon: %v\n", cmdName, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  cmdName,
				OK:       false,
				ExitCode: 1,
				Daemon:   collectDaemonStatus(ctx, stateDir),
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}
	defer func() { _ = client.Close() }()

	resp, err := client.ResolveHITL(dialCtx, approvalID, decision, maxCallsFlag, ttlSecFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage %s: %v\n", cmdName, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  cmdName,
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
			Command:  cmdName,
			OK:       true,
			ExitCode: 0,
			Daemon:   collectDaemonStatus(ctx, stateDir),
			Data: map[string]any{
				"approval_id":         resp.ApprovalID,
				"approved":            resp.Approved,
				"decision":            resp.Decision,
				"effective_max_calls": resp.EffectiveMaxCalls,
				"lease_id":            resp.LeaseID,
				"remaining_calls":     resp.RemainingCalls,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage %s: encode json: %v\n", cmdName, err)
			return 1
		}
		return 0
	}

	if lang == i18n.ZH {
		fmt.Fprintf(stdout, "HITL 请求 %s 已处理: decision=%s approved=%v", resp.ApprovalID, resp.Decision, resp.Approved)
		if resp.LeaseID != "" {
			fmt.Fprintf(stdout, " lease_id=%s max_calls=%d", resp.LeaseID, resp.EffectiveMaxCalls)
		}
		fmt.Fprintln(stdout)
	} else {
		fmt.Fprintf(stdout, "Resolved HITL %s: decision=%s approved=%v", resp.ApprovalID, resp.Decision, resp.Approved)
		if resp.LeaseID != "" {
			fmt.Fprintf(stdout, " lease_id=%s max_calls=%d", resp.LeaseID, resp.EffectiveMaxCalls)
		}
		fmt.Fprintln(stdout)
	}
	return 0
}

func reorderHITLResolveArgs(args []string) (flagArgs []string, positional []string) {
	valueFlags := map[string]bool{
		"--max-calls": true, "-max-calls": true,
		"--ttl-sec": true, "-ttl-sec": true,
		"--state-dir": true, "-state-dir": true,
		"--lang": true, "-lang": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if valueFlags[a] {
			flagArgs = append(flagArgs, a)
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			continue
		}
		positional = append(positional, a)
	}
	return flagArgs, positional
}

func formatHITLCardLine(c ipc.HITLCard, lang i18n.Lang) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[%s] server=%s tool=%s risk=%s session=%s",
		c.ApprovalID, c.ServerID, c.ToolName, c.RiskLevel, c.SessionID)
	if len(c.ActiveTaints) > 0 {
		fmt.Fprintf(&b, " taints=%v", c.ActiveTaints)
	}
	if len(c.NormalizedArgs.ResolvedPaths) > 0 {
		fmt.Fprintf(&b, " paths=%v", c.NormalizedArgs.ResolvedPaths)
	}
	if len(c.NormalizedArgs.SafeSummary) > 0 {
		fmt.Fprintf(&b, " summary=%v", c.NormalizedArgs.SafeSummary)
	}
	if c.AllowMultiCallLease {
		if lang == i18n.ZH {
			b.WriteString(" (支持租约)")
		} else {
			b.WriteString(" (lease-eligible)")
		}
	}
	var _ = errors.New
	return b.String()
}
