package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/daemon"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/initgen"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/proxy"
	"github.com/yingzhongshuoqi/wardcage/internal/sandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
	"github.com/yingzhongshuoqi/wardcage/internal/taint"
)

// version can be overridden at build time via -ldflags "-X main.version=...".
var version = "0.4.0"

// Injectable hooks for Windows Explorer double-click UX (overridden only in unit tests).
var (
	detectExplorerDoubleClickFn = defaultDetectExplorerDoubleClick
	openBrowserFn               = defaultOpenBrowserExplorer
	waitEnterFn                 = defaultWaitEnter
	ensureDoubleClickConsoleFn  = defaultEnsureDoubleClickConsole
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	argv0 := ""
	if len(os.Args) > 0 {
		argv0 = os.Args[0]
	}
	os.Exit(runWithArgv0(ctx, argv0, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return runWithContext(ctx, args, stdin, stdout, stderr)
}

func runWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithArgv0(ctx, "wardcage", args, stdin, stdout, stderr)
}

func isLegacyArgv0(argv0 string) bool {
	trimmed := strings.TrimSpace(argv0)
	if trimmed == "" {
		return false
	}
	base := path.Base(strings.ReplaceAll(trimmed, `\`, "/"))
	base = strings.TrimSuffix(strings.ToLower(base), ".exe")
	return base == "mcp-guard"
}

func resolveArgv0WarningLang(args []string) i18n.Lang {
	langFlag, _, err := extractLeadingLangFlag(args)
	if err == nil && strings.TrimSpace(langFlag) != "" {
		if lang, lerr := i18n.Resolve(langFlag); lerr == nil {
			return lang
		}
	}
	lang, _ := i18n.Resolve("")
	return lang
}

func runWithArgv0(ctx context.Context, argv0 string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if stdin == nil {
		stdin = strings.NewReader("")
	}

	if len(args) > 0 && args[0] == "__sandbox-shim" && !sandbox.IsTestBinary() {
		if err := sandbox.RunSelfLayer2Shim(args[1:]); err != nil {
			fmt.Fprintf(stderr, "wardcage __sandbox-shim: %v\n", err)
			return 1
		}
		return 0
	}

	if isLegacyArgv0(argv0) {
		warnLang := resolveArgv0WarningLang(args)
		if warnLang == i18n.ZH {
			fmt.Fprintln(stderr, `[wardcage] 提示：二进制别名 "mcp-guard" 已弃用，将在两个次版本后移除；请尽快改用 "wardcage"。`)
		} else {
			fmt.Fprintln(stderr, `[wardcage] deprecation warning: "mcp-guard" alias is deprecated and will be removed in 2 minor versions; please switch to "wardcage".`)
		}
	}

	if len(args) == 0 {
		lang, _ := i18n.Resolve("")
		if detectExplorerDoubleClickFn() {
			return runExplorerDoubleClick(ctx, lang, stdin, stdout, stderr)
		}
		printTopLevelUsage(stderr, lang)
		return 2
	}

	globalLangFlag, filteredArgs, langErr := extractLeadingLangFlag(args)
	if langErr != nil {
		fmt.Fprintf(stderr, "wardcage: %v\n", langErr)
		return 2
	}
	if strings.TrimSpace(globalLangFlag) == "" {
		if _, usedLegacyLang := protocol.GetenvCompat(i18n.EnvLang, i18n.LegacyEnvLang); usedLegacyLang {
			fmt.Fprintln(stderr, "[wardcage] deprecation warning: MCP_GUARD_LANG is deprecated; please switch to WARDCAGE_LANG.")
		}
	}
	lang, err := i18n.Resolve(globalLangFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage: %v\n", err)
		return 2
	}

	if len(filteredArgs) == 0 {
		printTopLevelUsage(stderr, lang)
		return 2
	}

	cmd := filteredArgs[0]
	rest := filteredArgs[1:]

	switch cmd {
	case "help", "--help", "-h":
		helpLangFlag, helpRest, herr := extractHelpLangFlag(rest)
		if herr != nil {
			fmt.Fprintf(stderr, "wardcage help: %v\n", herr)
			return 2
		}
		if helpLangFlag != "" {
			lang, err = i18n.Resolve(helpLangFlag)
			if err != nil {
				fmt.Fprintf(stderr, "wardcage help: %v\n", err)
				return 2
			}
			globalLangFlag = helpLangFlag
		}
		if cmd == "help" && len(helpRest) > 0 {
			return runSubcommandHelp(helpRest[0], lang, globalLangFlag, stdout, stderr)
		}
		printTopLevelUsage(stdout, lang)
		return 0

	case "version", "--version", "-v":
		if len(rest) > 0 {
			for _, a := range rest {
				if a == "-h" || a == "--help" {
					fmt.Fprintln(stdout, "Usage: wardcage version")
					return 0
				}
			}
			fmt.Fprintf(stderr, "wardcage version: unexpected arguments: %s\n", strings.Join(rest, " "))
			return 2
		}
		fmt.Fprintf(stdout, "wardcage %s (%s %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0

	case "init":
		return runInit(rest, globalLangFlag, stdout, stderr)

	case "setup", "onboard", "enable":
		return runSetupCommand(ctx, rest, stdout, stderr)

	case "doctor":
		return runDoctorCommand(ctx, rest, stdout, stderr)

	case "rollback":
		return runRollbackCommand(ctx, rest, stdout, stderr)

	case "disable":
		return runDisableCommand(ctx, rest, stdout, stderr)

	case "policy":
		return runPolicyCommand(ctx, rest, stdout, stderr)

	case "demo":
		return runDemo(ctx, rest, globalLangFlag, stdout, stderr)

	case "top":
		return runTop(ctx, rest, globalLangFlag, stdin, stdout, stderr)

	case "daemon":
		return runDaemon(ctx, rest, stdout, stderr)

	case "wrap":
		return runWrap(ctx, rest, stdin, stdout, stderr)

	case "proxy":
		return runProxy(ctx, rest, stdout, stderr)

	case "ui":
		return runUI(ctx, rest, stdout, stderr)

	case "kill":
		return runKill(ctx, rest, stdout, stderr)

	case "trust":
		return runTrust(ctx, rest, globalLangFlag, stdout, stderr)

	case "scan":
		return runScanCommandWithLang(rest, globalLangFlag, stdout, stderr)

	case "wrap-config":
		return runWrapConfigCommand(rest, stdout, stderr)

	case "unwrap":
		return runUnwrapCommand(rest, stdout, stderr)

	case "hook":
		return runHookCommandWithLang(ctx, rest, globalLangFlag, stdin, stdout, stderr)

	case "audit":
		return runAudit(ctx, rest, stdout, stderr)

	default:
		fmt.Fprintf(stderr, "wardcage: unknown subcommand %q\n\n", cmd)
		printTopLevelUsage(stderr, lang)
		return 2
	}
}

func extractLeadingLangFlag(args []string) (langFlag string, rest []string, err error) {
	i := 0
	for i < len(args) {
		a := args[i]
		switch {
		case a == "--lang" || a == "-lang":
			if i+1 >= len(args) {
				return "", nil, errors.New("flag needs an argument: --lang (supported: zh, en)")
			}
			langFlag = args[i+1]
			i += 2
		case strings.HasPrefix(a, "--lang="):
			langFlag = strings.TrimPrefix(a, "--lang=")
			i++
		case strings.HasPrefix(a, "-lang="):
			langFlag = strings.TrimPrefix(a, "-lang=")
			i++
		default:
			return langFlag, args[i:], nil
		}
	}
	return langFlag, nil, nil
}

func extractHelpLangFlag(args []string) (langFlag string, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--lang" || a == "-lang":
			if i+1 >= len(args) {
				return "", nil, errors.New("flag needs an argument: --lang (supported: zh, en)")
			}
			langFlag = args[i+1]
			i++
		case strings.HasPrefix(a, "--lang="):
			langFlag = strings.TrimPrefix(a, "--lang=")
		case strings.HasPrefix(a, "-lang="):
			langFlag = strings.TrimPrefix(a, "-lang=")
		default:
			rest = append(rest, a)
		}
	}
	return langFlag, rest, nil
}

func runSubcommandHelp(sub string, lang i18n.Lang, globalLangFlag string, stdout, stderr io.Writer) int {
	switch sub {
	case "version":
		fmt.Fprintln(stdout, "Usage: wardcage version")
		return 0
	case "init":
		return runInit([]string{"--help"}, globalLangFlag, stdout, stderr)
	case "setup", "onboard", "enable":
		return runSetupCommand(context.Background(), []string{"--help"}, stdout, stderr)
	case "doctor":
		return runDoctorCommand(context.Background(), []string{"--help"}, stdout, stderr)
	case "rollback":
		return runRollbackCommand(context.Background(), []string{"--help"}, stdout, stderr)
	case "disable":
		return runDisableCommand(context.Background(), []string{"--help"}, stdout, stderr)
	case "policy":
		return runPolicyCommand(context.Background(), []string{"--help"}, stdout, stderr)
	case "demo":
		return runDemo(context.Background(), []string{"--help"}, globalLangFlag, stdout, stderr)
	case "top":
		return runTop(context.Background(), []string{"--help"}, globalLangFlag, strings.NewReader(""), stdout, stderr)
	case "daemon":
		return runDaemon(context.Background(), []string{"--help"}, stdout, stderr)
	case "wrap":
		return runWrap(context.Background(), []string{"--help"}, strings.NewReader(""), stdout, stderr)
	case "proxy":
		return runProxy(context.Background(), []string{"--help"}, stdout, stderr)
	case "ui":
		return runUI(context.Background(), []string{"--help"}, stdout, stderr)
	case "kill":
		return runKill(context.Background(), []string{"--help"}, stdout, stderr)
	case "trust":
		return runTrust(context.Background(), []string{"--help"}, globalLangFlag, stdout, stderr)
	case "scan":
		return runScanCommandWithLang([]string{"--help"}, globalLangFlag, stdout, stderr)
	case "wrap-config":
		return runWrapConfigCommand([]string{"--help"}, stdout, stderr)
	case "unwrap":
		return runUnwrapCommand([]string{"--help"}, stdout, stderr)
	case "hook":
		return runHookCommandWithIO(context.Background(), []string{"help"}, strings.NewReader(""), stdout, stderr)
	case "audit":
		return runAudit(context.Background(), []string{"--help"}, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "wardcage help: unknown subcommand %q\n\n", sub)
		printTopLevelUsage(stderr, lang)
		return 2
	}
}

func printTopLevelUsage(w io.Writer, lang i18n.Lang) {
	if lang == i18n.ZH {
		fmt.Fprint(w, `wardcage - 面向 AI Coding Agent 的零信任 MCP 安全网关与代理

用法 (Usage):
  wardcage [--lang zh|en] <command> [flags]

命令 (Commands):
  setup        一键自动化接入与加固本机 9 大 MCP 客户端（alias: onboard, enable）
  doctor       7 项系统健康检查与自愈（--fix 修复包装路径，--probe 实时握手探测）
  rollback     按 SHA-256 事务快照原子回滚配置变更（--list, --tx, --dry-run, --force）
  disable      无损解除客户端包装与原生 Hook 注入（保留策略与审计账本）
  policy       策略运维与签名管理（suggest / converge / keygen / bundle / verify / pins）
  demo         零配置离线 3 幕安全攻防交互演示（不触碰真实配置）
  top          实时终端监控面板（Daemon 状态、PID 树、RPS 与拦截统计）
  init         生成零信任入门配置 wardcage.yaml 及客户端接入片段（不修改本机配置）
  version      输出版本号与运行平台信息
  daemon       启动或管理控制面守护进程（支持 stop / resume 与防 CSRF HTTP 控制台）
  wrap         零侵入包装本地 STDIO MCP Server
  proxy        启动 Streamable HTTP POST/GET SSE 代理 (/mcp/{server_id})
  trust        晋升 PENDING_TRUST（或 --force 确认 DRIFT_BLOCKED）工具指纹；--diff 预览语义差异
  scan         只读安全体检本机 9 大客户端 / 工作区 MCP 配置（支持 --card、--summary、--format sarif、--fail-on、--workspace、--paths）
  wrap-config  原子、可逆地批量包装本地或工作区 MCP 客户端配置（支持 --dry-run 与自动备份）
  unwrap       确定性还原被 wrap-config 包装的客户端配置（支持 --from-backup）
  hook         原生 IDE 生命周期 Hook 评估模式（支持 claude-code / cursor，纯 JSON 标准输出）
  audit        导出或验真防篡改 SQLite WAL SHA-256 哈希链审计账本
  ui           输出（或打开）带内存态 #token= 的本地控制面 URL
  kill         立即触发全局 Kill Switch 熔断并终止全部受管进程树
  help         查看指定子命令帮助

全局参数 (Global Flags):
  --lang zh|en   指定输出语言（默认读取 WARDCAGE_LANG 或系统语言）

运行 "wardcage <command> --help" 查看子命令详细参数。
`)
		return
	}

	fmt.Fprint(w, `wardcage - Zero-trust MCP security gateway and proxy

Usage:
  wardcage [--lang zh|en] <command> [flags]

Commands:
  setup        One-command OOBE setup & protection across 9 MCP clients (aliases: onboard, enable)
  doctor       Run 7 runtime health checks (--fix repairs paths, --probe runs live handshakes)
  rollback     Atomically restore a SHA-256 transaction snapshot (--list, --tx, --dry-run, --force)
  disable      Reversibly unwrap client configs and remove WardCage hooks (keeps policy & ledger)
  policy       Policy operations & Ed25519 bundles (suggest / converge / keygen / bundle / verify / pins)
  demo         Zero-config offline 3-act interactive security walkthrough
  top          Real-time terminal dashboard for daemon status, PID trees, RPS, and blocks
  init         Generate a starter wardcage.yaml and client integration snippets
  version      Print version and runtime information
  daemon       Run or manage the control-plane daemon (supports stop / resume)
  wrap         Wrap a local STDIO MCP server over zero-trust stdio proxy
  proxy        Run the Streamable HTTP POST proxy (/mcp/{server_id})
  trust        Promote PENDING_TRUST (or --force DRIFT_BLOCKED) tool pins; --diff previews semantic diff
  scan         Audit local 9-client / workspace MCP configs (--card, --summary, --format sarif, --fail-on, --workspace, --paths)
  wrap-config  Atomically wrap bare MCP client configs with reversible backups (--dry-run supported)
  unwrap       Deterministically restore wrapped client configs (or --from-backup)
  hook         Native IDE lifecycle hook evaluator (claude-code / cursor, pure JSON stdout)
  audit        Export or verify the tamper-evident SQLite WAL audit ledger
  ui           Print (or open) the localhost control-plane UI launch URL
  kill         Trigger the global kill switch across all managed servers
  help         Show help for a subcommand

Global Flags:
  --lang zh|en   Display language (defaults to WARDCAGE_LANG or OS locale)

Run "wardcage <command> --help" for subcommand flags.
`)
}

func runExplorerDoubleClick(ctx context.Context, lang i18n.Lang, stdin io.Reader, stdout, stderr io.Writer) int {
	if lang == i18n.ZH {
		fmt.Fprintf(stdout, `====================================================================
  WardCage v%s - 零信任 MCP 安全网关
====================================================================
提示：WardCage 是命令行工具，推荐在终端（PowerShell / Terminal）中使用。

30 秒快速上手命令：
  1. 一键自动化防护接入：  wardcage setup
  2. 生成配置与客户端片段：wardcage init --preset filesystem,git
  3. 只读体检现有配置：    wardcage scan --format terminal
  4. 打开本地 HITL 控制台：wardcage ui --open

`, version)
	} else {
		fmt.Fprintf(stdout, `====================================================================
  WardCage v%s - Zero-Trust MCP Security Gateway
====================================================================
Note: WardCage is a CLI tool designed to run from a terminal (PowerShell / Terminal).

30-second quickstart commands:
  1. One-command OOBE setup:             wardcage setup
  2. Generate starter config & snippets: wardcage init --preset filesystem,git
  3. Run read-only config audit:         wardcage scan --format terminal
  4. Open local HITL Web Console:        wardcage ui --open

`, version)
	}

	if rep, serr := scanner.ScanConfig(scanner.ConfigScanOptions{}); serr == nil && rep != nil {
		fmt.Fprint(stdout, scanner.FormatReportSummary(rep))
		fmt.Fprintln(stdout)
	}

	launchURL, cleanup, err := ensureDoubleClickConsoleFn(ctx)
	if cleanup != nil {
		defer cleanup()
	}

	if err == nil && strings.TrimSpace(launchURL) != "" {
		if berr := openBrowserFn(launchURL); berr != nil {
			if lang == i18n.ZH {
				fmt.Fprintf(stdout, "无法自动拉起默认浏览器（%v），请手动复制以下地址访问控制台（后台守护进程可通过 `wardcage kill` 停止）：\n  %s\n\n", berr, launchURL)
			} else {
				fmt.Fprintf(stdout, "Could not launch the default browser (%v). Open the console URL manually (run `wardcage kill` anytime to stop the background daemon):\n  %s\n\n", berr, launchURL)
			}
		} else {
			if lang == i18n.ZH {
				fmt.Fprintf(stdout, "已在默认浏览器打开本地 Web 控制台（后台守护进程将保持运行，随时可执行 `wardcage kill` 停止）：\n  %s\n\n", launchURL)
			} else {
				fmt.Fprintf(stdout, "Opened the local Web Console in your default browser (the background daemon stays running; run `wardcage kill` anytime to stop it):\n  %s\n\n", launchURL)
			}
		}
	} else if err != nil {
		if lang == i18n.ZH {
			fmt.Fprintf(stdout, "未能自动启动本地控制台（%v）。请在终端运行：\n  wardcage daemon\n  wardcage ui --open\n\n", err)
		} else {
			fmt.Fprintf(stdout, "Could not auto-start the local Web Console (%v). Run in a terminal:\n  wardcage daemon\n  wardcage ui --open\n\n", err)
		}
	}

	if lang == i18n.ZH {
		fmt.Fprint(stdout, "按回车键退出... (Press Enter to exit...)")
	} else {
		fmt.Fprint(stdout, "Press Enter to exit...")
	}
	_ = waitEnterFn(stdin)
	return 0
}

func defaultWaitEnter(stdin io.Reader) error {
	if stdin == nil {
		return nil
	}
	_, err := bufio.NewReader(stdin).ReadString('\n')
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func defaultEnsureDoubleClickConsole(ctx context.Context) (string, func(), error) {
	cfg, resolvedCfgPath, err := loadConfigOrDefault("", "")
	if err != nil {
		return "", nil, err
	}

	classifierHook, err := buildClassifierHook(cfg)
	if err != nil {
		return "", nil, err
	}

	stateDir, err := resolveEffectiveStateDir("", cfg)
	if err != nil {
		return "", nil, err
	}

	ensureCfgPath := resolvedCfgPath
	if ensureCfgPath != "" {
		if absCfg, aerr := filepath.Abs(ensureCfgPath); aerr == nil {
			ensureCfgPath = absCfg
		}
	}

	if !sandbox.IsTestBinary() {
		ensureCtx, ensureCancel := context.WithTimeout(ctx, ipc.DefaultEnsureTimeout+time.Second)
		client, eerr := ipc.EnsureDaemon(ensureCtx, ipc.EnsureOptions{
			StateDir:       stateDir,
			ConfigPath:     ensureCfgPath,
			WriteTokenFile: cfg.Daemon.WriteTokenFile,
		})
		if eerr == nil {
			url, uerr := client.GetUILaunchURL(ensureCtx)
			_ = client.Close()
			ensureCancel()
			if uerr == nil && strings.TrimSpace(url) != "" {
				return url, func() {}, nil
			}
		} else {
			ensureCancel()
		}
	} else {
		dialCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		client, derr := ipc.Dial(dialCtx, stateDir)
		if derr == nil {
			url, uerr := client.GetUILaunchURL(dialCtx)
			_ = client.Close()
			cancel()
			if uerr == nil && strings.TrimSpace(url) != "" {
				return url, func() {}, nil
			}
		} else {
			cancel()
		}
	}

	var dPtr atomic.Pointer[daemon.Daemon]
	mcpHandler := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
		Config:          cfg,
		ListenPort:      extractExplicitListenPort(cfg.Daemon.Listen),
		StateDir:        stateDir,
		Standalone:      false,
		StrictDaemon:    cfg.Daemon.StrictDaemon,
		PinStore:        &daemonPinStoreAdapter{dPtr: &dPtr},
		TaintClient:     &daemonTaintAdapter{dPtr: &dPtr},
		LeaseClient:     &daemonLeaseAdapter{dPtr: &dPtr},
		HITLClient:      &daemonHITLAdapter{dPtr: &dPtr},
		DockerClient:    &daemonDockerAdapter{dPtr: &dPtr},
		AuditClient:     &daemonAuditAdapter{dPtr: &dPtr},
		ClassifierHook:  classifierHook,
		LocalTaintCache: nil,
		IsDaemonKilled: func() bool {
			if cur := dPtr.Load(); cur != nil {
				return cur.IsKilled()
			}
			return false
		},
		OnActiveRequestChange: func(delta int64) {
			if cur := dPtr.Load(); cur != nil {
				cur.OnActiveRequestChange(delta)
			}
		},
	})

	d, err := daemon.New(daemon.Options{
		Config:     cfg,
		StateDir:   stateDir,
		MCPHandler: mcpHandler,
		Version:    version,
	})
	if err != nil {
		return "", nil, err
	}
	dPtr.Store(d)

	if err := d.Start(ctx); err != nil {
		return "", nil, err
	}
	return d.LaunchURL(), func() { _ = d.Close() }, nil
}

func runDaemon(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "stop":
			return runDaemonStop(ctx, args[1:], stdout, stderr)
		case "resume":
			return runDaemonResume(ctx, args[1:], stdout, stderr)
		case "help":
			if len(args) > 1 {
				switch args[1] {
				case "stop":
					return runDaemonStop(ctx, []string{"--help"}, stdout, stderr)
				case "resume":
					return runDaemonResume(ctx, []string{"--help"}, stdout, stderr)
				}
			}
		}
	}

	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	var (
		configPath     string
		stateDirFlag   string
		listenFlag     string
		writeTokenFile bool
		strictPort     bool
		idleTimeout    time.Duration
	)
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&listenFlag, "listen", "", "HTTP listen address (default from config or 127.0.0.1:8787)")
	fs.BoolVar(&writeTokenFile, "write-token-file", false, "Write control token to <state-dir>/control.token (0600)")
	fs.BoolVar(&strictPort, "strict-port", false, "Fail immediately if the configured port is in use without adaptive fallback")
	fs.DurationVar(&idleTimeout, "idle-timeout", 0, "Automatically exit after continuous idle duration (e.g. 15m; 0 disables)")

	const daemonUsageHeader = "Usage: wardcage daemon [flags] | wardcage daemon <stop|resume> [flags]"
	visited, code, ok := parseSubcommandFlags(fs, args, daemonUsageHeader, stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "wardcage daemon: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if visited["idle-timeout"] && idleTimeout < 0 {
		fmt.Fprintf(stderr, "wardcage daemon: invalid --idle-timeout %s (must be >= 0)\n", idleTimeout)
		return 2
	}

	tracker := newCompatNoticeTracker(stderr)
	cfg, resolvedCfgPath, err := loadConfigOrDefaultWithTracker(configPath, stateDirFlag, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon: %v\n", err)
		return 1
	}
	if resolvedCfgPath != "" {
		fmt.Fprintf(stderr, "wardcage daemon: loaded config %s\n", resolvedCfgPath)
	}

	if visited["listen"] {
		cfg.Daemon.Listen = listenFlag
	}
	if err := applyDaemonEnvOverrides(cfg, visited["listen"], tracker); err != nil {
		fmt.Fprintf(stderr, "wardcage daemon: %v\n", err)
		return 1
	}
	if visited["write-token-file"] {
		cfg.Daemon.WriteTokenFile = writeTokenFile
	}

	classifierHook, err := buildClassifierHook(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon: %v\n", err)
		return 1
	}

	stateDir, err := resolveEffectiveStateDirWithTracker(stateDirFlag, cfg, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon: %v\n", err)
		return 1
	}

	var dPtr atomic.Pointer[daemon.Daemon]
	mcpHandler := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
		Config:          cfg,
		ListenPort:      extractExplicitListenPort(cfg.Daemon.Listen),
		StateDir:        stateDir,
		Standalone:      false,
		StrictDaemon:    cfg.Daemon.StrictDaemon,
		PinStore:        &daemonPinStoreAdapter{dPtr: &dPtr},
		TaintClient:     &daemonTaintAdapter{dPtr: &dPtr},
		LeaseClient:     &daemonLeaseAdapter{dPtr: &dPtr},
		HITLClient:      &daemonHITLAdapter{dPtr: &dPtr},
		DockerClient:    &daemonDockerAdapter{dPtr: &dPtr},
		AuditClient:     &daemonAuditAdapter{dPtr: &dPtr},
		ClassifierHook:  classifierHook,
		LocalTaintCache: nil, // Read live in-memory d.taint directly via daemonTaintAdapter without stale caching.
		IsDaemonKilled: func() bool {
			if cur := dPtr.Load(); cur != nil {
				return cur.IsKilled()
			}
			return false
		},
		OnActiveRequestChange: func(delta int64) {
			if cur := dPtr.Load(); cur != nil {
				cur.OnActiveRequestChange(delta)
			}
		},
	})

	d, err := daemon.New(daemon.Options{
		Config:         cfg,
		StateDir:       stateDir,
		ListenAddr:     listenFlag,
		StrictPort:     strictPort,
		WriteTokenFile: writeTokenFile,
		IdleTimeout:    idleTimeout,
		MCPHandler:     mcpHandler,
		Version:        version,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage daemon: %v\n", err)
		return 1
	}
	dPtr.Store(d)

	if err := d.Start(ctx); err != nil {
		fmt.Fprintf(stderr, "wardcage daemon: %v\n", err)
		return 1
	}

	fmt.Fprintf(stderr, "wardcage daemon listening ipc=%s http=%s\n", d.Addr(), d.HTTPAddr())

	rtPath := ipc.RuntimeInfoPath(stateDir)
	pollInterval := 250 * time.Millisecond
	if d.IdleTimeout() > 0 && d.IdleTimeout()/2 < pollInterval {
		pollInterval = d.IdleTimeout() / 2
		if pollInterval < 25*time.Millisecond {
			pollInterval = 25 * time.Millisecond
		}
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if err := d.Close(); err != nil {
				fmt.Fprintf(stderr, "wardcage daemon: close error: %v\n", err)
				return 1
			}
			return 0
		case <-ticker.C:
			if _, serr := os.Stat(rtPath); errors.Is(serr, os.ErrNotExist) {
				if conn, derr := net.DialTimeout("tcp", d.HTTPAddr(), 50*time.Millisecond); derr != nil {
					_ = d.Close()
					return 0
				} else {
					_ = conn.Close()
				}
			}
		}
	}
}

func runWrap(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	var (
		serverID      string
		configPath    string
		stateDirFlag  string
		sessionKey    string
		workspaceRoot string
		passEnvFlag   string
		strictDaemon  bool
		standalone    bool
	)
	fs.StringVar(&serverID, "server-id", "", "Configured server identifier")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&sessionKey, "session-key", "", "Explicit session key (defaults to WARDCAGE_SESSION_KEY)")
	fs.StringVar(&workspaceRoot, "workspace-root", "", "Workspace root used for deterministic session ID derivation")
	fs.StringVar(&passEnvFlag, "pass-env", "", "Comma-separated host environment variable names to pass through")
	fs.BoolVar(&strictDaemon, "strict-daemon", false, "Fail closed (-32020) when daemon control plane is unavailable")
	fs.BoolVar(&standalone, "standalone", false, "Run isolated without connecting to daemon control plane")

	visited, code, ok := parseSubcommandFlags(fs, args, "Usage: wardcage wrap [flags] -- <command> [args...]", stdout, stderr)
	if !ok {
		return code
	}

	if visited["strict-daemon"] && strictDaemon && standalone {
		fmt.Fprintln(stderr, "wardcage wrap: --strict-daemon and --standalone cannot both be enabled")
		return 2
	}

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "wardcage wrap: missing target command after --")
		fmt.Fprint(stderr, formatUsage("Usage: wardcage wrap [flags] -- <command> [args...]", fs))
		return 2
	}

	if os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(2)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(3 << 20)
		debug.SetGCPercent(10)
	}

	tracker := newCompatNoticeTracker(stderr)
	cfg, resolvedCfgPath, err := loadConfigOrDefaultWithTracker(configPath, stateDirFlag, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage wrap: %v\n", err)
		return 1
	}
	if resolvedCfgPath != "" {
		fmt.Fprintf(stderr, "wardcage wrap: loaded config %s\n", resolvedCfgPath)
	}

	classifierHook, err := buildClassifierHook(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage wrap: %v\n", err)
		return 1
	}

	if sessionKey == "" {
		var usedLegacy bool
		sessionKey, usedLegacy = protocol.GetenvCompat("WARDCAGE_SESSION_KEY", "MCP_GUARD_SESSION_KEY")
		if usedLegacy {
			tracker.warnf("[wardcage] deprecation warning: MCP_GUARD_SESSION_KEY is deprecated; please switch to WARDCAGE_SESSION_KEY.\n")
		}
	}

	stateDir, err := resolveEffectiveStateDirWithTracker(stateDirFlag, cfg, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage wrap: %v\n", err)
		return 1
	}

	var strictPtr *bool
	if visited["strict-daemon"] {
		strictPtr = &strictDaemon
	}

	var pinStore scanner.PinStore
	if standalone {
		pinStore = scanner.NewMemoryPinStore()
	}

	ensureCfgPath := resolvedCfgPath
	if ensureCfgPath != "" {
		if absCfg, aerr := filepath.Abs(ensureCfgPath); aerr == nil {
			ensureCfgPath = absCfg
		}
	}

	passthroughAllowlist := mergePassthroughEnvNames(cfg, serverID, passEnvFlag)

	opts := proxy.StdioOptions{
		ServerID:                serverID,
		Config:                  cfg,
		ConfigPath:              ensureCfgPath,
		StateDir:                stateDir,
		SessionKey:              sessionKey,
		WorkspaceRoot:           workspaceRoot,
		StrictDaemon:            strictPtr,
		Standalone:              standalone,
		PinStore:                pinStore,
		ClassifierHook:          classifierHook,
		PassthroughEnvAllowlist: passthroughAllowlist,
		Command:                 cmdArgs[0],
		Args:                    cmdArgs[1:],
		Stdin:                   stdin,
		Stdout:                  stdout,
		Stderr:                  stderr,
	}

	runtime.GC()
	debug.FreeOSMemory()

	if err := proxy.RunStdio(ctx, opts); err != nil {
		fmt.Fprintf(stderr, "wardcage wrap: %v\n", err)
		return 1
	}
	return 0
}

func runProxy(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	var (
		configPath   string
		stateDirFlag string
		listenFlag   string
		strictDaemon bool
		standalone   bool
	)
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&listenFlag, "listen", "", "HTTP listen address (default from config or 127.0.0.1:8787)")
	fs.BoolVar(&strictDaemon, "strict-daemon", false, "Fail closed (-32020) when daemon control plane is unavailable")
	fs.BoolVar(&standalone, "standalone", false, "Run standalone without connecting to daemon control plane")

	visited, code, ok := parseSubcommandFlags(fs, args, "Usage: wardcage proxy [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "wardcage proxy: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if visited["strict-daemon"] && strictDaemon && standalone {
		fmt.Fprintln(stderr, "wardcage proxy: --strict-daemon and --standalone cannot both be enabled")
		return 2
	}

	tracker := newCompatNoticeTracker(stderr)
	cfg, resolvedCfgPath, err := loadConfigOrDefaultWithTracker(configPath, stateDirFlag, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage proxy: %v\n", err)
		return 1
	}
	if resolvedCfgPath != "" {
		fmt.Fprintf(stderr, "wardcage proxy: loaded config %s\n", resolvedCfgPath)
	}

	if err := applyDaemonEnvOverrides(cfg, visited["listen"], tracker); err != nil {
		fmt.Fprintf(stderr, "wardcage proxy: %v\n", err)
		return 1
	}

	mcpAuthToken, err := config.ResolveConfigEnvValue(cfg.Daemon.MCPAuthToken)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage proxy: resolve daemon.mcp_auth_token: %v\n", err)
		return 1
	}

	classifierHook, err := buildClassifierHook(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage proxy: %v\n", err)
		return 1
	}

	effectiveStrict := cfg.Daemon.StrictDaemon
	if visited["strict-daemon"] {
		effectiveStrict = strictDaemon
	}
	if standalone {
		effectiveStrict = false
	}

	stateDir, err := resolveEffectiveStateDirWithTracker(stateDirFlag, cfg, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage proxy: %v\n", err)
		return 1
	}

	listenAddr := strings.TrimSpace(listenFlag)
	if listenAddr == "" {
		listenAddr = strings.TrimSpace(cfg.Daemon.Listen)
	}
	if listenAddr == "" {
		listenAddr = config.DefaultListen
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage proxy: listen %q: %v\n", listenAddr, err)
		return 1
	}
	defer func() { _ = ln.Close() }()

	cfg.Daemon.Listen = ln.Addr().String()
	_, listenPort, _ := net.SplitHostPort(cfg.Daemon.Listen)

	var (
		ipcClient       *ipc.Client
		auditClient     proxy.AuditClient
		localTaintCache *taint.LocalTaintCache
		daemonKilled    atomic.Bool
		isDaemonKilled  func() bool
		subCancel       context.CancelFunc
		subDone         chan struct{}
	)
	if !standalone {
		dialCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		c, derr := ipc.Dial(dialCtx, stateDir)
		cancel()
		if derr == nil {
			pingCtx, pcancel := context.WithTimeout(ctx, 1*time.Second)
			presp, perr := c.Ping(pingCtx)
			pcancel()
			if perr == nil {
				ipcClient = c
				defer func() { _ = ipcClient.Close() }()
				if presp != nil && presp.Killed {
					daemonKilled.Store(true)
				}
				auditClient = proxy.NewIPCAuditClient(ipcClient)
				localTaintCache = taint.NewLocalTaintCache()

				var sctx context.Context
				sctx, subCancel = context.WithCancel(ctx)
				if eventsCh, subErrCh, serr := ipcClient.Subscribe(sctx); serr == nil {
					isDaemonKilled = func() bool {
						return daemonKilled.Load()
					}
					subDone = make(chan struct{})
					go func() {
						defer close(subDone)
						for eventsCh != nil || subErrCh != nil {
							select {
							case ev, ok := <-eventsCh:
								if !ok {
									eventsCh = nil
									continue
								}
								switch ev.Event {
								case ipc.EventKill:
									daemonKilled.Store(true)
								case ipc.EventTaintUpdated:
									if localTaintCache != nil && ev.TaintState != nil {
										sid := ev.TaintState.SessionID
										if sid == "" {
											sid = ev.SessionID
										}
										localTaintCache.ApplyUpdate(taint.Snapshot{
											SessionID:    sid,
											TaintFlags:   ev.TaintState.TaintFlags,
											ActiveTaints: append([]string(nil), ev.TaintState.ActiveTaints...),
											TaintEpoch:   ev.TaintState.TaintEpoch,
											TaintReason:  ev.TaintState.TaintReason,
										})
									}
								}
							case _, ok := <-subErrCh:
								if !ok {
									subErrCh = nil
									continue
								}
							case <-sctx.Done():
								return
							}
						}
					}()
				}
				defer func() {
					if subCancel != nil {
						subCancel()
					}
					if subDone != nil {
						<-subDone
					}
				}()
			} else {
				_ = c.Close()
			}
		}
	}

	var pinStore scanner.PinStore
	switch {
	case standalone:
		pinStore = scanner.NewMemoryPinStore()
	case ipcClient != nil:
		pinStore = scanner.NewIPCPinStore(ipcClient)
	case effectiveStrict:
		pinStore = scanner.NewIPCPinStore(nil)
	default:
		pinStore = scanner.NewMemoryPinStore()
	}

	handler := proxy.NewHTTPProxyHandler(proxy.HTTPProxyOptions{
		Config:          cfg,
		ListenPort:      listenPort,
		StateDir:        stateDir,
		Standalone:      standalone,
		StrictDaemon:    effectiveStrict,
		MCPAuthToken:    mcpAuthToken,
		IsDaemonKilled:  isDaemonKilled,
		IPCClient:       ipcClient,
		PinStore:        pinStore,
		AuditClient:     auditClient,
		ClassifierHook:  classifierHook,
		LocalTaintCache: localTaintCache,
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	serveErrCh := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		serveErrCh <- err
	}()

	fmt.Fprintf(stderr, "wardcage proxy listening on %s\n", ln.Addr().String())

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		if err := <-serveErrCh; err != nil {
			fmt.Fprintf(stderr, "wardcage proxy: %v\n", err)
			return 1
		}
		return 0

	case err := <-serveErrCh:
		if err != nil {
			fmt.Fprintf(stderr, "wardcage proxy: %v\n", err)
			return 1
		}
		return 0
	}
}

func runUI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	var (
		configPath   string
		stateDirFlag string
		openBrowser  bool
	)
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&openBrowser, "open", false, "Open the launch URL in the default browser")

	_, code, ok := parseSubcommandFlags(fs, args, "Usage: wardcage ui [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "wardcage ui: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	tracker := newCompatNoticeTracker(stderr)
	cfg, resolvedCfgPath, err := loadConfigOrDefaultWithTracker(configPath, stateDirFlag, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage ui: %v\n", err)
		return 1
	}

	stateDir, err := resolveEffectiveStateDirWithTracker(stateDirFlag, cfg, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage ui: %v\n", err)
		return 1
	}

	ensureCfgPath := resolvedCfgPath
	if ensureCfgPath != "" {
		if absCfg, aerr := filepath.Abs(ensureCfgPath); aerr == nil {
			ensureCfgPath = absCfg
		}
	}

	ensureCtx, cancel := context.WithTimeout(ctx, ipc.DefaultEnsureTimeout+time.Second)
	defer cancel()

	client, err := ipc.EnsureDaemon(ensureCtx, ipc.EnsureOptions{
		StateDir:       stateDir,
		ConfigPath:     ensureCfgPath,
		WriteTokenFile: cfg.Daemon.WriteTokenFile,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage ui: connect daemon: %v\n", err)
		return 1
	}
	defer func() { _ = client.Close() }()

	launchURL, err := client.GetUILaunchURL(ensureCtx)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage ui: get launch url: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout, launchURL)

	if openBrowser {
		if err := openBrowserFn(launchURL); err != nil {
			fmt.Fprintf(stderr, "wardcage ui: warning: failed to launch browser: %v\n", err)
		}
	}
	return 0
}

func runKill(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kill", flag.ContinueOnError)
	var (
		configPath   string
		stateDirFlag string
	)
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")

	_, code, ok := parseSubcommandFlags(fs, args, "Usage: wardcage kill [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "wardcage kill: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	tracker := newCompatNoticeTracker(stderr)
	cfg, _, err := loadConfigOrDefaultWithTracker(configPath, stateDirFlag, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage kill: %v\n", err)
		return 1
	}

	stateDir, err := resolveEffectiveStateDirWithTracker(stateDirFlag, cfg, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage kill: %v\n", err)
		return 1
	}

	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	client, err := ipc.Dial(dialCtx, stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage kill: connect daemon: %v\n", err)
		return 1
	}
	defer func() { _ = client.Close() }()

	resp, err := client.KillAll(dialCtx)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage kill: %v\n", err)
		return 1
	}

	out, err := json.Marshal(struct {
		Status          string `json:"status"`
		Killed          bool   `json:"killed"`
		TerminatedTrees int    `json:"terminated_trees"`
	}{
		Status:          "killed",
		Killed:          resp.Killed,
		TerminatedTrees: resp.TerminatedTrees,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage kill: marshal output: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}

func runTrust(ctx context.Context, args []string, defaultLangFlag string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trust", flag.ContinueOnError)
	var (
		toolName     string
		force        bool
		diffFlag     bool
		stateDirFlag string
		configPath   string
		langFlag     string
	)
	fs.StringVar(&toolName, "tool", "", "Specific tool name to trust (omit to trust all tools of server_id)")
	fs.BoolVar(&force, "force", false, "Force promotion of DRIFT_BLOCKED pins after inspection")
	fs.BoolVar(&diffFlag, "diff", false, "Preview semantic diff for tool pins (read-only unless combined with --force)")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&langFlag, "lang", defaultLangFlag, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")

	flagArgs, positional := ReorderTrustArgsWithDiff(args)
	_, code, ok := parseSubcommandFlags(fs, flagArgs, "Usage: wardcage trust [--diff] <server_id> [flags]", stdout, stderr)
	if !ok {
		return code
	}

	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage trust: %v\n", lerr)
		fmt.Fprint(stderr, formatUsage("Usage: wardcage trust [--diff] <server_id> [flags]", fs))
		return 2
	}

	allPositional := append(positional, fs.Args()...)
	if len(allPositional) != 1 || strings.TrimSpace(allPositional[0]) == "" {
		if len(allPositional) == 0 {
			fmt.Fprintln(stderr, "wardcage trust: missing required <server_id>")
		} else {
			fmt.Fprintf(stderr, "wardcage trust: expected exactly 1 <server_id>, got %d (%s)\n", len(allPositional), strings.Join(allPositional, " "))
		}
		fmt.Fprint(stderr, formatUsage("Usage: wardcage trust [--diff] <server_id> [flags]", fs))
		return 2
	}

	serverID := strings.TrimSpace(allPositional[0])
	toolName = strings.TrimSpace(toolName)

	tracker := newCompatNoticeTracker(stderr)
	cfg, _, err := loadConfigOrDefaultWithTracker(configPath, stateDirFlag, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage trust: %v\n", err)
		return 1
	}

	stateDir, err := resolveEffectiveStateDirWithTracker(stateDirFlag, cfg, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage trust: %v\n", err)
		return 1
	}

	if diffFlag {
		return RunTrustDiffCommand(ctx, cfg, stateDir, serverID, toolName, force, lang, stdout, stderr)
	}

	updated, err := trustViaIPC(ctx, stateDir, serverID, toolName, force)
	if err != nil {
		if !errors.Is(err, ipc.ErrUnavailable) {
			fmt.Fprintf(stderr, "wardcage trust: %v\n", err)
			return 1
		}
		updated, err = trustWithLockAndOfflineFallback(ctx, cfg, stateDir, serverID, toolName, force)
		if err != nil {
			fmt.Fprintf(stderr, "wardcage trust: %v\n", err)
			return 1
		}
	}

	out, err := json.Marshal(struct {
		Status   string `json:"status"`
		ServerID string `json:"server_id"`
		ToolName string `json:"tool_name"`
		Updated  int    `json:"updated"`
	}{
		Status:   "trusted",
		ServerID: serverID,
		ToolName: toolName,
		Updated:  updated,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage trust: marshal output: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}

func trustViaIPC(ctx context.Context, stateDir, serverID, toolName string, force bool) (int, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	client, err := ipc.Dial(dialCtx, stateDir)
	if err != nil {
		return 0, err
	}
	defer func() { _ = client.Close() }()

	return client.TrustToolPin(dialCtx, serverID, toolName, force)
}

func trustWithLockAndOfflineFallback(ctx context.Context, cfg *config.Config, stateDir, serverID, toolName string, force bool) (int, error) {
	lockPath := filepath.Join(stateDir, "control.lock")
	fl, err := ipc.AcquireLock(lockPath)
	if err != nil {
		return 0, fmt.Errorf("acquire control.lock: %w", err)
	}
	defer func() { _ = fl.Unlock() }()

	// Re-check daemon availability after acquiring control.lock.
	if updated, err := trustViaIPC(ctx, stateDir, serverID, toolName, force); err == nil {
		return updated, nil
	} else if !errors.Is(err, ipc.ErrUnavailable) {
		return 0, err
	}

	dbPath, err := config.ResolveSQLitePath(cfg, stateDir)
	if err != nil {
		return 0, fmt.Errorf("resolve sqlite path: %w", err)
	}
	syncMode := ""
	if cfg != nil {
		syncMode = cfg.Observability.SQLiteSynchronous
	}
	st, err := store.Open(dbPath, syncMode)
	if err != nil {
		return 0, fmt.Errorf("open sqlite store: %w", err)
	}

	updated, trustErr := st.TrustToolPins(ctx, serverID, toolName, force)
	closeErr := st.Close()
	if trustErr != nil {
		return 0, trustErr
	}
	if closeErr != nil {
		return 0, fmt.Errorf("close sqlite store: %w", closeErr)
	}
	return updated, nil
}

func runInit(args []string, defaultLangFlag string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	var (
		presetFlag     string
		modeFlag       string
		profileFlag    string
		workspaceFlag  string
		outputFlag     string
		binaryPathFlag string
		stdoutFlag     bool
		forceFlag      bool
		clientFlag     string
		langFlag       string
	)
	fs.StringVar(&presetFlag, "preset", initgen.DefaultPreset, "Comma-separated presets: filesystem, git, github, or all")
	fs.StringVar(&modeFlag, "mode", initgen.DefaultMode, "Starter security mode: strict or observe")
	fs.StringVar(&profileFlag, "profile", "", "Starter security profile: guarded, observe, or strict")
	fs.StringVar(&workspaceFlag, "workspace", "", "Workspace root path (default: current working directory)")
	fs.StringVar(&outputFlag, "output", initgen.DefaultOutput, "Output YAML file path (refuses overwrite unless --force)")
	fs.StringVar(&binaryPathFlag, "binary-path", "", "Override wardcage executable path in generated client snippets")
	fs.BoolVar(&stdoutFlag, "stdout", false, "Print generated YAML to stdout instead of writing a file")
	fs.BoolVar(&forceFlag, "force", false, "Overwrite existing --output file")
	fs.StringVar(&clientFlag, "client", initgen.DefaultClient, "Client integration snippets: claude, cursor, codex, all, or none")
	fs.StringVar(&langFlag, "lang", defaultLangFlag, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")

	visited, code, ok := parseSubcommandFlags(fs, args, "Usage: wardcage init [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "wardcage init: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	lang, err := i18n.Resolve(langFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage init: %v\n", err)
		fmt.Fprint(stderr, formatUsage("Usage: wardcage init [flags]", fs))
		return 2
	}

	presets, err := initgen.ParsePresets(presetFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage init: %v\n", err)
		fmt.Fprint(stderr, formatUsage("Usage: wardcage init [flags]", fs))
		return 2
	}

	var profile string
	if strings.TrimSpace(profileFlag) != "" {
		profile, err = initgen.NormalizeProfile(profileFlag)
		if err != nil {
			fmt.Fprintf(stderr, "wardcage init: %v\n", err)
			fmt.Fprint(stderr, formatUsage("Usage: wardcage init [flags]", fs))
			return 2
		}
	}

	var mode string
	if visited["mode"] || profile == "" {
		mode, err = initgen.NormalizeMode(modeFlag)
		if err != nil {
			fmt.Fprintf(stderr, "wardcage init: %v\n", err)
			fmt.Fprint(stderr, formatUsage("Usage: wardcage init [flags]", fs))
			return 2
		}
	}

	client, err := initgen.NormalizeClient(clientFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage init: %v\n", err)
		fmt.Fprint(stderr, formatUsage("Usage: wardcage init [flags]", fs))
		return 2
	}

	outputPath := strings.TrimSpace(outputFlag)
	if !stdoutFlag && outputPath == "" {
		fmt.Fprintln(stderr, "wardcage init: --output path cannot be empty")
		fmt.Fprint(stderr, formatUsage("Usage: wardcage init [flags]", fs))
		return 2
	}

	displayConfigPath := outputPath
	if !stdoutFlag {
		outputPath = filepath.Clean(outputPath)
		if absOut, absErr := filepath.Abs(outputPath); absErr == nil {
			displayConfigPath = absOut
		} else {
			displayConfigPath = outputPath
		}
	} else if displayConfigPath == "" {
		displayConfigPath = initgen.DefaultOutput
	}

	binaryPath := strings.TrimSpace(binaryPathFlag)
	if binaryPath == "" && !sandbox.IsTestBinary() {
		if exe, exeErr := os.Executable(); exeErr == nil && strings.TrimSpace(exe) != "" {
			binaryPath = initgen.NormalizeDisplayPath(exe)
		}
	}

	res, err := initgen.Generate(initgen.Options{
		Presets:    presets,
		Mode:       mode,
		Profile:    profile,
		Workspace:  workspaceFlag,
		ConfigPath: displayConfigPath,
		BinaryPath: binaryPath,
		Client:     client,
		Lang:       string(lang),
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage init: %v\n", err)
		return 2
	}

	if stdoutFlag {
		fmt.Fprint(stdout, res.YAML)
		return 0
	}

	if err := writeInitConfigFile(outputPath, []byte(res.YAML), forceFlag); err != nil {
		fmt.Fprintf(stderr, "wardcage init: %v\n", err)
		return 1
	}

	if lang == i18n.ZH {
		fmt.Fprintf(stdout, "已生成配置文件 %s (mode=%s, presets=%s, workspace=%s)\n",
			res.ConfigPath, res.Mode, strings.Join(res.Presets, ","), res.Workspace)
	} else {
		fmt.Fprintf(stdout, "Generated %s (mode=%s, presets=%s, workspace=%s)\n",
			res.ConfigPath, res.Mode, strings.Join(res.Presets, ","), res.Workspace)
	}
	if res.ClientSnippets != "" {
		fmt.Fprintln(stdout)
		fmt.Fprint(stdout, res.ClientSnippets)
	}
	fmt.Fprintln(stdout)
	fmt.Fprint(stdout, res.NextSteps)
	return 0
}

func writeInitConfigFile(outputPath string, data []byte, force bool) error {
	if fi, err := os.Lstat(outputPath); err == nil {
		if fi.IsDir() {
			return fmt.Errorf("output path %q is a directory", outputPath)
		}
		if !force {
			return fmt.Errorf("output file %q already exists (use --force to overwrite or --stdout to preview)", outputPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat output file %q: %w", outputPath, err)
	}

	parentDir := filepath.Dir(outputPath)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return fmt.Errorf("create output directory %q: %w", parentDir, err)
	}

	if !force {
		f, err := os.OpenFile(outputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("output file %q already exists (use --force to overwrite or --stdout to preview)", outputPath)
			}
			return fmt.Errorf("create output file %q: %w", outputPath, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(outputPath)
			return fmt.Errorf("write output file %q: %w", outputPath, err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(outputPath)
			return fmt.Errorf("close output file %q: %w", outputPath, err)
		}
		return nil
	}

	tmpFile, err := os.CreateTemp(parentDir, ".wardcage-init-*.yaml.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := os.Rename(tmpPath, outputPath); err != nil {
		return fmt.Errorf("replace output file %q: %w", outputPath, err)
	}
	committed = true
	return nil
}

func runAudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printAuditUsage(stderr)
		return 2
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		if sub == "help" && len(rest) > 0 {
			switch rest[0] {
			case "export":
				return runAuditExport(ctx, []string{"--help"}, stdout, stderr)
			case "verify":
				return runAuditVerify(ctx, []string{"--help"}, stdout, stderr)
			default:
				fmt.Fprintf(stderr, "wardcage audit help: unknown subcommand %q\n\n", rest[0])
				printAuditUsage(stderr)
				return 2
			}
		}
		printAuditUsage(stdout)
		return 0
	case "export":
		return runAuditExport(ctx, rest, stdout, stderr)
	case "verify":
		return runAuditVerify(ctx, rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "wardcage audit: unknown subcommand %q\n\n", sub)
		printAuditUsage(stderr)
		return 2
	}
}

func printAuditUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: wardcage audit <subcommand> [flags]

Subcommands:
  export    Stream the SQLite WAL audit ledger to a JSONL file
  verify    Verify hash-chain integrity of an audit SQLite DB or JSONL export

Run "wardcage audit <subcommand> --help" for subcommand flags.
`)
}

func resolveAuditDBPath(dbFlag, stateDirFlag, configPath string, tracker *compatNoticeTracker) (string, error) {
	if strings.TrimSpace(dbFlag) != "" {
		return filepath.Clean(dbFlag), nil
	}
	cfg, _, err := loadConfigOrDefaultWithTracker(configPath, stateDirFlag, tracker)
	if err != nil {
		return "", err
	}
	stateDir, err := resolveEffectiveStateDirWithTracker(stateDirFlag, cfg, tracker)
	if err != nil {
		return "", err
	}
	return config.ResolveSQLitePath(cfg, stateDir)
}

func runAuditExport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit export", flag.ContinueOnError)
	var (
		jsonlPath    string
		dbPathFlag   string
		stateDirFlag string
		configPath   string
	)
	fs.StringVar(&jsonlPath, "jsonl", "", "Output JSONL file path (required)")
	fs.StringVar(&dbPathFlag, "db", "", "Path to SQLite audit ledger database")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")

	_, code, ok := parseSubcommandFlags(fs, args, "Usage: wardcage audit export --jsonl <path> [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "wardcage audit export: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	jsonlPath = strings.TrimSpace(jsonlPath)
	if jsonlPath == "" {
		fmt.Fprintln(stderr, "wardcage audit export: missing required --jsonl <path>")
		fmt.Fprint(stderr, formatUsage("Usage: wardcage audit export --jsonl <path> [flags]", fs))
		return 2
	}
	jsonlPath = filepath.Clean(jsonlPath)

	tracker := newCompatNoticeTracker(stderr)
	dbPath, err := resolveAuditDBPath(dbPathFlag, stateDirFlag, configPath, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage audit export: %v\n", err)
		return 1
	}

	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage audit export: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	parentDir := filepath.Dir(jsonlPath)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		fmt.Fprintf(stderr, "wardcage audit export: create output dir: %v\n", err)
		return 1
	}

	tmpFile, err := os.CreateTemp(parentDir, ".audit-export-*.jsonl.tmp")
	if err != nil {
		fmt.Fprintf(stderr, "wardcage audit export: create temp file: %v\n", err)
		return 1
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		fmt.Fprintf(stderr, "wardcage audit export: chmod temp file: %v\n", err)
		return 1
	}

	bw := bufio.NewWriter(tmpFile)
	res, err := store.ExportAuditJSONL(ctx, st, bw)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage audit export: %v\n", err)
		return 1
	}
	if err := bw.Flush(); err != nil {
		fmt.Fprintf(stderr, "wardcage audit export: flush output: %v\n", err)
		return 1
	}
	if err := tmpFile.Close(); err != nil {
		fmt.Fprintf(stderr, "wardcage audit export: close temp file: %v\n", err)
		return 1
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		fmt.Fprintf(stderr, "wardcage audit export: chmod temp file: %v\n", err)
		return 1
	}
	if err := os.Rename(tmpPath, jsonlPath); err != nil {
		fmt.Fprintf(stderr, "wardcage audit export: rename output file: %v\n", err)
		return 1
	}
	committed = true

	out, err := json.Marshal(struct {
		Exported int64  `json:"exported"`
		TailSeq  int64  `json:"tail_seq"`
		TailHash string `json:"tail_hash"`
	}{
		Exported: res.Count,
		TailSeq:  res.TailSeq,
		TailHash: res.TailHash,
	})
	if err != nil {
		fmt.Fprintf(stderr, "wardcage audit export: marshal summary: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}

func runAuditVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	var (
		dbPathFlag   string
		jsonlPath    string
		stateDirFlag string
		configPath   string
	)
	fs.StringVar(&dbPathFlag, "db", "", "Path to SQLite audit ledger database")
	fs.StringVar(&jsonlPath, "jsonl", "", "Path to exported audit JSONL file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")

	visited, code, ok := parseSubcommandFlags(fs, args, "Usage: wardcage audit verify [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "wardcage audit verify: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	if (visited["db"] && visited["jsonl"]) || (strings.TrimSpace(dbPathFlag) != "" && strings.TrimSpace(jsonlPath) != "") {
		fmt.Fprintln(stderr, "wardcage audit verify: --db and --jsonl cannot be used together")
		return 2
	}
	if visited["jsonl"] && strings.TrimSpace(jsonlPath) == "" {
		fmt.Fprintln(stderr, "wardcage audit verify: --jsonl path cannot be empty")
		return 2
	}
	if visited["db"] && strings.TrimSpace(dbPathFlag) == "" {
		fmt.Fprintln(stderr, "wardcage audit verify: --db path cannot be empty")
		return 2
	}

	tracker := newCompatNoticeTracker(stderr)
	var (
		res store.AuditVerifyResult
		err error
	)
	if strings.TrimSpace(jsonlPath) != "" {
		f, oerr := os.Open(filepath.Clean(jsonlPath))
		if oerr != nil {
			fmt.Fprintf(stderr, "wardcage audit verify: %v\n", oerr)
			return 1
		}
		defer func() { _ = f.Close() }()
		res, err = store.VerifyAuditJSONL(f)
	} else {
		dbPath, derr := resolveAuditDBPath(dbPathFlag, stateDirFlag, configPath, tracker)
		if derr != nil {
			fmt.Fprintf(stderr, "wardcage audit verify: %v\n", derr)
			return 1
		}
		st, oerr := store.OpenReadOnly(dbPath)
		if oerr != nil {
			fmt.Fprintf(stderr, "wardcage audit verify: %v\n", oerr)
			return 1
		}
		defer func() { _ = st.Close() }()
		res, err = store.VerifyAuditDB(ctx, st)
	}

	if err != nil {
		fmt.Fprintf(stderr, "wardcage audit verify: FAILED: %v\n", err)
		return 1
	}

	out, merr := json.Marshal(struct {
		Status   string `json:"status"`
		Valid    bool   `json:"valid"`
		Count    int64  `json:"count"`
		TailSeq  int64  `json:"tail_seq"`
		TailHash string `json:"tail_hash"`
	}{
		Status:   "ok",
		Valid:    res.Valid,
		Count:    res.Count,
		TailSeq:  res.TailSeq,
		TailHash: res.TailHash,
	})
	if merr != nil {
		fmt.Fprintf(stderr, "wardcage audit verify: marshal summary: %v\n", merr)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}

type daemonPinStoreAdapter struct {
	dPtr *atomic.Pointer[daemon.Daemon]
}

func (a *daemonPinStoreAdapter) VerifyBatch(ctx context.Context, serverID string, trustOnFirstUse bool, items []scanner.PinVerifyInput) ([]scanner.PinVerifyResult, error) {
	d := a.dPtr.Load()
	if d == nil {
		return nil, ipc.ErrUnavailable
	}
	return d.PinStore().VerifyBatch(ctx, serverID, trustOnFirstUse, items)
}

func (a *daemonPinStoreAdapter) Trust(ctx context.Context, serverID, toolName string, force bool) (int, error) {
	d := a.dPtr.Load()
	if d == nil {
		return 0, ipc.ErrUnavailable
	}
	return d.PinStore().Trust(ctx, serverID, toolName, force)
}

func (a *daemonPinStoreAdapter) List(ctx context.Context, serverID string) ([]scanner.PinVerifyResult, error) {
	d := a.dPtr.Load()
	if d == nil {
		return nil, ipc.ErrUnavailable
	}
	return d.PinStore().List(ctx, serverID)
}

type daemonTaintAdapter struct {
	dPtr *atomic.Pointer[daemon.Daemon]
}

func (a *daemonTaintAdapter) GetSessionTaint(ctx context.Context, sessionID string) (policy.TaintState, error) {
	d := a.dPtr.Load()
	if d == nil {
		return policy.TaintState{}, ipc.ErrUnavailable
	}
	st, err := d.GetSessionTaint(ctx, sessionID)
	if err != nil {
		return policy.TaintState{}, err
	}
	return ipcTaintStateToPolicy(st), nil
}

func (a *daemonTaintAdapter) SetSessionTaint(ctx context.Context, sessionID string, addFlags uint32, addTaints []string, reason string, clear bool) (policy.TaintState, error) {
	d := a.dPtr.Load()
	if d == nil {
		return policy.TaintState{}, ipc.ErrUnavailable
	}
	st, err := d.SetSessionTaint(ctx, sessionID, addFlags, addTaints, reason, clear)
	if err != nil {
		return policy.TaintState{}, err
	}
	return ipcTaintStateToPolicy(st), nil
}

type daemonLeaseAdapter struct {
	dPtr *atomic.Pointer[daemon.Daemon]
}

func (a *daemonLeaseAdapter) ConsumeScopedLease(ctx context.Context, sessionID, serverID, toolName, argScopeHash string, resolvedPaths map[string][]string, taintEpoch int64) (bool, string, int, error) {
	d := a.dPtr.Load()
	if d == nil {
		return false, "", 0, ipc.ErrUnavailable
	}
	return d.ConsumeScopedLease(ctx, sessionID, serverID, toolName, argScopeHash, resolvedPaths, taintEpoch)
}

type daemonHITLAdapter struct {
	dPtr *atomic.Pointer[daemon.Daemon]
}

func (a *daemonHITLAdapter) RequestHITL(ctx context.Context, card policy.HITLCard, timeoutSec int) (bool, string, error) {
	d := a.dPtr.Load()
	if d == nil {
		return false, "", ipc.ErrUnavailable
	}
	resp, err := d.RequestHITL(ctx, policyCardToIPC(card), timeoutSec)
	if resp != nil && (resp.Killed || strings.EqualFold(resp.Decision, "killed")) {
		return false, "killed", &protocol.ProtocolError{
			Code:    protocol.ErrKillSwitchActive,
			Message: "kill switch active",
		}
	}
	if err != nil {
		return false, "", err
	}
	return resp.Approved, resp.Decision, nil
}

type daemonDockerAdapter struct {
	dPtr *atomic.Pointer[daemon.Daemon]
}

func (a *daemonDockerAdapter) ExecDockerSandbox(ctx context.Context, sessionID, serverID string, req ipc.DockerExecRequest) (*ipc.DockerExecResult, error) {
	d := a.dPtr.Load()
	if d == nil {
		return nil, ipc.ErrUnavailable
	}
	return d.ExecDockerSandbox(ctx, sessionID, serverID, req)
}

type daemonAuditAdapter struct {
	dPtr *atomic.Pointer[daemon.Daemon]
}

func (a *daemonAuditAdapter) RecordAudit(ctx context.Context, rec ipc.AuditRecord, sync bool) error {
	d := a.dPtr.Load()
	if d == nil {
		return &protocol.ProtocolError{
			Code:    protocol.ErrControlPlaneUnavailable,
			Message: "daemon control plane unavailable",
		}
	}
	if _, _, err := d.RecordAudit(ctx, rec, sync); err != nil {
		return &protocol.ProtocolError{
			Code:    protocol.ErrAuditLedgerUnavailable,
			Message: err.Error(),
		}
	}
	return nil
}

func ipcTaintStateToPolicy(st ipc.TaintState) policy.TaintState {
	var active []string
	if len(st.ActiveTaints) > 0 {
		active = append([]string(nil), st.ActiveTaints...)
	}
	return policy.TaintState{
		SessionID:    st.SessionID,
		TaintFlags:   st.TaintFlags,
		ActiveTaints: active,
		TaintEpoch:   st.TaintEpoch,
		TaintReason:  st.TaintReason,
	}
}

func policyCardToIPC(c policy.HITLCard) ipc.HITLCard {
	out := ipc.HITLCard{
		ApprovalID:          c.ApprovalID,
		SessionID:           c.SessionID,
		ServerID:            c.ServerID,
		ToolName:            c.ToolName,
		RiskLevel:           c.RiskLevel,
		TaintEpoch:          c.TaintEpoch,
		TaintReason:         c.TaintReason,
		AllowMultiCallLease: c.AllowMultiCallLease,
		CreatedAtMs:         c.CreatedAtMs,
		ExpiresAtMs:         c.ExpiresAtMs,
	}
	if len(c.ActiveTaints) > 0 {
		out.ActiveTaints = append([]string(nil), c.ActiveTaints...)
	}
	if len(c.NormalizedArgs.ResolvedPaths) > 0 {
		out.NormalizedArgs.ResolvedPaths = make(map[string][]string, len(c.NormalizedArgs.ResolvedPaths))
		for k, vals := range c.NormalizedArgs.ResolvedPaths {
			out.NormalizedArgs.ResolvedPaths[k] = append([]string(nil), vals...)
		}
	}
	if c.NormalizedArgs.ContentBytes != nil {
		v := *c.NormalizedArgs.ContentBytes
		out.NormalizedArgs.ContentBytes = &v
	}
	out.NormalizedArgs.ContentSHA256 = c.NormalizedArgs.ContentSHA256
	if len(c.NormalizedArgs.SafeSummary) > 0 {
		out.NormalizedArgs.SafeSummary = make(map[string]string, len(c.NormalizedArgs.SafeSummary))
		for k, v := range c.NormalizedArgs.SafeSummary {
			out.NormalizedArgs.SafeSummary[k] = v
		}
	}
	if len(c.SuggestedLeaseScope) > 0 {
		out.SuggestedLeaseScope = make(map[string][]string, len(c.SuggestedLeaseScope))
		for k, vals := range c.SuggestedLeaseScope {
			out.SuggestedLeaseScope[k] = append([]string(nil), vals...)
		}
	}
	return out
}

func parseSubcommandFlags(fs *flag.FlagSet, args []string, header string, stdout, stderr io.Writer) (map[string]bool, int, bool) {
	var discard bytes.Buffer
	fs.SetOutput(&discard)
	fs.Usage = func() {}

	if err := fs.Parse(args); err != nil {
		usage := formatUsage(header, fs)
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return nil, 0, false
		}
		fmt.Fprintf(stderr, "wardcage %s: %v\n\n%s", fs.Name(), err, usage)
		return nil, 2, false
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	return visited, 0, true
}

func formatUsage(header string, fs *flag.FlagSet) string {
	var buf bytes.Buffer
	buf.WriteString(header)
	buf.WriteByte('\n')

	hasFlags := false
	fs.VisitAll(func(*flag.Flag) {
		hasFlags = true
	})
	if hasFlags {
		buf.WriteString("\nFlags:\n")
		fs.SetOutput(&buf)
		fs.PrintDefaults()
	}
	return buf.String()
}

type compatNoticeTracker struct {
	stderr           io.Writer
	emittedStateHint bool
	emittedStateEnv  bool
}

func newCompatNoticeTracker(stderr io.Writer) *compatNoticeTracker {
	if stderr == nil {
		stderr = io.Discard
	}
	return &compatNoticeTracker{stderr: stderr}
}

func (t *compatNoticeTracker) warnf(format string, args ...any) {
	if t == nil || t.stderr == nil {
		return
	}
	fmt.Fprintf(t.stderr, format, args...)
}

func (t *compatNoticeTracker) resolveStateDir(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return config.ResolveStateDir(override)
	}
	if t != nil && !t.emittedStateEnv {
		if _, usedLegacyEnv := protocol.GetenvCompat(config.EnvStateDir, config.LegacyEnvStateDir); usedLegacyEnv {
			t.emittedStateEnv = true
			t.warnf("[wardcage] deprecation warning: MCP_GUARD_STATE_DIR is deprecated; please switch to WARDCAGE_STATE_DIR.\n")
		}
	}
	dir, usedLegacyDir, hint, err := config.ResolveStateDirWithCompat("")
	if err != nil {
		return "", err
	}
	if t != nil && usedLegacyDir && hint != "" && !t.emittedStateHint {
		t.emittedStateHint = true
		t.warnf("%s\n", hint)
	}
	return dir, nil
}

func loadConfigOrDefault(configPath, stateDirFlag string) (*config.Config, string, error) {
	return loadConfigOrDefaultWithTracker(configPath, stateDirFlag, nil)
}

func loadConfigOrDefaultWithTracker(configPath, stateDirFlag string, tracker *compatNoticeTracker) (*config.Config, string, error) {
	if trimmed := strings.TrimSpace(configPath); trimmed != "" {
		cfg, err := config.Load(trimmed)
		if err != nil {
			return nil, "", err
		}
		return cfg, trimmed, nil
	}

	if envCfg, usedLegacyEnv := protocol.GetenvCompat("WARDCAGE_CONFIG", "MCP_GUARD_CONFIG"); strings.TrimSpace(envCfg) != "" {
		if usedLegacyEnv {
			tracker.warnf("[wardcage] deprecation warning: MCP_GUARD_CONFIG is deprecated; please switch to WARDCAGE_CONFIG.\n")
		}
		cfg, err := config.Load(envCfg)
		if err != nil {
			return nil, "", err
		}
		return cfg, envCfg, nil
	}

	cwdCandidates := []struct {
		path   string
		legacy bool
		hint   string
	}{
		{path: "wardcage.yaml", legacy: false},
		{path: ".wardcage.yaml", legacy: false},
		{path: "mcp-guard.yaml", legacy: true, hint: "wardcage.yaml"},
		{path: ".mcp-guard.yaml", legacy: true, hint: ".wardcage.yaml"},
	}
	for _, cand := range cwdCandidates {
		if fi, err := os.Stat(cand.path); err == nil && fi.Mode().IsRegular() {
			if cand.legacy {
				tracker.warnf("[wardcage] deprecation warning: legacy config file %q detected; please rename to %s.\n", cand.path, cand.hint)
			}
			cfg, err := config.Load(cand.path)
			if err != nil {
				return nil, "", err
			}
			return cfg, cand.path, nil
		}
	}

	if resolvedStateDir, err := tracker.resolveStateDir(stateDirFlag); err == nil && strings.TrimSpace(resolvedStateDir) != "" {
		primaryStateCfg := filepath.Join(resolvedStateDir, "wardcage.yaml")
		if fi, serr := os.Stat(primaryStateCfg); serr == nil && fi.Mode().IsRegular() {
			cfg, err := config.Load(primaryStateCfg)
			if err != nil {
				return nil, "", err
			}
			return cfg, primaryStateCfg, nil
		}

		legacyStateCfg := filepath.Join(resolvedStateDir, "mcp-guard.yaml")
		if fi, serr := os.Stat(legacyStateCfg); serr == nil && fi.Mode().IsRegular() {
			tracker.warnf("[wardcage] deprecation warning: legacy config file %q detected; please rename to wardcage.yaml.\n", legacyStateCfg)
			cfg, err := config.Load(legacyStateCfg)
			if err != nil {
				return nil, "", err
			}
			return cfg, legacyStateCfg, nil
		}

		if home, herr := os.UserHomeDir(); herr == nil {
			defaultPrimaryDir := filepath.Clean(filepath.Join(home, ".wardcage"))
			if filepath.Clean(resolvedStateDir) == defaultPrimaryDir {
				legacyHomeCfg := filepath.Join(home, ".mcp-guard", "mcp-guard.yaml")
				if fi, serr := os.Stat(legacyHomeCfg); serr == nil && fi.Mode().IsRegular() {
					tracker.warnf("[wardcage] deprecation warning: legacy config file %q detected; please migrate to %q.\n", legacyHomeCfg, filepath.Join(defaultPrimaryDir, "wardcage.yaml"))
					cfg, err := config.Load(legacyHomeCfg)
					if err != nil {
						return nil, "", err
					}
					return cfg, legacyHomeCfg, nil
				}
			}
		}

		managedStateCfg := filepath.Join(resolvedStateDir, "managed.yaml")
		if fi, serr := os.Stat(managedStateCfg); serr == nil && fi.Mode().IsRegular() {
			cfg, err := config.Load(managedStateCfg)
			if err != nil {
				return nil, "", err
			}
			return cfg, managedStateCfg, nil
		}
	}

	return config.DefaultConfig(), "", nil
}

func applyDaemonEnvOverrides(cfg *config.Config, listenVisited bool, tracker *compatNoticeTracker) error {
	if cfg == nil {
		return nil
	}
	if !listenVisited {
		if envAddr, usedLegacy := protocol.GetenvCompat("WARDCAGE_DAEMON_ADDR", "MCP_GUARD_DAEMON_ADDR"); strings.TrimSpace(envAddr) != "" {
			if usedLegacy {
				tracker.warnf("[wardcage] deprecation warning: MCP_GUARD_DAEMON_ADDR is deprecated; please switch to WARDCAGE_DAEMON_ADDR.\n")
			}
			cfg.Daemon.Listen = strings.TrimSpace(envAddr)
		}
	}
	if rawOrigins, usedLegacy := protocol.GetenvCompat("WARDCAGE_ALLOWED_ORIGINS", "MCP_GUARD_ALLOWED_ORIGINS"); strings.TrimSpace(rawOrigins) != "" {
		if usedLegacy {
			tracker.warnf("[wardcage] deprecation warning: MCP_GUARD_ALLOWED_ORIGINS is deprecated; please switch to WARDCAGE_ALLOWED_ORIGINS.\n")
		}
		parts := strings.Split(rawOrigins, ",")
		parsed := make([]string, 0, len(parts))
		for _, p := range parts {
			origin := strings.TrimSpace(p)
			if err := config.ValidateOriginEntry(origin); err != nil {
				return fmt.Errorf("invalid WARDCAGE_ALLOWED_ORIGINS entry %q: %w", origin, err)
			}
			parsed = append(parsed, origin)
		}
		cfg.Daemon.AllowedOrigins = parsed
	}
	return nil
}

func extractExplicitListenPort(listenAddr string) string {
	trimmed := strings.TrimSpace(listenAddr)
	if trimmed == "" {
		return ""
	}
	_, port, err := net.SplitHostPort(trimmed)
	if err != nil || port == "" || port == "0" {
		return ""
	}
	return port
}

func buildClassifierHook(cfg *config.Config) (policy.ClassifierHook, error) {
	if cfg == nil || !cfg.Security.ClassifierHook.Enabled {
		return nil, nil
	}
	return policy.NewClassifierHook(cfg.Security.ClassifierHook)
}

func mergePassthroughEnvNames(cfg *config.Config, serverID, passEnvFlag string) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(raw string) {
		name := strings.TrimSpace(raw)
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}

	if cfg != nil && serverID != "" {
		if srv, ok := cfg.Servers[serverID]; ok {
			for _, name := range srv.PassthroughEnv {
				add(name)
			}
		}
	}
	if strings.TrimSpace(passEnvFlag) != "" {
		for _, part := range strings.Split(passEnvFlag, ",") {
			add(part)
		}
	}
	return out
}

func resolveEffectiveStateDir(flagVal string, cfg *config.Config) (string, error) {
	return resolveEffectiveStateDirWithTracker(flagVal, cfg, nil)
}

func resolveEffectiveStateDirWithTracker(flagVal string, cfg *config.Config, tracker *compatNoticeTracker) (string, error) {
	if strings.TrimSpace(flagVal) != "" {
		return tracker.resolveStateDir(flagVal)
	}
	if cfg != nil && strings.TrimSpace(cfg.Daemon.StateDir) != "" {
		return tracker.resolveStateDir(cfg.Daemon.StateDir)
	}
	return tracker.resolveStateDir("")
}

func openURLInBrowser(rawURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	case "darwin":
		cmd = exec.Command("open", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	configureNoWindowCmd(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}
