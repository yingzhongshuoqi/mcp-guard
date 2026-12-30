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
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/daemon"
	"github.com/yingzhongshuoqi/mcp-guard/internal/i18n"
	"github.com/yingzhongshuoqi/mcp-guard/internal/initgen"
	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/policy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
	"github.com/yingzhongshuoqi/mcp-guard/internal/proxy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/sandbox"
	"github.com/yingzhongshuoqi/mcp-guard/internal/scanner"
	"github.com/yingzhongshuoqi/mcp-guard/internal/store"
	"github.com/yingzhongshuoqi/mcp-guard/internal/taint"
)

// version can be overridden at build time via -ldflags "-X main.version=...".
var version = "0.1.0"

// Injectable hooks for Windows Explorer double-click UX (overridden only in unit tests).
var (
	detectExplorerDoubleClickFn = defaultDetectExplorerDoubleClick
	openBrowserFn               = defaultOpenBrowserExplorer
	waitEnterFn                 = defaultWaitEnter
	ensureDoubleClickConsoleFn  = defaultEnsureDoubleClickConsole
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return runWithContext(ctx, args, stdin, stdout, stderr)
}

func runWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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

	if len(args) == 0 {
		lang, _ := i18n.Resolve("")
		if detectExplorerDoubleClickFn() {
			return runExplorerDoubleClick(ctx, lang, stdin, stdout, stderr)
		}
		printTopLevelUsage(stderr, lang)
		return 2
	}

	if args[0] == "__sandbox-shim" && !sandbox.IsTestBinary() {
		if err := sandbox.RunSelfLayer2Shim(args[1:]); err != nil {
			fmt.Fprintf(stderr, "mcp-guard __sandbox-shim: %v\n", err)
			return 1
		}
		return 0
	}

	globalLangFlag, filteredArgs, langErr := extractLeadingLangFlag(args)
	if langErr != nil {
		fmt.Fprintf(stderr, "mcp-guard: %v\n", langErr)
		return 2
	}
	lang, err := i18n.Resolve(globalLangFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard: %v\n", err)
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
			fmt.Fprintf(stderr, "mcp-guard help: %v\n", herr)
			return 2
		}
		if helpLangFlag != "" {
			lang, err = i18n.Resolve(helpLangFlag)
			if err != nil {
				fmt.Fprintf(stderr, "mcp-guard help: %v\n", err)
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
					fmt.Fprintln(stdout, "Usage: mcp-guard version")
					return 0
				}
			}
			fmt.Fprintf(stderr, "mcp-guard version: unexpected arguments: %s\n", strings.Join(rest, " "))
			return 2
		}
		fmt.Fprintf(stdout, "mcp-guard %s (%s %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0

	case "init":
		return runInit(rest, globalLangFlag, stdout, stderr)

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
		return runTrust(ctx, rest, stdout, stderr)

	case "scan":
		return runScan(rest, stdout, stderr)

	case "audit":
		return runAudit(ctx, rest, stdout, stderr)

	default:
		fmt.Fprintf(stderr, "mcp-guard: unknown subcommand %q\n\n", cmd)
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
		fmt.Fprintln(stdout, "Usage: mcp-guard version")
		return 0
	case "init":
		return runInit([]string{"--help"}, globalLangFlag, stdout, stderr)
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
		return runTrust(context.Background(), []string{"--help"}, stdout, stderr)
	case "scan":
		return runScan([]string{"--help"}, stdout, stderr)
	case "audit":
		return runAudit(context.Background(), []string{"--help"}, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "mcp-guard help: unknown subcommand %q\n\n", sub)
		printTopLevelUsage(stderr, lang)
		return 2
	}
}

func printTopLevelUsage(w io.Writer, lang i18n.Lang) {
	if lang == i18n.ZH {
		fmt.Fprint(w, `mcp-guard - 面向 AI Coding Agent 的零信任 MCP 安全网关与代理

用法 (Usage):
  mcp-guard [--lang zh|en] <command> [flags]

命令 (Commands):
  init       生成零信任入门配置 mcp-guard.yaml 及客户端接入片段（不修改本机配置）
  version    输出版本号与运行平台信息
  daemon     启动控制面守护进程与防 CSRF HTTP 控制台
  wrap       零侵入包装本地 STDIO MCP Server
  proxy      启动 Streamable HTTP POST/GET SSE 代理 (/mcp/{server_id})
  trust      晋升 PENDING_TRUST（或 --force 确认 DRIFT_BLOCKED）工具指纹为 TRUSTED
  scan       只读安全体检本机 Claude / Cursor / Codex MCP 客户端配置
  audit      导出或验真防篡改 SQLite WAL SHA-256 哈希链审计账本
  ui         输出（或打开）带内存态 #token= 的本地控制面 URL
  kill       立即触发全局 Kill Switch 熔断并终止全部受管进程树
  help       查看指定子命令帮助

全局参数 (Global Flags):
  --lang zh|en   指定输出语言（默认读取 MCP_GUARD_LANG 或系统语言）

运行 "mcp-guard <command> --help" 查看子命令详细参数。
`)
		return
	}

	fmt.Fprint(w, `mcp-guard - Zero-trust MCP security gateway and proxy

Usage:
  mcp-guard [--lang zh|en] <command> [flags]

Commands:
  init       Generate a starter mcp-guard.yaml and client integration snippets
  version    Print version and runtime information
  daemon     Run the control-plane daemon and anti-CSRF HTTP server
  wrap       Wrap a local STDIO MCP server over zero-trust stdio proxy
  proxy      Run the Streamable HTTP POST proxy (/mcp/{server_id})
  trust      Promote PENDING_TRUST (or --force DRIFT_BLOCKED) tool pins to TRUSTED
  scan       Run a read-only security audit on local MCP client configurations
  audit      Export or verify the tamper-evident SQLite WAL audit ledger
  ui         Print (or open) the localhost control-plane UI launch URL
  kill       Trigger the global kill switch across all managed servers
  help       Show help for a subcommand

Global Flags:
  --lang zh|en   Display language (defaults to MCP_GUARD_LANG or OS locale)

Run "mcp-guard <command> --help" for subcommand flags.
`)
}

func runExplorerDoubleClick(ctx context.Context, lang i18n.Lang, stdin io.Reader, stdout, stderr io.Writer) int {
	if lang == i18n.ZH {
		fmt.Fprintf(stdout, `====================================================================
  MCP-Guard v%s - 零信任 MCP 安全网关
====================================================================
提示：MCP-Guard 是命令行工具，推荐在终端（PowerShell / Terminal）中使用。

30 秒快速上手命令：
  1. 生成配置与客户端片段：mcp-guard init --preset filesystem,git
  2. 只读体检现有配置：    mcp-guard scan --format terminal
  3. 打开本地 HITL 控制台：mcp-guard ui --open

`, version)
	} else {
		fmt.Fprintf(stdout, `====================================================================
  MCP-Guard v%s - Zero-Trust MCP Security Gateway
====================================================================
Note: MCP-Guard is a CLI tool designed to run from a terminal (PowerShell / Terminal).

30-second quickstart commands:
  1. Generate starter config & snippets: mcp-guard init --preset filesystem,git
  2. Run read-only config audit:         mcp-guard scan --format terminal
  3. Open local HITL Web Console:        mcp-guard ui --open

`, version)
	}

	launchURL, cleanup, err := ensureDoubleClickConsoleFn(ctx)
	if cleanup != nil {
		defer cleanup()
	}

	if err == nil && strings.TrimSpace(launchURL) != "" {
		if berr := openBrowserFn(launchURL); berr != nil {
			if lang == i18n.ZH {
				fmt.Fprintf(stdout, "无法自动拉起默认浏览器（%v），请手动复制以下地址访问控制台（后台守护进程可通过 `mcp-guard kill` 停止）：\n  %s\n\n", berr, launchURL)
			} else {
				fmt.Fprintf(stdout, "Could not launch the default browser (%v). Open the console URL manually (run `mcp-guard kill` anytime to stop the background daemon):\n  %s\n\n", berr, launchURL)
			}
		} else {
			if lang == i18n.ZH {
				fmt.Fprintf(stdout, "已在默认浏览器打开本地 Web 控制台（后台守护进程将保持运行，随时可执行 `mcp-guard kill` 停止）：\n  %s\n\n", launchURL)
			} else {
				fmt.Fprintf(stdout, "Opened the local Web Console in your default browser (the background daemon stays running; run `mcp-guard kill` anytime to stop it):\n  %s\n\n", launchURL)
			}
		}
	} else if err != nil {
		if lang == i18n.ZH {
			fmt.Fprintf(stdout, "未能自动启动本地控制台（%v）。请在终端运行：\n  mcp-guard daemon\n  mcp-guard ui --open\n\n", err)
		} else {
			fmt.Fprintf(stdout, "Could not auto-start the local Web Console (%v). Run in a terminal:\n  mcp-guard daemon\n  mcp-guard ui --open\n\n", err)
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
	})

	d, err := daemon.New(daemon.Options{
		Config:     cfg,
		StateDir:   stateDir,
		MCPHandler: mcpHandler,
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
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	var (
		configPath     string
		stateDirFlag   string
		listenFlag     string
		writeTokenFile bool
	)
	fs.StringVar(&configPath, "config", "", "Path to mcp-guard.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&listenFlag, "listen", "", "HTTP listen address (default from config or 127.0.0.1:8787)")
	fs.BoolVar(&writeTokenFile, "write-token-file", false, "Write control token to <state-dir>/control.token (0600)")

	visited, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard daemon [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcp-guard daemon: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	cfg, resolvedCfgPath, err := loadConfigOrDefault(configPath, stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard daemon: %v\n", err)
		return 1
	}
	if resolvedCfgPath != "" {
		fmt.Fprintf(stderr, "mcp-guard daemon: loaded config %s\n", resolvedCfgPath)
	}

	if visited["listen"] {
		cfg.Daemon.Listen = listenFlag
	}
	if visited["write-token-file"] {
		cfg.Daemon.WriteTokenFile = writeTokenFile
	}

	classifierHook, err := buildClassifierHook(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard daemon: %v\n", err)
		return 1
	}

	stateDir, err := resolveEffectiveStateDir(stateDirFlag, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard daemon: %v\n", err)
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
	})

	d, err := daemon.New(daemon.Options{
		Config:         cfg,
		StateDir:       stateDir,
		ListenAddr:     listenFlag,
		WriteTokenFile: writeTokenFile,
		MCPHandler:     mcpHandler,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard daemon: %v\n", err)
		return 1
	}
	dPtr.Store(d)

	if err := d.Start(ctx); err != nil {
		fmt.Fprintf(stderr, "mcp-guard daemon: %v\n", err)
		return 1
	}

	fmt.Fprintf(stderr, "mcp-guard daemon listening ipc=%s http=%s\n", d.Addr(), d.HTTPAddr())

	<-ctx.Done()
	if err := d.Close(); err != nil {
		fmt.Fprintf(stderr, "mcp-guard daemon: close error: %v\n", err)
		return 1
	}
	return 0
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
	fs.StringVar(&configPath, "config", "", "Path to mcp-guard.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&sessionKey, "session-key", "", "Explicit session key (defaults to MCP_GUARD_SESSION_KEY)")
	fs.StringVar(&workspaceRoot, "workspace-root", "", "Workspace root used for deterministic session ID derivation")
	fs.StringVar(&passEnvFlag, "pass-env", "", "Comma-separated host environment variable names to pass through")
	fs.BoolVar(&strictDaemon, "strict-daemon", false, "Fail closed (-32020) when daemon control plane is unavailable")
	fs.BoolVar(&standalone, "standalone", false, "Run isolated without connecting to daemon control plane")

	visited, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard wrap [flags] -- <command> [args...]", stdout, stderr)
	if !ok {
		return code
	}

	if visited["strict-daemon"] && strictDaemon && standalone {
		fmt.Fprintln(stderr, "mcp-guard wrap: --strict-daemon and --standalone cannot both be enabled")
		return 2
	}

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "mcp-guard wrap: missing target command after --")
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard wrap [flags] -- <command> [args...]", fs))
		return 2
	}

	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(8 << 20)
		debug.SetGCPercent(20)
	}

	cfg, resolvedCfgPath, err := loadConfigOrDefault(configPath, stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard wrap: %v\n", err)
		return 1
	}
	if resolvedCfgPath != "" {
		fmt.Fprintf(stderr, "mcp-guard wrap: loaded config %s\n", resolvedCfgPath)
	}

	classifierHook, err := buildClassifierHook(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard wrap: %v\n", err)
		return 1
	}

	if sessionKey == "" {
		sessionKey = os.Getenv("MCP_GUARD_SESSION_KEY")
	}

	stateDir, err := resolveEffectiveStateDir(stateDirFlag, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard wrap: %v\n", err)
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

	if err := proxy.RunStdio(ctx, opts); err != nil {
		fmt.Fprintf(stderr, "mcp-guard wrap: %v\n", err)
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
	fs.StringVar(&configPath, "config", "", "Path to mcp-guard.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&listenFlag, "listen", "", "HTTP listen address (default from config or 127.0.0.1:8787)")
	fs.BoolVar(&strictDaemon, "strict-daemon", false, "Fail closed (-32020) when daemon control plane is unavailable")
	fs.BoolVar(&standalone, "standalone", false, "Run standalone without connecting to daemon control plane")

	visited, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard proxy [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcp-guard proxy: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if visited["strict-daemon"] && strictDaemon && standalone {
		fmt.Fprintln(stderr, "mcp-guard proxy: --strict-daemon and --standalone cannot both be enabled")
		return 2
	}

	cfg, resolvedCfgPath, err := loadConfigOrDefault(configPath, stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard proxy: %v\n", err)
		return 1
	}
	if resolvedCfgPath != "" {
		fmt.Fprintf(stderr, "mcp-guard proxy: loaded config %s\n", resolvedCfgPath)
	}

	classifierHook, err := buildClassifierHook(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard proxy: %v\n", err)
		return 1
	}

	effectiveStrict := cfg.Daemon.StrictDaemon
	if visited["strict-daemon"] {
		effectiveStrict = strictDaemon
	}
	if standalone {
		effectiveStrict = false
	}

	stateDir, err := resolveEffectiveStateDir(stateDirFlag, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard proxy: %v\n", err)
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
		fmt.Fprintf(stderr, "mcp-guard proxy: listen %q: %v\n", listenAddr, err)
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

	fmt.Fprintf(stderr, "mcp-guard proxy listening on %s\n", ln.Addr().String())

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		if err := <-serveErrCh; err != nil {
			fmt.Fprintf(stderr, "mcp-guard proxy: %v\n", err)
			return 1
		}
		return 0

	case err := <-serveErrCh:
		if err != nil {
			fmt.Fprintf(stderr, "mcp-guard proxy: %v\n", err)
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
	fs.StringVar(&configPath, "config", "", "Path to mcp-guard.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&openBrowser, "open", false, "Open the launch URL in the default browser")

	_, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard ui [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcp-guard ui: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	cfg, _, err := loadConfigOrDefault(configPath, stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard ui: %v\n", err)
		return 1
	}

	stateDir, err := resolveEffectiveStateDir(stateDirFlag, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard ui: %v\n", err)
		return 1
	}

	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	client, err := ipc.Dial(dialCtx, stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard ui: connect daemon: %v\n", err)
		return 1
	}
	defer func() { _ = client.Close() }()

	launchURL, err := client.GetUILaunchURL(dialCtx)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard ui: get launch url: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout, launchURL)

	if openBrowser {
		if err := openURLInBrowser(launchURL); err != nil {
			fmt.Fprintf(stderr, "mcp-guard ui: warning: failed to launch browser: %v\n", err)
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
	fs.StringVar(&configPath, "config", "", "Path to mcp-guard.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")

	_, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard kill [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcp-guard kill: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	cfg, _, err := loadConfigOrDefault(configPath, stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard kill: %v\n", err)
		return 1
	}

	stateDir, err := resolveEffectiveStateDir(stateDirFlag, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard kill: %v\n", err)
		return 1
	}

	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	client, err := ipc.Dial(dialCtx, stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard kill: connect daemon: %v\n", err)
		return 1
	}
	defer func() { _ = client.Close() }()

	resp, err := client.KillAll(dialCtx)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard kill: %v\n", err)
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
		fmt.Fprintf(stderr, "mcp-guard kill: marshal output: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}

func runTrust(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trust", flag.ContinueOnError)
	var (
		toolName     string
		force        bool
		stateDirFlag string
		configPath   string
	)
	fs.StringVar(&toolName, "tool", "", "Specific tool name to trust (omit to trust all tools of server_id)")
	fs.BoolVar(&force, "force", false, "Force promotion of DRIFT_BLOCKED pins after inspection")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&configPath, "config", "", "Path to mcp-guard.yaml configuration file")

	flagArgs, positional := reorderTrustArgs(args)
	_, code, ok := parseSubcommandFlags(fs, flagArgs, "Usage: mcp-guard trust <server_id> [flags]", stdout, stderr)
	if !ok {
		return code
	}

	allPositional := append(positional, fs.Args()...)
	if len(allPositional) != 1 || strings.TrimSpace(allPositional[0]) == "" {
		if len(allPositional) == 0 {
			fmt.Fprintln(stderr, "mcp-guard trust: missing required <server_id>")
		} else {
			fmt.Fprintf(stderr, "mcp-guard trust: expected exactly 1 <server_id>, got %d (%s)\n", len(allPositional), strings.Join(allPositional, " "))
		}
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard trust <server_id> [flags]", fs))
		return 2
	}

	serverID := strings.TrimSpace(allPositional[0])
	toolName = strings.TrimSpace(toolName)

	cfg, _, err := loadConfigOrDefault(configPath, stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard trust: %v\n", err)
		return 1
	}

	stateDir, err := resolveEffectiveStateDir(stateDirFlag, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard trust: %v\n", err)
		return 1
	}

	updated, err := trustViaIPC(ctx, stateDir, serverID, toolName, force)
	if err != nil {
		if !errors.Is(err, ipc.ErrUnavailable) {
			fmt.Fprintf(stderr, "mcp-guard trust: %v\n", err)
			return 1
		}
		updated, err = trustWithLockAndOfflineFallback(ctx, cfg, stateDir, serverID, toolName, force)
		if err != nil {
			fmt.Fprintf(stderr, "mcp-guard trust: %v\n", err)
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
		fmt.Fprintf(stderr, "mcp-guard trust: marshal output: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}

func reorderTrustArgs(args []string) (flagArgs []string, positional []string) {
	valueFlags := map[string]bool{
		"--tool":      true,
		"-tool":       true,
		"--state-dir": true,
		"-state-dir":  true,
		"--config":    true,
		"-config":     true,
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
	fs.StringVar(&workspaceFlag, "workspace", "", "Workspace root path (default: current working directory)")
	fs.StringVar(&outputFlag, "output", initgen.DefaultOutput, "Output YAML file path (refuses overwrite unless --force)")
	fs.StringVar(&binaryPathFlag, "binary-path", "", "Override mcp-guard executable path in generated client snippets")
	fs.BoolVar(&stdoutFlag, "stdout", false, "Print generated YAML to stdout instead of writing a file")
	fs.BoolVar(&forceFlag, "force", false, "Overwrite existing --output file")
	fs.StringVar(&clientFlag, "client", initgen.DefaultClient, "Client integration snippets: claude, cursor, codex, all, or none")
	fs.StringVar(&langFlag, "lang", defaultLangFlag, "Output language: zh or en (defaults to MCP_GUARD_LANG or OS locale)")

	_, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard init [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcp-guard init: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	lang, err := i18n.Resolve(langFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard init: %v\n", err)
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard init [flags]", fs))
		return 2
	}

	presets, err := initgen.ParsePresets(presetFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard init: %v\n", err)
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard init [flags]", fs))
		return 2
	}

	mode, err := initgen.NormalizeMode(modeFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard init: %v\n", err)
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard init [flags]", fs))
		return 2
	}

	client, err := initgen.NormalizeClient(clientFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard init: %v\n", err)
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard init [flags]", fs))
		return 2
	}

	outputPath := strings.TrimSpace(outputFlag)
	if !stdoutFlag && outputPath == "" {
		fmt.Fprintln(stderr, "mcp-guard init: --output path cannot be empty")
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard init [flags]", fs))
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
		Workspace:  workspaceFlag,
		ConfigPath: displayConfigPath,
		BinaryPath: binaryPath,
		Client:     client,
		Lang:       string(lang),
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard init: %v\n", err)
		return 2
	}

	if stdoutFlag {
		fmt.Fprint(stdout, res.YAML)
		return 0
	}

	if err := writeInitConfigFile(outputPath, []byte(res.YAML), forceFlag); err != nil {
		fmt.Fprintf(stderr, "mcp-guard init: %v\n", err)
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

	tmpFile, err := os.CreateTemp(parentDir, ".mcp-guard-init-*.yaml.tmp")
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

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	var (
		formatFlag string
		homeDir    string
		pathsFlag  string
	)
	fs.StringVar(&formatFlag, "format", "terminal", "Output format: terminal or json")
	fs.StringVar(&homeDir, "home", "", "Override home directory used for client config discovery")
	fs.StringVar(&pathsFlag, "paths", "", "Comma-separated list of explicit config file paths to scan")

	_, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard scan [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcp-guard scan: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	format := strings.TrimSpace(formatFlag)
	if format != "terminal" && format != "json" {
		fmt.Fprintf(stderr, "mcp-guard scan: invalid --format %q (expected \"terminal\" or \"json\")\n", formatFlag)
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard scan [flags]", fs))
		return 2
	}

	var paths []string
	if strings.TrimSpace(pathsFlag) != "" {
		for _, part := range strings.Split(pathsFlag, ",") {
			if p := strings.TrimSpace(part); p != "" {
				paths = append(paths, p)
			}
		}
	}

	report, err := scanner.ScanConfig(scanner.ConfigScanOptions{
		HomeDir: homeDir,
		Paths:   paths,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard scan: %v\n", err)
		return 1
	}

	if format == "json" {
		data, err := scanner.FormatReportJSON(report)
		if err != nil {
			fmt.Fprintf(stderr, "mcp-guard scan: format json: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(data))
		return 0
	}

	fmt.Fprint(stdout, scanner.FormatReportTerminal(report))
	return 0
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
				fmt.Fprintf(stderr, "mcp-guard audit help: unknown subcommand %q\n\n", rest[0])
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
		fmt.Fprintf(stderr, "mcp-guard audit: unknown subcommand %q\n\n", sub)
		printAuditUsage(stderr)
		return 2
	}
}

func printAuditUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mcp-guard audit <subcommand> [flags]

Subcommands:
  export    Stream the SQLite WAL audit ledger to a JSONL file
  verify    Verify hash-chain integrity of an audit SQLite DB or JSONL export

Run "mcp-guard audit <subcommand> --help" for subcommand flags.
`)
}

func resolveAuditDBPath(dbFlag, stateDirFlag, configPath string) (string, error) {
	if strings.TrimSpace(dbFlag) != "" {
		return filepath.Clean(dbFlag), nil
	}
	cfg, _, err := loadConfigOrDefault(configPath, stateDirFlag)
	if err != nil {
		return "", err
	}
	stateDir, err := resolveEffectiveStateDir(stateDirFlag, cfg)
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
	fs.StringVar(&configPath, "config", "", "Path to mcp-guard.yaml configuration file")

	_, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard audit export --jsonl <path> [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcp-guard audit export: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	jsonlPath = strings.TrimSpace(jsonlPath)
	if jsonlPath == "" {
		fmt.Fprintln(stderr, "mcp-guard audit export: missing required --jsonl <path>")
		fmt.Fprint(stderr, formatUsage("Usage: mcp-guard audit export --jsonl <path> [flags]", fs))
		return 2
	}
	jsonlPath = filepath.Clean(jsonlPath)

	dbPath, err := resolveAuditDBPath(dbPathFlag, stateDirFlag, configPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard audit export: %v\n", err)
		return 1
	}

	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard audit export: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	parentDir := filepath.Dir(jsonlPath)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		fmt.Fprintf(stderr, "mcp-guard audit export: create output dir: %v\n", err)
		return 1
	}

	tmpFile, err := os.CreateTemp(parentDir, ".audit-export-*.jsonl.tmp")
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard audit export: create temp file: %v\n", err)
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
		fmt.Fprintf(stderr, "mcp-guard audit export: chmod temp file: %v\n", err)
		return 1
	}

	bw := bufio.NewWriter(tmpFile)
	res, err := store.ExportAuditJSONL(ctx, st, bw)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard audit export: %v\n", err)
		return 1
	}
	if err := bw.Flush(); err != nil {
		fmt.Fprintf(stderr, "mcp-guard audit export: flush output: %v\n", err)
		return 1
	}
	if err := tmpFile.Close(); err != nil {
		fmt.Fprintf(stderr, "mcp-guard audit export: close temp file: %v\n", err)
		return 1
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		fmt.Fprintf(stderr, "mcp-guard audit export: chmod temp file: %v\n", err)
		return 1
	}
	if err := os.Rename(tmpPath, jsonlPath); err != nil {
		fmt.Fprintf(stderr, "mcp-guard audit export: rename output file: %v\n", err)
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
		fmt.Fprintf(stderr, "mcp-guard audit export: marshal summary: %v\n", err)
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
	fs.StringVar(&configPath, "config", "", "Path to mcp-guard.yaml configuration file")

	visited, code, ok := parseSubcommandFlags(fs, args, "Usage: mcp-guard audit verify [flags]", stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcp-guard audit verify: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	if (visited["db"] && visited["jsonl"]) || (strings.TrimSpace(dbPathFlag) != "" && strings.TrimSpace(jsonlPath) != "") {
		fmt.Fprintln(stderr, "mcp-guard audit verify: --db and --jsonl cannot be used together")
		return 2
	}
	if visited["jsonl"] && strings.TrimSpace(jsonlPath) == "" {
		fmt.Fprintln(stderr, "mcp-guard audit verify: --jsonl path cannot be empty")
		return 2
	}
	if visited["db"] && strings.TrimSpace(dbPathFlag) == "" {
		fmt.Fprintln(stderr, "mcp-guard audit verify: --db path cannot be empty")
		return 2
	}

	var (
		res store.AuditVerifyResult
		err error
	)
	if strings.TrimSpace(jsonlPath) != "" {
		f, oerr := os.Open(filepath.Clean(jsonlPath))
		if oerr != nil {
			fmt.Fprintf(stderr, "mcp-guard audit verify: %v\n", oerr)
			return 1
		}
		defer func() { _ = f.Close() }()
		res, err = store.VerifyAuditJSONL(f)
	} else {
		dbPath, derr := resolveAuditDBPath(dbPathFlag, stateDirFlag, configPath)
		if derr != nil {
			fmt.Fprintf(stderr, "mcp-guard audit verify: %v\n", derr)
			return 1
		}
		st, oerr := store.OpenReadOnly(dbPath)
		if oerr != nil {
			fmt.Fprintf(stderr, "mcp-guard audit verify: %v\n", oerr)
			return 1
		}
		defer func() { _ = st.Close() }()
		res, err = store.VerifyAuditDB(ctx, st)
	}

	if err != nil {
		fmt.Fprintf(stderr, "mcp-guard audit verify: FAILED: %v\n", err)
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
		fmt.Fprintf(stderr, "mcp-guard audit verify: marshal summary: %v\n", merr)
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
		fmt.Fprintf(stderr, "mcp-guard %s: %v\n\n%s", fs.Name(), err, usage)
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

func loadConfigOrDefault(configPath, stateDirFlag string) (*config.Config, string, error) {
	if trimmed := strings.TrimSpace(configPath); trimmed != "" {
		cfg, err := config.Load(trimmed)
		if err != nil {
			return nil, "", err
		}
		return cfg, trimmed, nil
	}

	if envCfg := strings.TrimSpace(os.Getenv("MCP_GUARD_CONFIG")); envCfg != "" {
		cfg, err := config.Load(envCfg)
		if err != nil {
			return nil, "", err
		}
		return cfg, envCfg, nil
	}

	const cwdCfg = "mcp-guard.yaml"
	if fi, err := os.Stat(cwdCfg); err == nil && fi.Mode().IsRegular() {
		cfg, err := config.Load(cwdCfg)
		if err != nil {
			return nil, "", err
		}
		return cfg, cwdCfg, nil
	}

	if resolvedStateDir, err := config.ResolveStateDir(stateDirFlag); err == nil && strings.TrimSpace(resolvedStateDir) != "" {
		stateCfg := filepath.Join(resolvedStateDir, "mcp-guard.yaml")
		if fi, serr := os.Stat(stateCfg); serr == nil && fi.Mode().IsRegular() {
			cfg, err := config.Load(stateCfg)
			if err != nil {
				return nil, "", err
			}
			return cfg, stateCfg, nil
		}
	}

	return config.DefaultConfig(), "", nil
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
	if strings.TrimSpace(flagVal) != "" {
		return config.ResolveStateDir(flagVal)
	}
	if cfg != nil && strings.TrimSpace(cfg.Daemon.StateDir) != "" {
		return config.ResolveStateDir(cfg.Daemon.StateDir)
	}
	return config.ResolveStateDir("")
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
