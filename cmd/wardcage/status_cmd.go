package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/oobe"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

var statusSupportedClients = []string{
	"claude",
	"cursor",
	"vscode",
	"windsurf",
	"codex",
	"opencode",
	"antigravity",
	"hermes",
}

type statusClientEntry struct {
	Client            string `json:"client"`
	Detected          bool   `json:"detected"`
	Protected         bool   `json:"protected"`
	WrappedServers    int    `json:"wrapped_servers"`
	UnwrappedServers  int    `json:"unwrapped_servers"`
	NativeHooked      bool   `json:"native_hooked"`
	Status            string `json:"status"` // "protected" | "unprotected" | "not_found"
}

type statusReport struct {
	Daemon struct {
		Running     bool   `json:"running"`
		PID         int    `json:"pid,omitempty"`
		HTTPAddr    string `json:"http_addr,omitempty"`
		Killed      bool   `json:"killed"`
		ActiveTrees int    `json:"active_trees"`
	} `json:"daemon"`
	Config struct {
		ConfigPath string `json:"config_path"`
		Profile    string `json:"profile"`
		StateDir   string `json:"state_dir"`
		LoadError  string `json:"load_error,omitempty"`
	} `json:"config"`
	Clients struct {
		TotalSupported   int                 `json:"total_supported"`
		DetectedCount    int                 `json:"detected_count"`
		ProtectedCount   int                 `json:"protected_count"`
		UnprotectedCount int                 `json:"unprotected_count"`
		Details          []statusClientEntry `json:"details"`
	} `json:"clients"`
	PendingHITLCount      int `json:"pending_hitl_count"`
	ActiveTaintedSessions int `json:"active_tainted_sessions"`
	Pins                  struct {
		Total        int `json:"total"`
		Trusted      int `json:"trusted"`
		PendingTrust int `json:"pending_trust"`
		DriftBlocked int `json:"drift_blocked"`
	} `json:"pins"`
}

func runStatusCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage status [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	var (
		stateDirFlag   string
		configPath     string
		jsonFlag       bool
		langFlag       string
		nonInteractive bool
	)
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "status",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage status"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage status: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "status",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage status: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "status",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	var rep statusReport
	cfg, resolvedPath, cfgErr := loadConfigOrDefault(configPath, stateDirFlag)
	if cfgErr != nil {
		rep.Config.LoadError = cfgErr.Error()
		cfg = config.DefaultConfig()
	}
	rep.Config.ConfigPath = resolvedPath
	rep.Config.Profile = cfg.EffectiveProfile()

	stateDir, sdErr := resolveEffectiveStateDir(stateDirFlag, cfg)
	if sdErr != nil {
		rep.Config.LoadError = appendStatusErr(rep.Config.LoadError, sdErr.Error())
	} else {
		rep.Config.StateDir = stateDir
	}

	// 1. Daemon 运行态 + HITL + 污点会话 + 活跃进程树 + Pins（优先走 IPC，离线时 Pins 退化只读 SQLite）
	var (
		pinsLoadedFromIPC bool
		allPins           []scanner.PinVerifyResult
	)
	daemonStatus := collectDaemonStatus(ctx, stateDir)
	if daemonStatus != nil {
		rep.Daemon.Running = daemonStatus.Running
		rep.Daemon.PID = daemonStatus.PID
		rep.Daemon.HTTPAddr = daemonStatus.HTTPAddr
		rep.Daemon.Killed = daemonStatus.Killed
	}

	if rep.Daemon.Running && stateDir != "" {
		dialCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		client, err := ipc.Dial(dialCtx, stateDir)
		if err == nil {
			if cards, lerr := client.ListPendingHITL(dialCtx); lerr == nil {
				rep.PendingHITLCount = len(cards)
			}
			if tainted, terr := client.ListTaintedSessions(dialCtx); terr == nil {
				rep.ActiveTaintedSessions = len(tainted)
			}
			if ipcPins, perr := client.ListToolPins(dialCtx, ""); perr == nil {
				allPins = scanner.FromIPCPinRecords(ipcPins)
				pinsLoadedFromIPC = true
			}
			if launchURL, uerr := client.GetUILaunchURL(dialCtx); uerr == nil {
				if baseURL, token, perr := parseTopLaunchURL(launchURL); perr == nil {
					rep.Daemon.ActiveTrees = fetchDaemonActiveTreesCount(dialCtx, baseURL, token)
				}
			}
			_ = client.Close()
		}
		cancel()
	}

	if !pinsLoadedFromIPC && stateDir != "" {
		if dbPath, derr := config.ResolveSQLitePath(cfg, stateDir); derr == nil {
			if _, statErr := os.Stat(dbPath); statErr == nil {
				if st, oerr := store.OpenReadOnly(dbPath); oerr == nil {
					if storePins, lerr := st.ListToolPins(ctx, ""); lerr == nil {
						for _, p := range storePins {
							allPins = append(allPins, scanner.PinVerifyResult{
								ServerID: p.ServerID,
								ToolName: p.ToolName,
								Status:   p.Status,
							})
						}
					}
					_ = st.Close()
				}
			}
		}
	}

	for _, p := range allPins {
		rep.Pins.Total++
		switch p.Status {
		case store.PinStatusTrusted:
			rep.Pins.Trusted++
		case store.PinStatusPendingTrust:
			rep.Pins.PendingTrust++
		case store.PinStatusDriftBlocked:
			rep.Pins.DriftBlocked++
		}
	}

	// 2. 汇总 8 大支持客户端保护状态（只读扫描，绝不修改任何文件）
	collectStatusClientsSummary(ctx, stateDir, resolvedPath, &rep)

	if jsonFlag {
		env := agentEnvelope{
			Command:  "status",
			OK:       true,
			ExitCode: 0,
			Profile:  rep.Config.Profile,
			Daemon:   daemonStatus,
			Data:     rep,
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage status: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	printStatusHuman(stdout, rep, lang)
	return 0
}

func fetchDaemonActiveTreesCount(ctx context.Context, baseURL, token string) int {
	httpClient := &http.Client{Timeout: 800 * time.Millisecond}
	if snap, err := fetchTopSnapshot(ctx, httpClient, baseURL+"/api/v1/top", token); err == nil && snap != nil {
		return len(snap.ActiveTrees)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/health", nil)
	if err != nil {
		return 0
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		ActivePIDTrees int `json:"active_pid_trees"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&body); err == nil {
		return body.ActivePIDTrees
	}
	return 0
}

func collectStatusClientsSummary(ctx context.Context, stateDir, configPath string, rep *statusReport) {
	rep.Clients.TotalSupported = len(statusSupportedClients)
	rep.Clients.Details = make([]statusClientEntry, 0, len(statusSupportedClients))

	ov, err := oobe.Overview(ctx, oobe.SetupOptions{
		StateDir:   stateDir,
		ConfigPath: configPath,
	})

	byClient := make(map[string]*statusClientEntry, len(statusSupportedClients))
	for _, c := range statusSupportedClients {
		byClient[c] = &statusClientEntry{
			Client: c,
			Status: "not_found",
		}
	}

	if err == nil && ov != nil {
		for _, c := range ov.ClientsDetected {
			if entry, ok := byClient[c]; ok {
				entry.Detected = true
			}
		}
		for _, s := range ov.Servers {
			entry, ok := byClient[s.Client]
			if !ok {
				continue
			}
			entry.Detected = true
			if s.NativeHooked {
				entry.NativeHooked = true
			}
			if s.Wrapped || s.NativeHooked {
				entry.WrappedServers++
			} else if s.Transport == "stdio" {
				entry.UnwrappedServers++
			}
		}
	}

	for _, c := range statusSupportedClients {
		entry := byClient[c]
		if entry.Detected {
			rep.Clients.DetectedCount++
			// 若所有可包装本地 Server 均已保护（或已启用原生 Hook），且存在受保护节点或无未保护节点，则判定为 protected。
			if entry.UnwrappedServers == 0 && (entry.WrappedServers > 0 || entry.NativeHooked) {
				entry.Protected = true
				entry.Status = "protected"
				rep.Clients.ProtectedCount++
			} else if entry.UnwrappedServers > 0 {
				entry.Protected = false
				entry.Status = "unprotected"
				rep.Clients.UnprotectedCount++
			} else {
				// 检测到配置文件但暂无 stdio MCP Server（仅远程或空配置）
				entry.Protected = false
				entry.Status = "unprotected"
				rep.Clients.UnprotectedCount++
			}
		}
		rep.Clients.Details = append(rep.Clients.Details, *entry)
	}
}

func appendStatusErr(prev, next string) string {
	if strings.TrimSpace(prev) == "" {
		return next
	}
	return prev + "; " + next
}

func printStatusHuman(w io.Writer, rep statusReport, lang i18n.Lang) {
	cfgLabel := rep.Config.ConfigPath
	if cfgLabel == "" {
		if lang == i18n.ZH {
			cfgLabel = "(内置默认配置)"
		} else {
			cfgLabel = "(built-in default)"
		}
	}

	var protectedNames, unprotectedNames []string
	for _, c := range rep.Clients.Details {
		if !c.Detected {
			continue
		}
		if c.Protected {
			protectedNames = append(protectedNames, c.Client)
		} else {
			unprotectedNames = append(unprotectedNames, c.Client)
		}
	}
	slices.Sort(protectedNames)
	slices.Sort(unprotectedNames)

	if lang == i18n.ZH {
		daemonState := "未运行"
		if rep.Daemon.Running {
			daemonState = fmt.Sprintf("运行中 (pid=%d, http=%s, killed=%v, active_trees=%d)",
				rep.Daemon.PID, rep.Daemon.HTTPAddr, rep.Daemon.Killed, rep.Daemon.ActiveTrees)
		}
		fmt.Fprintf(w, "WardCage 状态汇总\n")
		fmt.Fprintf(w, "  Daemon:         %s\n", daemonState)
		fmt.Fprintf(w, "  生效配置:       %s (profile=%s)\n", cfgLabel, rep.Config.Profile)
		fmt.Fprintf(w, "  状态目录:       %s\n", rep.Config.StateDir)
		if rep.Config.LoadError != "" {
			fmt.Fprintf(w, "  配置告警:       %s\n", rep.Config.LoadError)
		}
		fmt.Fprintf(w, "  客户端保护:     %d/%d 已保护, %d 未保护 (共支持 %d 个客户端; 已发现 %d)\n",
			rep.Clients.ProtectedCount, rep.Clients.DetectedCount, rep.Clients.UnprotectedCount,
			rep.Clients.TotalSupported, rep.Clients.DetectedCount)
		if len(protectedNames) > 0 {
			fmt.Fprintf(w, "    已保护:       %s\n", strings.Join(protectedNames, ", "))
		}
		if len(unprotectedNames) > 0 {
			fmt.Fprintf(w, "    未保护:       %s\n", strings.Join(unprotectedNames, ", "))
		}
		fmt.Fprintf(w, "  待审批 HITL:    %d\n", rep.PendingHITLCount)
		fmt.Fprintf(w, "  活跃污点会话:   %d\n", rep.ActiveTaintedSessions)
		fmt.Fprintf(w, "  工具指纹 Pin:   total=%d, TRUSTED=%d, PENDING_TRUST=%d, DRIFT_BLOCKED=%d\n",
			rep.Pins.Total, rep.Pins.Trusted, rep.Pins.PendingTrust, rep.Pins.DriftBlocked)
		return
	}

	daemonState := "stopped"
	if rep.Daemon.Running {
		daemonState = fmt.Sprintf("running (pid=%d, http=%s, killed=%v, active_trees=%d)",
			rep.Daemon.PID, rep.Daemon.HTTPAddr, rep.Daemon.Killed, rep.Daemon.ActiveTrees)
	}
	fmt.Fprintf(w, "WardCage Status Summary\n")
	fmt.Fprintf(w, "  Daemon:           %s\n", daemonState)
	fmt.Fprintf(w, "  Effective Config: %s (profile=%s)\n", cfgLabel, rep.Config.Profile)
	fmt.Fprintf(w, "  State Dir:        %s\n", rep.Config.StateDir)
	if rep.Config.LoadError != "" {
		fmt.Fprintf(w, "  Config Warning:   %s\n", rep.Config.LoadError)
	}
	fmt.Fprintf(w, "  Clients:          %d/%d protected, %d unprotected (%d supported; %d detected)\n",
		rep.Clients.ProtectedCount, rep.Clients.DetectedCount, rep.Clients.UnprotectedCount,
		rep.Clients.TotalSupported, rep.Clients.DetectedCount)
	if len(protectedNames) > 0 {
		fmt.Fprintf(w, "    Protected:      %s\n", strings.Join(protectedNames, ", "))
	}
	if len(unprotectedNames) > 0 {
		fmt.Fprintf(w, "    Unprotected:    %s\n", strings.Join(unprotectedNames, ", "))
	}
	fmt.Fprintf(w, "  Pending HITL:     %d\n", rep.PendingHITLCount)
	fmt.Fprintf(w, "  Tainted Sessions: %d\n", rep.ActiveTaintedSessions)
	fmt.Fprintf(w, "  Tool Pins:        total=%d, TRUSTED=%d, PENDING_TRUST=%d, DRIFT_BLOCKED=%d\n",
		rep.Pins.Total, rep.Pins.Trusted, rep.Pins.PendingTrust, rep.Pins.DriftBlocked)
}
