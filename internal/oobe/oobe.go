package oobe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/initgen"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
)

const (
	DefaultProfile = "guarded"
	DefaultMode    = "auto"

	ModeAuto   = "auto"
	ModeWrap   = "wrap"
	ModeHook   = "hook"
	ModeHybrid = "hybrid"
)

// SetupOptions configures OOBE overview, preview, apply, and disable operations.
type SetupOptions struct {
	HomeDir       string        `json:"home_dir,omitempty"`
	StateDir      string        `json:"state_dir,omitempty"`
	LocalAppData  string        `json:"local_app_data,omitempty"`
	ConfigPath    string        `json:"config_path,omitempty"`
	BinaryPath    string        `json:"binary_path,omitempty"`
	WorkspaceRoot string        `json:"workspace_root,omitempty"`
	Clients       []string      `json:"clients,omitempty"`
	Profile       string        `json:"profile,omitempty"`
	Mode          string        `json:"mode,omitempty"`
	Agent         string        `json:"agent,omitempty"`
	DryRun        bool          `json:"dry_run,omitempty"`
	IncludeDiff   bool          `json:"include_diff,omitempty"`
	SkipDaemon    bool          `json:"skip_daemon,omitempty"`
	SkipProbe     bool          `json:"skip_probe,omitempty"`
	WrapRemote    bool          `json:"wrap_remote,omitempty"`
	ForceReset    bool          `json:"force_reset,omitempty"`
	ProbeTimeout  time.Duration `json:"probe_timeout,omitempty"`
	Confirm       bool          `json:"confirm,omitempty"`
}

// BackupPlanEntry describes one planned file snapshot or creation entry before atomic commit.
type BackupPlanEntry struct {
	FilePath string `json:"file_path"`
	Action   string `json:"action"` // "snapshot_before_modify" | "track_new_file"
	Mode     string `json:"mode,omitempty"`
}

// WarningItem describes a non-fatal OOBE audit, configuration, or probe warning.
type WarningItem struct {
	Code       string `json:"code"`
	Severity   string `json:"severity,omitempty"`
	Client     string `json:"client,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	FilePath   string `json:"file_path,omitempty"`
	Message    string `json:"message"`
}

// OverviewServer describes a discovered MCP server entry in local client configurations.
type OverviewServer struct {
	Client          string   `json:"client"`
	FilePath        string   `json:"file_path"`
	Format          string   `json:"format"`
	Name            string   `json:"name"`
	Transport       string   `json:"transport"`
	Command         string   `json:"command,omitempty"`
	Args            []string `json:"args,omitempty"`
	URL             string   `json:"url,omitempty"`
	Wrapped         bool     `json:"wrapped"`
	NativeHooked    bool     `json:"native_hooked,omitempty"`
	PlaintextSecret bool     `json:"plaintext_secret,omitempty"`
	BroadRootMount  bool     `json:"broad_root_mount,omitempty"`
	UntrustedSource bool     `json:"untrusted_source,omitempty"`
}

// OverviewResult summarizes local MCP client exposure, risk score, and WardCage protection status.
type OverviewResult struct {
	ClientsDetected         []string         `json:"clients_detected"`
	ScannedFiles            []string         `json:"scanned_files,omitempty"`
	Servers                 []OverviewServer `json:"servers"`
	RiskScore               int              `json:"risk_score"`
	RiskLevel               string           `json:"risk_level"`
	LethalTrifecta          bool             `json:"lethal_trifecta"`
	LethalTrifectaReasons   []string         `json:"lethal_trifecta_reasons,omitempty"`
	PlaintextSecretWarnings int              `json:"plaintext_secret_warnings"`
	Warnings                []WarningItem    `json:"warnings,omitempty"`
	ActiveProfile           string           `json:"active_profile"`
	ManagedConfigPath       string           `json:"managed_config_path"`
	LastTxID                string           `json:"last_tx_id,omitempty"`
}

// FileChangePreview describes one planned file mutation during OOBE Preview.
type FileChangePreview struct {
	Client           string   `json:"client"`
	FilePath         string   `json:"file_path"`
	Mode             string   `json:"mode"`
	WrappedServers   []string `json:"wrapped_servers,omitempty"`
	UnwrappedServers []string `json:"unwrapped_servers,omitempty"`
	SkippedServers   []string `json:"skipped_servers,omitempty"`
	AlreadyProtected bool     `json:"already_protected"`
	Status           string   `json:"status"`
	UnifiedDiff      string   `json:"unified_diff,omitempty"`
	Bytes            int      `json:"bytes"`
}

// PreviewResult summarizes simulated OOBE changes without writing anything to disk.
type PreviewResult struct {
	Profile                string              `json:"profile"`
	ManagedConfigPath      string              `json:"managed_config_path"`
	ManagedYAMLChanged     bool                `json:"managed_yaml_changed"`
	ManagedYAMLDiff        string              `json:"managed_yaml_diff,omitempty"`
	BackupSnapshotDir      string              `json:"backup_snapshot_dir,omitempty"`
	BackupPlan             []BackupPlanEntry   `json:"backup_plan,omitempty"`
	UnwrappedRemoteServers []string            `json:"unwrapped_remote_servers,omitempty"`
	Changes                []FileChangePreview `json:"changes"`
	Warnings               []WarningItem       `json:"warnings,omitempty"`
}

// ClientChangeResult describes the outcome of applying or disabling protection on a single file.
type ClientChangeResult struct {
	Client           string   `json:"client"`
	FilePath         string   `json:"file_path"`
	Mode             string   `json:"mode"`
	Changed          bool     `json:"changed"`
	AlreadyProtected bool     `json:"already_protected"`
	Status           string   `json:"status"`
	WrappedServers   []string `json:"wrapped_servers,omitempty"`
	UnwrappedServers []string `json:"unwrapped_servers,omitempty"`
	SkippedServers   []string `json:"skipped_servers,omitempty"`
	UnifiedDiff      string   `json:"unified_diff,omitempty"`
	Bytes            int      `json:"bytes"`
}

// ApplyResult summarizes an OOBE Apply or Disable execution.
type ApplyResult struct {
	OK                     bool                 `json:"ok"`
	ExitCode               int                  `json:"exit_code"`
	Profile                string               `json:"profile"`
	TxID                   string               `json:"tx_id,omitempty"`
	ManagedConfigPath      string               `json:"managed_config_path"`
	ManagedYAMLChanged     bool                 `json:"managed_yaml_changed,omitempty"`
	ManagedYAMLDiff        string               `json:"managed_yaml_diff,omitempty"`
	BackupSnapshotDir      string               `json:"backup_snapshot_dir,omitempty"`
	BackupPlan             []BackupPlanEntry    `json:"backup_plan,omitempty"`
	UnwrappedRemoteServers []string             `json:"unwrapped_remote_servers,omitempty"`
	Changes                []ClientChangeResult `json:"changes"`
	ProbeResults           []ProbeResult        `json:"probe_results,omitempty"`
	Warnings               []WarningItem        `json:"warnings,omitempty"`
	Errors                 []string             `json:"errors,omitempty"`
	Changed                bool                 `json:"changed"`
	RollbackCommand        string               `json:"rollback_command,omitempty"`
}

// NormalizeMode validates and normalizes the OOBE protection mode ("auto"|"wrap"|"hook"|"hybrid").
func NormalizeMode(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return DefaultMode, nil
	}
	switch norm {
	case ModeAuto, ModeWrap, ModeHook, ModeHybrid:
		return norm, nil
	default:
		return "", fmt.Errorf("invalid mode %q (supported: auto, wrap, hook, hybrid)", raw)
	}
}

type resolvedSetupOptions struct {
	homeDir         string
	stateDir        string
	localAppData    string
	workspaceFS     string
	workspaceNorm   string
	explicitCfg     string
	binaryPath      string
	profile         string
	explicitProfile bool
	mode            string
	clients         []string
	clientSet       map[string]bool
	allClients      bool
	probeTimeout    time.Duration
	includeDiff     bool
	dryRun          bool
	skipDaemon      bool
	skipProbe       bool
	wrapRemote      bool
	forceReset      bool
}

func resolveSetupOptions(opts SetupOptions, requireModeAndProfile bool) (resolvedSetupOptions, error) {
	var r resolvedSetupOptions

	if strings.TrimSpace(opts.HomeDir) != "" {
		r.homeDir = absCleanPath(opts.HomeDir)
	} else {
		h, err := os.UserHomeDir()
		if err != nil {
			return r, fmt.Errorf("oobe: resolve home dir: %w", err)
		}
		r.homeDir = absCleanPath(h)
	}

	switch {
	case strings.TrimSpace(opts.StateDir) != "":
		r.stateDir = absCleanPath(opts.StateDir)
	case strings.TrimSpace(os.Getenv(config.EnvStateDir)) != "":
		r.stateDir = absCleanPath(os.Getenv(config.EnvStateDir))
	case strings.TrimSpace(opts.HomeDir) != "":
		r.stateDir = filepath.Join(r.homeDir, ".wardcage")
	default:
		sd, err := config.ResolveStateDir("")
		if err != nil {
			return r, fmt.Errorf("oobe: resolve state dir: %w", err)
		}
		r.stateDir = absCleanPath(sd)
	}

	switch {
	case strings.TrimSpace(opts.LocalAppData) != "":
		r.localAppData = absCleanPath(opts.LocalAppData)
	case strings.TrimSpace(opts.HomeDir) != "":
		r.localAppData = filepath.Join(r.homeDir, "AppData", "Local")
	default:
		if lad := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); lad != "" {
			r.localAppData = absCleanPath(lad)
		} else {
			r.localAppData = filepath.Join(r.homeDir, "AppData", "Local")
		}
	}

	wsRaw := strings.TrimSpace(opts.WorkspaceRoot)
	if wsRaw == "" {
		wd, err := os.Getwd()
		if err != nil {
			wsRaw = r.homeDir
		} else {
			wsRaw = wd
		}
	}
	r.workspaceFS = absCleanPath(wsRaw)
	wsNorm, err := initgen.NormalizeWorkspace(wsRaw)
	if err != nil {
		return r, fmt.Errorf("oobe: normalize workspace: %w", err)
	}
	r.workspaceNorm = wsNorm

	if strings.TrimSpace(opts.ConfigPath) != "" {
		r.explicitCfg = absCleanPath(opts.ConfigPath)
	}

	r.binaryPath = scanner.ResolveWrapBinaryPath(opts.BinaryPath)

	if requireModeAndProfile {
		r.explicitProfile = strings.TrimSpace(opts.Profile) != ""
		prof := strings.TrimSpace(opts.Profile)
		if prof == "" {
			prof = DefaultProfile
		}
		normProf, perr := initgen.NormalizeProfile(prof)
		if perr != nil {
			return r, fmt.Errorf("oobe: %w", perr)
		}
		r.profile = normProf

		normMode, merr := NormalizeMode(opts.Mode)
		if merr != nil {
			return r, fmt.Errorf("oobe: %w", merr)
		}
		r.mode = normMode
	} else {
		r.explicitProfile = strings.TrimSpace(opts.Profile) != ""
		r.profile = strings.TrimSpace(opts.Profile)
		r.mode = strings.TrimSpace(opts.Mode)
	}

	r.clientSet = make(map[string]bool)
	if len(opts.Clients) == 0 {
		r.allClients = true
		r.clients = []string{"all"}
	} else {
		for _, raw := range opts.Clients {
			for _, part := range strings.Split(raw, ",") {
				trimmed := strings.TrimSpace(part)
				if trimmed == "" {
					continue
				}
				norm, cerr := scanner.NormalizeConfigClient(trimmed)
				if cerr != nil {
					return r, fmt.Errorf("oobe: %w", cerr)
				}
				if norm == "all" {
					r.allClients = true
				}
				if !r.clientSet[norm] {
					r.clientSet[norm] = true
					r.clients = append(r.clients, norm)
				}
			}
		}
		if len(r.clients) == 0 {
			r.allClients = true
			r.clients = []string{"all"}
		}
	}

	// 保留 0 值以允许 runBoundedProbes 为 npx/uvx/bunx/pnpx 等动态启动器赋予 15s 默认超时。
	r.probeTimeout = opts.ProbeTimeout
	r.includeDiff = opts.IncludeDiff
	r.dryRun = opts.DryRun
	r.skipDaemon = opts.SkipDaemon
	r.skipProbe = opts.SkipProbe
	r.wrapRemote = opts.WrapRemote
	r.forceReset = opts.ForceReset
	return r, nil
}

func (r resolvedSetupOptions) matchesClient(client string) bool {
	if r.allClients {
		return true
	}
	return r.clientSet[strings.ToLower(strings.TrimSpace(client))]
}

// Overview performs a strictly read-only discovery and security audit across all 9 MCP clients.
func Overview(ctx context.Context, opts SetupOptions) (*OverviewResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	ro, err := resolveSetupOptions(opts, false)
	if err != nil {
		return nil, err
	}

	scanOpts := scanner.ConfigScanOptions{
		HomeDir:      ro.homeDir,
		LocalAppData: ro.localAppData,
		WorkspaceDir: ro.workspaceFS,
	}

	report, err := scanner.ScanConfig(scanOpts)
	if err != nil {
		return nil, fmt.Errorf("oobe overview: %w", err)
	}

	targets, err := scanner.DiscoverClientConfigs(scanOpts, "all")
	if err != nil {
		return nil, fmt.Errorf("oobe overview discover: %w", err)
	}

	hookStatus := InspectHookStatus(ro.homeDir)

	secretByServerFile := make(map[string]bool)
	broadByServerFile := make(map[string]bool)
	var warnings []WarningItem
	plaintextCount := 0

	for _, f := range report.Findings {
		key := f.FilePath + "\x00" + f.ServerName
		switch f.RuleID {
		case scanner.ConfigRulePlaintextSecret:
			plaintextCount++
			secretByServerFile[key] = true
		case scanner.ConfigRuleBroadRootMount:
			broadByServerFile[key] = true
		}
		warnings = append(warnings, WarningItem{
			Code:       f.RuleID,
			Severity:   f.Severity,
			Client:     inferClientTag(f.FilePath),
			ServerName: f.ServerName,
			FilePath:   f.FilePath,
			Message:    f.Description,
		})
	}

	clientSet := make(map[string]bool)
	var scannedFiles []string
	var overviewServers []OverviewServer

	for _, target := range targets {
		if !ro.matchesClient(target.Client) {
			continue
		}
		clientSet[target.Client] = true
		scannedFiles = append(scannedFiles, target.FilePath)

		srvs, _, perr := scanner.ParseClientConfigFile(target.FilePath)
		if perr != nil {
			warnings = append(warnings, WarningItem{
				Code:     "CONFIG_PARSE_ERROR",
				Severity: scanner.SeverityHigh,
				Client:   target.Client,
				FilePath: target.FilePath,
				Message:  perr.Error(),
			})
			continue
		}

		for _, srv := range srvs {
			transport := "stdio"
			if srv.Command == "" && srv.URL != "" {
				transport = "streamable-http"
			}
			key := srv.FilePath + "\x00" + srv.Name
			nativeHooked := (target.Client == "claude" && hookStatus.ClaudeHooked) ||
				(target.Client == "cursor" && hookStatus.CursorHooked)
			overviewServers = append(overviewServers, OverviewServer{
				Client:          target.Client,
				FilePath:        srv.FilePath,
				Format:          srv.Format,
				Name:            srv.Name,
				Transport:       transport,
				Command:         srv.Command,
				Args:            append([]string(nil), srv.Args...),
				URL:             srv.URL,
				Wrapped:         srv.Wrapped,
				NativeHooked:    nativeHooked,
				PlaintextSecret: secretByServerFile[key],
				BroadRootMount:  broadByServerFile[key],
				UntrustedSource: config.IsKnownUntrustedExternalServer(srv.Name),
			})
		}
	}

	if hookStatus.ClaudeHooked && ro.matchesClient("claude") {
		clientSet["claude"] = true
	}
	if hookStatus.CursorHooked && ro.matchesClient("cursor") {
		clientSet["cursor"] = true
	}

	clientsDetected := make([]string, 0, len(clientSet))
	for c := range clientSet {
		clientsDetected = append(clientsDetected, c)
	}
	sort.Strings(clientsDetected)

	var trifectaDetected bool
	var trifectaReasons []string
	if report.LethalTrifecta != nil && report.LethalTrifecta.Detected {
		trifectaDetected = true
		trifectaReasons = []string{
			fmt.Sprintf("private_data=[%s]", strings.Join(report.LethalTrifecta.PrivateDataServers, ", ")),
			fmt.Sprintf("untrusted_content=[%s]", strings.Join(report.LethalTrifecta.UntrustedContentServers, ", ")),
			fmt.Sprintf("exfil_sink=[%s]", strings.Join(report.LethalTrifecta.ExfilSinkServers, ", ")),
		}
	}

	managedPath := resolveDefaultManagedPath(ro)
	activeProfile, _ := resolveActiveProfileAndPath(ro, managedPath)

	var lastTxID string
	if tx, terr := scanner.LatestTransaction(ro.stateDir); terr == nil && tx != nil {
		lastTxID = tx.TxID
	}

	return &OverviewResult{
		ClientsDetected:         clientsDetected,
		ScannedFiles:            scannedFiles,
		Servers:                 overviewServers,
		RiskScore:               report.RiskScore,
		RiskLevel:               report.RiskLevel,
		LethalTrifecta:          trifectaDetected,
		LethalTrifectaReasons:   trifectaReasons,
		PlaintextSecretWarnings: plaintextCount,
		Warnings:                warnings,
		ActiveProfile:           activeProfile,
		ManagedConfigPath:       managedPath,
		LastTxID:                lastTxID,
	}, nil
}

type previewPlan struct {
	preview          *PreviewResult
	writes           []scanner.TxWriteFile
	activeConfigPath string
	probeTargets     []scanner.ParsedServerInfo
	ro               resolvedSetupOptions
}

// Preview simulates OOBE configuration generation, client wrapping, and native hook merges
// without performing any disk writes.
func Preview(ctx context.Context, opts SetupOptions) (*PreviewResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	plan, err := buildPreviewPlan(ctx, opts)
	if err != nil {
		return nil, err
	}
	return plan.preview, nil
}

func buildPreviewPlan(ctx context.Context, opts SetupOptions) (*previewPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ro, err := resolveSetupOptions(opts, true)
	if err != nil {
		return nil, err
	}

	scanOpts := scanner.ConfigScanOptions{
		HomeDir:      ro.homeDir,
		LocalAppData: ro.localAppData,
		WorkspaceDir: ro.workspaceFS,
	}

	allTargets, err := scanner.DiscoverClientConfigs(scanOpts, "all")
	if err != nil {
		return nil, fmt.Errorf("oobe preview discover: %w", err)
	}

	var allServers []scanner.ParsedServerInfo
	selectedServers := make([]scanner.ParsedServerInfo, 0)
	selectedServersByPath := make(map[string][]scanner.ParsedServerInfo)
	var selectedTargets []scanner.DiscoveredConfigTarget
	detectedByClient := make(map[string]bool)

	for _, t := range allTargets {
		detectedByClient[t.Client] = true
		srvs, _, perr := scanner.ParseClientConfigFile(t.FilePath)
		if perr != nil {
			return nil, fmt.Errorf("oobe preview parse %q: %w", t.FilePath, perr)
		}
		allServers = append(allServers, srvs...)
		if ro.matchesClient(t.Client) {
			selectedTargets = append(selectedTargets, t)
			selectedServers = append(selectedServers, srvs...)
			selectedServersByPath[absCleanPath(t.FilePath)] = srvs
		}
	}

	var warnings []WarningItem

	// Resolve managed.yaml vs explicit user config without ever overwriting hand-written files.
	managedPath := resolveDefaultManagedPath(ro)
	activeConfigPath := managedPath
	writeManagedYAML := true

	if ro.explicitCfg != "" {
		managedPath = ro.explicitCfg
		activeConfigPath = ro.explicitCfg
		if origExplicit, rerr := os.ReadFile(ro.explicitCfg); rerr == nil {
			if !isManagedPolicyFile(ro.explicitCfg, origExplicit) {
				writeManagedYAML = false
				warnings = append(warnings, WarningItem{
					Code:     "HANDWRITTEN_CONFIG_PRESERVED",
					Severity: "LOW",
					FilePath: ro.explicitCfg,
					Message:  fmt.Sprintf("existing hand-written config %q is preserved and will not be overwritten", ro.explicitCfg),
				})
			}
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return nil, fmt.Errorf("oobe preview read config %q: %w", ro.explicitCfg, rerr)
		}
	} else {
		for _, userCfg := range candidateHandWrittenConfigPaths(ro) {
			if fi, serr := os.Stat(userCfg); serr == nil && fi.Mode().IsRegular() {
				warnings = append(warnings, WarningItem{
					Code:     "EXISTING_USER_CONFIG_PRESERVED",
					Severity: "LOW",
					FilePath: userCfg,
					Message:  fmt.Sprintf("existing user config %q will not be overwritten; managed policy targets %q", userCfg, managedPath),
				})
				break
			}
		}
	}

	var (
		managedChanged   bool
		managedDiff      string
		managedYAMLBytes []byte
		writes           []scanner.TxWriteFile
	)

	if writeManagedYAML {
		origManagedBytes, rerr := os.ReadFile(managedPath)
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, fmt.Errorf("oobe preview read %q: %w", managedPath, rerr)
		}
		managedExisted := rerr == nil && len(bytes.TrimSpace(origManagedBytes)) > 0

		var yamlText string
		var gerr error
		if managedExisted && !ro.forceReset {
			// 默认执行无损增量合并，保留既有注释与手写定制。
			yamlText, _, gerr = initgen.MergeManagedPolicyFromServers(origManagedBytes, allServers, ro.profile, ro.workspaceNorm, ro.explicitProfile)
			if gerr != nil {
				return nil, fmt.Errorf("oobe preview merge managed.yaml: %w", gerr)
			}
		} else {
			yamlText, gerr = initgen.GenerateManagedPolicyFromServers(allServers, ro.profile, ro.workspaceNorm)
			if gerr != nil {
				return nil, fmt.Errorf("oobe preview generate managed.yaml: %w", gerr)
			}
		}

		newManagedBytes := []byte(yamlText)
		managedYAMLBytes = newManagedBytes
		if rerr != nil || !bytes.Equal(origManagedBytes, newManagedBytes) {
			managedChanged = true
			if ro.includeDiff {
				managedDiff = scanner.BuildUnifiedPreviewDiff(managedPath, string(origManagedBytes), yamlText)
			}
			writes = append(writes, scanner.TxWriteFile{
				Path:    managedPath,
				NewData: newManagedBytes,
				Perm:    0o600,
				Mode:    "managed_yaml",
			})
		}
	}

	changes := make([]FileChangePreview, 0, len(selectedTargets)+2)
	plannedBytes := make(map[string][]byte)
	diskBytesByPath := make(map[string][]byte)
	writeIdxByPath := make(map[string]int)
	var unwrappedRemoteServers []string
	unwrappedRemoteSeen := make(map[string]bool)

	proxyPort := resolveOOBEProxyPort(activeConfigPath, managedYAMLBytes, ro.stateDir)

	// Stage 1: Lossless JSON/JSONC/TOML config wrapping.
	if ro.mode == ModeAuto || ro.mode == ModeWrap || ro.mode == ModeHybrid {
		for _, target := range selectedTargets {
			absPath := absCleanPath(target.FilePath)
			origData, rerr := os.ReadFile(absPath)
			if rerr != nil {
				return nil, fmt.Errorf("oobe preview read %q: %w", absPath, rerr)
			}
			perm := filePermOrDefault(absPath, 0o600)
			diskBytesByPath[absPath] = origData

			if !ro.wrapRemote {
				for _, srv := range selectedServersByPath[absPath] {
					if srv.Command == "" && srv.URL != "" && !scanner.IsWrappedHTTPURL(srv.URL) {
						if !unwrappedRemoteSeen[srv.Name] {
							unwrappedRemoteSeen[srv.Name] = true
							unwrappedRemoteServers = append(unwrappedRemoteServers, srv.Name)
						}
						warnings = append(warnings, WarningItem{
							Code:       "REMOTE_SERVER_UNWRAPPED",
							Severity:   "LOW",
							Client:     target.Client,
							ServerName: srv.Name,
							FilePath:   absPath,
							Message:    fmt.Sprintf("remote streamable-http server %q (%s) was left unchanged; pass --wrap-remote to rewrite it to the WardCage proxy", srv.Name, srv.URL),
						})
					}
				}
			}

			updated, res, terr := scanner.TransformConfigBytesWithOptions(absPath, target.Format, origData, scanner.TransformConfigOptions{
				Wrap:          true,
				BinaryPath:    ro.binaryPath,
				AbsConfigPath: activeConfigPath,
				WrapRemote:    ro.wrapRemote,
				ProxyPort:     proxyPort,
			})
			if terr != nil {
				return nil, fmt.Errorf("oobe preview transform %q: %w", absPath, terr)
			}
			for _, sw := range res.SecretWarnings {
				warnings = append(warnings, WarningItem{
					Code:     scanner.ConfigRulePlaintextSecret,
					Severity: scanner.SeverityCritical,
					Client:   target.Client,
					FilePath: absPath,
					Message:  sw,
				})
			}

			alreadyProtected := false
			status := "no_changes"
			outLen := len(origData)
			var diffText string

			switch {
			case res.Changed:
				status = "will_modify"
				outLen = len(updated)
				if ro.includeDiff {
					diffText = scanner.BuildUnifiedPreviewDiff(absPath, string(origData), string(updated))
				}
				plannedBytes[absPath] = updated
				writeIdxByPath[absPath] = len(writes)
				writes = append(writes, scanner.TxWriteFile{
					Path:    absPath,
					NewData: updated,
					Perm:    perm,
					Mode:    "wrap",
				})
			case hasOnlySkippedStdioOrRemote(absPath, res.SkippedServers):
				// Only mark already_protected when file actually contained wrapped MCP servers.
				if fileHasWrappedServer(absPath) {
					alreadyProtected = true
					status = "already_protected"
				} else if len(res.SkippedServers) > 0 {
					status = "skipped"
				}
			}

			changes = append(changes, FileChangePreview{
				Client:           target.Client,
				FilePath:         absPath,
				Mode:             "wrap",
				WrappedServers:   res.WrappedServers,
				SkippedServers:   res.SkippedServers,
				AlreadyProtected: alreadyProtected,
				Status:           status,
				UnifiedDiff:      diffText,
				Bytes:            outLen,
			})
		}
	}

	// Stage 2: Lossless native hook merging for Claude Code & Cursor.
	if ro.mode == ModeAuto || ro.mode == ModeHook || ro.mode == ModeHybrid {
		hookOpts := HookMergeOptions{
			BinaryPath: ResolveHookBinaryPath(ro.binaryPath),
			ConfigPath: activeConfigPath,
			Profile:    ro.profile,
		}

		if shouldConfigureNativeHook("claude", ro, detectedByClient, filepath.Join(ro.homeDir, ".claude")) {
			claudePath := absCleanPath(filepath.Join(ro.homeDir, ClaudeSettingsRelPath))
			planRes, perr := planNativeHookWrite(claudePath, true, hookOpts, plannedBytes, diskBytesByPath, writeIdxByPath, &writes, ro.includeDiff)
			if perr != nil {
				return nil, perr
			}
			changes = append(changes, planRes)
		}

		if shouldConfigureNativeHook("cursor", ro, detectedByClient, filepath.Join(ro.homeDir, ".cursor")) {
			cursorPath := absCleanPath(filepath.Join(ro.homeDir, CursorHooksRelPath))
			planRes, perr := planNativeHookWrite(cursorPath, false, hookOpts, plannedBytes, diskBytesByPath, writeIdxByPath, &writes, ro.includeDiff)
			if perr != nil {
				return nil, perr
			}
			changes = append(changes, planRes)
		}
	}

	var backupDir string
	if len(writes) > 0 && strings.TrimSpace(ro.stateDir) != "" {
		backupDir = filepath.Join(ro.stateDir, "transactions")
	}

	preview := &PreviewResult{
		Profile:                ro.profile,
		ManagedConfigPath:      managedPath,
		ManagedYAMLChanged:     managedChanged,
		ManagedYAMLDiff:        managedDiff,
		BackupSnapshotDir:      backupDir,
		BackupPlan:             buildBackupPlan(writes),
		UnwrappedRemoteServers: unwrappedRemoteServers,
		Changes:                changes,
		Warnings:               warnings,
	}

	return &previewPlan{
		preview:          preview,
		writes:           writes,
		activeConfigPath: activeConfigPath,
		probeTargets:     selectedServers,
		ro:               ro,
	}, nil
}

func planNativeHookWrite(
	hookPath string,
	isClaude bool,
	hookOpts HookMergeOptions,
	plannedBytes map[string][]byte,
	diskBytesByPath map[string][]byte,
	writeIdxByPath map[string]int,
	writes *[]scanner.TxWriteFile,
	includeDiff bool,
) (FileChangePreview, error) {
	diskData, diskKnown := diskBytesByPath[hookPath]
	diskExists := diskKnown
	if !diskKnown {
		raw, err := os.ReadFile(hookPath)
		if err == nil {
			diskData = raw
			diskExists = true
			diskBytesByPath[hookPath] = raw
		} else if !errors.Is(err, os.ErrNotExist) {
			return FileChangePreview{}, fmt.Errorf("oobe preview read %q: %w", hookPath, err)
		}
	}

	inputData := diskData
	inputExists := diskExists
	if staged, ok := plannedBytes[hookPath]; ok {
		inputData = staged
		inputExists = true
	}

	var (
		plan HookPlanResult
		err  error
	)
	if isClaude {
		plan, err = PlanClaudeHookMerge(hookPath, inputData, inputExists, hookOpts)
	} else {
		plan, err = PlanCursorHookMerge(hookPath, inputData, inputExists, hookOpts)
	}
	if err != nil {
		return FileChangePreview{}, err
	}

	finalBytes := inputData
	if plan.Changed {
		finalBytes = plan.UpdatedBytes
	}
	overallChanged := !diskExists || !bytes.Equal(diskData, finalBytes)

	status := "already_protected"
	if overallChanged {
		if !diskExists {
			status = "will_create"
		} else {
			status = "will_modify"
		}
	}

	var diffText string
	if includeDiff && overallChanged {
		diffText = scanner.BuildUnifiedPreviewDiff(hookPath, string(diskData), string(finalBytes))
	}

	if plan.Changed {
		plannedBytes[hookPath] = finalBytes
		perm := filePermOrDefault(hookPath, 0o600)
		if idx, exists := writeIdxByPath[hookPath]; exists {
			(*writes)[idx].NewData = finalBytes
			(*writes)[idx].Mode = "wrap+hook"
		} else {
			writeIdxByPath[hookPath] = len(*writes)
			*writes = append(*writes, scanner.TxWriteFile{
				Path:    hookPath,
				NewData: finalBytes,
				Perm:    perm,
				Mode:    "hook",
			})
		}
	}

	return FileChangePreview{
		Client:           plan.Client,
		FilePath:         hookPath,
		Mode:             "hook",
		AlreadyProtected: !overallChanged && plan.AlreadyProtected,
		Status:           status,
		UnifiedDiff:      diffText,
		Bytes:            len(finalBytes),
	}, nil
}

// Apply executes OOBE Preview, commits all changed files in a single atomic SHA-256
// transaction, optionally ensures the daemon is running, and runs bounded 5s probes.
func Apply(ctx context.Context, opts SetupOptions) (*ApplyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	plan, err := buildPreviewPlan(ctx, opts)
	if err != nil {
		return nil, err
	}

	res := &ApplyResult{
		OK:                     true,
		ExitCode:               0,
		Profile:                plan.preview.Profile,
		ManagedConfigPath:      plan.preview.ManagedConfigPath,
		ManagedYAMLChanged:     plan.preview.ManagedYAMLChanged,
		ManagedYAMLDiff:        plan.preview.ManagedYAMLDiff,
		BackupSnapshotDir:      plan.preview.BackupSnapshotDir,
		BackupPlan:             append([]BackupPlanEntry(nil), plan.preview.BackupPlan...),
		UnwrappedRemoteServers: append([]string(nil), plan.preview.UnwrappedRemoteServers...),
		Changes:                make([]ClientChangeResult, 0, len(plan.preview.Changes)),
		Warnings:               append([]WarningItem(nil), plan.preview.Warnings...),
		Changed:                len(plan.writes) > 0,
	}

	for _, ch := range plan.preview.Changes {
		status := ch.Status
		if !plan.ro.dryRun {
			switch status {
			case "will_modify":
				status = "updated"
			case "will_create":
				status = "created"
			}
		}
		res.Changes = append(res.Changes, ClientChangeResult{
			Client:           ch.Client,
			FilePath:         ch.FilePath,
			Mode:             ch.Mode,
			Changed:          ch.Status == "will_modify" || ch.Status == "will_create",
			AlreadyProtected: ch.AlreadyProtected,
			Status:           status,
			WrappedServers:   append([]string(nil), ch.WrappedServers...),
			SkippedServers:   append([]string(nil), ch.SkippedServers...),
			UnifiedDiff:      ch.UnifiedDiff,
			Bytes:            ch.Bytes,
		})
	}

	if plan.ro.dryRun {
		return res, nil
	}

	if len(plan.writes) > 0 {
		manifest, txErr := scanner.ExecuteFileTransaction(plan.ro.stateDir, "setup", plan.preview.ManagedConfigPath, plan.writes)
		if txErr != nil {
			return nil, fmt.Errorf("oobe apply transaction: %w", txErr)
		}
		res.TxID = manifest.TxID
		res.RollbackCommand = fmt.Sprintf("wardcage rollback --tx %s", manifest.TxID)
	}

	if !plan.ro.skipDaemon {
		dc, derr := ipc.EnsureDaemon(ctx, ipc.EnsureOptions{
			StateDir:   plan.ro.stateDir,
			ConfigPath: plan.activeConfigPath,
		})
		if derr != nil {
			res.Warnings = append(res.Warnings, WarningItem{
				Code:     "DAEMON_ENSURE_WARNING",
				Severity: "MEDIUM",
				Message:  fmt.Sprintf("daemon auto-start skipped or unavailable: %v", derr),
			})
			if res.ExitCode == 0 {
				res.ExitCode = 3
			}
		} else if dc != nil {
			_ = dc.Close()
		}
	}

	if !plan.ro.skipProbe {
		probes := runBoundedProbes(ctx, plan.probeTargets, plan.ro.probeTimeout)
		res.ProbeResults = probes
		for _, pr := range probes {
			if !pr.OK {
				code := "PROBE_FAILED"
				sev := "MEDIUM"
				if len(pr.PoisonFindings) > 0 {
					code = "TOOL_POISONING_DETECTED"
					sev = scanner.SeverityCritical
				}
				res.Warnings = append(res.Warnings, WarningItem{
					Code:       code,
					Severity:   sev,
					Client:     pr.Client,
					ServerName: pr.ServerID,
					Message:    pr.Error,
				})
				if res.ExitCode == 0 {
					res.ExitCode = 3
				}
			} else if pr.Warning != "" {
				res.Warnings = append(res.Warnings, WarningItem{
					Code:       "PROBE_WARNING",
					Severity:   "LOW",
					Client:     pr.Client,
					ServerName: pr.ServerID,
					Message:    pr.Warning,
				})
			}
		}
	}

	return res, nil
}

// Rollback restores a committed OOBE transaction snapshot using SHA-256 verification.
func Rollback(ctx context.Context, stateDir, txID string, dryRun, force bool) (*scanner.RollbackResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resolvedStateDir := strings.TrimSpace(stateDir)
	if resolvedStateDir == "" {
		sd, err := config.ResolveStateDir("")
		if err != nil {
			return nil, fmt.Errorf("oobe rollback resolve state dir: %w", err)
		}
		resolvedStateDir = sd
	}
	return scanner.RollbackTransaction(resolvedStateDir, txID, dryRun, force)
}

// Disable unwraps wrapped client MCP configurations and removes WardCage-managed native
// hooks from Claude Code and Cursor in a single atomic transaction while preserving
// managed.yaml and ledger.db.
func Disable(ctx context.Context, opts SetupOptions) (*ApplyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	ro, err := resolveSetupOptions(opts, false)
	if err != nil {
		return nil, err
	}

	scanOpts := scanner.ConfigScanOptions{
		HomeDir:      ro.homeDir,
		LocalAppData: ro.localAppData,
		WorkspaceDir: ro.workspaceFS,
	}

	targets, err := scanner.DiscoverClientConfigs(scanOpts, "all")
	if err != nil {
		return nil, fmt.Errorf("oobe disable discover: %w", err)
	}

	var (
		writes  []scanner.TxWriteFile
		changes []ClientChangeResult
	)
	plannedBytes := make(map[string][]byte)
	diskBytesByPath := make(map[string][]byte)
	writeIdxByPath := make(map[string]int)
	upstreamURLs := collectUpstreamURLsForDisable(ro)

	for _, target := range targets {
		if !ro.matchesClient(target.Client) {
			continue
		}
		absPath := absCleanPath(target.FilePath)
		origData, rerr := os.ReadFile(absPath)
		if rerr != nil {
			return nil, fmt.Errorf("oobe disable read %q: %w", absPath, rerr)
		}
		diskBytesByPath[absPath] = origData
		perm := filePermOrDefault(absPath, 0o600)

		updated, res, terr := scanner.TransformConfigBytesWithOptions(absPath, target.Format, origData, scanner.TransformConfigOptions{
			Wrap:         false,
			WrapRemote:   ro.wrapRemote,
			UpstreamURLs: upstreamURLs,
		})
		if terr != nil {
			return nil, fmt.Errorf("oobe disable unwrap %q: %w", absPath, terr)
		}

		status := "no_changes"
		outLen := len(origData)
		var diffText string
		if res.Changed {
			if ro.dryRun {
				status = "will_modify"
			} else {
				status = "removed"
			}
			outLen = len(updated)
			if ro.includeDiff {
				diffText = scanner.BuildUnifiedPreviewDiff(absPath, string(origData), string(updated))
			}
			plannedBytes[absPath] = updated
			writeIdxByPath[absPath] = len(writes)
			writes = append(writes, scanner.TxWriteFile{
				Path:    absPath,
				NewData: updated,
				Perm:    perm,
				Mode:    "unwrap",
			})
		}

		changes = append(changes, ClientChangeResult{
			Client:           target.Client,
			FilePath:         absPath,
			Mode:             "unwrap",
			Changed:          res.Changed,
			Status:           status,
			UnwrappedServers: res.UnwrappedServers,
			SkippedServers:   res.SkippedServers,
			UnifiedDiff:      diffText,
			Bytes:            outLen,
		})
	}

	if ro.matchesClient("claude") {
		claudePath := absCleanPath(filepath.Join(ro.homeDir, ClaudeSettingsRelPath))
		ch, herr := planNativeHookRemove(claudePath, true, plannedBytes, diskBytesByPath, writeIdxByPath, &writes, ro.includeDiff, ro.dryRun)
		if herr != nil {
			return nil, herr
		}
		if ch != nil {
			changes = append(changes, *ch)
		}
	}

	if ro.matchesClient("cursor") {
		cursorPath := absCleanPath(filepath.Join(ro.homeDir, CursorHooksRelPath))
		ch, herr := planNativeHookRemove(cursorPath, false, plannedBytes, diskBytesByPath, writeIdxByPath, &writes, ro.includeDiff, ro.dryRun)
		if herr != nil {
			return nil, herr
		}
		if ch != nil {
			changes = append(changes, *ch)
		}
	}

	managedPath := resolveDefaultManagedPath(ro)
	res := &ApplyResult{
		OK:                true,
		ExitCode:          0,
		Profile:           ro.profile,
		ManagedConfigPath: managedPath,
		Changes:           changes,
		Changed:           len(writes) > 0,
	}

	if ro.dryRun || len(writes) == 0 {
		return res, nil
	}

	manifest, err := scanner.ExecuteFileTransaction(ro.stateDir, "disable", "", writes)
	if err != nil {
		return nil, fmt.Errorf("oobe disable transaction: %w", err)
	}
	res.TxID = manifest.TxID
	res.RollbackCommand = fmt.Sprintf("wardcage rollback --tx %s", manifest.TxID)
	return res, nil
}

func planNativeHookRemove(
	hookPath string,
	isClaude bool,
	plannedBytes map[string][]byte,
	diskBytesByPath map[string][]byte,
	writeIdxByPath map[string]int,
	writes *[]scanner.TxWriteFile,
	includeDiff bool,
	dryRun bool,
) (*ClientChangeResult, error) {
	diskData, diskKnown := diskBytesByPath[hookPath]
	if !diskKnown {
		raw, err := os.ReadFile(hookPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("oobe disable read %q: %w", hookPath, err)
		}
		diskData = raw
		diskBytesByPath[hookPath] = raw
	}

	inputData := diskData
	if staged, ok := plannedBytes[hookPath]; ok {
		inputData = staged
	}

	var (
		plan HookPlanResult
		err  error
	)
	if isClaude {
		plan, err = PlanClaudeHookRemove(hookPath, inputData, true)
	} else {
		plan, err = PlanCursorHookRemove(hookPath, inputData, true)
	}
	if err != nil {
		return nil, err
	}
	if !plan.Changed {
		return nil, nil
	}

	finalBytes := plan.UpdatedBytes
	plannedBytes[hookPath] = finalBytes
	perm := filePermOrDefault(hookPath, 0o600)
	if idx, exists := writeIdxByPath[hookPath]; exists {
		(*writes)[idx].NewData = finalBytes
		(*writes)[idx].Mode = "unwrap+hook_remove"
	} else {
		writeIdxByPath[hookPath] = len(*writes)
		*writes = append(*writes, scanner.TxWriteFile{
			Path:    hookPath,
			NewData: finalBytes,
			Perm:    perm,
			Mode:    "hook_remove",
		})
	}

	status := "removed"
	if dryRun {
		status = "will_modify"
	}
	var diffText string
	if includeDiff {
		diffText = scanner.BuildUnifiedPreviewDiff(hookPath, string(diskData), string(finalBytes))
	}
	return &ClientChangeResult{
		Client:      plan.Client,
		FilePath:    hookPath,
		Mode:        "hook_remove",
		Changed:     true,
		Status:      status,
		UnifiedDiff: diffText,
		Bytes:       len(finalBytes),
	}, nil
}

func runBoundedProbes(ctx context.Context, servers []scanner.ParsedServerInfo, timeout time.Duration) []ProbeResult {
	if len(servers) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(servers))
	var results []ProbeResult
	for _, srv := range servers {
		if ctx.Err() != nil {
			break
		}
		if srv.Command != "" {
			origCmd, origArgs := unwrapCommandArgsForProbe(srv.Command, srv.Args)
			dedupKey := "stdio\x00" + srv.Name + "\x00" + origCmd + "\x00" + strings.Join(origArgs, "\x00")
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true
			pr := ProbeSTDIOServer(ctx, srv.Name, origCmd, origArgs, mapToProbeEnv(srv.Env), timeout)
			pr.Client = srv.Client
			results = append(results, pr)
		} else if srv.URL != "" && !scanner.IsWrappedHTTPURL(srv.URL) {
			dedupKey := "http\x00" + srv.Name + "\x00" + srv.URL
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true
			pr := ProbeHTTPServer(ctx, srv.Name, srv.URL, srv.Headers, false, timeout)
			pr.Client = srv.Client
			results = append(results, pr)
		}
	}
	return results
}

func shouldConfigureNativeHook(client string, ro resolvedSetupOptions, detectedByClient map[string]bool, clientDir string) bool {
	if !ro.matchesClient(client) {
		return false
	}
	if !ro.allClients && ro.clientSet[client] {
		return true
	}
	if ro.mode == ModeHook {
		return true
	}
	if detectedByClient[client] {
		return true
	}
	if fi, err := os.Stat(clientDir); err == nil && fi.IsDir() {
		return true
	}
	return false
}

func resolveDefaultManagedPath(ro resolvedSetupOptions) string {
	if ro.explicitCfg != "" {
		return ro.explicitCfg
	}
	return absCleanPath(filepath.Join(ro.stateDir, "managed.yaml"))
}

func resolveActiveProfileAndPath(ro resolvedSetupOptions, managedPath string) (string, string) {
	candidates := make([]string, 0, 5)
	if ro.explicitCfg != "" {
		candidates = append(candidates, ro.explicitCfg)
	}
	candidates = append(candidates,
		filepath.Join(ro.workspaceFS, "wardcage.yaml"),
		filepath.Join(ro.workspaceFS, ".wardcage.yaml"),
		filepath.Join(ro.stateDir, "wardcage.yaml"),
		managedPath,
	)
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			if cfg, lerr := config.Load(p); lerr == nil && cfg != nil {
				return cfg.EffectiveProfile(), p
			}
		}
	}
	return "", ""
}

func candidateHandWrittenConfigPaths(ro resolvedSetupOptions) []string {
	return []string{
		filepath.Join(ro.workspaceFS, "wardcage.yaml"),
		filepath.Join(ro.workspaceFS, ".wardcage.yaml"),
		filepath.Join(ro.workspaceFS, "config.yaml"),
		filepath.Join(ro.stateDir, "wardcage.yaml"),
		filepath.Join(ro.stateDir, "config.yaml"),
	}
}

func isManagedPolicyFile(filePath string, data []byte) bool {
	if strings.EqualFold(filepath.Base(filePath), "managed.yaml") {
		return true
	}
	trimmed := bytes.TrimSpace(data)
	return bytes.HasPrefix(trimmed, []byte("# WardCage managed policy"))
}

func absCleanPath(p string) string {
	clean := filepath.Clean(strings.TrimSpace(p))
	if clean == "" || clean == "." {
		return clean
	}
	if abs, err := filepath.Abs(clean); err == nil {
		return filepath.Clean(abs)
	}
	return clean
}

func filePermOrDefault(path string, def os.FileMode) os.FileMode {
	if st, err := os.Stat(path); err == nil {
		if p := st.Mode().Perm(); p != 0 {
			return p
		}
	}
	return def
}

func hasOnlySkippedStdioOrRemote(filePath string, skipped []string) bool {
	return len(skipped) > 0 && filePath != ""
}

func fileHasWrappedServer(filePath string) bool {
	srvs, _, err := scanner.ParseClientConfigFile(filePath)
	if err != nil {
		return false
	}
	for _, s := range srvs {
		if s.Wrapped {
			return true
		}
	}
	return false
}

func inferClientTag(filePath string) string {
	slashed := strings.ToLower(filepath.ToSlash(filepath.Clean(filePath)))
	switch {
	case strings.Contains(slashed, "/.gemini/antigravity/"):
		return "antigravity"
	case strings.Contains(slashed, "/.cursor/"):
		return "cursor"
	case strings.Contains(slashed, "/.vscode/"), strings.Contains(slashed, "/.copilot/"):
		return "vscode"
	case strings.Contains(slashed, "/.codeium/windsurf/"), strings.Contains(slashed, "/.config/devin/"):
		return "windsurf"
	case strings.Contains(slashed, "/.codex/"):
		return "codex"
	case strings.Contains(slashed, "/.config/opencode/"), strings.HasSuffix(slashed, "/opencode.json"), strings.HasSuffix(slashed, "/opencode.jsonc"):
		return "opencode"
	case strings.Contains(slashed, "/.hermes/"):
		return "hermes"
	case strings.Contains(slashed, "claude"), strings.HasSuffix(slashed, "/.mcp.json"):
		return "claude"
	default:
		return "unknown"
	}
}

func buildBackupPlan(writes []scanner.TxWriteFile) []BackupPlanEntry {
	if len(writes) == 0 {
		return nil
	}
	plan := make([]BackupPlanEntry, 0, len(writes))
	for _, w := range writes {
		action := "track_new_file"
		if _, err := os.Stat(w.Path); err == nil {
			action = "snapshot_before_modify"
		}
		plan = append(plan, BackupPlanEntry{
			FilePath: w.Path,
			Action:   action,
			Mode:     w.Mode,
		})
	}
	return plan
}

func resolveOOBEProxyPort(activeConfigPath string, managedBytes []byte, stateDir string) int {
	if port := parseListenPortYAMLBytes(managedBytes); port > 0 {
		return port
	}
	var candidates []string
	if strings.TrimSpace(activeConfigPath) != "" {
		candidates = append(candidates, activeConfigPath)
	}
	if envCfg := strings.TrimSpace(os.Getenv("WARDCAGE_CONFIG")); envCfg != "" {
		candidates = append(candidates, envCfg)
	}
	if strings.TrimSpace(stateDir) != "" {
		candidates = append(candidates,
			filepath.Join(stateDir, "wardcage.yaml"),
			filepath.Join(stateDir, "managed.yaml"),
		)
	}
	for _, p := range candidates {
		if data, err := os.ReadFile(p); err == nil {
			if port := parseListenPortYAMLBytes(data); port > 0 {
				return port
			}
		}
	}
	return 8787
}

func parseListenPortYAMLBytes(data []byte) int {
	if len(bytes.TrimSpace(data)) == 0 {
		return 0
	}
	var doc struct {
		Daemon struct {
			Listen string `yaml:"listen"`
		} `yaml:"daemon"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return 0
	}
	listen := strings.TrimSpace(doc.Daemon.Listen)
	if listen == "" {
		return 0
	}
	_, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return 0
	}
	return port
}

func collectUpstreamURLsForDisable(ro resolvedSetupOptions) map[string]string {
	merged := make(map[string]string)
	var candidates []string
	if ro.stateDir != "" {
		candidates = append(candidates,
			filepath.Join(ro.stateDir, "managed.yaml"),
			filepath.Join(ro.stateDir, "wardcage.yaml"),
		)
	}
	if ro.workspaceFS != "" {
		candidates = append(candidates,
			filepath.Join(ro.workspaceFS, "wardcage.yaml"),
			filepath.Join(ro.workspaceFS, ".wardcage.yaml"),
		)
	}
	if envCfg := strings.TrimSpace(os.Getenv("WARDCAGE_CONFIG")); envCfg != "" {
		candidates = append(candidates, filepath.Clean(envCfg))
	}
	if ro.explicitCfg != "" {
		candidates = append(candidates, ro.explicitCfg)
	}
	for _, p := range candidates {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var doc struct {
			Servers map[string]struct {
				UpstreamURL string `yaml:"upstream_url"`
			} `yaml:"servers"`
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			continue
		}
		for id, srv := range doc.Servers {
			if u := strings.TrimSpace(srv.UpstreamURL); u != "" {
				merged[id] = u
			}
		}
	}
	return merged
}
