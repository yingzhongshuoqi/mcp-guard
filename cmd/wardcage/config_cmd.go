package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
)

func runConfigCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	lang := resolveLangFromCtx(ctx)
	if len(args) == 0 {
		printConfigUsage(stderr, lang)
		return 2
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		if sub == "help" && len(rest) > 0 {
			switch rest[0] {
			case "show":
				return runConfigShow(ctx, []string{"--help"}, stdout, stderr)
			case "path":
				return runConfigPath(ctx, []string{"--help"}, stdout, stderr)
			case "validate":
				return runPolicyValidate(ctx, []string{"--help"}, stdout, stderr)
			default:
				fmt.Fprintf(stderr, "wardcage config help: unknown subcommand %q\n\n", rest[0])
				printConfigUsage(stderr, lang)
				return 2
			}
		}
		printConfigUsage(stdout, lang)
		return 0
	case "show":
		return runConfigShow(ctx, rest, stdout, stderr)
	case "path":
		return runConfigPath(ctx, rest, stdout, stderr)
	case "validate":
		return runPolicyValidate(ctx, rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "wardcage config: unknown subcommand %q\n\n", sub)
		printConfigUsage(stderr, lang)
		return 2
	}
}

func resolveLangFromCtx(ctx context.Context) i18n.Lang {
	opts := CLIGlobalOptsFromContext(ctx)
	if l, err := i18n.Resolve(opts.Lang); err == nil {
		return l
	}
	l, _ := i18n.Resolve("")
	return l
}

func printConfigUsage(w io.Writer, lang i18n.Lang) {
	if lang == i18n.ZH {
		fmt.Fprint(w, `用法: wardcage config <subcommand> [flags]

子命令:
  show      输出当前或生效合并配置（自动掩码明文密钥与头凭据）
  path      显示解析后的配置文件路径、extends 继承链与 state_dir
  validate  校验 YAML 语法、配置 Schema、CEL/JSON-Schema 与工作区根目录

运行 "wardcage config <subcommand> --help" 查看详细参数。
`)
		return
	}
	fmt.Fprint(w, `Usage: wardcage config <subcommand> [flags]

Subcommands:
  show      Display current or effective merged config (masks plaintext secrets)
  path      Show resolved config file path, extends inheritance chain, and state_dir
  validate  Validate YAML syntax, schema, CEL/JSON-Schema compilation, and workspace roots

Run "wardcage config <subcommand> --help" for subcommand flags.
`)
}

func runConfigShow(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage config show [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("config show", flag.ContinueOnError)
	var (
		effectiveFlag  bool
		configPath     string
		stateDirFlag   string
		jsonFlag       bool
		langFlag       string
		nonInteractive bool
	)
	fs.BoolVar(&effectiveFlag, "effective", false, "Show effective merged configuration with profile defaults and extends applied")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "config show",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage config show"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage config show: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "config show",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage config show: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "config show",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	cfg, resolvedPath, err := loadConfigOrDefault(configPath, stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage config show: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "config show",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	// 若未传 --effective 且存在单层配置文件，仅在需要时回退展示原始配置；
	// 无论是否传 --effective，均在序列化前强制对全部敏感凭据进行掩码脱敏。
	displayCfg := cfg
	if !effectiveFlag && resolvedPath != "" && strings.TrimSpace(cfg.Extends) == "" {
		rawCfg := config.DefaultConfig()
		if rawData, rerr := os.ReadFile(resolvedPath); rerr == nil {
			if uerr := yaml.Unmarshal(rawData, rawCfg); uerr == nil {
				displayCfg = rawCfg
			}
		}
	}

	maskedCfg := redactConfigForShow(displayCfg)
	chain := resolveExtendsChain(resolvedPath)

	if jsonFlag {
		env := agentEnvelope{
			Command:  "config show",
			OK:       true,
			ExitCode: 0,
			Profile:  cfg.EffectiveProfile(),
			Data: map[string]any{
				"config_path":   resolvedPath,
				"effective":     effectiveFlag,
				"extends_chain": chain,
				"config":        maskedCfg,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage config show: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(maskedCfg); err != nil {
		fmt.Fprintf(stderr, "wardcage config show: encode yaml: %v\n", err)
		return 1
	}
	if err := enc.Close(); err != nil {
		fmt.Fprintf(stderr, "wardcage config show: close yaml encoder: %v\n", err)
		return 1
	}

	if !globalOpts.Quiet && resolvedPath != "" {
		if lang == i18n.ZH {
			fmt.Fprintf(stderr, "# 配置文件: %s (effective=%v)\n", resolvedPath, effectiveFlag)
		} else {
			fmt.Fprintf(stderr, "# config_path: %s (effective=%v)\n", resolvedPath, effectiveFlag)
		}
	}
	fmt.Fprint(stdout, buf.String())
	return 0
}

func runConfigPath(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage config path [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("config path", flag.ContinueOnError)
	var (
		configPath     string
		stateDirFlag   string
		jsonFlag       bool
		langFlag       string
		nonInteractive bool
	)
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "config path",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage config path"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage config path: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "config path",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage config path: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "config path",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive

	cfg, resolvedPath, err := loadConfigOrDefault(configPath, stateDirFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage config path: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "config path",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	stateDir, err := resolveEffectiveStateDir(stateDirFlag, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage config path: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "config path",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	absConfigPath := resolvedPath
	if absConfigPath != "" {
		if abs, aerr := filepath.Abs(absConfigPath); aerr == nil {
			absConfigPath = abs
		}
	}
	chain := resolveExtendsChain(absConfigPath)

	if jsonFlag {
		env := agentEnvelope{
			Command:  "config path",
			OK:       true,
			ExitCode: 0,
			Profile:  cfg.EffectiveProfile(),
			Data: map[string]any{
				"config_path":   absConfigPath,
				"using_default": absConfigPath == "",
				"extends_chain": chain,
				"state_dir":     stateDir,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage config path: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	cfgLabel := absConfigPath
	if cfgLabel == "" {
		if lang == i18n.ZH {
			cfgLabel = "(内置默认配置)"
		} else {
			cfgLabel = "(built-in default)"
		}
	}
	if lang == i18n.ZH {
		fmt.Fprintf(stdout, "config_path: %s\n", cfgLabel)
		if len(chain) > 1 {
			fmt.Fprintf(stdout, "extends_chain: %s\n", strings.Join(chain, " -> "))
		}
		fmt.Fprintf(stdout, "state_dir: %s\n", stateDir)
	} else {
		fmt.Fprintf(stdout, "config_path: %s\n", cfgLabel)
		if len(chain) > 1 {
			fmt.Fprintf(stdout, "extends_chain: %s\n", strings.Join(chain, " -> "))
		}
		fmt.Fprintf(stdout, "state_dir: %s\n", stateDir)
	}
	return 0
}

// resolveExtendsChain 沿着当前配置文件的 extends 字段解析继承链路（自子到父，最多 5 层防环）。
func resolveExtendsChain(entryPath string) []string {
	trimmed := strings.TrimSpace(entryPath)
	if trimmed == "" {
		return nil
	}
	seen := make(map[string]bool)
	chain := make([]string, 0, 4)
	cur := filepath.Clean(trimmed)
	if abs, err := filepath.Abs(cur); err == nil {
		cur = abs
	}

	for depth := 0; depth < 6 && cur != ""; depth++ {
		if seen[cur] {
			break
		}
		seen[cur] = true
		chain = append(chain, cur)

		data, err := os.ReadFile(cur)
		if err != nil {
			break
		}
		var header struct {
			Extends string `yaml:"extends"`
		}
		if err := yaml.Unmarshal(data, &header); err != nil {
			break
		}
		ext := strings.TrimSpace(header.Extends)
		if ext == "" {
			break
		}
		nextPath, err := resolveConfigExtendsTarget(cur, ext)
		if err != nil {
			break
		}
		cur = nextPath
	}
	return chain
}

func resolveConfigExtendsTarget(currentYAMLPath, rawExtends string) (string, error) {
	trimmed := strings.TrimSpace(rawExtends)
	if trimmed == "" {
		return "", errors.New("empty extends path")
	}
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if trimmed == "~" {
			return filepath.Clean(home), nil
		}
		return filepath.Clean(filepath.Join(home, trimmed[2:])), nil
	}
	if filepath.IsAbs(trimmed) {
		return filepath.Clean(trimmed), nil
	}
	return filepath.Clean(filepath.Join(filepath.Dir(currentYAMLPath), trimmed)), nil
}

// redactConfigForShow 复制 Config 并将所有非 env: 引用形式的明文凭据/头密钥掩码为 "***"。
func redactConfigForShow(src *config.Config) *config.Config {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Daemon.AllowedOrigins = append([]string(nil), src.Daemon.AllowedOrigins...)
	cp.Daemon.MCPAuthToken = maskSecretFieldValue(src.Daemon.MCPAuthToken)

	cp.Security.AllowedWorkspaceRoots = append([]string(nil), src.Security.AllowedWorkspaceRoots...)
	cp.Security.TaintPolicy.BlockTagsWhenTainted = append([]string(nil), src.Security.TaintPolicy.BlockTagsWhenTainted...)
	cp.Security.TaintPolicy.RequireHitlTagsWhenTainted = append([]string(nil), src.Security.TaintPolicy.RequireHitlTagsWhenTainted...)
	cp.Security.TaintPolicy.HitlInsteadOfBlockTags = append([]string(nil), src.Security.TaintPolicy.HitlInsteadOfBlockTags...)

	cp.Observability.OtelHeaders = maskSecretMap(src.Observability.OtelHeaders)
	cp.Observability.WebhookAlerts.Events = append([]string(nil), src.Observability.WebhookAlerts.Events...)
	cp.Observability.WebhookAlerts.Headers = maskSecretMap(src.Observability.WebhookAlerts.Headers)
	cp.Observability.WebhookAlerts.Secret = maskSecretFieldValue(src.Observability.WebhookAlerts.Secret)

	if src.Servers != nil {
		cp.Servers = make(map[string]config.ServerConfig, len(src.Servers))
		for id, srv := range src.Servers {
			sCopy := srv
			sCopy.UpstreamURL = maskUpstreamURLCredentials(srv.UpstreamURL)
			sCopy.AllowedUpstreamCIDRs = append([]string(nil), srv.AllowedUpstreamCIDRs...)
			sCopy.AllowedUpstreamHosts = append([]string(nil), srv.AllowedUpstreamHosts...)
			sCopy.ClientEnvAllowlist = append([]string(nil), srv.ClientEnvAllowlist...)
			sCopy.PassthroughEnv = append([]string(nil), srv.PassthroughEnv...)
			sCopy.AuthBearerSecret = maskAuthBearerSecret(srv.AuthBearerSecret)
			sCopy.UpstreamHeaders = maskSecretMap(srv.UpstreamHeaders)
			sCopy.InjectedSecrets = maskSecretMap(srv.InjectedSecrets)
			sCopy.Sandbox.AllowedNetPorts = append([]uint16(nil), srv.Sandbox.AllowedNetPorts...)
			sCopy.Sandbox.DockerOptions.AllowedRoots = append([]string(nil), srv.Sandbox.DockerOptions.AllowedRoots...)
			sCopy.AllowTools = append([]config.AllowToolConfig(nil), srv.AllowTools...)
			sCopy.AllowResources = append([]config.AllowResourceConfig(nil), srv.AllowResources...)
			sCopy.AllowPrompts = append([]config.AllowPromptConfig(nil), srv.AllowPrompts...)
			cp.Servers[id] = sCopy
		}
	}
	return &cp
}

func maskSecretFieldValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "env:") || strings.HasPrefix(lower, "op://") {
		return raw
	}
	return "***"
}

func maskAuthBearerSecret(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "env:") || strings.HasPrefix(lower, "op://") {
		return raw
	}
	// AuthBearerSecret 可以是裸环境变量名（如 GITHUB_TOKEN）或字面密钥：
	// 若全为大写字母/数字/下划线且以字母开头（合法环境变量名形态），按环境变量名保留；否则视为字面密钥掩码。
	if isEnvVarNameLike(trimmed) {
		return raw
	}
	return "***"
}

func isEnvVarNameLike(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		isUnder := c == '_'
		if i == 0 {
			if !isUpper && !isUnder {
				return false
			}
		} else if !isUpper && !isDigit && !isUnder {
			return false
		}
	}
	return true
}

func maskSecretMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = maskSecretFieldValue(v)
	}
	return out
}

func maskUpstreamURLCredentials(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return rawURL
	}
	changed := false
	if u.User != nil {
		if _, hasPwd := u.User.Password(); hasPwd || u.User.Username() != "" {
			u.User = url.UserPassword("***", "***")
			changed = true
		}
	}
	if q := u.Query(); len(q) > 0 {
		for k := range q {
			lk := strings.ToLower(strings.TrimSpace(k))
			switch lk {
			case "token", "access_token", "api_key", "apikey", "secret", "password", "passwd", "key", "auth":
				q.Set(k, "***")
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	if !changed {
		return rawURL
	}
	return u.String()
}
