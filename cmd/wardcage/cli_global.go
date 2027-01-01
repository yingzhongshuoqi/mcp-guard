package main

import (
	"context"
	"os"
	"strings"
)

// CLIGlobalOpts 保存通过全局标志或上下文传递的跨子命令选项。
type CLIGlobalOpts struct {
	Lang           string
	NoColor        bool
	Quiet          bool
	NonInteractive bool
}

type cliGlobalOptsCtxKey struct{}

// WithCLIGlobalOpts 将全局 CLI 选项写入 context，供各子命令共享读取。
func WithCLIGlobalOpts(ctx context.Context, opts CLIGlobalOpts) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, cliGlobalOptsCtxKey{}, opts)
}

// CLIGlobalOptsFromContext 从 context 中读取全局 CLI 选项。
func CLIGlobalOptsFromContext(ctx context.Context) CLIGlobalOpts {
	if ctx == nil {
		return CLIGlobalOpts{}
	}
	if opts, ok := ctx.Value(cliGlobalOptsCtxKey{}).(CLIGlobalOpts); ok {
		return opts
	}
	return CLIGlobalOpts{}
}

// EffectiveNoColor 判断当前上下文是否应禁用 ANSI 颜色输出。
func EffectiveNoColor(ctx context.Context) bool {
	opts := CLIGlobalOptsFromContext(ctx)
	return opts.NoColor || opts.NonInteractive || os.Getenv("NO_COLOR") != ""
}

// ExtractGlobalCLIFlags 在分发子命令前提取任意位置的全局标志（遇首个 `--` 立即停止，
// 绝不触碰 `--` 之后的透传命令与参数）。
//
// 统一策略：
//   - 在首个 `--` 之前，无论位于子命令前或后，均提取并从 cleanedArgs 剥离
//     `--no-color` / `--quiet` / `-q` / `--non-interactive`（含 `=true/false`）
//     以及 `--lang <val>` / `--lang=<val>` / `-lang <val>` / `-lang=<val>`；
//   - 各子命令通过 `CLIGlobalOptsFromContext(ctx)` 继承上述全局选项（同时保留子命令
//     自身 FlagSet 注册以兼容不经 `main.go` 的直调单元测试）。
func ExtractGlobalCLIFlags(args []string) (cleanedArgs []string, opts CLIGlobalOpts) {
	cleaned := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			cleaned = append(cleaned, args[i:]...)
			break
		}

		switch {
		case a == "--no-color" || a == "-no-color":
			opts.NoColor = true
			continue
		case strings.HasPrefix(a, "--no-color="):
			val := strings.TrimPrefix(a, "--no-color=")
			if b, ok := parseGlobalBoolVal(val); ok {
				opts.NoColor = b
				continue
			}
		case strings.HasPrefix(a, "-no-color="):
			val := strings.TrimPrefix(a, "-no-color=")
			if b, ok := parseGlobalBoolVal(val); ok {
				opts.NoColor = b
				continue
			}

		case a == "--quiet" || a == "-quiet" || a == "-q":
			opts.Quiet = true
			continue
		case strings.HasPrefix(a, "--quiet="):
			val := strings.TrimPrefix(a, "--quiet=")
			if b, ok := parseGlobalBoolVal(val); ok {
				opts.Quiet = b
				continue
			}
		case strings.HasPrefix(a, "-quiet="):
			val := strings.TrimPrefix(a, "-quiet=")
			if b, ok := parseGlobalBoolVal(val); ok {
				opts.Quiet = b
				continue
			}
		case strings.HasPrefix(a, "-q="):
			val := strings.TrimPrefix(a, "-q=")
			if b, ok := parseGlobalBoolVal(val); ok {
				opts.Quiet = b
				continue
			}

		case a == "--non-interactive" || a == "-non-interactive":
			opts.NonInteractive = true
			continue
		case strings.HasPrefix(a, "--non-interactive="):
			val := strings.TrimPrefix(a, "--non-interactive=")
			if b, ok := parseGlobalBoolVal(val); ok {
				opts.NonInteractive = b
				continue
			}
		case strings.HasPrefix(a, "-non-interactive="):
			val := strings.TrimPrefix(a, "-non-interactive=")
			if b, ok := parseGlobalBoolVal(val); ok {
				opts.NonInteractive = b
				continue
			}

		case a == "--lang" || a == "-lang":
			if i+1 < len(args) && args[i+1] != "--" {
				opts.Lang = args[i+1]
				i++
				continue
			}
		case strings.HasPrefix(a, "--lang="):
			opts.Lang = strings.TrimPrefix(a, "--lang=")
			continue
		case strings.HasPrefix(a, "-lang="):
			opts.Lang = strings.TrimPrefix(a, "-lang=")
			continue
		}

		cleaned = append(cleaned, a)
	}

	return cleaned, opts
}

func parseGlobalBoolVal(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}
