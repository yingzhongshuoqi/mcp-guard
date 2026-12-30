package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/hook"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
)

const maxHookStdinBytes = 4 * 1024 * 1024 // 4 MiB

// runHookCommand is the CLI entry point for `wardcage hook <claude-code|cursor>`.
func runHookCommand(args []string) int {
	return runHookCommandWithIO(context.Background(), args, os.Stdin, os.Stdout, os.Stderr)
}

func runHookCommandWithIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runHookCommandWithLang(ctx, args, "", stdin, stdout, stderr)
}

func runHookCommandWithLang(ctx context.Context, args []string, defaultLangFlag string, stdin io.Reader, stdout, stderr io.Writer) int {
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

	const usageHeader = "Usage: wardcage hook <claude-code|cursor> [--event <name>] [--config <path>] [--default-profile <guarded|observe|strict>] [--lang <zh|en>]"

	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	var (
		eventFlag          string
		configPath         string
		defaultProfileFlag string
		langFlag           string
	)
	fs.StringVar(&eventFlag, "event", "", "Hook event name (PreToolUse|PostToolUse for claude-code; beforeMCPExecution|afterMCPExecution for cursor)")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&defaultProfileFlag, "default-profile", "", "Default security posture when no wardcage.yaml is configured: guarded, observe, or strict")
	fs.StringVar(&langFlag, "lang", defaultLangFlag, "Output language: zh or en")

	if len(args) > 0 && args[0] == "help" {
		fmt.Fprint(stdout, formatUsage(usageHeader, fs))
		return 0
	}

	flagArgs, positional := reorderHookArgs(args)
	_, code, ok := parseSubcommandFlags(fs, flagArgs, usageHeader, stdout, stderr)
	if !ok {
		return code
	}

	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage hook: %v\n", lerr)
		return 2
	}

	defaultProfile := strings.ToLower(strings.TrimSpace(defaultProfileFlag))
	switch defaultProfile {
	case "", "guarded", "observe", "strict":
	default:
		fmt.Fprintf(stderr, "wardcage hook: invalid --default-profile %q (expected guarded, observe, or strict)\n", defaultProfileFlag)
		return 2
	}

	allPositional := append(positional, fs.Args()...)
	if len(allPositional) != 1 || strings.TrimSpace(allPositional[0]) == "" {
		if len(allPositional) == 0 {
			fmt.Fprintln(stderr, "wardcage hook: missing target client (expected \"claude-code\" or \"cursor\")")
		} else {
			fmt.Fprintf(stderr, "wardcage hook: expected 1 target client, got %d (%s)\n", len(allPositional), strings.Join(allPositional, " "))
		}
		fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		return 2
	}

	target := strings.ToLower(strings.TrimSpace(allPositional[0]))
	eventName := strings.TrimSpace(eventFlag)

	switch target {
	case "claude-code":
		if eventName != "" && eventName != hook.EventPreToolUse && eventName != hook.EventPostToolUse {
			fmt.Fprintf(stderr, "wardcage hook: invalid --event %q for claude-code (expected PreToolUse or PostToolUse)\n", eventName)
			return 2
		}
	case "cursor":
		if eventName != "" && eventName != hook.EventBeforeMCPExec && eventName != hook.EventAfterMCPExec {
			fmt.Fprintf(stderr, "wardcage hook: invalid --event %q for cursor (expected beforeMCPExecution or afterMCPExecution)\n", eventName)
			return 2
		}
	default:
		fmt.Fprintf(stderr, "wardcage hook: unsupported target %q (expected \"claude-code\" or \"cursor\")\n", allPositional[0])
		fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		return 2
	}

	rawStdin, err := io.ReadAll(io.LimitReader(stdin, maxHookStdinBytes+1))
	if err != nil {
		fmt.Fprintf(stderr, "wardcage hook: read stdin: %v\n", err)
		return 1
	}
	if len(rawStdin) > maxHookStdinBytes {
		fmt.Fprintf(stderr, "wardcage hook: stdin payload exceeds %d bytes limit\n", maxHookStdinBytes)
		return 2
	}
	trimmedStdin := bytes.TrimSpace(rawStdin)
	if len(trimmedStdin) == 0 {
		fmt.Fprintln(stderr, "wardcage hook: empty stdin JSON payload")
		return 2
	}
	if !json.Valid(trimmedStdin) {
		fmt.Fprintln(stderr, "wardcage hook: malformed stdin JSON payload")
		return 2
	}

	tracker := newCompatNoticeTracker(stderr)
	cfg, resolvedCfgPath, err := loadConfigOrDefaultWithTracker(configPath, "", tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage hook: %v\n", err)
		return 1
	}
	if resolvedCfgPath == "" && defaultProfile != "" {
		cfg = nil
	}
	effectiveCfg := hook.ResolveHookConfig(cfg, defaultProfile)

	engine, err := policy.NewEngine(effectiveCfg)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage hook: %v\n", err)
		return 1
	}

	hookOpts := hook.HookOptions{
		Lang:           lang,
		DefaultProfile: defaultProfile,
	}
	var out []byte
	switch target {
	case "claude-code":
		out, err = hook.EvaluateClaudeCodeHookWithOptions(ctx, effectiveCfg, engine, eventName, trimmedStdin, hookOpts)
	case "cursor":
		out, err = hook.EvaluateCursorHookWithOptions(ctx, effectiveCfg, engine, eventName, trimmedStdin, hookOpts)
	}
	if err != nil {
		fmt.Fprintf(stderr, "wardcage hook: %v\n", err)
		if errors.Is(err, hook.ErrInvalidHookInput) {
			return 2
		}
		return 1
	}

	fmt.Fprintf(stdout, "%s\n", out)
	return 0
}

func reorderHookArgs(args []string) (flagArgs []string, positional []string) {
	valueFlags := map[string]bool{
		"--event":           true,
		"-event":            true,
		"--config":          true,
		"-config":           true,
		"--default-profile": true,
		"-default-profile":  true,
		"--lang":            true,
		"-lang":             true,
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
