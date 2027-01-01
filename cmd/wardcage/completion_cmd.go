package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
)

func runCompletionCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage completion <bash|zsh|fish|powershell>"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("completion", flag.ContinueOnError)
	var (
		langFlag       string
		nonInteractive bool
	)
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")

	flagArgs, posArgs := reorderCompletionArgs(args)
	_, code, ok := parseSubcommandFlags(fs, flagArgs, usageHeader, stdout, stderr)
	if !ok {
		return code
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage completion: %v\n", lerr)
		return 2
	}
	_ = nonInteractive

	pos := append(posArgs, fs.Args()...)
	if len(pos) != 1 {
		if lang == i18n.ZH {
			fmt.Fprintln(stderr, "wardcage completion: 请指定唯一的目标 shell（bash, zsh, fish, powershell）")
		} else {
			fmt.Fprintln(stderr, "wardcage completion: expected exactly 1 shell argument (bash, zsh, fish, powershell)")
		}
		fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		return 2
	}

	shell := strings.ToLower(strings.TrimSpace(pos[0]))
	switch shell {
	case "bash":
		fmt.Fprint(stdout, bashCompletionScript)
		return 0
	case "zsh":
		fmt.Fprint(stdout, zshCompletionScript)
		return 0
	case "fish":
		fmt.Fprint(stdout, fishCompletionScript)
		return 0
	case "powershell", "pwsh":
		fmt.Fprint(stdout, powershellCompletionScript)
		return 0
	default:
		fmt.Fprintf(stderr, "wardcage completion: unsupported shell %q (expected bash, zsh, fish, or powershell)\n", pos[0])
		return 2
	}
}

// reorderCompletionArgs 将 `--lang`/`--non-interactive` 等标志与位置 shell 参数分离，
// 兼容 `wardcage completion bash --lang zh` 以及直调时的任意参数顺序。
func reorderCompletionArgs(args []string) (flagArgs []string, positional []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if a == "--lang" || a == "-lang" {
			flagArgs = append(flagArgs, a)
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if a == "--no-color" || a == "-no-color" ||
			a == "--quiet" || a == "-quiet" || a == "-q" ||
			strings.HasPrefix(a, "--no-color=") || strings.HasPrefix(a, "-no-color=") ||
			strings.HasPrefix(a, "--quiet=") || strings.HasPrefix(a, "-quiet=") || strings.HasPrefix(a, "-q=") {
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

const bashCompletionScript = `# bash completion for wardcage
_wardcage_completions() {
    local cur prev words cword
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    local top_cmds="setup onboard enable doctor rollback disable policy demo top init version daemon wrap proxy ui kill trust scan wrap-config unwrap hook audit logs config status hitl taint completion help"
    local global_flags="--lang --no-color --quiet -q --non-interactive"

    case "${prev}" in
        --lang|-lang)
            COMPREPLY=( $(compgen -W "zh en" -- "${cur}") )
            return 0
            ;;
        --profile)
            COMPREPLY=( $(compgen -W "guarded observe strict" -- "${cur}") )
            return 0
            ;;
        --format)
            COMPREPLY=( $(compgen -W "terminal json sarif" -- "${cur}") )
            return 0
            ;;
        --client)
            COMPREPLY=( $(compgen -W "claude cursor vscode windsurf codex opencode antigravity hermes all" -- "${cur}") )
            return 0
            ;;
        --risk|--risk-level)
            COMPREPLY=( $(compgen -W "low medium high critical" -- "${cur}") )
            return 0
            ;;
        --decision)
            COMPREPLY=( $(compgen -W "ALLOW DENY HITL_APPROVE HITL_DENY KILL TAINT_CLEARED REDACTED" -- "${cur}") )
            return 0
            ;;
        --fail-on)
            COMPREPLY=( $(compgen -W "none low medium high critical" -- "${cur}") )
            return 0
            ;;
    esac

    local cmd=""
    local i
    for (( i=1; i < COMP_CWORD; i++ )); do
        case "${COMP_WORDS[i]}" in
            --lang|-lang)
                ((i++))
                ;;
            -*)
                ;;
            *)
                cmd="${COMP_WORDS[i]}"
                break
                ;;
        esac
    done

    if [[ -z "${cmd}" ]]; then
        COMPREPLY=( $(compgen -W "${top_cmds} ${global_flags}" -- "${cur}") )
        return 0
    fi

    case "${cmd}" in
        daemon)
            COMPREPLY=( $(compgen -W "stop resume reload help --config --state-dir --listen --write-token-file --strict-port --idle-timeout" -- "${cur}") )
            ;;
        policy)
            COMPREPLY=( $(compgen -W "suggest converge validate explain allow keygen bundle verify pins help" -- "${cur}") )
            ;;
        audit)
            COMPREPLY=( $(compgen -W "export verify query help" -- "${cur}") )
            ;;
        logs)
            COMPREPLY=( $(compgen -W "--server-id --session-id --decision --risk-level --since --limit --offset --follow -f --db --state-dir --config --json --lang" -- "${cur}") )
            ;;
        config)
            COMPREPLY=( $(compgen -W "show path validate help" -- "${cur}") )
            ;;
        status)
            COMPREPLY=( $(compgen -W "--state-dir --config --json --lang" -- "${cur}") )
            ;;
        hitl)
            COMPREPLY=( $(compgen -W "list watch approve deny help" -- "${cur}") )
            ;;
        taint)
            COMPREPLY=( $(compgen -W "list clear help" -- "${cur}") )
            ;;
        completion)
            COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "${cur}") )
            ;;
        setup|onboard|enable)
            COMPREPLY=( $(compgen -W "--client --profile --mode --workspace --config --state-dir --home --yes --non-interactive --dry-run --include-diff --skip-daemon --skip-probe --wrap-remote --force-reset --probe-timeout --json --lang" -- "${cur}") )
            ;;
        scan)
            COMPREPLY=( $(compgen -W "--format --fail-on --home --workspace --paths --summary --card --json --lang" -- "${cur}") )
            ;;
        trust)
            COMPREPLY=( $(compgen -W "--tool --force --diff --state-dir --config --json --lang" -- "${cur}") )
            ;;
        kill)
            COMPREPLY=( $(compgen -W "--config --state-dir --json --lang" -- "${cur}") )
            ;;
        *)
            COMPREPLY=( $(compgen -W "${global_flags} --help" -- "${cur}") )
            ;;
    esac
}
complete -F _wardcage_completions wardcage
`

const zshCompletionScript = `#compdef wardcage

_wardcage() {
    local -a top_commands
    top_commands=(
        'setup:One-command OOBE setup and protection'
        'onboard:Alias for setup'
        'enable:Alias for setup'
        'doctor:Run system health checks'
        'rollback:Restore SHA-256 transaction snapshot'
        'disable:Reversibly unwrap client configs'
        'policy:Policy operations and Ed25519 bundles'
        'demo:Zero-config offline 3-act demo'
        'top:Real-time terminal dashboard'
        'init:Generate starter wardcage.yaml'
        'version:Print version information'
        'daemon:Control-plane daemon lifecycle'
        'wrap:Wrap local STDIO MCP server'
        'proxy:Run Streamable HTTP proxy'
        'ui:Open localhost control-plane UI'
        'kill:Trigger global kill switch'
        'trust:Promote or inspect tool pins'
        'scan:Read-only security audit of client configs'
        'wrap-config:Atomically wrap client configs'
        'unwrap:Deterministically restore wrapped client configs'
        'hook:Native IDE lifecycle hook evaluator'
        'audit:Export, verify, or query audit ledger'
        'logs:Alias for audit query'
        'config:Inspect or validate configuration'
        'status:Show unified protection and daemon status'
        'hitl:Manage pending HITL approval requests'
        'taint:Manage session taint states'
        'completion:Generate shell completion scripts'
        'help:Show help'
    )

    _arguments -C \
        '--lang[Output language]:lang:(zh en)' \
        '--no-color[Disable ANSI colors]' \
        '(-q --quiet)'{-q,--quiet}'[Suppress non-error stderr messages]' \
        '--non-interactive[Disable TTY prompts]' \
        '1: :->cmds' \
        '*::arg:->args'

    case "$state" in
        cmds)
            _describe -t commands 'wardcage commands' top_commands
            ;;
        args)
            case $line[1] in
                daemon)
                    _values 'daemon subcommands' 'stop' 'resume' 'reload' 'help'
                    ;;
                policy)
                    _values 'policy subcommands' 'suggest' 'converge' 'validate' 'explain' 'allow' 'keygen' 'bundle' 'verify' 'pins' 'help'
                    ;;
                audit)
                    _values 'audit subcommands' 'export' 'verify' 'query' 'help'
                    ;;
                config)
                    _values 'config subcommands' 'show' 'path' 'validate' 'help'
                    ;;
                hitl)
                    _values 'hitl subcommands' 'list' 'watch' 'approve' 'deny' 'help'
                    ;;
                taint)
                    _values 'taint subcommands' 'list' 'clear' 'help'
                    ;;
                completion)
                    _values 'shells' 'bash' 'zsh' 'fish' 'powershell'
                    ;;
                status)
                    _arguments '--state-dir[State dir]' '--config[Config path]' '--json[JSON envelope]' '--lang[Language]:lang:(zh en)'
                    ;;
                logs)
                    _arguments '--server-id[Server ID]' '--session-id[Session ID]' '--decision[Decision]:decision:(ALLOW DENY HITL_APPROVE HITL_DENY KILL TAINT_CLEARED)' '--risk-level[Risk level]:risk:(low medium high critical)' '--follow[Tail logs]' '-f[Tail logs]' '--json[JSON envelope]'
                    ;;
            esac
            ;;
    esac
}

_wardcage "$@"
`

const fishCompletionScript = `# fish completion for wardcage
set -l wardcage_top_cmds setup onboard enable doctor rollback disable policy demo top init version daemon wrap proxy ui kill trust scan wrap-config unwrap hook audit logs config status hitl taint completion help

complete -c wardcage -n "not __fish_seen_subcommand_from $wardcage_top_cmds" -a "$wardcage_top_cmds"
complete -c wardcage -l lang -xa "zh en" -d "Output language"
complete -c wardcage -l no-color -d "Disable ANSI colors"
complete -c wardcage -s q -l quiet -d "Suppress non-error stderr output"
complete -c wardcage -l non-interactive -d "Disable interactive prompts"

complete -c wardcage -n "__fish_seen_subcommand_from daemon" -a "stop resume reload help"
complete -c wardcage -n "__fish_seen_subcommand_from policy" -a "suggest converge validate explain allow keygen bundle verify pins help"
complete -c wardcage -n "__fish_seen_subcommand_from audit" -a "export verify query help"
complete -c wardcage -n "__fish_seen_subcommand_from config" -a "show path validate help"
complete -c wardcage -n "__fish_seen_subcommand_from hitl" -a "list watch approve deny help"
complete -c wardcage -n "__fish_seen_subcommand_from taint" -a "list clear help"
complete -c wardcage -n "__fish_seen_subcommand_from completion" -a "bash zsh fish powershell"

complete -c wardcage -n "__fish_seen_subcommand_from setup onboard enable" -l profile -xa "guarded observe strict"
complete -c wardcage -n "__fish_seen_subcommand_from setup onboard enable scan wrap-config unwrap" -l client -xa "claude cursor vscode windsurf codex opencode antigravity hermes all"
complete -c wardcage -n "__fish_seen_subcommand_from scan" -l format -xa "terminal json sarif"
complete -c wardcage -n "__fish_seen_subcommand_from audit logs" -l decision -xa "ALLOW DENY HITL_APPROVE HITL_DENY KILL TAINT_CLEARED REDACTED"
complete -c wardcage -n "__fish_seen_subcommand_from audit logs policy" -l risk-level -xa "low medium high critical"
complete -c wardcage -n "__fish_seen_subcommand_from policy" -l risk -xa "low medium high critical"
`

const powershellCompletionScript = `# PowerShell completion for wardcage
Register-ArgumentCompleter -Native -CommandName wardcage -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $topCommands = @(
        'setup', 'onboard', 'enable', 'doctor', 'rollback', 'disable', 'policy',
        'demo', 'top', 'init', 'version', 'daemon', 'wrap', 'proxy', 'ui',
        'kill', 'trust', 'scan', 'wrap-config', 'unwrap', 'hook', 'audit',
        'logs', 'config', 'status', 'hitl', 'taint', 'completion', 'help'
    )
    $subCommands = @{
        'daemon'     = @('stop', 'resume', 'reload', 'help')
        'policy'     = @('suggest', 'converge', 'validate', 'explain', 'allow', 'keygen', 'bundle', 'verify', 'pins', 'help')
        'audit'      = @('export', 'verify', 'query', 'help')
        'config'     = @('show', 'path', 'validate', 'help')
        'hitl'       = @('list', 'watch', 'approve', 'deny', 'help')
        'taint'      = @('list', 'clear', 'help')
        'completion' = @('bash', 'zsh', 'fish', 'powershell')
    }
    $enumFlags = @{
        '--lang'       = @('zh', 'en')
        '--profile'    = @('guarded', 'observe', 'strict')
        '--format'     = @('terminal', 'json', 'sarif')
        '--client'     = @('claude', 'cursor', 'vscode', 'windsurf', 'codex', 'opencode', 'antigravity', 'hermes', 'all')
        '--risk'       = @('low', 'medium', 'high', 'critical')
        '--risk-level' = @('low', 'medium', 'high', 'critical')
        '--decision'   = @('ALLOW', 'DENY', 'HITL_APPROVE', 'HITL_DENY', 'KILL', 'TAINT_CLEARED', 'REDACTED')
    }

    $tokens = $commandAst.CommandElements | ForEach-Object { $_.Extent.Text }
    if ($tokens.Count -ge 2) {
        $prev = $tokens[$tokens.Count - 1]
        if ($wordToComplete -ne '' -and $tokens.Count -ge 3) {
            $prev = $tokens[$tokens.Count - 2]
        }
        if ($enumFlags.ContainsKey($prev)) {
            $enumFlags[$prev] | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
            }
            return
        }
    }

    $cmd = $null
    for ($i = 1; $i -lt $tokens.Count; $i++) {
        $t = $tokens[$i]
        if ($t -eq '--') { break }
        if ($t -eq '--lang' -or $t -eq '-lang') { $i++; continue }
        if (-not $t.StartsWith('-')) {
            $cmd = $t
            break
        }
    }

    $candidates = $topCommands
    if ($cmd -and $subCommands.ContainsKey($cmd)) {
        $candidates = $subCommands[$cmd]
    } elseif ($cmd) {
        $candidates = @('--help', '--json', '--lang', '--no-color', '--quiet', '--non-interactive', '--state-dir', '--config')
    }

    $candidates | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
`
