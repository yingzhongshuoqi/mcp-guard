# WardCage

[简体中文](README.md) | **English** | [Security Policy (SECURITY.md)](SECURITY.md) | [Apache-2.0](LICENSE)

WardCage is a local zero-trust MCP (Model Context Protocol) security gateway and config scanner that stops tool poisoning, path traversal, secret leaks, and cross-tool exfiltration for AI coding agents. Run `npx wardcage scan --card` for a read-only audit or `wardcage setup` to protect local clients without Docker, outbound beacons, or telemetry.

---

## Capabilities

- **8-Client Family Audit & SARIF**: Scans `claude` (Claude Desktop & Claude Code), `cursor`, `vscode` (VS Code / Copilot), `windsurf` (Windsurf / Devin), `codex`, `opencode`, `antigravity`, and `hermes` configs for plaintext secrets (including URL userinfo/query credentials and cloud/AI tokens), broad workspace mounts, unwrapped servers, and Lethal Trifecta risks, emitting redacted scorecards (`--card`) or OASIS SARIF 2.1.0 ([`action.yml`](action.yml)).
- **Reversible Incremental Setup (`setup` / `rollback` / `unwrap`)**: Incrementally merges `~/.wardcage/managed.yaml` on rerun while preserving manual edits and YAML comments (`--force-reset` resets from scratch), never overwrites hand-written `wardcage.yaml` files, leaves remote `streamable-http` URLs unchanged unless `--wrap-remote` is passed, and restores `upstream_url` deterministically on `unwrap` / `disable`.
- **RFC 8785 UTF-16 JCS Pinning**: Computes canonical SHA-256 fingerprints across tool definitions to block silent rug-pulls (`DRIFT_BLOCKED`), with Level 0 metadata auto-refresh, Level 1 per-tool isolation, and `trust --diff` inspection under `guarded` / `observe`.
- **3-Tier Taint Lattice & Neutral Fencing**: Wraps untrusted outputs in `[MCP_UNTRUSTED_DATA ...]` / `[/MCP_UNTRUSTED_DATA]` fences, escapes forged closing tags, preserves `structuredContent` intact, and blocks high-risk exfiltration sinks (`-32016`) while keeping `TAINT_PUBLIC_DOCS` non-blocking for routine tools.
- **Local & Headless HITL Approval**: Routes high-risk calls to a `127.0.0.1` Web UI (`#token=` kept in memory only) or terminal `wardcage hitl watch` (`[y]`/`[l]`/`[n]`/`[k]` keys, plus `approve`/`deny`), strips persuasive tool descriptions, emits `HITL_REQUIRED` webhook alerts, and enforces scoped leases or global `wardcage kill`.
- **Static Pure-Go Binary**: Built with `CGO_ENABLED=0` and exactly 5 direct external dependencies, using OS-native isolation (Linux `openat2` / Landlock, `Setpgid`; Windows `JobObject` / reparse-point checks) and optional Layer 3 Docker sandboxing.

---

## Quickstart & Installation

### Zero-Install Evaluation (Read-Only or In-Memory)

```bash
# 3-second read-only audit with a redacted security scorecard (no postinstall scripts)
npx wardcage scan --card
uvx wardcage scan --card

# Offline 3-act interactive security demo (touches zero host configs)
npx wardcage demo
```

### Install `wardcage`

```bash
# Linux / macOS (verifies SHA256SUMS.txt)
curl -fsSL https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.sh | bash

# Homebrew (macOS / Linux)
brew tap yingzhongshuoqi/tap && brew install wardcage

# Scoop / WinGet (Windows)
scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket && scoop install yingzhongshuoqi/wardcage
winget install Yingzhongshuoqi.WardCage

# Go install (Go 1.23+, CGO_ENABLED=0)
CGO_ENABLED=0 go install github.com/yingzhongshuoqi/wardcage/cmd/wardcage@latest
```

Windows PowerShell installer (defaults to `%LOCALAPPDATA%\Programs\wardcage\bin`):

```powershell
irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1 | iex
```

Claude Code Plugin Marketplace ([`.claude-plugin/marketplace.json`](.claude-plugin/marketplace.json), [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json)):

```text
/plugin marketplace add yingzhongshuoqi/wardcage
/plugin install wardcage
```

### Setup & Daily Commands

```bash
wardcage setup --dry-run --include-diff   # Preview incremental config & client changes
wardcage setup                            # Enable guarded protection + live probe (15s default for npx/uvx)
wardcage setup --wrap-remote              # Also rewrite remote streamable-http URLs to local proxy
wardcage status                           # Summarize daemon, 8 clients, HITL, taints, and pins
wardcage doctor --fix --probe             # Run 8 health checks (incl. env:VAR reachability) and repair paths
wardcage ui --open                        # Open local HITL console (#token in memory)
wardcage hitl watch                       # Approve/deny pending HITL requests from headless/SSH terminals
wardcage logs --limit 20                  # Query audit ledger & denial reasons (supports -f tail)
wardcage top                              # Live terminal runtime monitor
wardcage rollback --list                  # List snapshots and roll back atomically
wardcage disable                          # Unwrap clients while keeping policy & ledger
```

> For AI coding agents, follow [`skills/wardcage-setup/SKILL.md`](skills/wardcage-setup/SKILL.md): run `wardcage scan --non-interactive --json` -> `wardcage setup --non-interactive --profile guarded --json` -> `wardcage doctor --json`.

---

## Workflows & Configuration

### 1. Observe-then-Converge & CI SARIF

```bash
# 1) Generate a standalone starter config without mutating client files
wardcage init --preset filesystem,git --mode observe --output ./wardcage.yaml

# 2) Generate least-privilege allowlists from observations and converge to strict
wardcage policy suggest
wardcage policy converge --apply

# 3) Workspace-only SARIF 2.1.0 scan for CI gates
wardcage scan --workspace . --format sarif --fail-on high > wardcage.sarif
```

GitHub Actions step (see [`docs/hooks-and-ci.md`](docs/hooks-and-ci.md) for full workflows and IDE hook setup):

```yaml
- uses: yingzhongshuoqi/wardcage@v0.5.0
  with:
    sarif-file: wardcage.sarif
    fail-on: high
    workspace: .
```

### 2. Minimal `wardcage.yaml` Example

Starter templates live in [`examples/`](examples/) ([`filesystem-quickstart.yaml`](examples/filesystem-quickstart.yaml), [`git-and-filesystem.yaml`](examples/git-and-filesystem.yaml), [`github-streamable-http.yaml`](examples/github-streamable-http.yaml), [`observe-and-converge.yaml`](examples/observe-and-converge.yaml)):

```yaml
version: 1
# extends: "~/.wardcage/managed.yaml" # Optional base YAML inheritance (resolved relative to this file, max depth 4)
daemon:
  listen: "127.0.0.1:8787"
  strict_daemon: true
  hitl_timeout_sec: 60
security:
  profile: "guarded"               # guarded | observe | strict (explicit deny/strict never relaxes)
  namespace_prefix: "auto"
  allowed_workspace_roots: ["/path/to/workspace"]
  classifier_hook:
    enabled: true
    mode: "contextual"             # Includes CODE_OR_PATCH role to avoid false positives on code/patch args
    timeout_ms: 150
  taint_policy:
    block_tags_when_tainted: ["shell", "network_egress"]
    hitl_instead_of_block_tags: [] # Escalate external-tainted tags to fresh HITL when not sensitive-tainted
observability:
  sqlite_path: "~/.wardcage/ledger.db"
  # webhook_alerts: { enabled: false, events: ["KILL_SWITCH", "DRIFT_BLOCKED", "HITL_REQUIRED"] }
servers:
  fs:
    transport: "stdio"
    sandbox:
      mode: "os"
      # low_integrity: false       # Windows defaults to Medium IL; set true to opt into Low IL
      # memory_limit_mb: 1024      # Windows Job defaults to 1024 MiB (Linux cgroup defaults to 512 MiB)
    allow_tools:
      - name: "read_file"
        risk_level: "low"
        path_arg_fields: ["path"]
      - name: "write_file"
        risk_level: "high"
        require_hitl: true
        path_arg_fields: ["path"]
        cel_condition: "!args.path.contains('..') && !args.path.endsWith('.env')"
```

Additional policy options (see [`examples/`](examples/) and [`docs/getting-started.md`](docs/getting-started.md)):
- Granular remote HTTP SSRF allowlists & SSE streaming: `allowed_upstream_cidrs`, `allowed_upstream_hosts`, `stream_timeout_ms`
- Docker sandbox controls: `docker_options.user` (defaults to host `uid:gid` when non-root), `docker_options.auto_pull`

### 3. CLI Subcommands (Aligned with `cmd/wardcage/main.go`)

Global flags can appear anywhere before `--`: `--lang zh|en`, `--no-color` (also via `NO_COLOR`), `-q` / `--quiet`, `--non-interactive`; unknown top-level commands trigger `Did you mean?` suggestions.

| Subcommand | Description |
| :--- | :--- |
| `setup` | Audit and protect 8 MCP client families and hooks (`--wrap-remote`, `--force-reset`, `--probe-timeout`; aliases: `onboard`, `enable`) |
| `status` | Unified summary of daemon, active config, 8 clients, pending HITL, active taints, and pins (`--json` supported) |
| `doctor` | Run 8 health checks (incl. `env_reachability`; `--fix` repairs wrapper paths/perms, `--probe` runs live probes) |
| `rollback` | Atomically restore a SHA-256 snapshot (`--list`, `--tx`, `--dry-run`, `--force`) |
| `disable` | Reversibly unwrap client configs and remove managed hooks (keeps policy & ledger; restores `--wrap-remote` URLs) |
| `policy` | Policy operations & Ed25519 bundles (`suggest` / `converge` / `validate` / `explain` / `allow` / `keygen` / `bundle` / `verify` / `pins`) |
| `config` | Inspect or validate config (`show [--effective]`, `path`, `validate`; automatically masks secrets) |
| `demo` | Zero-config offline 3-act interactive security walkthrough |
| `top` | Live terminal runtime monitor reading Daemon `/api/v1/top` |
| `init` | Generate starter `wardcage.yaml` and client integration snippets |
| `version` | Print version (`0.5.0`) and runtime platform |
| `daemon` | Start or manage the control-plane daemon (`stop` / `resume` / `reload`, `--strict-port`, `--idle-timeout`) |
| `wrap` | Wrap a local STDIO MCP server (supports live reload subscription, `--server-id`, `--pass-env`, `--strict-daemon`, `--standalone`) |
| `proxy` | Run the Streamable HTTP proxy (`/mcp/{server_id}`, session-scoped auth forwarding & hot reload) |
| `trust` | Promote `PENDING_TRUST` pins; `--diff` previews semantic diff, `--force` approves drift & recovers online, `--json` supported |
| `scan` | Read-only audit across 8 client families & workspaces (`--card`, `--summary`, `--format sarif`, `--fail-on`) |
| `wrap-config` | Atomically wrap bare STDIO client configs (`--wrap-remote`, `--port`, `.wardcage.bak` backups, `--dry-run`) |
| `unwrap` | Deterministically restore wrapped client configs (`--from-backup`, `--wrap-remote`) |
| `hook` | Native IDE lifecycle hook evaluator (`claude-code` / `cursor`, single-line JSON stdout) |
| `audit` | Query, export, or verify the tamper-evident SQLite WAL SHA-256 ledger (`query` / `export` / `verify`, all with `--json`) |
| `logs` | Query or `-f` tail audit records and denial details (top-level alias for `audit query`) |
| `hitl` | Manage pending HITL approvals from terminal/SSH (`list` / `watch` / `approve [--max-calls N --ttl-sec S]` / `deny`) |
| `taint` | Inspect or clear session taint states (`list` / `clear --session-id <id> --reason <text> --confirm`) |
| `completion` | Generate shell completion scripts (`bash` / `zsh` / `fish` / `powershell`) |
| `ui` | Print or open the local control-plane URL (`#token=` kept in memory) |
| `kill` | Trigger global Kill Switch and terminate all managed process trees (`--json` supported) |
| `help` | Show subcommand usage (global `--lang zh\|en`) |

---

## Architecture & Security Boundaries

WardCage separates the lightweight data plane (`wrap` / `proxy` / `hook`) from the resident control plane (`daemon`), enforced at compile time by `test/purity_gate_test.go`:

```mermaid
flowchart LR
    Agent["AI Agent"] <-->|"STDIO / Streamable HTTP"| Data["Light Data Plane (wrap / proxy)<br/>JCS · Taint · CEL/Schema · Path Guard · Redact & Fence"]
    Data <-->|"UDS + flock / Named Pipe + SDDL"| Ctrl["Control Plane (daemon)<br/>SQLite WAL · HITL · Kill Switch · OTel/Webhook"]
    Data <-->|"OS Isolation / Dialer Control SSRF"| Up["Local or Remote MCP Server / Docker Sandbox"]
```

- **5 Direct External Dependencies**: `gopkg.in/yaml.v3`, `golang.org/x/sys`, `modernc.org/sqlite`, `github.com/google/cel-go`, `github.com/santhosh-tekuri/jsonschema/v6`. `internal/protocol` uses the Go standard library only.
- **Explicit Physical Boundaries**:
  1. Unmodified closed-source STDIO child processes under Layer 1/2 retain a narrow kernel TOCTOU window before their own `open()`; run untrusted black-box servers under `sandbox.mode: "docker"` (minimal bind mounts + `--network none`).
  2. Default `sqlite_synchronous: "NORMAL"` trades extreme power-loss durability of uncheckpointed WAL tails for low latency; set `"FULL"` for strict sync durability.
  3. Local-only `ledger.db` detects mid-chain tampering, not tail truncation after root/admin compromise, unless tail hashes or JSONL exports are shipped off-host.
  4. Non-root desktop hosts without Landlock or writable `cgroups v2` delegation log degradation events and fall back to process-group / `JobObject` isolation.

---

## `v0.5.0` Benchmarks

Measured sequentially on `windows/amd64`, `go1.23.6`, `CGO_ENABLED=0` (non-`-race`) using the repository test suites:

| Benchmark | `v0.5.0` Measured Result | Methodology |
| :--- | :--- | :--- |
| 48-Case Adversarial Harness (5 rounds) | Interception **`180/180 (100.0%)`** · Benign FPR **`0/60 (0.0%)`** · `pass^5` **`240/240 (100.0%)`** | `TestM4_AdversarialHarness_48Cases_Pass5` (36 attack + 12 benign × 5 rounds) |
| Phase 2B Zero-FP Gate (56 cases) | Benign FPR **`0/56 (0.0%)`** · Attack Recall **`24/24 (100.0%)`** · `structuredContent` **`6/6 (100.0%)`** | `TestPhase2B_ZeroFPBenchmark` |
| Proxy Overhead `LowRisk` | delta **`P50 = 0s`**, **`P95 = 5.2 µs`**, **`P99 = 13.6 µs`** (`proxied P95 = 505.1 µs`) | `n=200`; Windows `time.Now()` ~`0.5 ms` timer granularity |
| Proxy Overhead `MixedRedactFence` | delta **`P50 = 0s`**, **`P95 = 998.9 µs`**, **`P99 = 1.00 ms`** (`proxied P95 = 1.50 ms`) | `n=200` (redaction + context fencing) |
| Proxy Overhead `MediumWALGroupCommit` | delta **`P50 = 502.1 µs`**, **`P95 = 1.00 ms`**, **`P99 = 5.4 µs`** (`proxied P99 = 3.00 ms`) | 16 workers, `n=240`, sync WAL group-commit |
| Process RSS | `wrap`: **`18.77 MiB`** (155 handles) · `daemon`: **`22.12 MiB`** (210 handles) | `GOMEMLIMIT=32MiB`, 50 CEL rules + WAL + 4 MiB OTel buffer |
| CLI Cold Start / Layer 2 / Kill Switch | Cold start median **`17.03 ms`** · Layer 2 `delta_median = 0s` · Kill Switch **`16.56 ms`** (IPC) / **`19.51 ms`** (HTTP) | `n=20` (`--version`); Kill Switch across 2 trees / 4 procs |
| Concurrency & Load Modes | 100-racer lease exact **`5/95`** · `Steady` **`9,362.3 RPS`** · `Ramp` peak **`21,961.7 RPS`** (`conc=100`) · `Spike` **`15,568.9 RPS`** · `Soak` **`11,836.6 RPS`** (FD slope `+0`, goroutines `+0`) | `TestM4_Concurrency100_And_LoadModes` |

Reproduce locally:

```powershell
$env:CGO_ENABLED='0'
go test -v -count=1 -run "TestM4_AdversarialHarness_48Cases_Pass5" ./test
go test -v -count=1 -run "TestPhase2B_ZeroFPBenchmark" ./test
go test -v -count=1 -run "TestM4_Benchmark_.*" ./test
go test -v -count=1 -run "TestM4_Concurrency100_And_LoadModes" ./test
```

---

## Documentation & License

- Getting started & convergence: [`docs/getting-started.md`](docs/getting-started.md)
- IDE hooks & CI SARIF: [`docs/hooks-and-ci.md`](docs/hooks-and-ci.md)
- Demo script & launch checklist: [`docs/demo.tape`](docs/demo.tape) · [`docs/gtm-launch-checklist.md`](docs/gtm-launch-checklist.md)
- Design & test specs: [`docs/design/02_WardCage详细技术方案.md`](docs/design/02_WardCage详细技术方案.md) · [`docs/design/03_测试场景与验收标准蓝图.md`](docs/design/03_测试场景与验收标准蓝图.md)
- Security & License: [`SECURITY.md`](SECURITY.md) · [`LICENSE`](LICENSE)
