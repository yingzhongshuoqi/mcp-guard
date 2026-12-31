# WardCage v0.5.0 GTM Launch Checklist & Copy-Ready Assets

> Repository-local checklist and copy-ready drafts for `WardCage` (`yingzhongshuoqi/wardcage`, `v0.5.0`, `Apache-2.0`). No external submissions or posts are sent automatically.

---

## 0. Pre-Publish Verification Gate

Before tagging `v0.5.0` or submitting to external registries:

- [ ] **Version & License Consistency**: Verify `0.5.0` / `v0.5.0` and `Apache-2.0` across `cmd/wardcage/main.go`, `internal/daemon/daemon.go`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `packaging/npm/wardcage/package.json` (`node packaging/npm/sync-version.mjs --version 0.5.0 --check`), `packaging/pypi/pyproject.toml`, `packaging/homebrew/wardcage.rb`, `packaging/scoop/wardcage.json`, and `packaging/winget/*.yaml`.
- [ ] **Tag Release & Provenance**:
  ```bash
  git tag -a v0.5.0 -m "release: v0.5.0"
  git push origin v0.5.0
  # Verify SLSA provenance after GitHub Actions finishes:
  gh attestation verify dist/SHA256SUMS.txt --repo yingzhongshuoqi/wardcage
  ```
- [ ] **Validate Claude Code Plugin**:
  ```bash
  claude plugin validate ./
  ```
- [ ] **Build & Check npm / PyPI Packages**:
  ```bash
  node packaging/npm/sync-version.mjs --version 0.5.0 --check
  python3 packaging/pypi/build_wheels.py --version 0.5.0 --dist-dir dist --out-dir dist/wheels
  ```
- [ ] **Record Demo GIF (optional refresh)**:
  ```bash
  vhs docs/demo.tape
  ```

---

## 1. Package Managers (Homebrew Tap, Scoop Bucket, WinGet)

### 1.1 Homebrew Tap (`yingzhongshuoqi/homebrew-tap`)
- [ ] Confirm `HOMEBREW_TAP_TOKEN` secret is configured in repo Actions (or copy rendered `Formula/wardcage.rb` after release).
- [ ] Verify SHA-256 hashes match `SHA256SUMS.txt` from the `v0.5.0` release.
- [ ] Run local audit & install test:
  ```bash
  brew tap yingzhongshuoqi/tap
  brew install wardcage
  brew audit --strict yingzhongshuoqi/tap/wardcage
  brew test yingzhongshuoqi/tap/wardcage
  ```
- **Future `homebrew-core` threshold**: `>= 75` Stars (third-party PR) or `>= 225` Stars (maintainer PR).

### 1.2 Scoop Bucket (`yingzhongshuoqi/scoop-bucket`)
- [ ] Confirm `SCOOP_BUCKET_TOKEN` secret is configured (or update `bucket/wardcage.json` from `packaging/scoop/wardcage.json` using `SHA256SUMS.txt`).
- [ ] Smoke-test on Windows:
  ```powershell
  scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket
  scoop install yingzhongshuoqi/wardcage
  wardcage --version
  ```
- **Future `ScoopInstaller/Main` threshold**: `>= 500` Stars and `>= 150` Forks.

### 1.3 WinGet (`microsoft/winget-pkgs`)
- [ ] Update `packaging/winget/Yingzhongshuoqi.WardCage*.yaml` with `0.5.0`, `ReleaseDate`, and uppercase SHA-256 checksums for `x64` and `arm64`.
- [ ] Validate locally on Windows:
  ```powershell
  winget validate --manifest packaging\winget
  ```
- [ ] Fork `microsoft/winget-pkgs` and copy manifests to `manifests/y/Yingzhongshuoqi/WardCage/0.5.0/`, or run:
  ```powershell
  wingetcreate update Yingzhongshuoqi.WardCage --version 0.5.0 --urls `
    https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.5.0/wardcage_v0.5.0_windows_amd64.exe `
    https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.5.0/wardcage_v0.5.0_windows_arm64.exe
  ```

---

## 2. Developer Registries & Marketplaces

### 2.1 npm (`wardcage` + `@wardcage/cli-*`)
- [ ] Run `node packaging/npm/sync-version.mjs --version 0.5.0`.
- [ ] Populate `bin/wardcage(.exe)` inside the 6 generated `@wardcage/cli-<os>-<arch>` directories from `packaging/npm/platform-template/package.json`.
- [ ] Publish the 6 `@wardcage/cli-*` packages first, then publish `packaging/npm/wardcage` (`--provenance`).
- [ ] Smoke-test: `npx wardcage@0.5.0 scan --card`

### 2.2 PyPI (`wardcage` for `uvx wardcage scan`)
- [ ] Build all 6 platform wheels via `python3 packaging/pypi/build_wheels.py --version 0.5.0 --dist-dir dist`.
- [ ] Publish `.whl` files via PyPI Trusted Publishing (OIDC) or `twine upload dist/wheels/*.whl`.
- [ ] Smoke-test: `uvx wardcage scan --card`

### 2.3 GitHub Marketplace (`action.yml`)
- [ ] Open the `v0.5.0` GitHub Release edit page -> check **"Publish this Action to the GitHub Marketplace"**.
- [ ] Primary Category: **Security** | Secondary Category: **Code quality**.
- [ ] Verify icon (`shield`) and color (`blue`) render cleanly.

### 2.4 Claude Code Plugin Marketplace
- [ ] Self-hosted Day-1 install works via `.claude-plugin/marketplace.json`:
  ```text
  /plugin marketplace add yingzhongshuoqi/wardcage
  /plugin install wardcage
  ```
- [ ] Submit `https://github.com/yingzhongshuoqi/wardcage` to `https://claude.ai/directory/manage` for official directory review.

### 2.5 Glama (`glama.ai`) & Awesome Lists
- [ ] Sign in to `glama.ai/mcp/servers` via GitHub OAuth and submit `yingzhongshuoqi/wardcage`.
- **Copy-Ready Description**:
  > WardCage is a pure-Go (`CGO_ENABLED=0`) local zero-trust MCP security gateway and config scanner for AI coding agents (Claude Code, Cursor, Codex CLI, VS Code, Windsurf, OpenCode, Antigravity, Hermes). It audits local configs for plaintext secrets, broad workspace mounts, and Lethal Trifecta combinations (`scan --card`), pins tool definitions with RFC 8785 UTF-16 JCS (`trust --diff`), fences untrusted outputs (`[MCP_UNTRUSTED_DATA ...]`) with dynamic taint tracking, and logs calls to a hash-chained SQLite WAL ledger.
- **Key Features (3–6 bullets)**:
  - Read-only config audit across 9 AI coding clients with Lethal Trifecta detection and SARIF 2.1.0 output
  - RFC 8785 UTF-16 JCS tool pinning and semantic rug-pull diffing
  - 3-tier dynamic taint tracking & neutral context fencing (`[MCP_UNTRUSTED_DATA ...]`)
  - OS-native sandboxing (`openat2`/Landlock on Linux, `JobObject`/reparse checks on Windows) with optional Docker mode
  - Reversible transactional client wrapping (`setup` / `rollback`) and native IDE hooks
- [ ] Once Glama listing is live, open an alphabetical PR to `punkpeye/awesome-mcp-servers` under **Security** / **Proxies & Gateways**.

### 2.6 PulseMCP (`pulsemcp.com`)
- [ ] Submit via `pulsemcp.com` directory / newsletter submission form.
- **Copy-Ready Pitch**:
  > **WardCage (`v0.5.0`) — Pure-Go Local Zero-Trust MCP Gateway & Config Scanner (Apache-2.0)**
  > WardCage is a single-binary (`CGO_ENABLED=0`, 5 direct deps, `18.77 MiB` wrap RSS) local MCP gateway and 9-client config scanner. Run `npx wardcage scan --card` or `uvx wardcage scan --card` without Docker, try `wardcage demo` offline without touching real configs, and protect STDIO + Streamable HTTP servers with RFC 8785 JCS pinning, 3-tier taint tracking, and a hash-chained SQLite audit ledger.

---

## 3. Community Launch Drafts (Copy-Ready)

### 3.1 Hacker News (`Show HN`)
- **Title**:
  > `Show HN: WardCage – A local zero-trust MCP gateway & config scanner in pure Go (no Docker)`
- **Author Comment**:
  ```text
  Hi HN, I built WardCage (https://github.com/yingzhongshuoqi/wardcage, Apache-2.0) to put a local zero-trust boundary in front of MCP servers used by Claude Code, Cursor, Codex, VS Code, Windsurf, OpenCode, Antigravity, and Hermes.

  Most developers run local `npx`/`uvx` STDIO MCP servers from IDE JSON/TOML files and don't want Docker Desktop idling just to guard filesystem or git tools. WardCage compiles to a static CGO_ENABLED=0 Go binary with 5 direct external dependencies (enforced by a compile-time import gate) and runs at ~18.8 MiB RSS for `wrap` and ~22.1 MiB RSS for `daemon`.

  What it does:
  1. Read-only config audit (`wardcage scan --card` / `--format sarif`): flags plaintext secrets, broad root/home mounts, unwrapped servers, and "Lethal Trifecta" combinations (private data + untrusted ingestion + exfil sink).
  2. Reversible setup (`wardcage setup` / `rollback`): updates JSON/JSONC/TOML client configs with SHA-256 snapshots and injects Claude Code / Cursor hooks without overwriting hand-written configs.
  3. Proxy pipeline (`wardcage wrap` / `proxy`): pins tool definitions with RFC 8785 UTF-16 JCS (`-32010 DRIFT_BLOCKED`), scans for hidden Unicode/Cf poisoning, tracks 3-tier session taint, redacts outbound secrets, and routes risky calls to a localhost anti-ASI09 approval console.

  You can try it offline without touching real configs (`wardcage demo` or `npx wardcage scan --card`). On `windows/amd64` (`go1.23.6`, `CGO_ENABLED=0`, non-`-race`), low-risk proxy overhead is 5.2 µs at P95, CLI cold start is 17.03 ms median, and peak ramp throughput hits 21,961.7 RPS at conc=100.

  Boundaries: OS isolation uses `openat2` + Landlock on Linux and `JobObject` + reparse-point verification on Windows; untrusted black-box servers should still run under `sandbox.mode: "docker"`. Happy to answer questions on JCS pinning, Windows junction checks, or the test harness.
  ```

### 3.2 Reddit (`r/ClaudeAI`, `r/cursor`)
- **Title**:
  > `I built a single-binary Go firewall & read-only config scanner for Claude Code / Cursor MCP servers (reversible setup + offline demo)`
- **Body**:
  ```text
  If you wire multiple MCP servers into `.claude.json` or `.cursor/mcp.json`, it is easy to leave plaintext tokens in config files, mount `~` or `/`, or combine private data + untrusted web/GitHub input + an execution/exfil sink (the "Lethal Trifecta").

  I built **WardCage** (Apache-2.0, pure Go, no Docker required) to audit and guard local MCP configs:

  - **3-second read-only audit (touches nothing on disk):**
    `npx wardcage scan --card` (or `uvx wardcage scan --card` / `brew tap yingzhongshuoqi/tap && brew install wardcage`)
  - **Offline demo (zero changes to real configs):**
    `wardcage demo` — simulates a plaintext secret leak, a tool rug-pull diff (`trust --diff`), and a tainted exfil block.
  - **Reversible setup:**
    `wardcage setup` wraps configs with SHA-256 rollback snapshots (`wardcage rollback` restores byte-for-byte anytime).

  Repo: https://github.com/yingzhongshuoqi/wardcage
  Zero telemetry, 100% local. Feedback welcome.
  ```

### 3.3 Reddit (`r/netsec`)
- **Title**:
  > `WardCage (Apache-2.0): Defending MCP against RFC 8785 JCS rug-pulls, Unicode tag poisoning, symlink TOCTOU, and DNS rebinding in pure Go`
- **Body**:
  ```text
  Sharing WardCage (https://github.com/yingzhongshuoqi/wardcage), an open-source local zero-trust MCP gateway and config scanner built with `CGO_ENABLED=0` and 5 direct dependencies.

  Technical details for security review:
  - **Tool Pinning & Rug-Pull Detection**: Canonicalizes 9 tool fields using RFC 8785 UTF-16 JCS (`internal/scanner/jcs.go`) and supports Ed25519 signed policy bundles (`wardcage policy bundle/verify`) + `wardcage-pins.lock`.
  - **Unicode & Output Fencing**: Strips/flags Unicode Cf/variation-selector smuggling and wraps untrusted outputs in `[MCP_UNTRUSTED_DATA ...]` while enforcing 3-tier dynamic taint (`-32016`).
  - **Path & SSRF Hardening**: Linux `openat2` (`RESOLVE_NO_SYMLINKS`) / Windows two-stage NTFS junction verification, plus `net.Dialer.Control` IP pinning against DNS rebinding on Streamable HTTP upstreams and webhooks.
  - **Audit Ledger**: Hash-chained SQLite WAL ledger (`wardcage audit verify`) with segmented rotation (`audit_segments`).

  You can run the read-only scanner (`wardcage scan --card`), offline simulation (`wardcage demo`), or the 48-case adversarial test suite from source (`go test -v -count=1 -run TestM4_AdversarialHarness_48Cases_Pass5 ./test`). Threat model gaps or bypass reports are welcome.
  ```

### 3.4 V2EX (`/go/share`, `/go/programmer`)
- **Title**:
  > `[开源] WardCage v0.5.0：面向 Claude Code / Cursor / Codex 的纯 Go 本地 MCP 安全网关与配置体检工具`
- **Body**:
  ```text
  分享一个面向 AI Coding 工具（Claude Code、Cursor、Codex、Antigravity、Hermes）的本地零信任 MCP 安全网关：**WardCage**（Apache-2.0，纯 Go `CGO_ENABLED=0` 静态单二进制，仅 5 个直接外部依赖，不依赖 Docker，data plane `wrap` 内存实测约 18.77 MiB）。

  它主要解决本地接多套 `npx`/`uvx` MCP Server 时的几个实际问题：配置里残留明文 Key、工作区挂载过宽、上游工具描述静默篡改（Rug Pull），以及读入外部 Issue/网页后触发跨工具注入外泄（Lethal Trifecta）。

  几个常用入口：
  1. **只读配置体检（不写磁盘）**：`npx wardcage scan --card`（或 `uvx wardcage scan --card`），扫描本机 9 大客户端配置，输出脱敏评分卡片（不含路径、用户名和密钥原文）。
  2. **离线 3 幕演练**：`wardcage demo --lang zh`，纯内存模拟明文泄露、Rug Pull Diff 和污点阻断，不改任何本地配置。
  3. **可逆接入与回滚**：`wardcage setup` 生成独立 `~/.wardcage/managed.yaml` 并保存 SHA-256 快照，随时 `wardcage rollback` 还原或 `wardcage disable` 解除。
  4. **策略收敛与审计**：支持 `wardcage policy suggest/converge` 从观测收敛到 `strict` 白名单、Ed25519 策略包签名、`wardcage top` 终端监控与 SHA-256 哈希链审计验真。

  仓库：https://github.com/yingzhongshuoqi/wardcage
  默认零外连、零遥测，欢迎 Go 和安全方向的同学提 Issue 或拍砖。
  ```
