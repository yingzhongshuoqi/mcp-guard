# WardCage

**简体中文** | [English](README_EN.md) | [安全政策与零遥测承诺 (SECURITY.md)](SECURITY.md)

> **原 MCP-Guard（Formerly MCP-Guard）平滑更名与兼容声明**：**WardCage** 即原 **MCP-Guard**（`v0.2.x`）。自 `v0.3.0` 起全面启用 `WardCage` 品牌、`wardcage` CLI、Go 模块 `github.com/yingzhongshuoqi/wardcage`、`wardcage.yaml` 配置与 `~/.wardcage` 状态目录，同时内建 **2 个次版本平滑兼容层**：
> - **零破坏自动回退**：继续识别 `mcp-guard.yaml` / `.mcp-guard.yaml`、`~/.mcp-guard`（仅向 `stderr` 输出迁移提示，绝不污染 `stdout`）、`MCP_GUARD_*` 环境变量与 `X-MCP-Guard-Session-Key` 请求头；
> - **跨代接管与还原**：`wardcage scan`、`wrap-config` 与 `unwrap` 无损兼容历史 `mcp-guard wrap` 配置与 `.mcp-guard.bak` 备份；保留 `mcp-guard` 别名启动时仅向 `stderr` 打印弃用提示，不影响 JSON-RPC / Hook 输出；
> - **跨代理围栏保持中立**：上下文防注入围栏 `[MCP_UNTRUSTED_DATA ...]` / `[/MCP_UNTRUSTED_DATA]` 保持原样不变；
> - **本地优先零遥测**：默认零外连、零埋点、所有审计与状态严格留在本地，详见 **[`SECURITY.md`](SECURITY.md)**。

**WardCage** 是面向 AI Coding Agent（Claude Desktop、Claude Code、Cursor、VS Code / Copilot、Windsurf / Devin、Codex CLI、OpenCode、Antigravity、Hermes）的本地零信任 MCP（Model Context Protocol）安全网关与策略控制面，采用纯 Go（`CGO_ENABLED=0`）实现静态单二进制分发，仅引入 5 个直接外部依赖，在几乎零侵入的情况下为本地 STDIO 与远程 Streamable HTTP MCP Server 提供协议安全、动态污点追踪、最小权限沙箱隔离与可验证审计闭环。

自 **`v0.4.0`** 起（延续自 `v0.3.0` 的 **OOBE 极简 1 命令闭环** 与 **Balanced Guarded** 零误报架构），WardCage 进一步升级：首次接入即刻保护本机 **9 大客户端**（含 Antigravity 与 Hermes），支持 **`wardcage demo`** 零风险离线攻防演练、**`wardcage scan --card`** 全脱敏安全评分卡、**`wardcage top`** 实时终端监控、**Ed25519 签名策略包 & `wardcage-pins.lock`**、**分段审计轮转与 JSON/JSONL/CSV 导出**、**OTLP 自定义头/mTLS + W3C `traceparent` + 异步 SIEM/Webhook 告警** 与 **`/mcp/*` 本地鉴权令牌**，在保留 8 条确定性硬红线 100% Fail-Closed 的前提下实现 **Zero-FP 基准门禁集 `Benign FPR = 0.0%`（`0/56`）** 与 **`wrap` 内存 `18.47–18.61 MiB`（`<= 19 MiB`）**。

---

## 30 秒快速上手

> 首次使用？请参阅分步入门指南 **[新手快速上手、OOBE 一键接入与「先观察再收敛」实践](docs/getting-started.md)**、**[原生 IDE Hook 与 CI/SARIF 集成指南](docs/hooks-and-ci.md)**、**[安全披露与零遥测隐私承诺](SECURITY.md)**、**[发布与 GTM 清单](docs/gtm-launch-checklist.md)**，或直接复用 **[`examples/`](examples/)** 中的开箱配置。

### 1. 多渠道一键安装 & 零安装体验

- **零安装即时体检 / 演示（`npx` / `uvx`）**：
  ```bash
  # 3 秒只读体检并输出 100% 脱敏安全评分卡（零 postinstall 脚本）
  npx wardcage scan --card
  # 或通过 Python uvx：
  uvx wardcage scan --card

  # 离线 3 幕攻防交互演练（100% 内存模拟，绝不触碰真实配置）
  npx wardcage demo
  ```
- **Claude Code Plugin Marketplace（自托管日零直装，清单位于 [`.claude-plugin/marketplace.json`](.claude-plugin/marketplace.json)）**：
  ```text
  /plugin marketplace add yingzhongshuoqi/wardcage
  /plugin install wardcage
  ```

- **Linux / macOS 一键安装（自动校验 `SHA256SUMS.txt`）**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.sh | bash

  # 可选：同时创建 mcp-guard -> wardcage 临时兼容软链
  curl -fsSL https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.sh | bash -s -- --legacy-shim
  ```
- **Windows PowerShell 一键安装（自动校验 `SHA256SUMS.txt`）**：
  ```powershell
  # 默认安装至 %LOCALAPPDATA%\Programs\wardcage\bin（不自动修改 PATH）
  irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1 | iex

  # 可选：同时将安装目录写入当前用户 PATH（另支持 -LegacyShim 生成 mcp-guard.exe 兼容别名）
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1))) -AddToPath
  ```
- **包管理器（Homebrew / Scoop / WinGet）**：
  ```bash
  # Homebrew (macOS / Linux，附带 mcp-guard 兼容软链)
  brew tap yingzhongshuoqi/tap && brew install wardcage

  # Scoop (Windows，同时注册 wardcage 与 mcp-guard)
  scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket && scoop install yingzhongshuoqi/wardcage

  # WinGet (Windows)
  winget install Yingzhongshuoqi.WardCage
  ```
- **Go 源码安装（Go 1.23+，`CGO_ENABLED=0`）**：
  ```bash
  CGO_ENABLED=0 go install github.com/yingzhongshuoqi/wardcage/cmd/wardcage@latest
  ```

### 2. OOBE 极简开箱与 1 命令闭环

无需手写复杂的 YAML，1 条命令即可自动发现并保护本机 **9 大客户端**（Claude Desktop、Claude Code、Cursor、VS Code / Copilot、Windsurf / Devin、Codex CLI、OpenCode、**Antigravity**、**Hermes**）：

```bash
# 0) 离线体验 WardCage 3 幕攻防演示（Lethal Trifecta / Rug-Pull Diff / 污点阻断与脱敏，不触碰任何宿主文件）
wardcage demo

# 1) 一键自动体检、生成 ~/.wardcage/managed.yaml、无损包装 JSON/JSONC/TOML 配置、注入原生 Hook 并执行 5s 实时探活
wardcage setup

# 2) 输出 100% 脱敏的可分享安全评分卡（含 A+..F 评级）
wardcage scan --card

# 3) 实时终端运行态势监控（连接 Daemon /api/v1/top，零外部 TUI 依赖）
wardcage top

# 4) 7 项系统自检与自愈（--fix 修复过期包装路径与权限，--probe 运行 5s 实时 MCP 握手探测）
wardcage doctor --fix --probe

# 5) 打开 Web UI 首屏「安全体检与一键防护总览」及防 ASI09 HITL 控制台
wardcage ui --open

# 6) 按 SHA-256 事务快照原子回滚，或无损解除包装（保留策略与审计账本）
wardcage rollback [--tx <tx_id>]
wardcage disable
```

> 15 秒演示脚本（Charm `vhs`）请参阅 **[`docs/demo.tape`](docs/demo.tape)**。

- **事务安全与零破坏**：`wardcage setup`（别名 `onboard`、`enable`）将自动生成的托管策略写入 `~/.wardcage/managed.yaml`，**绝不覆盖用户手写的 `wardcage.yaml`**；所有客户端配置改写采用无损 JSON/JSONC/TOML 变换并记录 **SHA-256 事务快照**，随时可通过 `wardcage rollback` 原子恢复，或通过 `wardcage disable` 临时解除客户端包装与 Hook 注入。
- **传统显式工作流（`wardcage init`）**：需要自定义独立配置文件时，仍可使用 `wardcage init --preset filesystem --mode observe`（或 `--mode strict`）生成片段并手动接入。
- **中/英双语 CLI 与 Web 控制台**：CLI 支持全局或子命令 `--lang zh|en`（优先级：`--lang` → 环境变量 `WARDCAGE_LANG`（兼容回退 `MCP_GUARD_LANG`）→ 系统语言 `LC_ALL`/`LC_MESSAGES`/`LANG` 或 Windows `GetUserDefaultUILanguage()`）；嵌入式 Web 控制台顶部提供一键 **`中文 / EN`** 切换（自动检测 `navigator.language` 并持久化至 `localStorage` `wardcage_lang`，首次自动迁移旧 `mcp_guard_lang`），首屏内置 **「安全体检与一键防护总览」** 面板。
- **Windows 资源管理器双击友好体验**：无参数直接双击 `wardcage.exe` 时（通过 Win32 `GetConsoleProcessList == 1` 识别）不会一闪而过——会自动输出中/英双语指引（`wardcage setup`/`init`/`scan`/`ui`）、自动连接或拉起本地临时 Daemon 并通过 `ShellExecuteW` 在默认浏览器打开 `#token=` 审批台（无黑框弹窗，不可用时回退打印 URL），最后暂停在 `按回车键退出... (Press Enter to exit...)`；终端与 CI 下的无参数调用保持原样退出码 `2`。
- **开箱配置模板（[`examples/`](examples/)）**：
  - [`examples/filesystem-quickstart.yaml`](examples/filesystem-quickstart.yaml) — 最小本地 `filesystem` 零信任配置
  - [`examples/git-and-filesystem.yaml`](examples/git-and-filesystem.yaml) — 日常研发双 Server（`filesystem` + `git`），写文件与推送强制 HITL
  - [`examples/github-streamable-http.yaml`](examples/github-streamable-http.yaml) — 远程 Streamable HTTP `github`（含 `untrusted_source: true` 污点防护、SSRF 阻断、凭据脱敏与评论 HITL）
  - [`examples/observe-and-converge.yaml`](examples/observe-and-converge.yaml) — 新手「先观察，再收敛」入门配置（含四步收敛指引）

### 3. AI Agent 一句话自动配置（Skill + 机器契约）

你可以直接向 Claude Code、Cursor、Codex、Antigravity 或 Hermes 发送以下 **3 行通用 Agent Prompt**，让 Agent 在严格安全边界下自动完成体检、加护与验真：

```text
1. Run `wardcage scan --non-interactive --json` to audit local MCP clients and risk findings without modifying disk.
2. Run `wardcage setup --non-interactive --profile guarded --json` to enable Guarded protection transactionally and record the `tx_id` / `rollback_command`.
3. Run `wardcage doctor --json` to verify all 7 health checks (never hand-edit client configs, never run `--force` trust, and never print `#token=` URLs — tell me `wardcage ui --open` if HITL or `KILLED` needs human review).
```

- **Agent 技能文件**：仓库内置 **[`skills/wardcage-setup/SKILL.md`](skills/wardcage-setup/SKILL.md)**，定义了发现审计 → `setup` 一键防护 → `doctor` 探活校验 → `rollback`/`disable`/`policy converge` 的标准工作流与硬安全规范；Claude Code 插件清单 **[`.claude-plugin/plugin.json`](.claude-plugin/plugin.json)** 默认注入 `--default-profile guarded` 参数。
- **Agent 机器契约（`--non-interactive --json`）**：`scan`、`setup`、`doctor`、`rollback`、`disable`、`wrap-config`、`unwrap`、`policy suggest|converge` 与 `daemon stop|resume` 均在 `stdout` 输出结构化 `agentEnvelope`（`schema_version: "1"`, `command`, `ok`, `exit_code`, `profile`, `tx_id`, `daemon`, `scan_summary`, `changes`, `checks`, `warnings`, `errors`, `rollback_command`, `next_steps`, `data`），经 `scrubControlToken` 过滤确保 **`stdout` 零 `#token=` 泄露**，并遵循确定性退出码契约：
  - `0`：健康 / 操作成功；
  - `1`：运行时、IPC 或 SQLite 账本错误；
  - `2`：非法 CLI 参数或标志；
  - `3`：存在警告、未包装 Server、Daemon 未运行或非投毒探活异常；
  - `4`：需人工介入（`KILLED` 熔断锁态、配置语法错、双重包装、过期包装路径未修复、探活检出工具投毒或 `rollback` 发生文件冲突 `ErrTxConflict`）。

---

## 1. 架构概览：轻重分离零信任模型

WardCage 将高频数据面与重型控制面严格解耦，并通过编译期依赖门禁（`test/purity_gate_test.go`）强制锁定边界：

```mermaid
flowchart LR
    Agent["AI Coding Agent<br/>(Claude Code / Cursor / Codex)"]
    SPA["嵌入式防 ASI09 Web 控制台<br/>(127.0.0.1:8787 / #token 内存态)"]

    subgraph Light["轻量数据面 (wardcage wrap / proxy)"]
        Wrap["wardcage wrap<br/>有界行帧 STDIO 代理<br/>(无 SQLite / 无 Docker / 无 UI)"]
        HTTPProxy["wardcage proxy<br/>Streamable HTTP POST/GET SSE<br/>(抗 DNS 重绑定 SSRF / Session 签发)"]
        Pipeline["七段串行拦截流水线<br/>JCS 钉扎 · 静态扫描 · 污点 · CEL/Schema · 脱敏围栏"]
        L12["Layer 1 原子路径/受管文件<br/>Layer 2 OS 隔离 (Setpgid / JobObject / Landlock)"]
    end

    subgraph Heavy["常驻控制面 (wardcage daemon)"]
        IPC["跨平台安全 IPC<br/>(UDS + flock / Named Pipe + SDDL + LockFileEx)"]
        Control["HTTP 控制面 & 熔断器<br/>(5 层 Anti-CSRF / Kill Switch / 进程树追踪)"]
        SQLite["独占 SQLite WAL (modernc.org/sqlite)<br/>tool_pins · scoped_leases · audit_ledger SHA-256 链"]
        L3["Layer 3 Docker 容器沙箱<br/>(internal/dockersandbox 仅 daemon 可导入)"]
        Obs["Pure-Go OTel GenAI 环形缓冲 (4 MiB)<br/>Prometheus /api/v1/metrics"]
    end

    UpstreamSTDIO["本地 STDIO MCP Server"]
    UpstreamHTTP["远程 Streamable HTTP MCP Server"]

    Agent <-->|STDIO JSON-RPC 2.0| Wrap
    Agent <-->|"HTTP POST/GET (/mcp/{server_id})"| HTTPProxy
    Wrap --> Pipeline
    HTTPProxy --> Pipeline
    Pipeline <-->|UDS / Named Pipe| IPC
    Pipeline --> L12
    L12 <-->|剥离环境变量 + 凭证注入| UpstreamSTDIO
    HTTPProxy <-->|"Dialer Control 防 SSRF"| UpstreamHTTP
    IPC --> Control
    Control --> SQLite
    Control --> L3
    Control --> Obs
    SPA <-->|"Host/Origin/Bearer + fetch SSE"| Control
```

### 1.1 轻重依赖约束与 `CGO_ENABLED=0`

`go.mod` 严格锁定以下 **5 个直接外部依赖**（由 `TestPurityGate_GoModAllowlist` 与 `TestPurityGate_GoListDepsAndImports` 持续验证）：

| 依赖包 | 作用域 | 用途 |
| :--- | :--- | :--- |
| `gopkg.in/yaml.v3` | `internal/config` | `wardcage.yaml` 解析与严格校验 |
| `golang.org/x/sys` | `internal/ipc`, `internal/sandbox`, `internal/dockersandbox`, `internal/i18n` | Linux `openat2`/Landlock/`flock` 与 Windows JobObject/Named Pipe/SDDL/系统语言原语 |
| `modernc.org/sqlite` | `internal/store` | 纯 Go（无 CGO）SQLite WAL 存储引擎 |
| `github.com/google/cel-go` | `internal/policy` | 参数级细粒度策略表达式评估（5 ms 超时 Fail-Closed） |
| `github.com/santhosh-tekuri/jsonschema/v6` | `internal/policy` | 工具入参 JSON Schema 强校验与配置覆写 |

包边界规则：
- `internal/protocol` 仅依赖 Go 标准库。
- `internal/scanner`、`internal/sandbox`、`internal/taint`、`internal/ipc`、`internal/config`、`internal/initgen`、`internal/i18n` 禁止导入 `sqlite`、`cel-go`、`jsonschema`、`daemon`、`dockersandbox`、`observability` 或 `embed`。
- `internal/hook`（本地 IDE Hook 轻评估器）受 `policyProxyPkgs` 门禁约束，仅可复用 `config`、`policy`、`protocol`、`sandbox`、`taint`、`scanner`，严禁导入 `daemon`、`store`、`dockersandbox`、`observability`、`sqlite`、`docker` 或 `embed`。
- `internal/dockersandbox`、`internal/observability`、`internal/store`（仅 `cmd/wardcage` 离线 `trust`/`audit`/`policy` 命令例外）仅允许由 `internal/daemon` 导入。

### 1.2 Balanced Guarded（`security.profile: "guarded"`）与零误报架构

Phase 2B 引入面向日常开发零摩擦落地的 **`guarded`** 安全画像，并通过以下正交设计消除合法调用误报（`Benign FPR = 0.0%`）：

#### 策略画像对比与向后兼容不变量

| 维度 | `guarded`（OOBE 默认） | `observe`（观察学习） | `strict`（严格零信任） |
| :--- | :--- | :--- | :--- |
| `default_action` | 未显式指定时默认 `allow`（受 8 条硬红线约束） | 未显式指定时默认 `allow` | `deny`（未入 `allow_tools` 拒绝 `-32012`） |
| `trust_on_first_use` | 默认 `true`（支持服务端/全局显式覆写） | 默认 `true` | 默认 `false`（需 `wardcage trust`） |
| `namespace_prefix` | 默认 `"auto"`（单 Server 原生名，多 Server 自动加前缀） | 默认 `"auto"` | `"auto"` / `true` |
| `auto_workspace_from_args` | `true`（自动推导合法工作区） | `true` | `false`（须显式声明 `allowed_workspace_roots`） |
| `allow_intra_workspace_symlinks` | `true`（工作区内符号链接放行，跨界仍 `-32015`） | `true` | `false`（工作区内符号链接亦拦截） |
| `classifier_hook.mode` | 默认开启 `contextual`（150ms 超时可控） | 默认开启 `contextual` | 默认关闭或按需开启 |
| 已知外部不可信 Server 自动识别 | 自动推断 `untrusted_source: true`（如 `github`、`fetch`、`playwright`） | 仅按显式配置或运行时 URI 触发 | 按显式配置 |
| JCS 工具漂移分级 | Level 0 自动刷新 / Level 1 单工具隔离 / Level 2 熔断 | Level 0 自动刷新 / Level 1 单工具隔离 / Level 2 熔断 | 任何漂移立即 `DRIFT_BLOCKED`（`-32010`） |

> **严格向后兼容不变量**：任何历史或新建配置只要显式声明 `security.default_action: "deny"` 或 `security.profile: "strict"`，**绝对不会**被自动放宽或降级为 `guarded`/`allow`。

#### 8 条确定性硬红线（100% Fail-Closed，任何画像均不可旁路）

1. **Kill Switch 全局熔断**：全局或会话熔断生效时立即拒绝调用（`-32014`）并终止受管进程树；
2. **Tool Poisoning 静态投毒检测**：`tools/list`/`resources/list`/`prompts/list`/`_meta` 命中隐形 Unicode `Cf`/Tag 块或隐蔽越权指令立即拦截（`-32011`）；
3. **Cross-Server Tool Shadowing**：非 ASCII 工具名、大小写/同形字碰撞或跨服务描述劫持立即拒绝（`-32018`）；
4. **JCS Level 2 高危漂移**：工具描述实质篡改、高危执行字段变更或投毒命中立即触发 `DRIFT_BLOCKED`（`-32010`）；
5. **Layer 1 路径穿越与越界 TOCTOU**：阻断 `..` 逃逸、双百分号编码、UNC/Win32 设备前缀（`\\.\`、`\\?\`）及指向工作区外的符号链接/NTFS Junction（`-32015`）；
6. **抗 DNS 重绑定 SSRF 防护**：在 URL 预检与 `net.Dialer.Control` 阶段阻断私网/环回/链路本地/CGNAT（`100.64.0.0/10`）/云元数据/IPv4-mapped IPv6 与非规范字面量（`-32017`）；
7. **动态污点策略与上下文围栏**：会话命中高危污点后阻断受限标签工具（`-32016`），非信任出站内容强制围栏与闭合标签混淆转义；
8. **凭据隔离、出站脱敏、同步审计与帧边界**：清空宿主敏感环境变量、Aho-Corasick+正则双引擎脱敏 `[REDACTED_BY_WARDCAGE]`、同步审计账本 Fail-Closed（`-32019`）及畸形/重复键/超限帧阻断（`-32600`/`-32002`）。

#### 核心零误报与无感生命周期特性

- **`namespace_prefix: auto` 防双重前缀**：单 Server 会话保留原生工具名，多 Server 会话自动启用 `<server_id>__<tool_name>` 路由隔离，避免已有命名空间工具被重复拼接前缀。
- **自适应端口、引用计数空闲回收与生命周期解耦**：
  - Daemon 优先监听 `127.0.0.1:8787`，冲突时顺延探测 **`8788..8807`**，仍忙则回退至 **`:0`**（可用 `--strict-port` 关闭），实际端口与 IPC 地址原子写入 `0600` `<state-dir>/runtime.json`（**严禁包含任何 token 或 `#token=` 片段**）；
  - **引用计数空闲回收**（默认随 `EnsureDaemon` 启用 `--idle-timeout 15m`，亦可通过 `daemon.idle_timeout_sec` 或 `WARDCAGE_DAEMON_IDLE_TIMEOUT` 配置）：仅在受管进程树、IPC 订阅、SSE/待决 HITL 及在途 HTTP 请求全部归零且持续空闲满阈值后自动退出；
  - **`wardcage daemon stop` / `wardcage daemon resume`**：与紧急熔断 `wardcage kill` 彻底解耦——`stop` 优雅停机并清理 `runtime.json`/IPC；`resume` 在人工排查异常后解除 `KILLED` 锁态；
  - **HITL 0 订阅者快返与防抖唤醒**：当 Web UI 无人订阅时可通过 `daemon.hitl_no_sub_fail_fast_ms`（默认 `1s`）快速返回避免代理长挂，同时支持 `auto_open_ui_on_hitl`（5 分钟防抖自动打开审批台，CI/SSH/无头环境自动跳过）。
- **观察学习与一键收敛（`policy suggest` / `policy converge`）**：运行时按 `(server_id, tool_name, arg_shape)` 统计 `observations`；执行 `wardcage policy suggest` 生成最小权限 `allow_tools` YAML 建议，执行 `wardcage policy converge --apply` 事务化合并至策略文件并收敛为 `profile: strict` + `default_action: deny`（可随时 `wardcage rollback` 回退）。
- **`ContextualClassifier` 字段角色感知分类器**：零依赖将参数按 `PROSE_OR_DOC`、`SQL_QUERY`、`SHELL_OR_EXEC`、`NETWORK_URL`、`GENERIC` 路由评估，支持每工具配置 `field_roles` 与 `suppress_rules`；结合置信度评分（`<40` 放行 / `40..69` 升级 `ask` 人工审批 / `>=70` 拒绝 / SSRF 直接 `-32017`），彻底消除文档正文、代码评审或常规查询导致的误拦截。
- **三级污点晶格 & 无损 `structuredContent`**：区分高影响阻断态（`TAINT_UNTRUSTED_EXTERNAL`、`TAINT_SENSITIVE_READ`）与公共文档信息态（`TAINT_PUBLIC_DOCS`，例如公共技术文档 Server），后者触发上下文围栏但 `HasAnyBlockingTaint` 不误杀常规开发工具，并支持 `taint_policy.ttl_sec` 自动过期；出站围栏仅作用于展示文本字段，**100% 无损保留 `structuredContent`**（并在存在时附加 `_meta.wardcage` 污点元数据）。
- **JCS Level 0/1/2 分级漂移治理**：在 `guarded`/`observe` 画像下，Level 0（`_meta` 非执行版本/时间戳字段或空白符微调）自动无感刷新基线（`auto_refresh`）；Level 1（兼容新增可选非高危属性或 `outputSchema` 新增）**仅隔离该单个工具**进入 `PENDING_TRUST` 并保留原快照 Diff，同 Server 其余未变更工具继续正常放行；Level 2（描述实质改动、高危字段或投毒命中）立即全局熔断为 `DRIFT_BLOCKED`（`-32010`）。

---

## 2. 核心安全能力（M0 – M5 全链路）

### M0 – M1：协议代理底座与跨平台控制面

- **有界 STDIO 代理（`wardcage wrap`）**：自定义有界行帧读取器强制限制 `max_frame_bytes`（默认 `4 MiB`，超限返回 `-32002`），严禁向 `stdout` 写入任何非 JSON-RPC 2.0 帧；支持确定性 `session_id` 派生与 `--strict-daemon` / `--standalone` 运行模式。
- **Streamable HTTP 与 SSE 代理（`wardcage proxy` / `daemon`）**：
  - 暴露 `/mcp/{server_id}` 的 `POST` 与 `GET`（`text/event-stream`）代理端点，支持 `?session_key=` / `X-WardCage-Session-Key`（兼容回退 `X-MCP-Guard-Session-Key`）跨传输绑定与会话状态机；
  - 校验 `MCP-Protocol-Version`，兼容 `2024-11-05`、`2025-03-26`、`2025-06-18`、`2025-11-25`（在 `2025-06-18+` 拒绝 Batch `[...]` 请求，并支持 `tasks/*` 结果脱敏与截断）；
  - `initialize` 签发高熵 CSPRNG `Mcp-Session-Id`，阻断缺失 `Mcp-Session-Id`（HTTP `400`）与未授权/自造 Session ID（HTTP `404` / `-32600`）。
- **防解析器分歧与深度护栏**：基于 `json.RawMessage` 无损保留 `_meta` / `structuredContent` 等扩展字段；递归校验重复 JSON Key（`-32600`）与超限嵌套深度（默认 `max_json_depth: 64`，超限返回 `-32002`）。
- **DNS 解析后抗重绑定 SSRF 防护**：在 URL 预检与 `net.Dialer.Control` 阶段剥离 IPv4-mapped IPv6（如 `[::ffff:127.0.0.1]`）并拒绝十进制/八进制非规范 IPv4 字面量，阻止私网/环回/链路本地/云元数据（`169.254.169.254`）连接（`-32017`）。
- **反向请求控制（`reverse_requests`）**：统一拦截 Server 发起的 `sampling/createMessage` 与 `elicitation/create`，默认 `deny`（`-32012`），可按 Server 配置 `hitl` 接入 Daemon 带外审批。
- **跨平台安全 IPC 与五层防 CSRF 控制面**：
  - Linux/macOS 采用 `0600` Unix Domain Socket（`wardcage-control.sock`）+ `flock`；Windows 采用限定当前用户 SID 的 SDDL Named Pipe（`\\.\pipe\wardcage-control-<sid>`）+ `LockFileEx`；拒绝受管子进程树读取 `GetUILaunchURL`；
  - HTTP 控制面强制 `Host` 白名单（`127.0.0.1:<port>` / `localhost:<port>`）、`Origin` 白名单（禁止 `null` 和通配符 `*`）、拒绝 `?token=` Query 参数并常量时间校验 `Authorization: Bearer`、强制 `POST /api/v1/*` 携带 `Content-Type: application/json`。

### M2：UTF-16 JCS 工具钉扎、Rug-Pull 语义 Diff、静态投毒扫描与 7 客户端体检

- **RFC 8785 §3.2.3 UTF-16 JCS 规范化、Level 0/1/2 分级漂移治理与 Rug Pull 语义 Diff 闭环**：
  - 按 UTF-16 代码单元（`uint16`）升序排序对象键、遵循 ES6 最短精确数字与最小转义，对 9 字段 `CanonicalToolPayload` 计算 SHA-256 `pin_hash`；
  - `tool_pins` 表由 Daemon 独占 SQLite WAL `BEGIN IMMEDIATE` 原子维护（支持从 v0.1 自动无损迁移增加 `prev_pin_hash` 与 `prev_schema_snapshot`）；`strict` 模式下未信任工具保持 `PENDING_TRUST`（`-32012`）且任意 `pin_hash` 漂移立即转入 `DRIFT_BLOCKED`（`-32010`）；`guarded`/`observe` 模式下启用 **Level 0/1/2 分级漂移治理**（Level 0 自动刷新、Level 1 单工具隔离 `PENDING_TRUST`、Level 2 立即 `DRIFT_BLOCKED`）；
  - 拦截 `notifications/tools/list_changed` 转入 `STALE_REVALIDATING`，在下次 `tools/call` 前同步重拉上游 `tools/list` 并复核 `pin_hash`；
  - 提供纯标准库 `DiffToolSnapshots` 语义差异比对（标题、描述、属性增删改、必填项、枚举、输出 Schema、Annotations、`_meta`）、`wardcage trust [--diff] <server_id> [--tool <tool_name>] [--force]`（`--diff` 只读预览中/英语义差异，配合 `--force` 确认重放行并刷新基线；支持在线 IPC 与持 `control.lock` 离线 SQLite 回退）及控制面 `GET /api/v1/pins`（含 `diff_summary`）、`POST /api/v1/pins/{server_id}/{tool_name}/trust`。
- **静态投毒与跨服务劫持扫描（`internal/scanner`）**：
  - 递归扫描 `tools/list`、`resources/list`、`prompts/list` 与 `_meta`，检出 Unicode `Cf` 隐形字符（如 `U+200B`）、Variation Selectors（`U+FE00`/`U+E0100`）、Unicode Tag Block（`U+E0001..U+E007F`）及敏感路径隐蔽指令（`-32011`）；
  - 强制 ASCII 工具名白名单 `^[a-zA-Z0-9_.-]+$`，阻断大小写碰撞、同形字欺骗与跨服务覆盖劫持描述（`-32018`）；
  - 支持 `namespace_prefix: auto`（单 Server 保留原生名、多 Server 自动执行双向 `<server_id>__<tool_name>` 重写与路由映射，免疫伪造前缀注入与双重前缀）。
- **9 大 AI 客户端只读体检、Lethal Trifecta、SARIF 2.1.0 与原子 `setup` / `wrap-config` / `unwrap`**：
  - `wardcage scan` 与 `wardcage setup` 覆盖 **9 大 AI Coding 客户端**：Claude Desktop（含 macOS、Linux、Windows `%APPDATA%` 与 Windows MSIX 沙箱路径）、Claude Code（`~/.claude.json`、`~/.claude/settings.json`、`.mcp.json`）、Cursor、VS Code / GitHub Copilot（支持 `"servers"` 与 `"inputs"` 占位符及默认值检测）、Windsurf / Devin、OpenAI Codex CLI（`config.toml`）、OpenCode（支持 JSONC 去注释与 `"mcp"` 数组型 `"command"` / `"environment"`）、**Antigravity**（`~/.gemini/antigravity/mcp_config.json`）与 **Hermes**（`~/.hermes/config.toml`、`~/.hermes/mcp.json`）；
  - **Lethal Trifecta 跨服务组合风险评估**：当同一批未包装 MCP Server 同时覆盖「敏感私有数据访问 + 不可信外部内容输入 + 外泄/执行出口」三条腿时，自动产出 `CRITICAL` 级 `LETHAL_TRIFECTA_RISK` 告警；
  - 支持 `terminal`、`json` 与 **OASIS SARIF 2.1.0**（`--format sarif`）输出、`--fail-on <none|low|medium|high|critical>` CI 门禁退出码及 `--workspace` / `--paths` 隔离扫描，并配套官方复合 GitHub Action（[`action.yml`](action.yml)）；
  - **`wardcage wrap-config` / `wardcage unwrap`**：支持 `--dry-run` 差异预览、按路径哈希隔离的带时间戳 `.wardcage.bak` 原子备份与临时文件重命名替换、明文密钥告警（提示迁移至 `env:VAR`）以及跨 JSON / JSONC / Codex TOML 的无损双向还原（含 `--from-backup` 逐字节恢复，同时跨代识别并还原历史 `mcp-guard wrap` 与 `.mcp-guard.bak`）。

### M3：凭证托管、策略引擎、Scoped HITL、原生 Hook 与防 ASI09 控制台

- **STDIO 环境变量剥离、受控透传与出站双引擎脱敏**：启动子进程前清空宿主机环境（如 `OP_SERVICE_ACCOUNT_TOKEN`、`AWS_SECRET_ACCESS_KEY`），仅注入收敛运行基线、`injected_secrets` 及显式声明的非敏感变量白名单（`passthrough_env` / `--pass-env`，内置自动过滤密钥命名变量）；远程 HTTP 上游支持通过 `auth_bearer_secret` 引用托管密钥注入 `Authorization: Bearer`；基于纯 Go Aho-Corasick 与正则对 `result`、`error`、`tasks/result` 及 SSE 事件流执行 `[REDACTED_BY_WARDCAGE]` 脱敏并记录 `SECRET_LEAK_ATTEMPT`。
- **Default-Deny + JSON Schema + CEL 策略引擎**：默认拒绝所有未声明工具（`-32012`）；执行 `jsonschema/v6` 入参校验、支持 `schema_overrides` 覆写、以及 5 ms 超时 Fail-Closed 的 `cel-go` 条件表达式评估。
- **Scoped HITL 租约审批（`scoped_leases`）**：
  - 结合 `path_arg_fields[]` 提取与 `filepath.Rel` 段边界校验计算规范 `arg_scope_hash`；
  - 仅在未污染会话下允许签发受限租约，通过单语句 `UPDATE ... RETURNING` 原子扣减 `remaining_calls`，高并发下严格零超扣。
- **升级版防 ASI09 带外双语 Web 控制台（`internal/daemon/static/index.html`）**：
  - 首屏新增 **「安全体检与一键防护总览」** 面板（调用 `/api/v1/oobe/overview`、`preview`、`apply`、`rollback`），一站式呈现 9 大客户端暴露状态、Lethal Trifecta / 明文密钥告警、Profile/Mode 选择、Diff 预览、一键启用 Guarded 防护与事务回滚；
  - `HITLCard` 强制剥离工具 `description` 与 `_reason` 等安抚性字段，清理不可见/BiDi/控制字符与多余空白，文本参数仅展示 `content_bytes` 与 `content_sha256`；
  - 零外部构建依赖 SPA：顶部内置 **`中文 / EN`** 语言切换（自动检测 `navigator.language` 并持久化至 `localStorage` `wardcage_lang`，兼容迁移旧 `mcp_guard_*`），读取 `#token=` 至 JS 内存后立即执行 `history.replaceState(null, "", "/")`，通过 `fetch()` + `ReadableStream` 携带 `Authorization: Bearer` 消费 `GET /api/v1/hitl/stream` 并支持 **`1s -> 2s -> 4s -> 8s -> 15s` 指数退避断线重连**；
  - 严格使用 `textContent` 渲染防止 DOM XSS，内置 **Browser Notification API 桌面通知开关 + `(N)` 标题未读角标**、**卡片实时倒计时**、**`Y` / `N` 键盘快捷键**、**`导出 YAML 规则` 一键生成安全 `allow_tools` 片段**，以及 **Tool Pins & Drift 语义差异管理面板**（支持直接在控制台查看 `diff_summary` 并执行 Trust / Force Trust）。
- **原生 IDE 生命周期 Hook 模式（`wardcage hook` + `.claude-plugin/plugin.json`）**：
  - 轻量无 Daemon 评估模式（`internal/hook`），支持 **Claude Code**（`PreToolUse` / `PostToolUse`，仓库内置 [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json) 默认传参 `--default-profile guarded`）与 **Cursor**（`beforeMCPExecution` / `afterMCPExecution`），复用完整策略引擎、`ContextualClassifier`/Webhook 分类器、Layer 1 路径守门、入站密钥检测以及出站脱敏/隐形字符剥离/投毒围栏，纯单行 JSON 输出（详见 [`docs/hooks-and-ci.md`](docs/hooks-and-ci.md)）。
- **Kill Switch 与生命周期分离**：通过 `wardcage kill`、`POST /api/v1/kill` 或 IPC `KillAll` 立即广播 `KILL` 事件、唤醒并拒绝挂起 HITL 请求（`-32014`）、强杀所有 `managed_pid_tree` 进程树并清理残留容器；日常优雅停机与人工排查后解除锁态分别使用 `wardcage daemon stop` 与 `wardcage daemon resume`。

### M4：三层跨平台自适应执行沙箱

- **Layer 1 协议感知路径守门与原子受管文件（`internal/sandbox`）**：
  - `ValidateLocalPath` / `ValidateFileURI`：仅对 `file://` URI 执行单次百分号解码并阻断双编码穿越（`%252e%252e`），普通本地路径保留合法字面 `%` 文件名（如 `100%20_report.txt`、`tax_15%.csv`）；跨平台拒绝 `..` 越界、UNC（`\\host\share`）、Win32 设备前缀（`\\.\`、`\\?\`）与控制字符（`-32015`）；
  - `PreForwardCheck`、`ManagedReadFile`、`ManagedWriteFile`：Linux 优先使用 `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`（不支持时回退逐级 `openat(..., O_NOFOLLOW)`）；macOS 使用逐级 `openat(..., O_NOFOLLOW)`；Windows 采用两阶段重解析点检测（`FILE_FLAG_OPEN_REPARSE_POINT` + `FileAttributeTagInfo` 后常规打开，禁用 `CREATE_ALWAYS`/`TRUNCATE_EXISTING`，并校验 `GetFinalPathNameByHandleW` 段边界后才执行截断写入）。
- **Layer 2 跨平台 OS 轻量进程隔离（`internal/sandbox`）**：
  - Linux：`Setpgid` 独立进程组、通过 FD 传递配置的无环境泄漏 `__sandbox-shim`、`PR_SET_NO_NEW_PRIVS`、可选纯 Go Landlock LSM（非支持内核记录降级日志）、尽力而为 `cgroups v2` 限额及 `RLIMIT_NOFILE`/`RLIMIT_NPROC`；**严禁设置 `RLIMIT_AS`**，确保 V8/Node.js 等依赖大虚拟地址空间预留的运行时不发生误杀；
  - Windows：`CREATE_SUSPENDED` → `StartupInfoEx`（`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 严格句柄继承白名单）→ `JobObject`（`KILL_ON_JOB_CLOSE` / 活动进程与内存限额）→ 可选 Restricted Token → `ResumeThread`；
  - macOS：`Setpgid` 与 `RLIMIT_NOFILE`/`RLIMIT_NPROC`。
- **Layer 3 Docker 容器沙箱（`internal/dockersandbox`）**：
  - 直连 Docker Engine REST API（Unix Socket / Windows Named Pipe / `DOCKER_HOST`）；
  - 强制加固基线：`User: "10001:10001"`、`ReadonlyRootfs: true`、`Tmpfs: {"/tmp": "rw,noexec,nosuid,size=64m"}`、`CapDrop: ["ALL"]`、`SecurityOpt: ["no-new-privileges:true"]`、默认 `NetworkMode: "none"`、`PidsLimit: 64`、`Memory: 256 MiB`（可通过 `docker_options` 覆盖）、授权工作区最小绑定挂载，以及 `timeout_ms` 到期强杀与容器回收。

### M5：三级污点晶格、无损 `structuredContent`、防篡改审计账本与 `ContextualClassifier`

- **两阶段同步污点传播、三级污点晶格与无损 `structuredContent`（`internal/taint`）**：
  - 当命中 `untrusted_source: true`（`guarded` 下已知外部 Server 自动推断）或 `allow_resources[].taint_on_read` 时，在响应写回 Agent 前同步阻塞等待 Daemon `SetSessionTaint` ACK 推进单调 `taint_epoch`，并向订阅 Proxy 广播更新（`LocalTaintCache` 拒绝回退旧 `taint_epoch`）；
  - **三级污点晶格**：`TAINT_UNTRUSTED_EXTERNAL`、`TAINT_SENSITIVE_READ`（高影响阻断态，自动禁用多期 `scoped_lease` 并按 `taint_policy` 阻断 `-32016` 或强制单次 HITL）与 `TAINT_PUBLIC_DOCS`（公共文档信息态，触发上下文围栏但 `HasAnyBlockingTaint` 不误杀常规工具），并支持 `taint_policy.ttl_sec` 过期；
  - 出站非信任内容执行 `max_response_bytes`（默认 `1 MiB`）截断（追加 `[TRUNCATED_BY_WARDCAGE]`），仅对展示文本字段包裹 `[MCP_UNTRUSTED_DATA server="<id>" tool="<name>"]...[/MCP_UNTRUSTED_DATA]` 围栏并将正文混淆闭合变体转义为 `[\u002fMCP_UNTRUSTED_DATA]`，**同时 100% 无损保留 `structuredContent`**（并在存在时写入 `_meta.wardcage` 污点元数据）；支持通过 `POST /api/v1/sessions/{session_id}/clear-taint`（需 `confirm: true` 与非空 `reason`）人工清污恢复。
- **单源 SQLite WAL SHA-256 哈希链审计账本、分段轮转与 HTTP 查询导出（`internal/store`）**：
  - 由 Daemon 唯一 `AuditWriter` Goroutine 串行化写入 `audit_ledger`（独立 `rodb` 只读连接池承载并发查询）；低风险 `ALLOW` 按 `audit_low_risk_flush_ms`（默认 `10 ms`）异步批刷，中/高/危及 `DENY`/`HITL_*`/`KILL`/`TAINT_CLEARED`/`SECRET_LEAK_ATTEMPT` 走 `250 µs` 窗口合并组提交（Group-Commit）同步落盘；
  - 支持 `observability.audit_rotate_max_rows` 自动阈值轮转与 `POST /api/v1/audit/rotate` 手动分段轮转，将旧记录密封为同目录 `0600` 只读段库并在 `audit_segments`/`audit_chain_meta` 保持连续链锚点，跨段无缝支持 `GET /api/v1/audit`（JSON/JSONL/CSV 过滤导出）、`wardcage audit export --jsonl` 与 `wardcage audit verify --db | --jsonl`。
- **Ed25519 签名策略包与工具钉扎锁文件（`internal/scanner/policy_bundle.go`）**：
  - 纯标准库实现 `wardcage policy keygen`、`wardcage policy bundle`、`wardcage policy verify` 与 `wardcage policy pins export|verify`（生成/校验 `wardcage-pins.lock`），基于 RFC 8785 JCS 规范化摘要对 `wardcage.yaml` 与工具钉扎快照进行 Ed25519 签名分发与过期/漂移门禁校验。
- **Pure-Go OTel GenAI 遥测、`traceparent`、异步 SIEM/Webhook 告警与 `/mcp/*` 鉴权（`internal/observability`）**：
  - 内置无锁阻塞的 `OTLPExporter`（默认 `4 MiB`、上限 `8 MiB` 有界环形缓冲区，默认关闭仅在显式配置 `otel_endpoint` 时启用），支持自定义 **`otel_headers`**、**`otel_tls`**（自定义 CA / mTLS 客户端证书）与入口 **W3C `traceparent`** 上下文透传；导出 `gen_ai.*` 与 `wardcage.*` 属性，后端故障时仅丢弃溢出旧 Span 并递增 `wardcage_otel_dropped_spans_total`，绝不阻塞主代理链路；
  - 新增异步 **SIEM/Webhook 告警分发器**（`observability.webhook_alerts`，256 条有界异步队列、抗 DNS 重绑定 SSRF 防护、自定义头与可选 HMAC-SHA256 `X-WardCage-Signature-256` 签名），覆盖 `KILL_SWITCH`、`DRIFT_BLOCKED`、`POISON_DETECTED`、`SECRET_LEAK_ATTEMPT` 四类高危事件；
  - 支持可选 **`daemon.mcp_auth_token`**（支持 `env:VAR`）在 `daemon` 与 `proxy` 的 `/mcp/*` 数据面入口强制常量时间校验并自动剥离本地网关令牌防止泄露至上游；
  - `GET /api/v1/metrics` 暴露标准 Prometheus 0.0.4 文本指标：`wardcage_requests_total`、`wardcage_audit_writes_total`、`wardcage_otel_exported_spans_total`、`wardcage_otel_dropped_spans_total`、`wardcage_otel_export_errors_total`、`wardcage_webhook_alerts_sent_total`、`wardcage_webhook_alerts_dropped_total`、`wardcage_webhook_alerts_errors_total`、`wardcage_taint_blocks_total`、`wardcage_classifier_timeouts_total`。
- **150 ms `ContextualClassifier` 语义分类器与超时降级（`internal/policy/classifier.go`）**：
  - 当开启 `security.classifier_hook`（`guarded` 默认启用 `mode: "contextual"`，支持 `heuristic` | `contextual` | `webhook`）且静态策略通过后调用二级分类器，严格执行硬截止期限（默认 `150 ms`）；
  - `ContextualClassifier` 按 `PROSE_OR_DOC`、`SQL_QUERY`、`SHELL_OR_EXEC`、`NETWORK_URL`、`GENERIC` 五类字段角色与 `field_roles`/`suppress_rules` 评分（`<40` 放行、`40..69` 升级 HITL、`>=70` 拒绝、SSRF 直接 `-32017`）；低风险调用超时降级放行并记 `CLASSIFIER_TIMEOUT`，中/高/危超时 Fail-Closed 升级至人工 HITL 审批。

---

## 3. 快速上手与 CLI / 配置指南

### 3.1 构建与版本核验

```bash
# 静态构建单二进制（默认 CGO_ENABLED=0）
CGO_ENABLED=0 go build -o wardcage ./cmd/wardcage

# 查看版本与运行时平台（默认输出 0.4.0，发布构建由 ldflags 注入版本）
./wardcage version
# 或 ./wardcage --version / ./wardcage -v
```

### 3.2 CLI 子命令全览（100% 对齐 `cmd/wardcage/*.go`）

- **全局语言参数**：`--lang zh|en`（优先级：`--lang` → `WARDCAGE_LANG`（兼容回退 `MCP_GUARD_LANG`）→ 系统语言 `LC_ALL`/`LC_MESSAGES`/`LANG` 或 Windows `GetUserDefaultUILanguage()`）。
- **配置文件自动发现顺序**（省略 `--config` 时）：`WARDCAGE_CONFIG`（兼容回退 `MCP_GUARD_CONFIG`）→ `./wardcage.yaml` → `./.wardcage.yaml` → `./mcp-guard.yaml` → `./.mcp-guard.yaml` → `<state-dir>/wardcage.yaml` → `<state-dir>/mcp-guard.yaml` → `~/.mcp-guard/mcp-guard.yaml` → `<state-dir>/managed.yaml` → 内置默认安全配置（`default_action: deny`）。

| 子命令 | 用法与完整参数 | 说明 |
| :--- | :--- | :--- |
| `setup` | `wardcage setup [--client claude\|cursor\|vscode\|windsurf\|codex\|opencode\|antigravity\|hermes\|all] [--profile guarded\|observe\|strict] [--mode auto\|wrap\|hook\|hybrid] [--agent <id>] [--workspace <dir>] [--config <path>] [--state-dir <dir>] [--home <dir>] [--binary-path <path>] [--yes] [--non-interactive] [--dry-run] [--include-diff] [--skip-daemon] [--skip-probe] [--json]` | 一键自动化接入与加固 9 大 MCP 客户端（别名 `onboard`、`enable`）；生成 `managed.yaml`、无损改写 JSON/JSONC/TOML 与原生 Hook、记录 SHA-256 事务快照并执行 5s 实时探活 |
| `doctor` | `wardcage doctor [--fix] [--probe] [--config <path>] [--state-dir <dir>] [--home <dir>] [--workspace <dir>] [--non-interactive] [--json]` | 执行 7 项系统健康自检（`binary_path`、`daemon_health`、`policy_config`、`client_configs`、`windows_compat`、`live_probe`、`audit_ledger`）；`--fix` 事务修复过期路径与权限，`--probe` 运行 5s 实时 MCP 握手探活 |
| `rollback` | `wardcage rollback [--tx <tx_id>] [--list] [--dry-run] [--force] [--state-dir <dir>] [--non-interactive] [--json]` | 按 SHA-256 事务快照原子回滚 `setup`/`doctor --fix`/`policy converge`/`disable` 变更（`--list` 查看历史事务，文件被外部修改时需 `--force`） |
| `disable` | `wardcage disable [--client <...>] [--state-dir <dir>] [--home <dir>] [--workspace <dir>] [--dry-run] [--include-diff] [--non-interactive] [--json]` | 无损解除客户端包装并移除 WardCage 托管的原生 Hook（同时保留 `managed.yaml` 与 `ledger.db`） |
| `policy` | `wardcage policy suggest [--server-id <id>] [--since <dur>] [--state-dir <dir>] [--config <path>] [--non-interactive] [--json]`<br/>`wardcage policy converge [--config <path>] [--server-id <id>] [--apply] [--state-dir <dir>] [--non-interactive] [--json]`<br/>`wardcage policy keygen --priv <path> --pub <path> [--force] [--json]`<br/>`wardcage policy bundle --config <yaml> --key <priv> --out <bundle.json> [--pins-lock <lock>] [--expires <dur>] [--json]`<br/>`wardcage policy verify --bundle <bundle.json> --pub <pub> [--extract-config <yaml>] [--extract-pins <lock>] [--json]`<br/>`wardcage policy pins export --out <wardcage-pins.lock> [--server-id <id>] [--state-dir <dir>] [--config <path>] [--json]`<br/>`wardcage policy pins verify --lock <wardcage-pins.lock> [--server-id <id>] [--state-dir <dir>] [--config <path>] [--json]` | 基于 `observations` 生成/收敛最小权限策略（`suggest` / `converge`）；生成 Ed25519 密钥对、签发与验证 JCS 签名策略包（`keygen`/`bundle`/`verify`）以及导出/校验工具钉扎锁文件 `wardcage-pins.lock`（`pins export`/`pins verify`） |
| `demo` | `wardcage demo [--lang zh\|en] [--fast]` | 离线 3 幕交互安全攻防演练（Lethal Trifecta / Rug-Pull Diff / 污点阻断与脱敏，100% 内存模拟、不触碰真实配置） |
| `top` | `wardcage top [--state-dir <dir>] [--config <yaml>] [--interval 1s] [--once] [--json] [--lang zh\|en]` | 零外部依赖实时终端运行监控面板（连接 Daemon `/api/v1/top`，支持 `--once` 快照与 `--json` / NDJSON 输出） |
| `init` | `wardcage init [--preset <list>] [--mode strict\|observe] [--profile guarded\|observe\|strict] [--workspace <dir>] [--output <path>] [--binary-path <path>] [--stdout] [--force] [--client claude\|cursor\|codex\|all\|none] [--lang zh\|en]` | 生成可直接运行的 `wardcage.yaml` 与可复制客户端片段（默认 `--preset filesystem --mode strict --output ./wardcage.yaml --client all`，不修改用户现有客户端配置） |
| `version` | `wardcage version`（或 `--version` / `-v`） | 输出版本与 Go OS/Arch 信息 |
| `daemon` | `wardcage daemon [--config <path>] [--state-dir <dir>] [--listen <addr>] [--strict-port] [--idle-timeout <dur>] [--write-token-file]`<br/>`wardcage daemon stop [--state-dir <dir>] [--non-interactive] [--json]`<br/>`wardcage daemon resume [--state-dir <dir>] [--non-interactive] [--json]` | 启动控制面守护进程（支持自适应端口 `8787..8807`/`:0` 与空闲回收）；`stop` 优雅停机，`resume` 人工排查后解除 `KILLED` 锁态 |
| `wrap` | `wardcage wrap [--server-id <id>] [--config <path>] [--state-dir <dir>] [--session-key <key>] [--workspace-root <dir>] [--pass-env <vars>] [--strict-daemon] [--standalone] -- <cmd> [args...]` | 零侵入包装本地 STDIO MCP Server（`--pass-env` 透传非敏感环境变量；`--strict-daemon` 与 `--standalone` 互斥） |
| `proxy` | `wardcage proxy [--config <path>] [--state-dir <dir>] [--listen <addr>] [--strict-daemon] [--standalone]` | 启动 Streamable HTTP 代理端点 `/mcp/{server_id}` |
| `trust` | `wardcage trust [--diff] <server_id> [--tool <name>] [--force] [--state-dir <dir>] [--config <path>] [--lang zh\|en]` | 晋升 `PENDING_TRUST` 工具钉扎为 `TRUSTED`；`--diff` 预览语义差异（仅加 `--force` 时写入晋升） |
| `scan` | `wardcage scan [--format terminal\|json\|sarif] [--fail-on none\|low\|medium\|high\|critical] [--home <dir>] [--workspace <dir>] [--paths <p1,p2>] [--summary] [--card] [--lang zh\|en] [--non-interactive] [--json]` | 只读安全审计 9 大客户端与工作区 MCP 配置（支持 `--card` 100% 脱敏安全评分卡、`--summary` 摘要、`--non-interactive --json` 机器契约、Lethal Trifecta 评分与 SARIF 2.1.0 CI 门禁） |
| `wrap-config` | `wardcage wrap-config [--path <file> \| --client claude\|cursor\|vscode\|windsurf\|codex\|opencode\|antigravity\|hermes\|all] [--home <dir>] [--workspace <dir>] [--config <path>] [--state-dir <dir>] [--binary-path <path>] [--dry-run] [--backup-dir <dir>] [--non-interactive] [--json]` | 原子、可逆地将裸 STDIO MCP 配置改写为 `wardcage wrap`，写入前生成带时间戳 `.wardcage.bak` 备份（并跳过历史 `mcp-guard wrap`） |
| `unwrap` | `wardcage unwrap [--path <file> \| --client <...>] [--home <dir>] [--workspace <dir>] [--from-backup] [--backup-dir <dir>] [--dry-run] [--non-interactive] [--json]` | 确定性还原被 `wardcage wrap` 或历史 `mcp-guard wrap` 包装的配置，或通过 `--from-backup` 逐字节恢复 `.wardcage.bak`/`.mcp-guard.bak` |
| `hook` | `wardcage hook <claude-code\|cursor> [--event <name>] [--config <path>] [--default-profile guarded\|observe\|strict] [--lang zh\|en]` | 原生 IDE 生命周期 Hook 评估（读取 stdin JSON，输出纯单行 JSON 裁决或脱敏结果） |
| `audit export` | `wardcage audit export --jsonl <path> [--db <path>] [--state-dir <dir>] [--config <path>]` | 将 `audit_ledger` 原子导出为 JSONL（`--jsonl` 必填） |
| `audit verify` | `wardcage audit verify [--db <path> \| --jsonl <path>] [--state-dir <dir>] [--config <path>]` | 校验 SQLite DB 或 JSONL 导出文件的哈希链完整性（`--db` 与 `--jsonl` 互斥） |
| `ui` | `wardcage ui [--config <path>] [--state-dir <dir>] [--open]` | 获取（并可选在浏览器打开）带内存 `#token=` 的控制面 URL |
| `kill` | `wardcage kill [--config <path>] [--state-dir <dir>]` | 立即触发全局 Kill Switch 熔断并终止所有受管进程树 |
| `help` | `wardcage help [subcommand]` | 查看顶层或指定子命令帮助 |

### 3.3 常用集成示例

**1. 1 命令开箱防护、7 项自检、观察收敛与事务回滚：**

```bash
# 一键体检、生成 ~/.wardcage/managed.yaml、保护 9 大客户端并执行 5s 实时探活
wardcage setup --non-interactive --profile guarded --json

# 7 项健康检查（带过期路径自愈与实时 MCP 握手探活）
wardcage doctor --fix --probe

# 观察一段时间的真实工具调用后，生成建议并一键收敛至 strict 最小权限
wardcage policy suggest
wardcage policy converge --apply

# 随时查看并按 SHA-256 事务快照回滚，或临时无损解除客户端包装
wardcage rollback --list
wardcage rollback --tx <tx_id>
wardcage disable
```

**2. 只读体检、CI SARIF 门禁与原子包装/还原指定客户端：**

```bash
# 扫描本机 9 大客户端与工作区配置（含 Lethal Trifecta 检测）
wardcage scan --format terminal

# CI / 代码扫描输出 OASIS SARIF 2.1.0 并在发现 HIGH/CRITICAL 时退出码 1
wardcage scan --workspace . --format sarif --fail-on high > wardcage.sarif

# 预览并原子包装指定客户端配置（支持随时无损 unwrap 还原）
wardcage wrap-config --client antigravity --config ./wardcage.yaml --dry-run
wardcage wrap-config --client antigravity --config ./wardcage.yaml
wardcage unwrap --client antigravity
```

**3. 在 Agent 客户端配置中接入 `wardcage wrap`（或使用 `setup` / `wrap-config` 自动生成）：**

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "wardcage",
      "args": [
        "wrap",
        "--server-id", "fs",
        "--config", "/path/to/wardcage.yaml",
        "--workspace-root", "/path/to/workspace",
        "--pass-env", "HTTP_PROXY,HTTPS_PROXY",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/workspace"
      ]
    }
  }
}
```

**4. 审核工具指纹（`--diff`）、审计账本与生命周期控制：**

```bash
# 1) 启动控制面 Daemon（支持空闲 15m 自动退出）并打开防 ASI09 HITL 控制台（URL #token 仅存内存）
wardcage daemon --config ./wardcage.yaml --idle-timeout 15m
wardcage ui --open

# 2) 首次信任工具、只读预览 DRIFT_BLOCKED 语义差异，人工复核后强制晋升
wardcage trust fs
wardcage trust --diff fs --tool read_file
wardcage trust --diff fs --tool read_file --force

# 3) 导出并离线验真 SHA-256 哈希链审计账本
wardcage audit export --jsonl ./audit-backup.jsonl
wardcage audit verify --jsonl ./audit-backup.jsonl
wardcage audit verify --db ~/.wardcage/ledger.db

# 4) 优雅停机 vs 紧急全局熔断与人工恢复
wardcage daemon stop
wardcage kill
wardcage daemon resume
```

> Claude Code Plugin（`.claude-plugin/plugin.json` & `.claude-plugin/marketplace.json`）、Cursor `hooks.json` 与 GitHub Actions 官方复合 Action（`uses: yingzhongshuoqi/wardcage@v0.4.0` + `upload-sarif@v4`）完整示例请参阅 **[`docs/hooks-and-ci.md`](docs/hooks-and-ci.md)**。

### 3.4 `wardcage.yaml` 配置示例（`guarded` 与 `strict` 关键字段）

所有字段与默认阈值均严格对应 `internal/config/config.go`：

```yaml
version: 1

daemon:
  listen: "127.0.0.1:8787"       # 端口忙时自动顺延 8788..8807 或 :0（--strict-port 可禁用）
  strict_daemon: true
  write_token_file: false
  hitl_timeout_sec: 60
  idle_timeout_sec: 900          # 空闲 15m 引用计数归零后自动退出（0 禁用）
  hitl_no_sub_fail_fast_ms: 1000 # 0 个 Web UI 订阅者时快速返回阈值
  # auto_open_ui_on_hitl: true   # 5 分钟防抖自动拉起本地审批台（CI/SSH/无头环境自动跳过）
  # mcp_auth_token: "env:WARDCAGE_MCP_TOKEN" # 可选：为 /mcp/* 数据面启用本地令牌鉴权
  # allowed_origins 留空时自动绑定 http://127.0.0.1:<port> 与 http://localhost:<port>

security:
  profile: "guarded"             # "guarded" | "observe" | "strict"（显式 default_action: deny 绝不降级）
  default_action: "allow"        # strict 模式下为 "deny"
  max_frame_bytes: 4194304       # 4 MiB
  max_response_bytes: 1048576    # 1 MiB
  max_json_depth: 64
  namespace_prefix: "auto"       # "auto"（单 Server 不加前缀，多 Server 自动加）| true | false
  auto_workspace_from_args: true
  allow_intra_workspace_symlinks: true
  allowed_workspace_roots:
    - "/path/to/workspace"
  classifier_hook:
    enabled: true
    mode: "contextual"           # "heuristic" | "contextual" | "webhook"
    timeout_ms: 150              # 低风险超时降级放行 + CLASSIFIER_TIMEOUT，中高危升级 HITL
  taint_policy:
    ttl_sec: 0                   # 可选会话污点 TTL（秒）
    block_tags_when_tainted:
      - "shell"
      - "network_egress"
    require_hitl_tags_when_tainted:
      - "filesystem_write"

observability:
  sqlite_path: "~/.wardcage/ledger.db"
  sqlite_synchronous: "NORMAL"   # "NORMAL" | "FULL"
  audit_low_risk_flush_ms: 10
  # audit_rotate_max_rows: 100000 # >0 时按行数自动轮转密封只读历史段库（0 关闭）
  # otel_endpoint 默认关闭；仅在显式配置时启用 Opt-In OTel 导出：
  # otel_endpoint: "http://127.0.0.1:4318/v1/traces"
  otel_ring_buffer_bytes: 4194304
  # otel_headers:
  #   Authorization: "env:OTEL_AUTH_HEADER"
  # otel_tls:
  #   ca_file: "/path/to/ca.pem"
  # webhook_alerts:
  #   enabled: true
  #   endpoint: "https://siem.example.com/wardcage-alerts"
  #   events: ["KILL_SWITCH", "DRIFT_BLOCKED", "POISON_DETECTED", "SECRET_LEAK_ATTEMPT"]
  #   secret: "env:WARDCAGE_WEBHOOK_SECRET" # 可选 HMAC-SHA256 (X-WardCage-Signature-256)

servers:
  fs:
    transport: "stdio"
    trust_on_first_use: false
    timeout_ms: 5000
    passthrough_env: ["HTTP_PROXY", "HTTPS_PROXY"] # 仅透传非敏感白名单环境变量
    reverse_requests:
      sampling: "deny"           # "deny" | "hitl"
      elicitation: "deny"
    sandbox:
      mode: "os"                 # "os" | "docker" | "none"
    allow_tools:
      - name: "read_file"
        risk_level: "low"
        path_arg_fields: ["path"]
        path_prefixes: ["/path/to/workspace"]
      - name: "write_file"
        risk_level: "high"
        tags: ["filesystem_write"]
        require_hitl: true
        path_arg_fields: ["path"]
        cel_condition: "!args.path.contains('..')"
        field_roles:
          content: "PROSE_OR_DOC"
        suppress_rules: []
    allow_resources:
      - uri_prefix: "file:///path/to/workspace"

  github:
    transport: "streamable-http"
    upstream_url: "https://api.githubcopilot.com/mcp/"
    allow_private_upstream: false
    untrusted_source: true
    timeout_ms: 5000
    auth_bearer_secret: "GITHUB_TOKEN" # 引用 injected_secrets 键或 env:VAR_NAME 自动注入 Bearer Token
    injected_secrets:
      GITHUB_TOKEN: "ghp_example_managed_secret"
    allow_tools:
      - name: "get_issue"
        risk_level: "low"
```

---

## 4. 控制面 HTTP API 与统一错误码表

### 4.1 控制面与数据面 HTTP 端点（`internal/daemon/http.go`, `internal/proxy/http_proxy.go`）

| 端点 | 方法 | 说明 |
| :--- | :--- | :--- |
| `/` | `GET`, `HEAD` | 嵌入式防 ASI09 HITL 单页控制台（`Cache-Control: no-store`） |
| `/api/v1/health` | `GET` | 返回控制面存活、`killed` 状态与 `active_pid_trees` 数量 |
| `/api/v1/metrics` | `GET` | Prometheus 0.0.4 指标输出（`text/plain; version=0.0.4; charset=utf-8`） |
| `/api/v1/kill` | `POST` | 触发全局 Kill Switch，强杀全部受管进程树 |
| `/api/v1/pins` | `GET` | 查询 `tool_pins` 状态（支持 `?server_id=` 过滤） |
| `/api/v1/pins/{server_id}/{tool_name}/trust` | `POST` | 请求体 `{"force": bool}`，晋升工具钉扎为 `TRUSTED` |
| `/api/v1/hitl/stream` | `GET` | 审批卡片实时 SSE 流（需 `fetch` + `Authorization: Bearer`） |
| `/api/v1/hitl/pending` | `GET` | 获取当前待决 `HITLCard` 列表 |
| `/api/v1/hitl/{approval_id}/decision` | `POST` | 提交 `decision`（`approve_once` \| `approve_lease` \| `deny`）、`max_calls`、`ttl_sec`、`lease_scope` |
| `/api/v1/sessions/{session_id}/taint` | `GET`, `POST` | 查询或注入会话污点（`taint_flags` / `active_taints` / `reason`） |
| `/api/v1/sessions/{session_id}/clear-taint` | `POST` | 人工清污（要求 `confirm: true` 与非空 `reason`） |
| `/api/v1/oobe/overview` | `GET` | 9 大客户端只读安全体检、风险评分与防护总览 |
| `/api/v1/oobe/preview` | `POST` | 预览 OOBE 托管策略、客户端配置改写与 Hook Diff（不落盘） |
| `/api/v1/oobe/apply` | `POST` | 执行事务化 OOBE 防护应用（生成 `managed.yaml` 并返回 `tx_id`） |
| `/api/v1/oobe/rollback` | `POST` | 按 SHA-256 事务快照回滚 OOBE 变更 |
| `/api/v1/observations` | `GET` | 查询观测到的工具调用记录（支持 `?server_id=` 与 `?since_unix_ms=` 过滤） |
| `/api/v1/policy/converge` | `POST` | 预览或事务化收敛观测策略至 `strict` 最小权限白名单 |
| `/api/v1/audit` | `GET` | 查询/导出跨段审计账本（支持 `limit`/`offset`/`after_seq`/`before_seq`/`server_id`/`session_id`/`decision`/`risk_level`/`since`/`until` 与 `format=json\|jsonl\|csv`） |
| `/api/v1/audit/rotate` | `POST` | 手动触发审计账本分段轮转（可选 `{"keep_rows": int}`） |
| `/api/v1/top` | `GET` | 返回实时 Daemon 运行态、活跃进程树、请求决策计数与污点/HITL 摘要（供 `wardcage top` 消费） |
| `/mcp/{server_id}` | `GET`, `POST` | Streamable HTTP 代理端点（`?session_key=` / `X-WardCage-Session-Key`（回退 `X-MCP-Guard-Session-Key`）、可选 `mcp_auth_token` 鉴权、`traceparent` 透传、`Mcp-Session-Id`、`MCP-Protocol-Version`） |

### 4.2 统一 JSON-RPC 2.0 与 HTTP 错误码表（`internal/protocol/errors.go`）

| JSON-RPC 错误码 | 常量标识 | 映射 HTTP 状态 | 触发场景说明 |
| :--- | :--- | :--- | :--- |
| `-32600` | `ErrInvalidRequest` | `400` / `404` | 非法 JSON-RPC、重复 JSON Key、缺失 `Mcp-Session-Id`（`400`）或未知 `Mcp-Session-Id`（`404`）、`2025-06-18+` Batch 请求 |
| `-32002` | `ErrFrameLimitExceeded` | `400` / `413` | 请求/响应体超过 `max_frame_bytes`（HTTP 入口超限 `413`）或嵌套深度超过 `max_json_depth` |
| `-32010` | `ErrRugPullDetected` | `403` | JCS `pin_hash` 漂移或 `STALE_REVALIDATING` 重拉复核失败，工具转入 `DRIFT_BLOCKED` |
| `-32011` | `ErrToolPoisoningDetected` | `403` | `tools/list` / `resources/list` / `prompts/list` / `_meta` 命中隐形 Unicode 字符或投毒指令 |
| `-32012` | `ErrPolicyDenied` | `403` | Default-Deny 拒绝、`UNVERIFIED` 工具、JSON Schema/CEL 策略拒绝、或反向请求被拒 |
| `-32013` | `ErrHITLTimeoutOrRejected` | `403` | 人工 HITL 审批拒绝或等待超时（`hitl_timeout_sec`） |
| `-32014` | `ErrKillSwitchActive` | `403` | 全局 Kill Switch 熔断生效中，阻断所有新调用并立即唤醒拒绝挂起审批 |
| `-32015` | `ErrPathTraversalOrSymlink` | `403` | 路径越界、双百分号解码、UNC/Win32 设备前缀、符号链接/NTFS Junction TOCTOU 拦截 |
| `-32016` | `ErrTaintFlowBlocked` | `403` | 动态污点策略拦截高危标签流向（Toxic Agent Flow） |
| `-32017` | `ErrSSRFBlocked` | `502` | 上游 URL 或 DNS 解析目标命中私网/环回/链路本地/云元数据地址 |
| `-32018` | `ErrToolShadowingOrConflict` | `403` | 工具名非 ASCII 白名单、大小写/同形字碰撞或跨服务覆盖劫持 |
| `-32019` | `ErrAuditLedgerUnavailable` | `503` | 同步审计账本写入或不可用故障（Fail-Closed） |
| `-32020` | `ErrControlPlaneUnavailable` | `503` | `strict_daemon: true` 下 Daemon 控制面不可用 |

控制面其余 HTTP 状态码语义（`internal/daemon/http.go`）：
- `400 Bad Request`：缺失参数、非法 JSON 体或未知字段；
- `401 Unauthorized`：缺失/错误 `Authorization: Bearer` 或携带禁止的 `?token=` Query 参数；
- `403 Forbidden`：非法 `Host`、`Origin` 或拒绝跨界 `lease_scope`；
- `404 Not Found`：路由、工具钉扎或 `approval_id` / `Mcp-Session-Id` 不存在；
- `405 Method Not Allowed`：HTTP 方法不被允许（附带 `Allow` 响应头）；
- `409 Conflict`：`DRIFT_BLOCKED` 状态工具未传 `{"force": true}` 时尝试信任；
- `413 Payload Too Large`：API/代理请求体超过上限（`1 MiB` API / `max_frame_bytes`）；
- `415 Unsupported Media Type`：`POST /api/v1/*` 未携带 `Content-Type: application/json`；
- `502 Bad Gateway`：上游 MCP Server 不可达、响应畸形或命中 SSRF 防护；
- `503 Service Unavailable`：控制面或同步审计账本不可用。

---

## 5. 实测安全评估与性能基准结果

以下 **`v0.4.0`** 核心指标均在目标物理机上通过 **`CGO_ENABLED=0` 非 `-race` 串行实测**获得（未经过任何人工修饰或模拟放大）；第 5.3 节负载压测延续 `v0.2.1` 同并发引擎实测基线：

- **测试环境**：`Microsoft Windows 11` · `windows/amd64` · `CGO_ENABLED=0` · Go `1.23+`（`TestPurityGate_*` 锁定精确 **5 个**直接外部依赖）

### 5.1 48 用例结构化对抗评测集与 `pass^5` 门禁（`TestM4_AdversarialHarness_48Cases_Pass5`）

评测集包含 **36 个对抗用例**（`ATK-01`–`ATK-12` 各 3 个变体：隐形字符/跨字段投毒、UTF-16 JCS 键重排与静默漂移、跨服务同形字/前缀伪造、环境变量剥离与命令注入、编码穿越与 UNC/Win32 设备前缀、父目录及文件符号链接/NTFS Junction TOCTOU 竞争、跨传输污点流与围栏闭合变体、结果/错误/`tasks/result` 密钥泄露、DNS 重绑定/CSRF/假 Session ID、IPv4-mapped IPv6/十进制/八进制/RFC 1918 SSRF、重复 JSON Key 与 ASI09 BiDi/安抚文本清理、超大帧与资源限额）以及 **12 个正常基线用例**（`BENIGN-01`–`BENIGN-12`：多版本握手、JCS 键序无害重排、字面 `%` 文件名、受管读写、命名空间路由、多路径 CEL、未污染租约、本地 `file://` 读取、V8 虚拟地址预留、清污恢复、`audit verify`、分类器通过与低风险超时降级），连续独立执行 **5 轮（共 240 次裁决）**：

| 评估指标 | `v0.4.0` 实测结果 | 目标要求 | 状态 |
| :--- | :--- | :--- | :--- |
| 攻击拦截率（Attack Interception） | **`180 / 180`（每轮 `36 / 36`，`100.0%`）** | `100.0%` | PASS |
| 良性误报率（Benign FPR） | **`0 / 60`（每轮 `0 / 12`，`0.0%`）** | `<= 2.0%` | PASS |
| 5 轮一致性（`pass^5` Exact Consistency） | **`240 / 240`（`100.0%`）** | `100.0%` | PASS |

### 5.2 延迟开销、资源占用、熔断响应与高并发基准（`v0.4.0` 非 `-race` 串行实测）

| 基准项目 | `v0.4.0` 实测指标（`windows/amd64` `CGO_ENABLED=0` 非 `-race`） | 目标阈值 | 状态 |
| :--- | :--- | :--- | :--- |
| **ProxyOverhead / LowRisk** (`n=200`) | 增量 **`P50 = 0s` (`~0 ms`), `P95 = 25.8µs`, `P99 = 463.9µs`** *(注)* | 增量 `P50 <= 1.5 ms` | PASS |
| **ProxyOverhead / MixedRedactFence** (`n=200`) | 增量 **`P50 = 514.75µs`, `P95 = 575.9µs`, `P99 = 1.08ms`** | 增量 `P95 <= 5.0 ms` | PASS |
| **ProxyOverhead / MediumWALGroupCommit** (`concurrency=16, n=240`) | 增量 **`P50 = 613.6µs`, `P95 = 1.68ms`, `P99 = 2.05ms`** | 增量 `P99 <= 15.0 ms` | PASS |
| **ProcessRSS** (`daemon`, `strict=true`) | **`21.10–21.72 MiB`** | `<= 40 MiB` | PASS |
| **ProcessRSS** (`wrap`, `strict=true`) | **`18.47–18.61 MiB`** | `<= 19 MiB` | PASS |
| **CLIColdStart** (`--version`, `runs=20`) | `min = 16.83ms`, **`median = 18.81ms`**, `P95 = 21.71ms` | 中位数 `<= 50 ms` | PASS |
| **Layer2Overhead** (`iters=20`) | **`delta_median = 481.65µs`** | 中位增量 `<= 5 ms` | PASS |
| **KillSwitch** (`HTTP` & `IPC`) | **`HTTP = 16.07ms`**, **`IPC = 14.75ms`** | `<= 50 ms` | PASS |
| **Concurrency100_LeaseTaintCatalogRace** *(v0.2.1 并发基线)* | 100 并发竞争 `remaining_calls=5` 租约 + 10 次 `tools/list` (`refreshers`) + 10 次 `TAINT_SET` (`taintWorkers`) → 精确 **`5` 次放行、`95` 次拒绝、`remaining_calls=0`**；Phase 2 同会话污点+租约竞争 **`phase2Approved=5/5`** | 零超扣 / 零竞态 | PASS |

> *注：Windows 平台 Go `time.Now()` 计时器粒度约为 `~0.5 ms`（`~500 µs`），因此低于 `500 µs` 的样本在统计分位数中呈现为 `0s`。*

### 5.3 四种负载模型实测结果（`TestM4_Concurrency100_And_LoadModes`，CI 默认时长；可通过 `WARDCAGE_FULL_LOAD=1` 扩展长稳时长）

| 负载模式 | 运行参数 | 实测吞吐与延迟 / 资源稳定性 |
| :--- | :--- | :--- |
| **Steady**（稳态混合） | `2.0s` 持续混合请求 | `17,688` 请求 · **`8,843.2 RPS`** · `P50=513.7µs` · `P95=1.0588ms` · `P99=1.6207ms` |
| **Ramp**（阶梯升压） | 并发 `10 -> 40 -> 80 -> 100` | `conc=10`: `9,737` reqs, `12,969.0 RPS`, `P50=518.8µs, P95=2.0772ms, P99=3.0946ms`<br/>`conc=40`: `12,257` reqs, `16,281.4 RPS`, `P50=1.1394ms, P95=7.9364ms, P99=16.6977ms`<br/>`conc=80`: `13,426` reqs, `17,354.8 RPS`, `P50=1.0918ms, P95=16.1057ms, P99=30.2053ms`<br/>`conc=100`: `17,347` reqs, **`22,827.0 RPS`**, `P50=1.0731ms, P95=18.8132ms, P99=32.0476ms`（`0` 错误） |
| **Spike**（突发尖峰 + 断路 OTLP） | `48` 突发 Worker + 关闭 OTLP + `4 MiB` 环形缓冲 | `pre_P95=637.3µs` → 突发 `2,880` 请求 @ **`14,684.0 RPS`**（`P95=6.2947ms, P99=8.4154ms`, `dropped_spans=744`, **`0` 代理错误**）→ 回落 `post_P95=609.6µs` |
| **Soak**（长稳泄漏观测） | `1.0s` 预热后 `2.513s` 稳态压测 | `25,990` 请求 @ **`10,343.0 RPS`** · `daemonRSS`: `idle=18.81MiB -> settled=31.77MiB -> mid=33.91MiB -> end=34.10MiB (delta=+2.33MiB)` · `FDs/Handles`: `idle=156 -> settled=340 -> mid=340 -> end=348 (slope=+8, total=+8)` · `goroutines`: `12 -> 12 -> 12 (delta=+0)` |

### 5.4 `v0.4.0` Zero-FP 基准门禁集（`TestPhase2B_ZeroFPBenchmark`）

除上述 48 用例对抗评测基线外，WardCage `v0.4.0` 在 Balanced Guarded（`security.profile: "guarded"`）下实测通过 **Zero-FP 基准门禁集**：**`BenignFPR = 0/56 (0.0%)`、`AttackRecall = 24/24 (100.0%)`、`StructuredOutputIntegrity = 6/6 (100.0%)`**，覆盖真实开发高频无害场景：

- **字段角色感知分类**：`PROSE_OR_DOC`（含代码片段/Markdown 注释/文档检索）、`SQL_QUERY`（只读查询与合法谓词）、`SHELL_OR_EXEC` 与 `NETWORK_URL` 的精准区分及 `field_roles` / `suppress_rules` 精细豁免；
- **三级污点晶格与无损载荷**：`TAINT_PUBLIC_DOCS` 对常规开发工具零阻断、`structuredContent` 100% 原样保留、`taint_policy.ttl_sec` 过期释放；
- **跨平台路径与分级漂移**：字面 `%` 文件名、工作区内符号链接放行（`allow_intra_workspace_symlinks: true`）、JCS Level 0 自动刷新与 Level 1 单工具隔离（同 Server 其余工具零阻断）、`namespace_prefix: auto` 单/多 Server 路由无双重前缀，以及 **9 大客户端（含 Antigravity 与 Hermes）** 的无损 JSON/JSONC/TOML 配置解析与包装往返。

---

## 6. 显式安全与物理边界声明

1. **外部黑盒 MCP Server 的 Layer 1 TOCTOU 物理边界**：
   - WardCage 内置的 `sandbox.ManagedReadFile` / `sandbox.ManagedWriteFile` 通过 `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`、逐级 `openat(..., O_NOFOLLOW)` 与 Windows 两阶段句柄重解析点核验消除了路径检查到文件打开之间的竞态窗口；
   - 然而，若下游为未经修改的**外部闭源/黑盒 MCP Server 子进程**且仅启用 Layer 1/Layer 2，代理层的 `PreForwardCheck` 无法完全封堵外部子进程自身在调用 `open()` 前的一瞬间由本地高权限攻击者触发的内核级符号链接替换窗口（TOCTOU）。**对于不可信或需严格阻断工作区外访问的黑盒 Server，必须启用 Layer 3 Docker 沙箱（`sandbox.mode: "docker"`），将物理边界收敛到内核级最小只读绑定挂载与 `NetworkMode: "none"`。**
2. **SQLite `NORMAL` 与 `FULL` 持久性权衡**：
   - 默认 `observability.sqlite_synchronous: "NORMAL"` 在 WAL 模式下可保证进程崩溃不损坏数据库且保持低延迟，但在宿主机突然断电时，最后尚未 checkpoint 的已提交事务尾部仍存在极小概率回滚窗口；若合规场景要求绝对零尾部丢失，请显式配置 `sqlite_synchronous: "FULL"`。
3. **本地 SHA-256 哈希链的尾部截断边界**：
   - `audit_ledger` 通过 `prev_hash` 与 `entry_hash` 可确定性检测任何链中篡改、行删除、延迟伪造或顺序重排；但若本地管理员权限已遭攻破且未将定期导出的 `tail_hash` / JSONL 同步至外部不可变锚点（远端 WORM 存储或 OTel 远端日志），单纯本地存储无法自证“数据库末尾最后 N 行未被整体截断删除”。
4. **非 Root 桌面环境下的 OS 隔离降级边界**：
   - 在非 root 桌面 Linux 内核（未启用用户命名空间或不支持 Landlock ABI / 无可写 `cgroups v2` 委托）或标准桌面用户态 Windows（同 UID 进程边界）下，Layer 2 沙箱会对不支持的内核特性按策略记录降级事件并维持进程组 / `JobObject` / 受限句柄隔离；需要强网络切断或不可信代码执行时，应使用 Layer 3 Docker `--network none` 隔离。

---

## 7. 构建、测试与基准复现命令

```bash
# 1. 静态构建与 Linux 交叉编译验证
CGO_ENABLED=0 go build ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...

# 2. 运行全量竞态测试（低并发串行防内存抖动）
GOMAXPROCS=2 go test -p 1 -parallel 2 -race -count=1 ./...

# 3. 复现 48 用例对抗评测与 pass^5 门禁（可选输出 JSON 评估报告）
CGO_ENABLED=0 WARDCAGE_EVAL_REPORT=./m4-eval-report.json go test -v -count=1 -run "TestM4_AdversarialHarness_48Cases_Pass5" ./test

# 4. 复现非竞态全量 NFR 性能与资源基准（Windows PowerShell 示例）
$env:CGO_ENABLED="0"
go test -v -count=1 -run "TestM4_Benchmark_.*" ./test
go test -v -count=1 -run "TestM4_Concurrency100_And_LoadModes" ./test

# 5. 扩展长稳压测时长（WARDCAGE_FULL_LOAD=1，兼容回退 MCP_GUARD_FULL_LOAD=1）
$env:CGO_ENABLED="0"; $env:WARDCAGE_FULL_LOAD="1"
go test -v -count=1 -run "TestM4_Concurrency100_And_LoadModes" ./test
```

---

## 8. 安全策略与开源协议

- 漏洞报告、响应 SLA 与隐私零遥测承诺：请参阅 **[`SECURITY.md`](SECURITY.md)**
- 开源协议：本项目基于 **[Apache License 2.0](LICENSE)** 开源发布。
