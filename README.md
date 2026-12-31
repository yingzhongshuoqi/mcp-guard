# WardCage

**简体中文** | [English](README_EN.md) | [安全政策 (SECURITY.md)](SECURITY.md) | [Apache-2.0](LICENSE)

WardCage 是一个本地零信任 MCP（Model Context Protocol）安全网关与配置审计工具，用于阻止 AI Coding Agent 的工具投毒、路径越界、密钥泄漏与跨工具数据外泄。通过 `npx wardcage scan --card`（只读体检）或 `wardcage setup`（事务化接入）即可在本地运行，无需 Docker，默认零外连与零遥测。

---

## 核心能力

- **9 客户端只读体检与 SARIF**：扫描 Claude Desktop、Claude Code、Cursor、VS Code / Copilot、Windsurf / Devin、Codex CLI、OpenCode、Antigravity 与 Hermes 的 MCP 配置，识别明文密钥、过宽根目录、未包装服务与 Lethal Trifecta 组合风险，支持脱敏评分卡（`--card`）与 OASIS SARIF 2.1.0（[`action.yml`](action.yml)）。
- **可逆事务化接入（`setup` / `rollback`）**：自动生成 `~/.wardcage/managed.yaml`（不覆盖手写 `wardcage.yaml`），以 SHA-256 事务快照包装客户端配置并支持单命令原子回滚或解除（`disable`）。
- **RFC 8785 UTF-16 JCS 工具钉扎**：对工具名称、描述与 Schema 计算规范化 SHA-256 指纹，阻断静默篡改（Rug Pull，`DRIFT_BLOCKED`）；`guarded` / `observe` 模式下支持 Level 0 自动刷新、Level 1 单工具隔离与 `trust --diff` 语义比对。
- **三级污点晶格与中立围栏**：对不可信外部数据源输出附加 `[MCP_UNTRUSTED_DATA ...]` / `[/MCP_UNTRUSTED_DATA]` 围栏并转义伪造闭合标签，在保持 `structuredContent` 原始结构的同时阻断高危外泄路径（`-32016`）；公共文档态 `TAINT_PUBLIC_DOCS` 不误阻断常规开发工具。
- **本地防 ASI09 审批台**：高危工具调用路由至 `127.0.0.1` 本地 Web 控制台（URL `#token=` 仅存内存），剥离工具描述与安抚文本，展示参数字节数与 SHA-256 摘要，支持单次放行、限次租约与全局熔断（`wardcage kill`）。
- **纯 Go 静态单二进制**：`CGO_ENABLED=0`，精确锁定 5 个直接外部依赖，支持 OS 原生隔离（Linux `openat2` / Landlock、`Setpgid`；Windows `JobObject` / 重解析点核验）与可选 Layer 3 Docker 容器沙箱。

---

## 快速开始与安装

### 零安装体验（仅内存或只读，不修改真实配置）

```bash
# 3 秒只读体检并输出脱敏安全评分卡（零 postinstall 脚本）
npx wardcage scan --card
uvx wardcage scan --card

# 离线 3 幕攻防交互演示（不写入真实宿主配置）
npx wardcage demo
```

### 安装 `wardcage`

```bash
# Linux / macOS（自动校验 SHA256SUMS.txt）
curl -fsSL https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.sh | bash

# Homebrew (macOS / Linux)
brew tap yingzhongshuoqi/tap && brew install wardcage

# Scoop / WinGet (Windows)
scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket && scoop install yingzhongshuoqi/wardcage
winget install Yingzhongshuoqi.WardCage

# Go 源码安装（Go 1.23+, CGO_ENABLED=0）
CGO_ENABLED=0 go install github.com/yingzhongshuoqi/wardcage/cmd/wardcage@latest
```

Windows PowerShell 安装脚本（默认安装至 `%LOCALAPPDATA%\Programs\wardcage\bin`）：

```powershell
irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1 | iex
```

Claude Code Plugin Marketplace（清单位于 [`.claude-plugin/marketplace.json`](.claude-plugin/marketplace.json) 与 [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json)）：

```text
/plugin marketplace add yingzhongshuoqi/wardcage
/plugin install wardcage
```

### 一键接入与常用操作

```bash
wardcage setup --dry-run --include-diff   # 预览配置变更
wardcage setup                            # 启用 guarded 防护并运行 5s 实时探活
wardcage doctor --fix --probe             # 7 项健康检查与自愈
wardcage ui --open                        # 打开本地审批台（#token 仅存内存）
wardcage top                              # 终端实时监控面板
wardcage rollback --list                  # 查看快照并回滚
wardcage disable                          # 解除客户端包装（保留策略与审计账本）
```

> 使用 AI Coding Agent 时，也可让其按 [`skills/wardcage-setup/SKILL.md`](skills/wardcage-setup/SKILL.md) 执行非交互契约：`wardcage scan --non-interactive --json` → `wardcage setup --non-interactive --profile guarded --json` → `wardcage doctor --json`。

---

## 典型用法与配置

### 1. 「先观察，再收敛」与 CI 门禁

```bash
# 1) 生成自定义观察期配置（不修改现有客户端文件）
wardcage init --preset filesystem,git --mode observe --output ./wardcage.yaml

# 2) 基于真实调用观测生成最小权限建议并事务化收敛至 strict
wardcage policy suggest
wardcage policy converge --apply

# 3) 工作区隔离扫描并输出 SARIF 2.1.0（high/critical 失败退出）
wardcage scan --workspace . --format sarif --fail-on high > wardcage.sarif
```

GitHub Actions 示例（完整工作流与 Hook 配置见 [`docs/hooks-and-ci.md`](docs/hooks-and-ci.md)）：

```yaml
- uses: yingzhongshuoqi/wardcage@v0.5.0
  with:
    sarif-file: wardcage.sarif
    fail-on: high
    workspace: .
```

### 2. 最小 `wardcage.yaml` 示例

开箱模板见 [`examples/`](examples/)（[`filesystem-quickstart.yaml`](examples/filesystem-quickstart.yaml)、[`git-and-filesystem.yaml`](examples/git-and-filesystem.yaml)、[`github-streamable-http.yaml`](examples/github-streamable-http.yaml)、[`observe-and-converge.yaml`](examples/observe-and-converge.yaml)）：

```yaml
version: 1
daemon:
  listen: "127.0.0.1:8787"
  strict_daemon: true
  hitl_timeout_sec: 60
security:
  profile: "guarded"               # guarded | observe | strict（显式 deny/strict 绝不降级）
  namespace_prefix: "auto"
  allowed_workspace_roots: ["/path/to/workspace"]
  classifier_hook:
    enabled: true
    mode: "contextual"
    timeout_ms: 150
observability:
  sqlite_path: "~/.wardcage/ledger.db"
servers:
  fs:
    transport: "stdio"
    sandbox: { mode: "os" }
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

### 3. CLI 子命令速查（对齐 `cmd/wardcage/main.go`）

| 子命令 | 用途 |
| :--- | :--- |
| `setup` | 扫描并接入本机 9 大 MCP 客户端与 Hook（别名 `onboard`、`enable`） |
| `doctor` | 运行 7 项系统自检（`--fix` 修复包装路径与权限，`--probe` 5s 实时握手探活） |
| `rollback` | 按 SHA-256 事务快照原子回滚配置变更（`--list`、`--tx`、`--dry-run`、`--force`） |
| `disable` | 解除客户端包装与托管 Hook（保留策略与审计账本） |
| `policy` | 策略收敛与 Ed25519 签名包（`suggest` / `converge` / `keygen` / `bundle` / `verify` / `pins`） |
| `demo` | 离线 3 幕攻防交互演示（不触碰真实配置） |
| `top` | 连接 Daemon `/api/v1/top` 的实时终端运行监控 |
| `init` | 生成 `wardcage.yaml` 与客户端接入片段 |
| `version` | 输出版本号（`0.5.0`）与构建平台信息 |
| `daemon` | 启动或管理控制面守护进程（支持 `stop` / `resume`、`--strict-port`、`--idle-timeout`） |
| `wrap` | 包装本地 STDIO MCP Server（`--server-id`、`--pass-env`、`--strict-daemon`、`--standalone`） |
| `proxy` | 启动 Streamable HTTP 代理（`/mcp/{server_id}`） |
| `trust` | 晋升 `PENDING_TRUST` 工具指纹；`--diff` 预览语义差异，`--force` 确认漂移放行 |
| `scan` | 只读审计 9 客户端与工作区配置（`--card`、`--summary`、`--format sarif`、`--fail-on`） |
| `wrap-config` | 原子包装裸 STDIO 配置（生成 `.wardcage.bak` 备份，支持 `--dry-run`） |
| `unwrap` | 还原被 `wrap-config` 包装的客户端配置（支持 `--from-backup`） |
| `hook` | 原生 IDE 生命周期 Hook 评估模式（`claude-code` / `cursor`，纯 JSON 输出） |
| `audit` | 导出或验真防篡改 SQLite WAL SHA-256 哈希链审计账本（`export` / `verify`） |
| `ui` | 打印或打开带内存态 `#token=` 的本地控制面 URL |
| `kill` | 触发全局 Kill Switch 熔断并终止全部受管进程树 |
| `help` | 查看子命令详细参数（全局 `--lang zh\|en`） |

---

## 架构与安全边界

WardCage 将轻量数据面（`wrap` / `proxy` / `hook`）与常驻控制面（`daemon`）分离，并由 `test/purity_gate_test.go` 在编译期锁定依赖边界：

```mermaid
flowchart LR
    Agent["AI Agent"] <-->|"STDIO / Streamable HTTP"| Data["轻量数据面 (wrap / proxy)<br/>JCS · 污点 · CEL/Schema · 路径守门 · 脱敏围栏"]
    Data <-->|"UDS + flock / Named Pipe + SDDL"| Ctrl["控制面 (daemon)<br/>SQLite WAL · HITL · Kill Switch · OTel/Webhook"]
    Data <-->|"OS 隔离 / Dialer Control SSRF 防护"| Up["本地或远程 MCP Server / Docker 沙箱"]
```

- **精确 5 个直接外部依赖**：`gopkg.in/yaml.v3`、`golang.org/x/sys`、`modernc.org/sqlite`、`github.com/google/cel-go`、`github.com/santhosh-tekuri/jsonschema/v6`；`internal/protocol` 仅依赖 Go 标准库。
- **物理边界声明**：
  1. 外部闭源黑盒 STDIO 子进程仅启用 Layer 1/2 时，其自身 `open()` 调用前的内核级符号链接替换窗口（TOCTOU）需通过 `sandbox.mode: "docker"` 收敛至最小绑定挂载与 `--network none`。
  2. 默认 `sqlite_synchronous: "NORMAL"` 在宿主机突然断电时存在极小最后未 checkpoint 事务回滚窗口，高合规场景请设为 `"FULL"`。
  3. 仅本地保存 `ledger.db` 无法自证高权限被攻破后的末尾整段截断，建议定期导出或外送审计锚点。
  4. 非 root 桌面环境若不支持 Landlock 或无 `cgroups v2` 委托，Layer 2 将记录降级事件并维持进程组 / `JobObject` 隔离。

---

## `v0.5.0` 实测基准

以下数据均在 `windows/amd64`、`go1.23.6`、`CGO_ENABLED=0`（非 `-race`）下通过仓库测试套件串行实测得出：

| 测试项 | `v0.5.0` 实测结果 | 方法说明 |
| :--- | :--- | :--- |
| 48 例对抗评估（5 轮） | 拦截 **`180/180 (100.0%)`** · 误报 **`0/60 (0.0%)`** · `pass^5` **`240/240 (100.0%)`** | `TestM4_AdversarialHarness_48Cases_Pass5`（36 攻击 + 12 正常基线 × 5 轮） |
| Phase 2B 零误报基准（56 例） | 良性误报 **`0/56 (0.0%)`** · 配对攻击召回 **`24/24 (100.0%)`** · `structuredContent` 完整 **`6/6 (100.0%)`** | `TestPhase2B_ZeroFPBenchmark` |
| 代理增量延迟 `LowRisk` | delta **`P50 = 0s`**, **`P95 = 5.2 µs`**, **`P99 = 13.6 µs`**（`proxied P95 = 505.1 µs`） | `n=200`；Windows `time.Now()` 粒度约 `0.5 ms` |
| 代理增量延迟 `MixedRedactFence` | delta **`P50 = 0s`**, **`P95 = 998.9 µs`**, **`P99 = 1.00 ms`**（`proxied P95 = 1.50 ms`） | `n=200`（含脱敏与围栏） |
| 代理增量延迟 `MediumWALGroupCommit` | delta **`P50 = 502.1 µs`**, **`P95 = 1.00 ms`**, **`P99 = 5.4 µs`**（`proxied P99 = 3.00 ms`） | 16 并发、`n=240`、同步落盘组提交 |
| 进程内存占用（RSS） | `wrap`: **`18.77 MiB`**（155 handles）· `daemon`: **`22.12 MiB`**（210 handles） | `GOMEMLIMIT=32MiB`、50 CEL 规则 + WAL + 4 MiB OTel 缓冲 |
| CLI 冷启动 / Layer 2 / Kill Switch | 冷启动中位数 **`17.03 ms`** · Layer 2 `delta_median = 0s` · Kill Switch **`16.56 ms`** (IPC) / **`19.51 ms`** (HTTP) | `n=20`（`--version`）；Kill Switch 为 2 进程树 4 进程实测 |
| 高并发与负载模型 | 100 并发租约严格 **`5/95`** 零超扣 · `Steady` **`9,362.3 RPS`** · `Ramp` 峰值 **`21,961.7 RPS`**（`conc=100`） · `Spike` **`15,568.9 RPS`** · `Soak` **`11,836.6 RPS`**（FD 斜率 `+0`，goroutine `+0`） | `TestM4_Concurrency100_And_LoadModes` |

复现命令：

```powershell
$env:CGO_ENABLED='0'
go test -v -count=1 -run "TestM4_AdversarialHarness_48Cases_Pass5" ./test
go test -v -count=1 -run "TestPhase2B_ZeroFPBenchmark" ./test
go test -v -count=1 -run "TestM4_Benchmark_.*" ./test
go test -v -count=1 -run "TestM4_Concurrency100_And_LoadModes" ./test
```

---

## 文档导航与协议

- 入门与收敛指南：[`docs/getting-started.md`](docs/getting-started.md)
- IDE Hook 与 CI SARIF：[`docs/hooks-and-ci.md`](docs/hooks-and-ci.md)
- 演示脚本与发布清单：[`docs/demo.tape`](docs/demo.tape) · [`docs/gtm-launch-checklist.md`](docs/gtm-launch-checklist.md)
- 技术方案与测试蓝图：[`docs/design/02_WardCage详细技术方案.md`](docs/design/02_WardCage详细技术方案.md) · [`docs/design/03_测试场景与验收标准蓝图.md`](docs/design/03_测试场景与验收标准蓝图.md)
- 安全策略与开源协议：[`SECURITY.md`](SECURITY.md) · [`LICENSE`](LICENSE)
