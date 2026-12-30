# WardCage 新手快速上手指南

> **品牌更名与平滑过渡说明（原 MCP-Guard）**：**WardCage** 即原 **MCP-Guard**（`v0.2.x`）。自 `v0.3.0` 起统一启用 `wardcage` 命令、`wardcage.yaml` 配置与 `~/.wardcage` 状态目录，同时提供 **2 个次版本平滑兼容层**：既有 `mcp-guard.yaml`、`~/.mcp-guard`、`MCP_GUARD_*` 环境变量、历史 `mcp-guard wrap` 客户端配置及 `mcp-guard` 命令别名（含 `--legacy-shim` / `-LegacyShim`）均可无损兼容过渡。安全披露与零遥测隐私承诺请参阅 **[`SECURITY.md`](../SECURITY.md)**。

本指南帮助你用 **30 秒** 将本地或远程 MCP Server 接入 WardCage，并通过「先观察，再收敛」四步法，在零破坏的前提下平滑过渡到完整的本地零信任防护。

---

## 1. 30 秒快速上手

### 第一步：安装 `wardcage`（纯 Go 单二进制，零 CGO 依赖）

- **Linux / macOS 一键安装（自动校验 `SHA256SUMS.txt`）**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.sh | bash

  # 如需同时创建 mcp-guard -> wardcage 临时兼容软链（可选）：
  curl -fsSL https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.sh | bash -s -- --legacy-shim
  ```
  > 默认安装至 `~/.local/bin`，可通过环境变量 `WARDCAGE_INSTALL_DIR`（兼容回退 `MCP_GUARD_INSTALL_DIR`）与 `WARDCAGE_VERSION`（回退 `MCP_GUARD_VERSION`）覆盖安装路径或目标版本，也可设置 `WARDCAGE_LEGACY_SHIM=1` 生成兼容别名。

- **Windows PowerShell 一键安装（自动校验 `SHA256SUMS.txt`）**：
  ```powershell
  # 默认安装至 %LOCALAPPDATA%\Programs\wardcage\bin（不自动修改 PATH）
  irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1 | iex

  # 可选：同时将安装目录写入当前用户 PATH，并可选生成 mcp-guard.exe 兼容别名（-LegacyShim）
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1))) -AddToPath
  ```
  > 也支持 `-Version` 与 `-InstallDir`（或 `$env:WARDCAGE_INSTALL_DIR` / `$env:MCP_GUARD_INSTALL_DIR`）以及 `-LegacyShim` 参数。
  > **Windows 双击体验提示**：在资源管理器中无参数双击 `wardcage.exe` 时（通过 Win32 `GetConsoleProcessList == 1` 检测），程序不会一闪而过——会自动输出中/英双语快速指引（`wardcage init` / `scan` / `ui`）、自动连接或拉起本地临时 Daemon 并通过 `ShellExecuteW` 在默认浏览器打开带内存 `#token=` 的 Web 控制台（无黑框弹窗，不可用时回退打印 URL），最后暂停在 `按回车键退出... (Press Enter to exit...)`。终端或 CI 下无参数运行则保持标准帮助输出与退出码 `2`。

- **包管理器安装**：
  ```bash
  # Homebrew (macOS / Linux，自动附带 mcp-guard 兼容软链)
  brew tap yingzhongshuoqi/tap && brew install wardcage

  # Scoop (Windows，同时注册 wardcage 与 mcp-guard 命令)
  scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket && scoop install yingzhongshuoqi/wardcage

  # WinGet (Windows)
  winget install Yingzhongshuoqi.WardCage
  ```

- **Go 源码安装（Go 1.23+，`CGO_ENABLED=0`）**：
  ```bash
  CGO_ENABLED=0 go install github.com/yingzhongshuoqi/wardcage/cmd/wardcage@latest
  ```

> 更多原生 IDE Hook（Claude Code Plugin / Cursor `hooks.json`）与 GitHub Actions SARIF CI 集成请参阅 **[`docs/hooks-and-ci.md`](hooks-and-ci.md)**。

验证安装（当前版本 `0.3.0`；CLI 语言按 `--lang zh|en` → 环境变量 `WARDCAGE_LANG`（兼容回退 `MCP_GUARD_LANG`）→ 系统语言 `LC_ALL`/`LC_MESSAGES`/`LANG` 或 Windows `GetUserDefaultUILanguage()` 自动解析）：

```bash
wardcage version
wardcage --lang zh --help
```

### 第二步：30 秒生成最小安全配置与客户端片段

`wardcage init` **不会**自动修改你现有的 Claude Code / Cursor / Codex 配置文件，而是生成一份可直接运行的 `wardcage.yaml` 并在终端输出可直接复制的客户端接入片段（JSON `mcpServers` 与 Codex TOML `[mcp_servers.*]`）：

```bash
# 新手推荐：生成观察期配置（含完整路径守门、污点防护、写操作 HITL 与审计账本）
wardcage init --preset filesystem --mode observe

# 或生成默认严格零信任配置（strict），同时包含 filesystem 与 git
wardcage init --preset filesystem,git --mode strict
```

`wardcage init` 常用参数一览（与 `cmd/wardcage` 完全一致）：

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--preset <list>` | `filesystem` | 逗号分隔的预设组合，可选 `filesystem`、`git`、`github` 或 `all` |
| `--mode <strict\|observe>` | `strict` | `strict`（关闭自动信任、严格零信任）或 `observe`（开启 `trust_on_first_use: true` 并保留全部核心护栏与收敛注释） |
| `--workspace <dir>` | 当前目录 | 工作区根目录（自动规范化为跨平台正斜杠路径） |
| `--output <path>` | `./wardcage.yaml` | 配置文件输出路径；目标已存在时默认拒绝覆盖，需配合 `--force` |
| `--binary-path <path>` | 自动解析 | 覆盖生成客户端配置片段中使用的 `wardcage` 可执行文件路径 |
| `--stdout` | `false` | 仅将纯 YAML 配置输出到标准输出，不写文件 |
| `--force` | `false` | 允许覆盖已存在的 `--output` 文件 |
| `--client <target>` | `all` | 输出客户端接入片段目标：`claude` \| `cursor` \| `codex` \| `all` \| `none` |
| `--lang <zh\|en>` | 自动检测 | 覆盖生成 YAML 注释、片段标题与后续指引的显示语言 |

仓库 [`examples/`](../examples/) 目录也提供了 4 份开箱即用、经测试自动校验的配置模板：
- [`examples/filesystem-quickstart.yaml`](../examples/filesystem-quickstart.yaml)：最小本地 `filesystem` 零信任配置
- [`examples/git-and-filesystem.yaml`](../examples/git-and-filesystem.yaml)：日常研发双 Server（`filesystem` + `git`），`write_file` 与 `git_push` 强制 HITL
- [`examples/github-streamable-http.yaml`](../examples/github-streamable-http.yaml)：远程 Streamable HTTP `github`（含 `untrusted_source: true` 污点隔离、SSRF 防护、凭据脱敏与 `create_issue_comment` HITL）
- [`examples/observe-and-converge.yaml`](../examples/observe-and-converge.yaml)：新手「先观察，再收敛」入门配置（含四步收敛注释）

### 第三步：启动控制面并接入客户端（自动发现配置 & 一键安全包装）

1. 启动本地控制面守护进程（提供工具钉扎、HITL 审批台与防篡改审计账本）：
   ```bash
   wardcage daemon --config ./wardcage.yaml
   ```
   > **自动配置发现与老版本兼容**：省略 `--config` 时，`daemon`、`wrap`、`proxy` 与 `hook` 会按顺序自动发现配置：`WARDCAGE_CONFIG`（兼容回退 `MCP_GUARD_CONFIG`）→ `./wardcage.yaml` → `./.wardcage.yaml` → `./mcp-guard.yaml` → `./.mcp-guard.yaml` → `<state-dir>/wardcage.yaml` → `<state-dir>/mcp-guard.yaml` → `~/.mcp-guard/mcp-guard.yaml` → 内置默认安全配置；当 `~/.wardcage` 不存在而 `~/.mcp-guard` 存在时，自动回退读取老状态目录并向 `stderr` 输出清晰迁移提示（不污染 `stdout`）。
2. 打开本地防 ASI09 HITL 审批控制台（仅监听 `127.0.0.1`，`#token` 仅存内存，顶部支持 **`中文 / EN`** 切换、**桌面通知与 `(N)` 标题角标**、**卡片实时倒计时**、**`Y` / `N` 快捷键**、**断线指数退避自动重连**、**`导出 YAML 规则`** 以及 **Tool Pins & Drift 语义差异管理面板**）：
   ```bash
   wardcage ui --open
   ```
3. 将客户端配置接入 WardCage（任选以下两种方式之一）：
   - **方式 A（推荐）：`wardcage wrap-config` 原子包装**（先 `--dry-run` 预览，再自动生成带时间戳 `.wardcage.bak` 备份并改写配置，支持随时 `wardcage unwrap` 无损还原；同时跨代识别并兼容历史 `mcp-guard wrap` 与 `.mcp-guard.bak`）：
     ```bash
     wardcage wrap-config --client all --config ./wardcage.yaml --dry-run
     wardcage wrap-config --client all --config ./wardcage.yaml
     ```
   - **方式 B：手动粘贴 `wardcage init` 输出片段**：
     - **Claude Code / Cursor / VS Code / Windsurf / OpenCode**（JSON/JSONC）：使用 `wardcage wrap --server-id <id> --config <path> [--pass-env HTTP_PROXY] -- <原命令>` 包装本地 STDIO MCP Server；
     - **Codex CLI**（TOML `[mcp_servers.<id>]`）：同样使用 `wardcage wrap`；
     - **远程 Streamable HTTP Server**（如 GitHub）：可在 `wardcage.yaml` 中配置 `auth_bearer_secret` 自动注入受管 Bearer Token，启动 `wardcage proxy` 或直接连接 Daemon 的 `http://127.0.0.1:8787/mcp/<server_id>`。
   - **可选增强（原生 IDE Hook）**：搭配 [`docs/hooks-and-ci.md`](hooks-and-ci.md) 中的 `.claude-plugin/plugin.json` 或 Cursor `hooks.json` 使用 `wardcage hook claude-code|cursor`，对 IDE 侧工具调用提供毫秒级前后置拦截与脱敏。

---

## 2. 「先观察，再收敛」（Observe-then-Converge）四步落地法

### 为什么默认策略会主动拦截未知工具？

WardCage 默认启用 **`security.default_action: "deny"`** 与 **`trust_on_first_use: false`**。首次接入时，未列入 `allow_tools` 或尚未钉扎指纹的工具会返回 `-32012`，**这不是故障，而是刻意设计的零信任安全基线**：

1. **防范 Rug Pull（拉地毯投毒）**：第三方 MCP Server 更新后可能静默修改工具描述或参数定义，诱导 Agent 读取 `~/.ssh` 或外传密钥。只有在你显式信任（或首次锁定）RFC 8785 JCS SHA-256 指纹后，工具才能被放行；后续任何静默变更都会立刻触发 `-32010 DRIFT_BLOCKED`。
2. **最小权限面（Least Privilege）**：很多上游 MCP Server 暴露数十个高危工具，但日常只需要 3–5 个读写操作。Default-Deny 避免未审计的高危工具在后台被 Agent 误调。

### 四步平滑过渡流程

| 阶段 | 目标与命令 | 关键动作与产出 |
| :--- | :--- | :--- |
| **Step 1：体检现状** | `wardcage scan --format terminal`<br/>`wardcage scan --workspace . --format sarif --fail-on high` | 只读扫描本机 7 大客户端（Claude Desktop/Code、Cursor、VS Code/Copilot、Windsurf/Devin、Codex、OpenCode + Hermes）及工作区配置，检测明文密钥、过宽目录挂载、未纳管裸 Server 与 **Lethal Trifecta** 跨服务组合风险（支持 CI SARIF 2.1.0 门禁；兼容识别历史 `mcp-guard wrap` 配置）。 |
| **Step 2：观察期接入** | `wardcage init --preset filesystem,git --mode observe`<br/>`wardcage wrap-config --config ./wardcage.yaml` | 生成 `trust_on_first_use: true` 的 Starter 配置并原子包装客户端（保留 `.wardcage.bak` 备份）：首次见到的工具自动锁定指纹，同时**全程保留** Layer 1 路径边界、环境变量剥离（可配 `--pass-env` 透传非敏感变量）、密钥脱敏、污点隔离、写操作 HITL 与全量审计记录。 |
| **Step 3：复盘与信任** | `wardcage ui --open`<br/>`wardcage audit verify --db ~/.wardcage/ledger.db`<br/>`wardcage trust --diff <server_id>` | 运行 1–3 天后，在 Web 控制台或 `GET /api/v1/pins` 审查实际用到的工具清单（可直接在卡片点击 **`导出 YAML 规则`** 生成最小白名单），通过 `audit verify` 校验 SHA-256 审计账本；遇到漂移先用 `trust --diff` 只读预览语义差异，确认无异常后再显式审定。 |
| **Step 4：收敛至严格零信任** | 切换为 `strict`（或修改 `trust_on_first_use: false`） | 1. 将 `trust_on_first_use` 设为 `false`，新增工具必须 `wardcage trust`；<br/>2. 从 `allow_tools` 删除未使用的工具；<br/>3. 为写操作补充参数级 `cel_condition`（如禁止覆写 `.env`、禁止 `force: true`）；<br/>4. 对不可信外部黑盒 Server 启用 Layer 3 Docker 容器沙箱（`sandbox.mode: "docker"` + `network: "none"`）。 |

---

## 3. 首次运行常见错误码速查表

当 Agent 收到 WardCage 返回的 JSON-RPC 错误时，可根据错误码快速定位原因与处理方式：

| 错误码 | 常见标识 / 场景 | 触发原因 | 推荐处理方式 |
| :--- | :--- | :--- | :--- |
| **`-32012`** | `PENDING_TRUST` / `DENY` | 1. 工具尚未通过首次信任（`trust_on_first_use: false`）；<br/>2. 工具未写入 `servers.<id>.allow_tools`（Default-Deny）；<br/>3. 参数未通过 JSON Schema 或 `cel_condition` 校验；<br/>4. 触发了被禁止的反向请求（`sampling`/`elicitation`）。 | 1. 若是合法首次工具：执行 `wardcage trust <server_id>`（或指定 `--tool <name>`）；<br/>2. 若不在白名单：按需将其加入 `allow_tools` 并重启/重载；<br/>3. 若为 CEL/Schema 拦截：检查报错信息中的字段约束（如禁止写入 `.env` 或 `force=true`）。 |
| **`-32010`** | `DRIFT_BLOCKED` | 上游 MCP Server 的工具定义（名称、描述、Schema 等 9 字段 JCS 指纹）发生变更，疑似 Rug Pull 投毒或上游版本升级。 | 先执行 `wardcage trust --diff <server_id> --tool <name>`（或在 Web 控制台 Tool Pins 面板）查看语义差异报告，确认无隐藏指令后执行 `wardcage trust <server_id> --tool <name> --force` 刷新钉扎指纹。 |
| **`-32015`** | `PATH` 越界 / 符号链接拦截 | 工具路径参数超出 `allowed_workspace_roots` / `path_prefixes`，包含 `..`、双百分号编码、UNC/Win32 设备前缀（`\\.\`），或命中符号链接/NTFS Junction 指向工作区外部。 | 确认目标文件位于授权工作区内；若是新增合法项目目录，将其加入 `security.allowed_workspace_roots` 与对应工具的 `path_prefixes`。 |
| **`-32016`** | `TAINT` 动态污点流阻断 | 当前会话已读取标记为 `untrusted_source: true`（如 GitHub Issue/PR）或 `taint_on_read` 的不可信内容，随后 Agent 试图调用携带 `block_tags_when_tainted` 标签的高危工具（如 `shell`、`network_egress`）。 | 先检查上下文是否遭遇间接提示词注入；确认安全并需恢复高危操作时，通过控制面接口 `POST /api/v1/sessions/{session_id}/clear-taint`（需提供 `confirm: true` 与 `reason`）人工清污，或开启新会话。 |
| **`-32013`** | `HITL` 人工审批拒绝或超时 | 触发 `require_hitl: true`（或污点态强制单次审批）的高危调用在控制台被点击 **Deny**，或超过 `daemon.hitl_timeout_sec`（默认 `60` 秒）无人审批。 | 运行 `wardcage ui --open` 保持本地审批台打开并在超时前点击 **Approve Once**（未污染时可选 **Approve Lease**）；若需更长决策窗口，适当调大 `daemon.hitl_timeout_sec`。 |
| **`-32020`** | 控制面不可用 | 开启了 `daemon.strict_daemon: true`（默认），但本地 `wardcage daemon` 尚未启动或 `--state-dir` 与 `wrap`/`proxy` 不一致。 | 先执行 `wardcage daemon --config ./wardcage.yaml` 启动控制面，或核对两端 `--state-dir` 一致；离线临时调试可在 `wrap`/`proxy` 使用 `--standalone`。 |

更多完整协议错误码、HTTP 控制面 API 与安全边界说明，请参阅项目主页 [`README.md`](../README.md)（或英文版 [`README_EN.md`](../README_EN.md)）。
