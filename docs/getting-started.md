# WardCage 快速上手指南（v0.5.0）

安全披露规则与零遥测承诺见 [`SECURITY.md`](../SECURITY.md)。

本指南说明如何在本地通过 `wardcage setup` 或非交互式 Agent 命令启用 `security.profile: "guarded"` 防护，并在需要时通过 `wardcage policy converge` 收敛至 `strict` 白名单。

---

## 1. 安装与启用

### 第一步：安装 `wardcage`

- **Linux / macOS（自动校验 `SHA256SUMS.txt`）**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.sh | bash
  ```
  默认安装至 `~/.local/bin`，可通过 `WARDCAGE_INSTALL_DIR` 和 `WARDCAGE_VERSION` 覆盖安装路径或目标版本。

- **Windows PowerShell（自动校验 `SHA256SUMS.txt`）**：
  ```powershell
  # 默认安装至 %LOCALAPPDATA%\Programs\wardcage\bin（不修改 PATH）
  irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1 | iex

  # 追加至当前用户 PATH
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1))) -AddToPath
  ```
  支持 `-Version`、`-InstallDir` 以及环境变量 `WARDCAGE_INSTALL_DIR` / `WARDCAGE_VERSION`。
  在 Windows 资源管理器中无参数双击 `wardcage.exe` 时，程序会输出中英双语快速命令指引并尝试在默认浏览器打开本地 Web UI（不可用时回退打印 URL），最后等待回车退出；终端或 CI 下无参数运行则返回标准帮助信息与退出码 `2`。

- **包管理器安装**：
  ```bash
  # Homebrew (macOS / Linux)
  brew tap yingzhongshuoqi/tap && brew install wardcage

  # Scoop (Windows)
  scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket && scoop install yingzhongshuoqi/wardcage

  # WinGet (Windows)
  winget install Yingzhongshuoqi.WardCage
  ```

- **Go 源码安装（Go 1.23+，`CGO_ENABLED=0`）**：
  ```bash
  CGO_ENABLED=0 go install github.com/yingzhongshuoqi/wardcage/cmd/wardcage@latest
  ```

原生 IDE Hook 与 GitHub Actions SARIF CI 集成见 [`docs/hooks-and-ci.md`](hooks-and-ci.md)。

验证安装（当前版本 `0.5.0`；全局标志 `--lang zh|en`、`--no-color`、`-q`/`--quiet`、`--non-interactive` 可置于 `--` 前任意位置；CLI 语言按 `--lang` → `WARDCAGE_LANG` → 系统语言自动解析）：

```bash
wardcage version
wardcage --lang zh --help
wardcage completion zsh > _wardcage   # 支持 bash / zsh / fish / powershell
```

未知顶层子命令（拼写错误距离 `<= 2`）会自动给出 `Did you mean "..."?` 提示。

### 第二步：接入本地 MCP 客户端（`wardcage setup`）

`wardcage setup`（别名 `onboard`、`enable`）无需手写 YAML，会依次完成以下操作：
1. 只读扫描本机 8 大 MCP 客户端家族（`claude` [Claude Desktop & Claude Code]、`cursor`、`vscode` [VS Code / Copilot]、`windsurf` [Windsurf / Devin]、`codex`、`opencode`、`antigravity`、`hermes`）及工作区配置；
2. 生成或**增量合并** `~/.wardcage/managed.yaml`（默认 `profile: guarded`；不覆盖已有的手写 `wardcage.yaml`）：
   - 重跑 `wardcage setup` 时默认执行**增量合并**，保留已有 server 的 `allow_tools`、`cel_condition`、`injected_secrets`、`sandbox` 等手工定制与 YAML 注释，仅补充新发现的 `servers`、`allowed_workspace_roots` 与环境变量白名单；
   - 仅当显式传入 `--force-reset` 时，才从零覆写重置 `managed.yaml`；
   - 配置发现顺序：`WARDCAGE_CONFIG` → `./wardcage.yaml` → `./.wardcage.yaml` → `<state-dir>/wardcage.yaml` → `<state-dir>/managed.yaml` → 内置默认；
3. 改写 JSON / JSONC / TOML 配置（将裸 STDIO Server 包装为 `wardcage wrap`，并按需为 Claude Code / Cursor 合并保留注释与缩进的原生 Hook），同时生成 SHA-256 事务快照（返回 `tx_id`）：
   - 对远程 `streamable-http` Server **默认提示但不改写**原 `url`/`serverUrl`；
   - 显式传入 `--wrap-remote` 时改写为 `http://127.0.0.1:<port>/mcp/<server_id>`（默认端口 `8787`，遵循 `daemon.listen`），并在 `managed.yaml` 中记录原 `upstream_url`；执行 `wardcage disable` 或 `wardcage unwrap` 时确定性还原为原 `upstream_url`；
4. 启动或复用本地控制面 Daemon（自适应端口 `8787..8807`/`:0` + `runtime.json`，引用计数空闲 `15m` 自动回收）；
5. 执行有界实时 MCP `initialize` + `tools/list` 探活与投毒检测（`npx`/`uvx`/`bunx`/`pnpx` 等动态包启动器默认 `15s` 超时，其他命令 `5s`，可通过 `--probe-timeout <duration>` 覆盖）。

```bash
# 预览将要修改的客户端配置与 Diff（不落盘）
wardcage setup --dry-run --include-diff

# 启用 Balanced Guarded 防护（重跑自动增量合并；可加 --client cursor 限定单一客户端）
wardcage setup

# 同时将远程 streamable-http URL 代理至本地控制面网关（或传 --force-reset 重置策略）
wardcage setup --wrap-remote
```

### 第三步：自检、Web UI 与回滚

```bash
# 汇总 Daemon、生效配置、8 客户端保护度、待审批 HITL、污点会话与钉扎状态
wardcage status

# 运行 8 项系统自检（binary_path / daemon_health / policy_config / client_configs / windows_compat / live_probe / audit_ledger / env_reachability）
wardcage doctor
wardcage doctor --fix --probe   # --fix 修复过期包装路径与目录权限；--probe 执行实时握手探活

# 打开 Web UI，或在无头/SSH 终端直接监听并审批 HITL 请求
wardcage ui --open
wardcage hitl list
wardcage hitl watch             # 交互键：[y] 单次放行 / [l] 租约 / [n] 拒绝 / [k] 熔断
wardcage hitl approve <approval_id> [--max-calls 5 --ttl-sec 300]

# 查询或实时跟踪审计日志及拒绝原因（audit query 别名）
wardcage logs --limit 20
wardcage logs -f --decision DENY

# 热重载配置（同时触发已订阅的 wrap / proxy 刷新）
wardcage daemon reload

# 按事务原子回滚，或临时解除包装（保留 managed.yaml 与 ledger.db）
wardcage rollback --list
wardcage rollback [--tx <tx_id>]
wardcage disable
```

- **Daemon 生命周期与紧急熔断**：
  - 正常停机：`wardcage daemon stop`（退出并清理 `runtime.json` 与 IPC）；
  - 热加载配置：`wardcage daemon reload`（也支持 `POST /api/v1/reload` 或 Unix `SIGHUP`），校验新策略与 `extends` 链后原子切换，失败则保持原配置不变；
  - 紧急熔断与恢复：`wardcage kill` 触发全局熔断并终止受管进程树；排查确认安全后运行 `wardcage daemon resume` 解除 `KILLED` 状态。
- **自适应端口、无头 HITL 与 `HITL_REQUIRED` 告警**：默认绑定 `127.0.0.1:8787`，占用时自动探测 `8788..8807` 或回退 `:0`（`--strict-port` 可禁用），并写入无 token 的 `0600` `runtime.json`；无 Web UI 订阅者时可通过 `wardcage hitl watch` / `approve` / `deny` 或 `WARDCAGE_HITL_WAIT` 在 SSH/无头终端完成审批，`observability.webhook_alerts.events` 支持订阅 `"HITL_REQUIRED"` 事件。

---

## 2. AI Agent 非交互式接入（Skill + JSON 契约）

可将以下 3 条指令发送给 AI Agent（Claude Code、Cursor、Codex、Antigravity、Hermes 等），通过非交互式 JSON 契约完成接入与检查：

```text
1. Run `wardcage scan --non-interactive --json` and `wardcage status --non-interactive --json` to audit local MCP clients and protection status without modifying disk.
2. Run `wardcage setup --non-interactive --profile guarded --json` to enable Guarded protection transactionally (incremental merge by default; leave remote HTTP URLs untouched unless `--wrap-remote` is requested) and record the `tx_id` / `rollback_command`.
3. Run `wardcage doctor --json` and `wardcage policy validate --json` to verify all 8 health checks and policy compilation (never hand-edit client configs, never run `--force` trust or `taint clear --confirm`, and never print `#token=` URLs — tell me `wardcage ui --open` or `wardcage hitl watch` if HITL or `KILLED` needs human review).
```

- **Agent Skill 规范**：详见 [`skills/wardcage-setup/SKILL.md`](../skills/wardcage-setup/SKILL.md)，约束 Agent 禁止手动编辑 `.json`/`.jsonc`/`.toml` 配置、禁止擅自执行 `wardcage trust --force` 或清污、禁止泄露 `#token=` 控制面 URL。
- **Claude Code 插件默认值**：[`.claude-plugin/plugin.json`](../.claude-plugin/plugin.json) 在 `PreToolUse` / `PostToolUse` 中默认携带 `--default-profile guarded`。
- **`--non-interactive --json` 输出与退出码**：
  - `stdout` 仅输出结构化 `agentEnvelope`（`schema_version: "1"`, `command`, `ok`, `exit_code`, `tx_id`, `daemon`, `scan_summary`, `changes`, `checks`, `warnings`, `errors`, `rollback_command`, `next_steps`），内置正则脱敏防止 `stdout` 出现 `#token=`；
  - 确定性退出码：`0` = 健康/成功；`1` = 运行时/账本错误；`2` = 非法参数；`3` = 警告/未包装/Daemon 未运行/非投毒探活异常；`4` = 需人工介入（`KILLED` 锁态、配置语法错、双重包装、过期包装路径未修复、探活检出投毒或 `rollback` 文件冲突）。

---

## 3. 策略画像与「先观察再收敛」流程

### 3.1 `guarded` vs `observe` vs `strict`

| 配置项 | `guarded`（默认） | `observe`（观察模式） | `strict`（零信任白名单） |
| :--- | :--- | :--- | :--- |
| 默认动作 | 未显式指定时 `allow`（受 8 条硬红线保护） | 未显式指定时 `allow` | `deny`（未列 `allow_tools` 拒绝 `-32012`） |
| 自动信任（TOFU） | 默认 `true` | 默认 `true` | 默认 `false`（需 `wardcage trust`） |
| 命名空间前缀 | `"auto"`（单 Server 原生名，多 Server 自动加前缀） | `"auto"` | `"auto"` / `true` |
| 工作区内符号链接 | 允许（跨工作区仍 `-32015`） | 允许 | 禁止 |
| 上下文分类器 | 默认开启 `ContextualClassifier`（`PROSE_OR_DOC`/`CODE_OR_PATCH`/`SQL_QUERY`/`SHELL_OR_EXEC`/`NETWORK_URL`） | 默认开启 `ContextualClassifier` | 默认关闭 |
| JCS 工具漂移治理 | Level 0 自动刷新 / Level 1 单工具隔离 / Level 2 熔断 | Level 0 自动刷新 / Level 1 单工具隔离 / Level 2 熔断 | 任意漂移立即 `DRIFT_BLOCKED` |

显式配置了 `security.default_action: "deny"` 或 `security.profile: "strict"` 的文件不会被降级为 `guarded`。

无论选择哪种画像，8 条确定性红线始终 Fail-Closed：Kill Switch `-32014`、Tool Poisoning `-32011`、Tool Shadowing `-32018`、JCS Level 2 漂移 `-32010`、Layer 1 路径穿越/越界 TOCTOU `-32015`、抗重绑定 SSRF `-32017`、动态污点阻断 `-32016` 与上下文围栏、宿主密钥剥离/出站脱敏/同步审计 `-32019`/畸形及超限帧 `-32600`/`-32002`。配合三级污点晶格（`TAINT_PUBLIC_DOCS` 不误杀常规工具）与无损保留 `structuredContent`，在高频基准集上保持 `0.0%` 误报率。

### 3.2 手写配置（`wardcage init`）与收敛（`policy suggest` / `converge`）

如需自建 `wardcage.yaml`，可使用 `wardcage init` 生成模板与客户端片段（不改动原配置）：

```bash
wardcage init --preset filesystem,git --mode observe --output ./wardcage.yaml
```

运行 `guarded` 或 `observe` 一段时间后，SQLite `observations` 表会记录真实调用画像，可用两条命令收敛到 `strict` 最小权限：

| 阶段 | 命令 | 作用 |
| :--- | :--- | :--- |
| **Step 1：体检现状** | `wardcage scan --format terminal`<br/>`wardcage status`<br/>`wardcage scan --workspace . --format sarif --fail-on high` | 只读扫描 8 大客户端家族与工作区配置，检出明文密钥（含 URL 嵌入式凭据）、过宽挂载与 Lethal Trifecta 风险 |
| **Step 2：Guarded / Observe 接入** | `wardcage setup`（或 `wardcage init --mode observe` + `wrap-config`） | 启用 8 条红线、污点晶格（保留 `structuredContent`）、环境变量剥离与审计账本 |
| **Step 3：离线校验与排障** | `wardcage policy validate`<br/>`wardcage policy explain --server fs --tool write_file --args '{"path":"/path/to/workspace/a.txt"}'`<br/>`wardcage config show --effective`<br/>`wardcage logs --limit 20` | 离线校验 YAML/CEL/Schema 与目录存在性，推演逐层判定轨迹，并查看带脱敏的生效配置与审计拒绝原因 |
| **Step 4：生成建议与收敛** | `wardcage policy suggest`<br/>`wardcage policy allow --server fs --tool read_file --apply`<br/>`wardcage policy converge`（预览 Diff）<br/>`wardcage policy converge --apply`<br/>`wardcage audit verify --db ~/.wardcage/ledger.db` | 从 `observations` 提取最小权限建议或保留注释增量追加单条工具规则，原子收敛至 `strict`，并验真审计链 |

### 3.3 常用配置新字段说明

- **`extends`**：顶层继承基准 YAML 文件（支持 `~/`，相对路径严格按当前 YAML 所在目录解析，最多 4 层，检测循环引用，严格模式 `strict`/`deny` 合并后永不降级）；配合 `wardcage config path` 与 `wardcage config show --effective` 排查最终生效结果。
- **远程 HTTP 白名单与流超时（`servers.<id>`）**：`allowed_upstream_cidrs` 与 `allowed_upstream_hosts` 细粒度放行特定内网地址或主机（默认仍拒绝云元数据网段）；`stream_timeout_ms` 控制 SSE `ResponseHeaderTimeout`。
- **污点温和升级（`security.taint_policy.hitl_instead_of_block_tags`）**：当会话仅被 `TAINT_UNTRUSTED_EXTERNAL` 污染（未命中 `TAINT_SENSITIVE_READ`）且工具标签不在 `block_tags_when_tainted` 中时，将其升级为强制单次 HITL 而非硬阻断。
- **沙箱与 Docker 调优（`servers.<id>.sandbox`）**：
  - `low_integrity`（Windows 专用 `*bool`）：默认不降级至 Low IL（维持 Medium IL + `DISABLE_MAX_PRIVILEGE`），显式设 `true` 时启用 Low IL；
  - `memory_limit_mb`：Job / Cgroup 内存上限（Windows 默认 `1024 MiB`，Linux Cgroup 默认 `512 MiB`）；
  - `docker_options.user`（Linux 非 root 宿主机默认当前 `uid:gid`）与 `docker_options.auto_pull`（镜像缺失时按需自动拉取）。
- **Webhook 事件**：`observability.webhook_alerts.events` 新增 `"HITL_REQUIRED"`，便于无头环境通过 Webhook 及时感知待审批请求。

`wardcage init` 常用参数（与 `cmd/wardcage/main.go` 一致）：

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--preset <list>` | `filesystem` | 逗号分隔的预设组合，可选 `filesystem`、`git`、`github` 或 `all` |
| `--mode <strict\|observe>` | `strict` | `strict`（关闭自动信任、严格零信任）或 `observe`（开启 `trust_on_first_use: true` 并保留核心护栏与收敛注释） |
| `--profile <guarded\|observe\|strict>` | 跟随 `--mode` | 指定生成的安全画像 |
| `--workspace <dir>` | 当前目录 | 工作区根目录（规范化为跨平台正斜杠路径） |
| `--output <path>` | `./wardcage.yaml` | 配置文件输出路径；目标已存在时默认拒绝覆盖，需配合 `--force` |
| `--binary-path <path>` | 自动解析 | 覆盖生成客户端配置片段中使用的 `wardcage` 可执行文件路径 |
| `--stdout` | `false` | 仅将纯 YAML 配置输出到标准输出，不写文件 |
| `--force` | `false` | 允许覆盖已存在的 `--output` 文件 |
| `--client <target>` | `all` | 输出客户端接入片段目标：`claude` \| `cursor` \| `codex` \| `all` \| `none` |
| `--lang <zh\|en>` | 自动检测 | 覆盖生成 YAML 注释、片段标题与后续指引的显示语言 |

仓库 [`examples/`](../examples/) 目录包含 4 份配置示例：
- [`examples/filesystem-quickstart.yaml`](../examples/filesystem-quickstart.yaml)：最小本地 `filesystem` 零信任配置
- [`examples/git-and-filesystem.yaml`](../examples/git-and-filesystem.yaml)：日常研发双 Server（`filesystem` + `git`），`write_file` 与 `git_push` 强制 HITL
- [`examples/github-streamable-http.yaml`](../examples/github-streamable-http.yaml)：远程 Streamable HTTP `github`（含 `untrusted_source: true` 污点隔离、SSRF 防护、凭据脱敏与 `create_issue_comment` HITL）
- [`examples/observe-and-converge.yaml`](../examples/observe-and-converge.yaml)：「先观察，再收敛」入门配置（含四步收敛注释）

---

## 4. 常见错误码速查表

当 Agent 收到 WardCage 返回的 JSON-RPC 错误时，可按错误码定位原因与处理方式：

| 错误码 | 常见标识 / 场景 | 触发原因 | 处理方式 |
| :--- | :--- | :--- | :--- |
| **`-32012`** | `PENDING_TRUST` / `DENY` | 1. 工具尚未通过首次信任（`trust_on_first_use: false`）；<br/>2. 工具未写入 `servers.<id>.allow_tools`（Default-Deny）；<br/>3. 参数未通过 JSON Schema 或 `cel_condition` 校验；<br/>4. 触发了被禁止的反向请求（`sampling`/`elicitation`）。 | 1. 若是合法首次工具：执行 `wardcage trust <server_id>`（或指定 `--tool <name>`）；<br/>2. 若不在白名单：按需将其加入 `allow_tools` 并重载；<br/>3. 若为 CEL/Schema 拦截：检查报错信息中的字段约束（如禁止写入 `.env` 或 `force=true`）。 |
| **`-32010`** | `DRIFT_BLOCKED` | 上游 MCP Server 的工具定义（名称、描述、Schema 等 9 字段 JCS 指纹）发生变更，疑似 Rug Pull 投毒或上游版本升级。 | 先执行 `wardcage trust --diff <server_id> --tool <name>`（或在 Web 控制台 Tool Pins 面板）查看语义差异报告，确认无隐藏指令后执行 `wardcage trust <server_id> --tool <name> --force` 刷新钉扎指纹并支持在线热恢复。 |
| **`-32015`** | `PATH` 越界 / 符号链接拦截 | 工具路径参数超出 `allowed_workspace_roots` / `path_prefixes`，包含 `..`、双百分号编码、UNC/Win32 设备前缀（`\\.\`），或命中符号链接/硬链接指向工作区外部。 | 确认目标文件位于授权工作区内；若是新增合法项目目录，将其加入 `security.allowed_workspace_roots` 与对应工具的 `path_prefixes`（`guarded`/`observe` 下支持工作区内只读硬链接）。 |
| **`-32016`** | `TAINT` 动态污点流阻断 | 当前会话已读取标记为 `untrusted_source: true`（如 GitHub Issue/PR）或 `taint_on_read` 的不可信内容，随后 Agent 试图调用携带 `block_tags_when_tainted` 标签的高危工具（如 `shell`、`network_egress`）。 | 先检查上下文是否遭遇间接提示词注入；可通过 `wardcage taint list` 查看污染原因，确认安全并需恢复高危操作时执行 `wardcage taint clear --session-id <id> --reason "<原因>" --confirm` 人工清污，或开启新会话。 |
| **`-32013`** | `HITL` 人工审批拒绝或超时 | 触发 `require_hitl: true`（或污点态强制单次审批）的高危调用在控制台/终端被拒绝，或超过 `daemon.hitl_timeout_sec`（默认 `60` 秒）无人审批。 | 运行 `wardcage ui --open` 或在终端执行 `wardcage hitl watch` / `wardcage hitl approve <approval_id>` 完成审批；无头 SSH 环境可通过 `WARDCAGE_HITL_WAIT` 或 `daemon.hitl_timeout_sec` 调整决策窗口。 |
| **`-32020`** | 控制面不可用 | 开启了 `daemon.strict_daemon: true`（默认），但本地 `wardcage daemon` 尚未启动或 `--state-dir` 与 `wrap`/`proxy` 不一致。 | 先执行 `wardcage daemon --config ./wardcage.yaml` 启动控制面，或核对两端 `--state-dir` 一致；离线临时调试可在 `wrap`/`proxy` 使用 `--standalone`。 |

完整协议错误码、HTTP 控制面 API 与安全边界说明见 [`README.md`](../README.md)（英文版 [`README_EN.md`](../README_EN.md)）。
