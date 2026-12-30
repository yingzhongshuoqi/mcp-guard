# WardCage（原 MCP-Guard）打包与发布维护指南

本目录维护 `wardcage`（`0.3.0`+，原 `mcp-guard`）的多平台打包清单与自动化发版说明，覆盖 GoReleaser v2 一键发版、GitHub Build Provenance 溯源签名、Homebrew Tap、Scoop Bucket、WinGet (`microsoft/winget-pkgs`) 以及一键安装脚本。

---

## 1. 一键打 Tag 触发 GoReleaser 发版与 Build Provenance 签名

仓库根目录已配置 `.goreleaser.yaml`（GoReleaser v2）与 `.github/workflows/release.yml`：

1. **构建产物**：
   - 使用 `CGO_ENABLED=0` 与 `-trimpath -ldflags "-s -w -X main.version={{.Version}}"` 编译 `linux/windows/darwin` × `amd64/arm64` 共 6 组静态单二进制（`./cmd/wardcage`）；
   - 同时打包压缩归档（Unix `.tar.gz`、Windows `.zip`，包含 `README.md`、`README_EN.md`、`LICENSE`、`SECURITY.md`、`examples/`）与独立裸二进制，并统一生成 `SHA256SUMS.txt`；
   - 正式 Tag 发布阶段会紧接执行 `actions/attest-build-provenance@v2`（基于 `id-token: write` 与 `attestations: write`），为 `dist/SHA256SUMS.txt` 生成 SLSA Build Provenance 证明。
2. **发布命令**：
   ```bash
   git tag -a v0.3.0 -m "release: v0.3.0"
   git push origin v0.3.0
   ```
   推送 `v*` 标签后，GitHub Actions 会自动执行 `go vet ./...`、`CGO_ENABLED=0 go build ./...`、`CGO_ENABLED=0 go build ./cmd/wardcage`，再调用 `goreleaser/goreleaser-action@v6` 发布 GitHub Release 并签名校验和。
3. **可选外部渠道 Token 与安全降级**：
   - 在 GitHub 仓库 Settings → Secrets and variables → Actions 中可选配置：
     - `HOMEBREW_TAP_TOKEN`：具备写入 `yingzhongshuoqi/homebrew-tap` 权限的 PAT；
     - `SCOOP_BUCKET_TOKEN`：具备写入 `yingzhongshuoqi/scoop-bucket` 权限的 PAT。
   - `.goreleaser.yaml` 已设置 `skip_upload: "{{ if not .Env.HOMEBREW_TAP_TOKEN }}true{{ end }}"` 与 `skip_upload: "{{ if not .Env.SCOOP_BUCKET_TOKEN }}true{{ end }}"`：**未配置上述 Token 时，GoReleaser 仍会在本地渲染清单并成功发布 GitHub Release，不会导致发版失败**。
4. **本地 / 手动 Dry-Run 预演**：
   - GitHub Actions 支持在 `Release` 工作流页面点击 **Run workflow**（默认 `dry_run: true` 执行 `--snapshot --clean`）。
   - 本地预演（需先安装 GoReleaser v2）：
     ```bash
     HOMEBREW_TAP_TOKEN="" SCOOP_BUCKET_TOKEN="" goreleaser release --snapshot --clean
     ```

---

## 2. Homebrew Tap (`yingzhongshuoqi/homebrew-tap`)

- 仓库内参考清单：`packaging/homebrew/wardcage.rb`（版本 `0.3.0`，安装 `wardcage` 并附带 `mcp-guard` 兼容软链）。
- 首次启用自动同步步骤：
  1. 创建公开仓库 `https://github.com/yingzhongshuoqi/homebrew-tap`（默认分支 `main`）；
  2. 将 `packaging/homebrew/wardcage.rb` 放入该仓库的 `Formula/wardcage.rb`；
  3. 配置 `HOMEBREW_TAP_TOKEN` 后，后续每次 `v*` 发版由 GoReleaser 自动更新 `Formula/wardcage.rb`。
- 用户安装命令：
  ```bash
  brew tap yingzhongshuoqi/tap
  brew install wardcage
  ```
- 本地校验命令（macOS/Linux）：
  ```bash
  brew audit --strict Formula/wardcage.rb
  brew test wardcage
  ```

---

## 3. Scoop Bucket (`yingzhongshuoqi/scoop-bucket`)

- 仓库内参考清单：`packaging/scoop/wardcage.json`（含 `0.3.0` 模板、`wardcage` 与 `mcp-guard` 兼容 shim、`checkver` 与 `autoupdate`）。
- 首次启用自动同步步骤：
  1. 创建公开仓库 `https://github.com/yingzhongshuoqi/scoop-bucket`（默认分支 `main`）；
  2. 将 `packaging/scoop/wardcage.json` 放入该仓库的 `bucket/wardcage.json`；
  3. 配置 `SCOOP_BUCKET_TOKEN` 后，后续每次 `v*` 发版由 GoReleaser 自动更新 `bucket/wardcage.json`。
- 用户安装命令（Windows）：
  ```powershell
  scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket
  scoop install yingzhongshuoqi/wardcage
  ```

---

## 4. WinGet (`microsoft/winget-pkgs`)

- 仓库内 WinGet 1.6.0 清单位于 `packaging/winget/`：
  - `Yingzhongshuoqi.WardCage.yaml`（版本清单）
  - `Yingzhongshuoqi.WardCage.locale.en-US.yaml`（元数据清单）
  - `Yingzhongshuoqi.WardCage.installer.yaml`（`InstallerType: portable`，`x64` + `arm64`，含大写 SHA-256 占位符）
- 提交与版本更新步骤：
  1. Fork `https://github.com/microsoft/winget-pkgs`；
  2. 将上述 3 个文件复制到：
     ```text
     manifests/y/Yingzhongshuoqi/WardCage/<version>/
     ```
     （例如 `manifests/y/Yingzhongshuoqi/WardCage/0.3.0/`）；
  3. 在 Windows 本机使用官方 CLI 校验格式与可执行性：
     ```powershell
     winget validate --manifest packaging\winget
     ```
  4. 新建分支提交 PR 至 `microsoft/winget-pkgs`（或使用 `wingetcreate update Yingzhongshuoqi.WardCage --version <version> --urls <url>` 自动提 PR）。
- 合入后用户安装命令：
  ```powershell
  winget install Yingzhongshuoqi.WardCage
  ```

---

## 5. 一键安装脚本与校验策略

- **Linux / macOS**：`scripts/install.sh`
  - 默认安装至 `~/.local/bin/wardcage`（支持 `WARDCAGE_INSTALL_DIR` / 回退 `MCP_GUARD_INSTALL_DIR`，以及 `WARDCAGE_VERSION` / 回退 `MCP_GUARD_VERSION`）；
  - 可选通过 `--legacy-shim` 或 `WARDCAGE_LEGACY_SHIM=1` 创建 `mcp-guard -> wardcage` 兼容软链；
  - **强制校验 `SHA256SUMS.txt`**：下载前先拉取对应版本的 `SHA256SUMS.txt`，校验通过后通过同目录临时文件原子替换落盘。
- **Windows PowerShell**：`scripts/install.ps1`
  - 默认安装至 `$env:LOCALAPPDATA\Programs\wardcage\bin\wardcage.exe`（支持 `-InstallDir` / `-Version` / `-AddToPath` / `-LegacyShim` 以及 `WARDCAGE_*` / `MCP_GUARD_*` 环境变量）；
  - 默认**不**擅自修改系统/用户 PATH，仅在显式传入 `-AddToPath` 时追加用户 PATH；传入 `-LegacyShim`（或 `WARDCAGE_LEGACY_SHIM=1`）时额外生成 `mcp-guard.exe` 兼容别名；
  - 同样强制使用 `Get-FileHash -Algorithm SHA256` 核对 `SHA256SUMS.txt`。
