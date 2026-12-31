# Packaging & Release Guide

This directory holds multi-platform packaging manifests and build scripts for `wardcage` (`0.5.0`+): GoReleaser v2, GitHub Build Provenance, Homebrew Tap, Scoop Bucket, WinGet (`microsoft/winget-pkgs`), npm (`@wardcage/cli-*`), and PyPI wheels.

## 1. GoReleaser v2 & SLSA Build Provenance

`.goreleaser.yaml` and `.github/workflows/release.yml` build static single binaries (`CGO_ENABLED=0`, `-trimpath -ldflags "-s -w -X main.version={{.Version}}"`) for 6 targets (`linux`/`windows`/`darwin` x `amd64`/`arm64`), emit `.tar.gz`/`.zip` archives, standalone binaries, and `SHA256SUMS.txt`, and generate SLSA Build Provenance via `actions/attest-build-provenance@v2`.

```bash
git tag -a v0.5.0 -m "release: v0.5.0"
git push origin v0.5.0
```

Optional repository secrets in GitHub Settings -> Secrets and variables -> Actions:

- `HOMEBREW_TAP_TOKEN`: PAT with write access to `yingzhongshuoqi/homebrew-tap`
- `SCOOP_BUCKET_TOKEN`: PAT with write access to `yingzhongshuoqi/scoop-bucket`

When these tokens are unset, `.goreleaser.yaml` sets `skip_upload: true` so GitHub Releases still complete without failing.

Local dry-run:

```bash
HOMEBREW_TAP_TOKEN="" SCOOP_BUCKET_TOKEN="" goreleaser release --snapshot --clean
```

## 2. Homebrew Tap (`yingzhongshuoqi/homebrew-tap`)

Reference formula: `packaging/homebrew/wardcage.rb` (`0.5.0`).

```bash
brew tap yingzhongshuoqi/tap
brew install wardcage
```

Validation (macOS/Linux):

```bash
brew audit --strict Formula/wardcage.rb
brew test wardcage
```

## 3. Scoop Bucket (`yingzhongshuoqi/scoop-bucket`)

Reference manifest: `packaging/scoop/wardcage.json` (`0.5.0`, with `checkver` and `autoupdate`).

```powershell
scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket
scoop install yingzhongshuoqi/wardcage
```

## 4. WinGet (`microsoft/winget-pkgs`)

WinGet 1.6.0 manifests live in `packaging/winget/`:

- `Yingzhongshuoqi.WardCage.yaml`
- `Yingzhongshuoqi.WardCage.locale.en-US.yaml`
- `Yingzhongshuoqi.WardCage.installer.yaml` (`InstallerType: portable`, `x64` and `arm64`)

Copy the three manifests to `manifests/y/Yingzhongshuoqi/WardCage/<version>/` in a fork of `microsoft/winget-pkgs` and validate on Windows:

```powershell
winget validate --manifest packaging\winget
```

Install once merged:

```powershell
winget install Yingzhongshuoqi.WardCage
```

## 5. npm & PyPI

- **npm** (`packaging/npm/`): `wardcage` wrapper plus 6 `@wardcage/cli-*` `optionalDependencies` packages, with zero `postinstall` scripts. Sync versions with:
  ```bash
  node packaging/npm/sync-version.mjs --version 0.5.0
  node packaging/npm/sync-version.mjs --version 0.5.0 --check
  ```
- **PyPI** (`packaging/pypi/`): pure-stdlib PEP 427 wheel packager (`build_wheels.py`) wrapping the 6 Go binaries for `uvx wardcage` and `pip install wardcage`.

## 6. Install Scripts

- **Linux / macOS**: `scripts/install.sh` installs to `~/.local/bin/wardcage` (override with `WARDCAGE_INSTALL_DIR` and `WARDCAGE_VERSION`) and verifies `SHA256SUMS.txt` before atomically replacing the binary.
- **Windows PowerShell**: `scripts/install.ps1` installs to `$env:LOCALAPPDATA\Programs\wardcage\bin\wardcage.exe` (supports `-InstallDir`, `-Version`, `-AddToPath`, `WARDCAGE_INSTALL_DIR`, `WARDCAGE_VERSION`) and verifies `SHA256SUMS.txt` via `Get-FileHash -Algorithm SHA256`.
