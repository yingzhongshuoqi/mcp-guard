#!/usr/bin/env bash
set -euo pipefail

REPO="yingzhongshuoqi/wardcage"
BIN_NAME="wardcage"
INSTALL_DIR="${WARDCAGE_INSTALL_DIR:-${MCP_GUARD_INSTALL_DIR:-${HOME}/.local/bin}}"
VERSION="${WARDCAGE_VERSION:-${MCP_GUARD_VERSION:-}}"
LEGACY_SHIM="${WARDCAGE_LEGACY_SHIM:-0}"

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

usage() {
  cat <<'EOF'
Usage: install.sh [--legacy-shim] [--help]

Environment variables:
  WARDCAGE_INSTALL_DIR   Install directory (default: ~/.local/bin; falls back to MCP_GUARD_INSTALL_DIR)
  WARDCAGE_VERSION       Release tag to install (default: latest; falls back to MCP_GUARD_VERSION)
  WARDCAGE_LEGACY_SHIM   Set to 1 to also create a deprecated mcp-guard -> wardcage symlink
EOF
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --legacy-shim)
        LEGACY_SHIM=1
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "unknown argument: $1 (use --help for usage)"
        ;;
    esac
    shift
  done
}

detect_os() {
  local raw
  raw="$(uname -s)"
  case "$raw" in
    Linux)  printf 'linux' ;;
    Darwin) printf 'darwin' ;;
    *)      die "unsupported OS: $raw (supported: Linux, Darwin)" ;;
  esac
}

detect_arch() {
  local raw
  raw="$(uname -m)"
  case "$raw" in
    x86_64|amd64)   printf 'amd64' ;;
    arm64|aarch64)  printf 'arm64' ;;
    *)              die "unsupported architecture: $raw (supported: amd64, arm64)" ;;
  esac
}

resolve_version() {
  if [ -n "$VERSION" ]; then
    case "$VERSION" in
      v*) printf '%s' "$VERSION" ;;
      *)  printf 'v%s' "$VERSION" ;;
    esac
    return
  fi

  local effective_url tag
  effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" || true)"
  tag="${effective_url##*/}"
  if [ -n "$tag" ] && [ "$tag" != "latest" ] && [ "$tag" != "releases" ]; then
    printf '%s' "$tag"
    return
  fi

  tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)"
  [ -n "$tag" ] || die "failed to resolve latest release tag from GitHub"
  printf '%s' "$tag"
}

sha256_file() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$target" | awk '{print tolower($NF)}'
  else
    die "no SHA-256 verification tool found (install sha256sum, shasum, or openssl)"
  fi
}

lookup_checksum() {
  local sums_file="$1"
  local asset_name="$2"
  awk -v name="$asset_name" '
    {
      file = $2
      sub(/\r$/, "", file)
      sub(/^\*/, "", file)
      sub(/^\.\//, "", file)
      if (file == name) {
        print tolower($1)
        exit 0
      }
    }
  ' "$sums_file"
}

main() {
  parse_args "$@"

  need_cmd curl
  need_cmd mktemp
  need_cmd chmod
  need_cmd mv
  need_cmd mkdir
  need_cmd awk

  local os arch tag base_url tmp_dir sums_file
  os="$(detect_os)"
  arch="$(detect_arch)"
  tag="$(resolve_version)"
  base_url="https://github.com/${REPO}/releases/download/${tag}"

  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir:-}"' EXIT

  sums_file="${tmp_dir}/SHA256SUMS.txt"
  printf '==> Fetching checksums for %s (%s/%s)...\n' "$tag" "$os" "$arch"
  curl -fsSL -o "$sums_file" "${base_url}/SHA256SUMS.txt" \
    || die "failed to download ${base_url}/SHA256SUMS.txt (mandatory SHA-256 verification cannot proceed)"

  local version_no_v archive_v raw_v archive_plain raw_plain asset_name expected_sha="" is_archive=0
  version_no_v="${tag#v}"
  archive_v="${BIN_NAME}_${tag}_${os}_${arch}.tar.gz"
  raw_v="${BIN_NAME}_${tag}_${os}_${arch}"
  archive_plain="${BIN_NAME}_${version_no_v}_${os}_${arch}.tar.gz"
  raw_plain="${BIN_NAME}_${version_no_v}_${os}_${arch}"

  for candidate in "$archive_v" "$raw_v" "$archive_plain" "$raw_plain"; do
    expected_sha="$(lookup_checksum "$sums_file" "$candidate" || true)"
    if [ -n "$expected_sha" ]; then
      asset_name="$candidate"
      case "$asset_name" in
        *.tar.gz) is_archive=1 ;;
        *)        is_archive=0 ;;
      esac
      break
    fi
  done

  [ -n "$expected_sha" ] || die "no matching asset for ${os}/${arch} found in ${tag} SHA256SUMS.txt"

  local download_path="${tmp_dir}/${asset_name}"
  printf '==> Downloading %s...\n' "$asset_name"
  curl -fsSL -o "$download_path" "${base_url}/${asset_name}" \
    || die "failed to download ${base_url}/${asset_name}"

  local actual_sha
  actual_sha="$(sha256_file "$download_path")"
  if [ "$actual_sha" != "$expected_sha" ]; then
    die "SHA-256 mismatch for ${asset_name}: expected ${expected_sha}, got ${actual_sha}"
  fi
  printf '==> Verified SHA-256 (%s)\n' "$actual_sha"

  local extracted_bin
  if [ "$is_archive" -eq 1 ]; then
    need_cmd tar
    mkdir -p "${tmp_dir}/extract"
    tar -xzf "$download_path" -C "${tmp_dir}/extract"
    if [ -f "${tmp_dir}/extract/${BIN_NAME}" ]; then
      extracted_bin="${tmp_dir}/extract/${BIN_NAME}"
    else
      extracted_bin="$(find "${tmp_dir}/extract" -type f -name "$BIN_NAME" | head -n 1)"
    fi
    [ -n "$extracted_bin" ] && [ -f "$extracted_bin" ] || die "binary '${BIN_NAME}' not found inside ${asset_name}"
  else
    extracted_bin="$download_path"
  fi

  mkdir -p "$INSTALL_DIR"
  local staged_bin
  staged_bin="$(mktemp "${INSTALL_DIR}/.${BIN_NAME}.XXXXXX")"
  cp "$extracted_bin" "$staged_bin"
  chmod 0755 "$staged_bin"
  mv -f "$staged_bin" "${INSTALL_DIR}/${BIN_NAME}"

  printf '==> Installed %s to %s/%s\n' "$BIN_NAME" "$INSTALL_DIR" "$BIN_NAME"

  if [ "$LEGACY_SHIM" = "1" ] || [ "$LEGACY_SHIM" = "true" ]; then
    ln -sf "${BIN_NAME}" "${INSTALL_DIR}/mcp-guard"
    printf '==> Created legacy compatibility symlink: %s/mcp-guard -> %s\n' "$INSTALL_DIR" "$BIN_NAME"
  fi

  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      printf '\nNote: %s is not currently in your PATH. Add it with:\n' "$INSTALL_DIR"
      printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
      ;;
  esac

  printf '\nCompatibility note:\n'
  printf '  WardCage (wardcage) is the new name for MCP-Guard.\n'
  printf '  Existing mcp-guard.yaml, ~/.mcp-guard, and MCP_GUARD_* env vars remain supported for 2 minor versions.\n'
  if [ "$LEGACY_SHIM" != "1" ] && [ "$LEGACY_SHIM" != "true" ]; then
    printf '  Need a temporary "mcp-guard" command alias? Re-run with --legacy-shim (or WARDCAGE_LEGACY_SHIM=1).\n'
  fi

  printf '\nInitial MCP config scan:\n'
  "${INSTALL_DIR}/${BIN_NAME}" scan --summary || true

  printf '\nNext steps:\n'
  printf '  %s --version\n' "${INSTALL_DIR}/${BIN_NAME}"
  printf '  %s setup\n' "$BIN_NAME"
}

main "$@"
