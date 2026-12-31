#!/usr/bin/env python3
"""Pure-stdlib PEP 427 wheel packager for WardCage Go binaries.

Packages GoReleaser 6-platform static binaries into platform-tagged wheels
supporting `uvx wardcage scan`, `uv tool install wardcage`, and `pip install wardcage`.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import os
from pathlib import Path
import re
import sys
import zipfile

PLATFORMS = [
    {
        "key": "darwin/arm64",
        "goos": "darwin",
        "goarch": "arm64",
        "wheel_tag": "macosx_11_0_arm64",
        "bin_name": "wardcage",
    },
    {
        "key": "darwin/amd64",
        "goos": "darwin",
        "goarch": "amd64",
        "wheel_tag": "macosx_10_15_x86_64",
        "bin_name": "wardcage",
    },
    {
        "key": "linux/amd64",
        "goos": "linux",
        "goarch": "amd64",
        "wheel_tag": "manylinux_2_17_x86_64",
        "bin_name": "wardcage",
    },
    {
        "key": "linux/arm64",
        "goos": "linux",
        "goarch": "arm64",
        "wheel_tag": "manylinux_2_17_aarch64",
        "bin_name": "wardcage",
    },
    {
        "key": "windows/amd64",
        "goos": "windows",
        "goarch": "amd64",
        "wheel_tag": "win_amd64",
        "bin_name": "wardcage.exe",
    },
    {
        "key": "windows/arm64",
        "goos": "windows",
        "goarch": "arm64",
        "wheel_tag": "win_arm64",
        "bin_name": "wardcage.exe",
    },
]

CLI_SHIM_SOURCE = '''"""Console entrypoint launcher for the bundled WardCage binary."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys


def main() -> int:
    exe_name = "wardcage.exe" if sys.platform == "win32" else "wardcage"
    bin_path = Path(__file__).resolve().parent / "bin" / exe_name
    if not bin_path.is_file():
        print(
            f"wardcage: bundled binary not found at {bin_path}",
            file=sys.stderr,
        )
        return 1

    if sys.platform != "win32":
        mode = bin_path.stat().st_mode
        if not (mode & 0o111):
            os.chmod(bin_path, mode | 0o755)

    try:
        proc = subprocess.run([str(bin_path), *sys.argv[1:]])
        return proc.returncode
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
'''


def read_default_version(script_dir: Path) -> str:
    pyproject = script_dir / "pyproject.toml"
    if pyproject.is_file():
        text = pyproject.read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
        if m:
            return m.group(1).strip()
    return "0.4.0"


def find_goreleaser_binary(dist_dir: Path, version: str, spec: dict[str, str]) -> Path | None:
    goos = spec["goos"]
    goarch = spec["goarch"]
    bin_name = spec["bin_name"]
    ext = ".exe" if goos == "windows" else ""

    candidates = [
        dist_dir / f"wardcage_v{version}_{goos}_{goarch}{ext}",
        dist_dir / f"wardcage_{version}_{goos}_{goarch}{ext}",
        dist_dir / f"wardcage_{goos}_{goarch}" / bin_name,
        dist_dir / f"wardcage_{goos}_{goarch}_v1" / bin_name,
        dist_dir / f"wardcage_{goos}_{goarch}_v8.0" / bin_name,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand

    # Fallback scan for GoReleaser architecture subdirectories (e.g. wardcage_linux_amd64_v1/wardcage).
    for child in sorted(dist_dir.glob(f"*{goos}_{goarch}*")):
        if child.is_dir():
            sub_bin = child / bin_name
            if sub_bin.is_file():
                return sub_bin
        elif child.is_file() and child.name.endswith(ext) and ".tar." not in child.name and ".zip" not in child.name:
            return child

    return None


def sha256_record(data: bytes) -> tuple[str, int]:
    digest = hashlib.sha256(data).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={encoded}", len(data)


def build_metadata(version: str, readme_text: str) -> str:
    headers = [
        "Metadata-Version: 2.1",
        "Name: wardcage",
        f"Version: {version}",
        "Summary: Zero-trust local MCP security gateway and policy control plane for AI coding agents",
        "Home-page: https://github.com/yingzhongshuoqi/wardcage",
        "Author: yingzhongshuoqi",
        "License: Apache-2.0",
        "Requires-Python: >=3.8",
        "Project-URL: Repository, https://github.com/yingzhongshuoqi/wardcage",
        "Project-URL: Issues, https://github.com/yingzhongshuoqi/wardcage/issues",
        "Project-URL: Documentation, https://github.com/yingzhongshuoqi/wardcage/tree/main/docs",
        "Description-Content-Type: text/markdown",
        "",
        readme_text.rstrip(),
        "",
    ]
    return "\n".join(headers)


def build_wheel_file(wheel_tag: str) -> str:
    return "\n".join(
        [
            "Wheel-Version: 1.0",
            "Generator: wardcage-build-wheels",
            "Root-Is-Purelib: false",
            f"Tag: py3-none-{wheel_tag}",
            "",
        ]
    )


def add_bytes(
    zf: zipfile.ZipFile,
    records: list[list[str]],
    arcname: str,
    data: bytes,
    mode: int = 0o644,
) -> None:
    info = zipfile.ZipInfo(arcname)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (0o100000 | mode) << 16
    zf.writestr(info, data)
    digest, size = sha256_record(data)
    records.append([arcname, digest, str(size)])


def package_wheel(
    out_dir: Path,
    version: str,
    spec: dict[str, str],
    binary_path: Path,
    readme_text: str,
    license_bytes: bytes | None,
) -> Path:
    wheel_tag = spec["wheel_tag"]
    dist_info = f"wardcage-{version}.dist-info"
    wheel_name = f"wardcage-{version}-py3-none-{wheel_tag}.whl"
    wheel_path = out_dir / wheel_name

    records: list[list[str]] = []
    bin_bytes = binary_path.read_bytes()

    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        add_bytes(
            zf,
            records,
            "wardcage/__init__.py",
            f'__version__ = "{version}"\n'.encode("utf-8"),
        )
        add_bytes(
            zf,
            records,
            "wardcage/_cli.py",
            CLI_SHIM_SOURCE.encode("utf-8"),
        )
        add_bytes(
            zf,
            records,
            f"wardcage/bin/{spec['bin_name']}",
            bin_bytes,
            mode=0o755,
        )
        add_bytes(
            zf,
            records,
            f"{dist_info}/METADATA",
            build_metadata(version, readme_text).encode("utf-8"),
        )
        add_bytes(
            zf,
            records,
            f"{dist_info}/WHEEL",
            build_wheel_file(wheel_tag).encode("utf-8"),
        )
        add_bytes(
            zf,
            records,
            f"{dist_info}/entry_points.txt",
            b"[console_scripts]\nwardcage = wardcage._cli:main\n",
        )
        if license_bytes is not None:
            add_bytes(
                zf,
                records,
                f"{dist_info}/LICENSE",
                license_bytes,
            )

        records.append([f"{dist_info}/RECORD", "", ""])
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerows(records)
        record_info = zipfile.ZipInfo(f"{dist_info}/RECORD")
        record_info.compress_type = zipfile.ZIP_DEFLATED
        record_info.external_attr = (0o100644) << 16
        zf.writestr(record_info, buf.getvalue().encode("utf-8"))

    return wheel_path


def parse_args(argv: list[str]) -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Build PEP 427 platform wheels for WardCage Go binaries."
    )
    parser.add_argument(
        "--version",
        default=read_default_version(script_dir),
        help="Package version without leading v (default: from pyproject.toml)",
    )
    parser.add_argument(
        "--dist-dir",
        type=Path,
        default=script_dir.parent.parent / "dist",
        help="GoReleaser dist directory containing platform binaries",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=script_dir / "dist",
        help="Output directory for generated .whl files",
    )
    parser.add_argument(
        "--platforms",
        default="all",
        help="Comma-separated os/arch keys to build (default: all 6)",
    )
    parser.add_argument(
        "--binary",
        action="append",
        default=[],
        help="Explicit binary override in os/arch=/path/to/binary format",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    version = args.version.lstrip("v").strip()
    if not version:
        print("error: version cannot be empty", file=sys.stderr)
        return 2

    script_dir = Path(__file__).resolve().parent
    readme_path = script_dir / "README.md"
    readme_text = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else ""
    license_path = script_dir.parent.parent / "LICENSE"
    license_bytes = license_path.read_bytes() if license_path.is_file() else None

    overrides: dict[str, Path] = {}
    for item in args.binary:
        if "=" not in item:
            print(f"error: invalid --binary {item!r}, expected os/arch=/path", file=sys.stderr)
            return 2
        key, raw_path = item.split("=", 1)
        overrides[key.strip()] = Path(raw_path.strip())

    selected = PLATFORMS
    if args.platforms.strip().lower() != "all":
        wanted = {p.strip() for p in args.platforms.split(",") if p.strip()}
        selected = [p for p in PLATFORMS if p["key"] in wanted]
        unknown = wanted - {p["key"] for p in selected}
        if unknown:
            print(f"error: unknown platform(s): {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2

    args.out_dir.mkdir(parents=True, exist_ok=True)
    built: list[Path] = []
    for spec in selected:
        key = spec["key"]
        bin_path = overrides.get(key)
        if bin_path is None:
            bin_path = find_goreleaser_binary(args.dist_dir, version, spec)
        if bin_path is None or not bin_path.is_file():
            print(
                f"error: missing binary for {key} in {args.dist_dir} (or via --binary {key}=...)",
                file=sys.stderr,
            )
            return 1

        whl = package_wheel(
            out_dir=args.out_dir,
            version=version,
            spec=spec,
            binary_path=bin_path,
            readme_text=readme_text,
            license_bytes=license_bytes,
        )
        built.append(whl)
        print(f"built {whl}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
