#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO_ROOT = path.resolve(__dirname, "..", "..");
const EXPECTED_REPO_URL = "git+https://github.com/yingzhongshuoqi/wardcage.git";
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

const PLATFORMS = [
  {
    key: "darwin/arm64",
    goos: "darwin",
    goarch: "arm64",
    npmOs: "darwin",
    npmArch: "arm64",
    binName: "wardcage",
    dirName: "cli-darwin-arm64",
    pkgName: "@wardcage/cli-darwin-arm64",
  },
  {
    key: "darwin/amd64",
    goos: "darwin",
    goarch: "amd64",
    npmOs: "darwin",
    npmArch: "x64",
    binName: "wardcage",
    dirName: "cli-darwin-x64",
    pkgName: "@wardcage/cli-darwin-x64",
  },
  {
    key: "linux/arm64",
    goos: "linux",
    goarch: "arm64",
    npmOs: "linux",
    npmArch: "arm64",
    binName: "wardcage",
    dirName: "cli-linux-arm64",
    pkgName: "@wardcage/cli-linux-arm64",
  },
  {
    key: "linux/amd64",
    goos: "linux",
    goarch: "amd64",
    npmOs: "linux",
    npmArch: "x64",
    binName: "wardcage",
    dirName: "cli-linux-x64",
    pkgName: "@wardcage/cli-linux-x64",
  },
  {
    key: "windows/arm64",
    goos: "windows",
    goarch: "arm64",
    npmOs: "win32",
    npmArch: "arm64",
    binName: "wardcage.exe",
    dirName: "cli-win32-arm64",
    pkgName: "@wardcage/cli-win32-arm64",
  },
  {
    key: "windows/amd64",
    goos: "windows",
    goarch: "amd64",
    npmOs: "win32",
    npmArch: "x64",
    binName: "wardcage.exe",
    dirName: "cli-win32-x64",
    pkgName: "@wardcage/cli-win32-x64",
  },
];

const SKIP_FILE_SUFFIXES = [
  ".tar.gz",
  ".tgz",
  ".zip",
  ".txt",
  ".json",
  ".sig",
  ".pem",
  ".sbom",
  ".whl",
  ".sha256",
];

function usage() {
  console.log(`Usage: node packaging/npm/stage_packages.mjs [options]

Stage 6 @wardcage/cli-* platform packages and the wardcage wrapper package from GoReleaser dist outputs.

Options:
  --version <X.Y.Z>    Package version without leading v (default: from packaging/npm/wardcage/package.json)
  --dist-dir <dir>     GoReleaser dist directory (default: <repo>/dist)
  --out-dir <dir>      Output staging directory (default: <repo>/dist/npm)
  --repo-root <dir>    Repository root directory (default: auto-detected)
  -h, --help           Show this help message`);
}

function parseArgs(argv) {
  const opts = {
    version: "",
    distDir: "",
    outDir: "",
    repoRoot: DEFAULT_REPO_ROOT,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      usage();
      process.exit(0);
    } else if (arg === "--version" && i + 1 < argv.length) {
      opts.version = argv[++i];
    } else if (arg === "--dist-dir" && i + 1 < argv.length) {
      opts.distDir = argv[++i];
    } else if (arg === "--out-dir" && i + 1 < argv.length) {
      opts.outDir = argv[++i];
    } else if (arg === "--repo-root" && i + 1 < argv.length) {
      opts.repoRoot = argv[++i];
    } else {
      console.error(`Unknown or incomplete argument: ${arg}`);
      process.exit(2);
    }
  }

  opts.repoRoot = path.resolve(opts.repoRoot);
  opts.distDir = path.resolve(opts.distDir || path.join(opts.repoRoot, "dist"));
  opts.outDir = path.resolve(opts.outDir || path.join(opts.repoRoot, "dist", "npm"));
  return opts;
}

function isNonEmptyFile(filePath) {
  try {
    const st = fs.statSync(filePath);
    return st.isFile() && st.size > 0;
  } catch {
    return false;
  }
}

function findGoReleaserBinary(distDir, version, spec) {
  const { goos, goarch, binName } = spec;
  const ext = goos === "windows" ? ".exe" : "";

  const candidates = [
    path.join(distDir, `wardcage_v${version}_${goos}_${goarch}${ext}`),
    path.join(distDir, `wardcage_${version}_${goos}_${goarch}${ext}`),
    path.join(distDir, `wardcage_${goos}_${goarch}`, binName),
    path.join(distDir, `wardcage_${goos}_${goarch}_v1`, binName),
    path.join(distDir, `wardcage_${goos}_${goarch}_v8.0`, binName),
  ];

  for (const cand of candidates) {
    if (isNonEmptyFile(cand)) {
      return cand;
    }
  }

  if (!fs.existsSync(distDir)) {
    return null;
  }

  const marker = `${goos}_${goarch}`;
  const entries = fs
    .readdirSync(distDir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    if (!entry.name.includes(marker)) {
      continue;
    }
    const full = path.join(distDir, entry.name);
    if (entry.isDirectory()) {
      const subBin = path.join(full, binName);
      if (isNonEmptyFile(subBin)) {
        return subBin;
      }
    } else if (entry.isFile()) {
      const lower = entry.name.toLowerCase();
      if (SKIP_FILE_SUFFIXES.some((s) => lower.endsWith(s))) {
        continue;
      }
      if (ext && !lower.endsWith(ext)) {
        continue;
      }
      if (!ext && lower.includes(".tar.")) {
        continue;
      }
      if (isNonEmptyFile(full)) {
        return full;
      }
    }
  }

  return null;
}

function assertProvenanceRepository(pkg, label) {
  if (!pkg.repository || pkg.repository.type !== "git" || pkg.repository.url !== EXPECTED_REPO_URL) {
    throw new Error(
      `${label}: repository must be { type: "git", url: "${EXPECTED_REPO_URL}" } for npm provenance`
    );
  }
}

function renderPlatformPackageJson(templateText, version, spec) {
  const rendered = templateText
    .replaceAll("{{NPM_OS}}", spec.npmOs)
    .replaceAll("{{NPM_ARCH}}", spec.npmArch)
    .replaceAll("{{VERSION}}", version)
    .replaceAll("{{OS}}", spec.npmOs)
    .replaceAll("{{CPU}}", spec.npmArch);

  if (rendered.includes("{{") || rendered.includes("}}")) {
    throw new Error(`Unresolved template placeholder in platform package.json for ${spec.key}`);
  }

  const pkg = JSON.parse(rendered);
  if (pkg.name !== spec.pkgName) {
    throw new Error(`Rendered package name "${pkg.name}" does not match expected "${spec.pkgName}"`);
  }
  if (pkg.version !== version) {
    throw new Error(`Rendered package version "${pkg.version}" does not match "${version}"`);
  }
  assertProvenanceRepository(pkg, spec.pkgName);
  return pkg;
}

function stageAll(opts) {
  const npmRoot = path.join(opts.repoRoot, "packaging", "npm");
  const mainPkgSrcPath = path.join(npmRoot, "wardcage", "package.json");
  const mainWrapperSrcPath = path.join(npmRoot, "wardcage", "bin", "wardcage.js");
  const platformTemplatePath = path.join(npmRoot, "platform-template", "package.json");
  const repoReadmePath = path.join(opts.repoRoot, "README.md");
  const repoLicensePath = path.join(opts.repoRoot, "LICENSE");

  const mainPkg = JSON.parse(fs.readFileSync(mainPkgSrcPath, "utf8"));
  const version = (opts.version || mainPkg.version || "").replace(/^v/, "").trim();
  if (!SEMVER_RE.test(version)) {
    throw new Error(`Invalid semver version: "${version}"`);
  }

  if (!isNonEmptyFile(mainWrapperSrcPath)) {
    throw new Error(`Missing CLI wrapper script: ${mainWrapperSrcPath}`);
  }
  if (!isNonEmptyFile(repoReadmePath)) {
    throw new Error(`Missing repository README.md: ${repoReadmePath}`);
  }

  const templateText = fs.readFileSync(platformTemplatePath, "utf8");
  const hasLicense = isNonEmptyFile(repoLicensePath);

  // Resolve all 6 binaries up front so staging fails atomically before mutating outDir.
  const resolved = [];
  for (const spec of PLATFORMS) {
    const binPath = findGoReleaserBinary(opts.distDir, version, spec);
    if (!binPath) {
      throw new Error(`Missing GoReleaser binary for ${spec.key} in ${opts.distDir}`);
    }
    const pkgJson = renderPlatformPackageJson(templateText, version, spec);
    resolved.push({ spec, binPath, pkgJson });
  }

  // Validate and sync main package.json in memory.
  assertProvenanceRepository(mainPkg, "wardcage");
  mainPkg.version = version;
  const optDeps = mainPkg.optionalDependencies || {};
  const expectedNames = PLATFORMS.map((p) => p.pkgName);
  for (const depName of expectedNames) {
    if (!(depName in optDeps)) {
      throw new Error(`packaging/npm/wardcage/package.json missing optionalDependency "${depName}"`);
    }
    optDeps[depName] = version;
  }
  const extraDeps = Object.keys(optDeps).filter(
    (k) => k.startsWith("@wardcage/cli-") && !expectedNames.includes(k)
  );
  if (extraDeps.length > 0) {
    throw new Error(`Unexpected @wardcage/cli-* optionalDependencies: ${extraDeps.join(", ")}`);
  }
  mainPkg.optionalDependencies = optDeps;

  fs.mkdirSync(opts.outDir, { recursive: true });

  // Stage 6 platform packages.
  for (const { spec, binPath, pkgJson } of resolved) {
    const pkgDir = path.join(opts.outDir, spec.dirName);
    const binDir = path.join(pkgDir, "bin");
    fs.rmSync(pkgDir, { recursive: true, force: true });
    fs.mkdirSync(binDir, { recursive: true });

    const destBin = path.join(binDir, spec.binName);
    fs.copyFileSync(binPath, destBin);
    if (spec.goos !== "windows") {
      fs.chmodSync(destBin, 0o755);
    }

    fs.writeFileSync(
      path.join(pkgDir, "package.json"),
      `${JSON.stringify(pkgJson, null, 2)}\n`,
      "utf8"
    );
    if (hasLicense) {
      fs.copyFileSync(repoLicensePath, path.join(pkgDir, "LICENSE"));
    }
    console.log(`staged ${spec.pkgName}@${version} <- ${binPath}`);
  }

  // Stage main wardcage wrapper package.
  const mainOutDir = path.join(opts.outDir, "wardcage");
  const mainBinDir = path.join(mainOutDir, "bin");
  fs.rmSync(mainOutDir, { recursive: true, force: true });
  fs.mkdirSync(mainBinDir, { recursive: true });

  const destWrapper = path.join(mainBinDir, "wardcage.js");
  fs.copyFileSync(mainWrapperSrcPath, destWrapper);
  fs.chmodSync(destWrapper, 0o755);
  fs.copyFileSync(repoReadmePath, path.join(mainOutDir, "README.md"));
  if (hasLicense) {
    fs.copyFileSync(repoLicensePath, path.join(mainOutDir, "LICENSE"));
  }
  fs.writeFileSync(
    path.join(mainOutDir, "package.json"),
    `${JSON.stringify(mainPkg, null, 2)}\n`,
    "utf8"
  );
  console.log(`staged wardcage@${version} -> ${mainOutDir}`);
}

try {
  const opts = parseArgs(process.argv.slice(2));
  stageAll(opts);
} catch (err) {
  console.error(`error: ${err.message}`);
  process.exit(1);
}
