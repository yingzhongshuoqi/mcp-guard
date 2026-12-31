#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const EXPECTED_NPM_REPO_URL = "git+https://github.com/yingzhongshuoqi/wardcage.git";
const EXPECTED_CLI_DEPS = [
  "@wardcage/cli-darwin-arm64",
  "@wardcage/cli-darwin-x64",
  "@wardcage/cli-linux-arm64",
  "@wardcage/cli-linux-x64",
  "@wardcage/cli-win32-arm64",
  "@wardcage/cli-win32-x64",
];

function usage() {
  console.log(`Usage:
  node scripts/bump-version.mjs <X.Y.Z> [--dry-run]
  node scripts/bump-version.mjs --check [X.Y.Z]

Synchronize or verify authoritative version strings across WardCage source and packaging manifests.

Note: SHA-256-pinned reference manifests (packaging/homebrew/wardcage.rb,
packaging/scoop/wardcage.json, packaging/winget/*.yaml) are intentionally excluded
because release checksums are only known after artifacts are built.`);
}

function parseArgs(argv) {
  let version = "";
  let check = false;
  let dryRun = false;

  for (const arg of argv) {
    if (arg === "-h" || arg === "--help") {
      usage();
      process.exit(0);
    } else if (arg === "--check") {
      check = true;
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (!arg.startsWith("-") && !version) {
      version = arg.replace(/^v/, "").trim();
    } else {
      console.error(`Unknown or unexpected argument: ${arg}`);
      process.exit(2);
    }
  }

  if (check && dryRun) {
    console.error("Cannot combine --check and --dry-run");
    process.exit(2);
  }
  if (!check && !version) {
    usage();
    process.exit(2);
  }
  if (version && !SEMVER_RE.test(version)) {
    console.error(`Invalid semantic version: "${version}" (expected X.Y.Z or X.Y.Z-prerelease)`);
    process.exit(2);
  }

  return { version, check, dryRun };
}

function detectEOL(text) {
  return text.includes("\r\n") ? "\r\n" : "\n";
}

function writeAtomic(filePath, content) {
  const tmpPath = `${filePath}.tmp.${process.pid}`;
  fs.writeFileSync(tmpPath, content, "utf8");
  fs.renameSync(tmpPath, filePath);
}

function makeRegexTarget({ relPath, label, pattern, replaceFn, expectedCount }) {
  return {
    relPath,
    label,
    inspect(raw) {
      const matches = [...raw.matchAll(pattern)];
      if (matches.length !== expectedCount) {
        throw new Error(
          `${relPath}: expected ${expectedCount} match(es) for ${label}, found ${matches.length}`
        );
      }
      return matches.map((m, idx) => ({
        site: expectedCount === 1 ? label : `${label}#${idx + 1}`,
        current: m[2],
      }));
    },
    apply(raw, targetVersion) {
      let count = 0;
      const next = raw.replace(pattern, (...args) => {
        count++;
        return replaceFn(targetVersion, ...args);
      });
      if (count !== expectedCount) {
        throw new Error(
          `${relPath}: expected ${expectedCount} replacement(s) for ${label}, applied ${count}`
        );
      }
      return next;
    },
  };
}

const TARGETS = [
  makeRegexTarget({
    relPath: "cmd/wardcage/main.go",
    label: "var version",
    pattern: /^(var version = ")([^"]+)("\r?)$/gm,
    replaceFn: (v, _m, p1, _cur, p3) => `${p1}${v}${p3}`,
    expectedCount: 1,
  }),
  makeRegexTarget({
    relPath: "internal/daemon/daemon.go",
    label: "defaultDaemonVersion",
    pattern: /^(\tdefaultDaemonVersion\s*=\s*")([^"]+)("\r?)$/gm,
    replaceFn: (v, _m, p1, _cur, p3) => `${p1}${v}${p3}`,
    expectedCount: 1,
  }),
  makeRegexTarget({
    relPath: "internal/oobe/probe.go",
    label: "wardcage-probe clientInfo.version",
    pattern: /("name":\s*"wardcage-probe",\r?\n\s*"version":\s*")([^"]+)(")/g,
    replaceFn: (v, _m, p1, _cur, p3) => `${p1}${v}${p3}`,
    expectedCount: 2,
  }),
  makeRegexTarget({
    relPath: "internal/scanner/sarif.go",
    label: "FormatReportSARIF fallback version",
    pattern: /^(\tif ver == "" \{\r?\n\t\tver = ")([^"]+)(")/gm,
    replaceFn: (v, _m, p1, _cur, p3) => `${p1}${v}${p3}`,
    expectedCount: 1,
  }),
  {
    relPath: ".claude-plugin/plugin.json",
    label: "plugin.version",
    inspect(raw) {
      const doc = JSON.parse(raw);
      return [{ site: "version", current: String(doc.version ?? "") }];
    },
    apply(raw, targetVersion) {
      const eol = detectEOL(raw);
      const doc = JSON.parse(raw);
      doc.version = targetVersion;
      return `${JSON.stringify(doc, null, 2).replace(/\n/g, eol)}${eol}`;
    },
  },
  {
    relPath: ".claude-plugin/marketplace.json",
    label: "marketplace versions",
    inspect(raw) {
      const doc = JSON.parse(raw);
      const sites = [{ site: "metadata.version", current: String(doc.metadata?.version ?? "") }];
      const plugin = Array.isArray(doc.plugins)
        ? doc.plugins.find((p) => p && p.name === "wardcage")
        : null;
      if (!plugin) {
        throw new Error(`.claude-plugin/marketplace.json: missing plugins entry "wardcage"`);
      }
      sites.push({ site: "plugins[wardcage].version", current: String(plugin.version ?? "") });
      return sites;
    },
    apply(raw, targetVersion) {
      const eol = detectEOL(raw);
      const doc = JSON.parse(raw);
      if (!doc.metadata) {
        throw new Error(`.claude-plugin/marketplace.json: missing metadata object`);
      }
      const plugin = Array.isArray(doc.plugins)
        ? doc.plugins.find((p) => p && p.name === "wardcage")
        : null;
      if (!plugin) {
        throw new Error(`.claude-plugin/marketplace.json: missing plugins entry "wardcage"`);
      }
      doc.metadata.version = targetVersion;
      plugin.version = targetVersion;
      return `${JSON.stringify(doc, null, 2).replace(/\n/g, eol)}${eol}`;
    },
  },
  {
    relPath: "packaging/npm/wardcage/package.json",
    label: "npm wardcage & optionalDependencies",
    inspect(raw) {
      const doc = JSON.parse(raw);
      const sites = [{ site: "version", current: String(doc.version ?? "") }];
      const optDeps = doc.optionalDependencies || {};
      for (const dep of EXPECTED_CLI_DEPS) {
        sites.push({ site: `optionalDependencies.${dep}`, current: String(optDeps[dep] ?? "<missing>") });
      }
      return sites;
    },
    apply(raw, targetVersion) {
      const eol = detectEOL(raw);
      const doc = JSON.parse(raw);
      doc.version = targetVersion;
      const optDeps = doc.optionalDependencies || {};
      for (const dep of EXPECTED_CLI_DEPS) {
        if (!(dep in optDeps)) {
          throw new Error(`packaging/npm/wardcage/package.json: missing optionalDependency "${dep}"`);
        }
        optDeps[dep] = targetVersion;
      }
      doc.optionalDependencies = optDeps;
      return `${JSON.stringify(doc, null, 2).replace(/\n/g, eol)}${eol}`;
    },
  },
  makeRegexTarget({
    relPath: "packaging/pypi/pyproject.toml",
    label: "project.version",
    pattern: /^(version\s*=\s*")([^"]+)("\r?)$/gm,
    replaceFn: (v, _m, p1, _cur, p3) => `${p1}${v}${p3}`,
    expectedCount: 1,
  }),
  makeRegexTarget({
    relPath: "packaging/pypi/build_wheels.py",
    label: "read_default_version fallback",
    pattern: /^(    return ")([^"]+)("\r?)$/gm,
    replaceFn: (v, _m, p1, _cur, p3) => `${p1}${v}${p3}`,
    expectedCount: 1,
  }),
];

function verifyNpmMetadataIntegrity() {
  const issues = [];
  const mainPkgPath = path.join(REPO_ROOT, "packaging/npm/wardcage/package.json");
  const mainPkg = JSON.parse(fs.readFileSync(mainPkgPath, "utf8"));
  if (mainPkg.repository?.type !== "git" || mainPkg.repository?.url !== EXPECTED_NPM_REPO_URL) {
    issues.push(
      `packaging/npm/wardcage/package.json: repository must be git + ${EXPECTED_NPM_REPO_URL}`
    );
  }

  const tplPath = path.join(REPO_ROOT, "packaging/npm/platform-template/package.json");
  const tplPkg = JSON.parse(fs.readFileSync(tplPath, "utf8"));
  if (tplPkg.version !== "{{VERSION}}") {
    issues.push(
      `packaging/npm/platform-template/package.json: version placeholder must be "{{VERSION}}", got "${tplPkg.version}"`
    );
  }
  if (tplPkg.repository?.type !== "git" || tplPkg.repository?.url !== EXPECTED_NPM_REPO_URL) {
    issues.push(
      `packaging/npm/platform-template/package.json: repository must be git + ${EXPECTED_NPM_REPO_URL}`
    );
  }
  return issues;
}

function main() {
  const { version, check, dryRun } = parseArgs(process.argv.slice(2));

  // Read and inspect every target file up front before writing anything.
  const entries = TARGETS.map((target) => {
    const absPath = path.join(REPO_ROOT, target.relPath);
    const raw = fs.readFileSync(absPath, "utf8");
    const sites = target.inspect(raw);
    return { target, absPath, raw, sites };
  });

  const metaIssues = verifyNpmMetadataIntegrity();
  const canonicalVersion = version || entries[0].sites[0].current;
  if (!SEMVER_RE.test(canonicalVersion)) {
    throw new Error(`Invalid baseline version in ${entries[0].target.relPath}: "${canonicalVersion}"`);
  }

  if (check) {
    const mismatches = [...metaIssues];
    let totalSites = 0;
    for (const { target, sites } of entries) {
      for (const s of sites) {
        totalSites++;
        if (s.current !== canonicalVersion) {
          mismatches.push(
            `${target.relPath} (${s.site}): got "${s.current}", expected "${canonicalVersion}"`
          );
        }
      }
    }
    if (mismatches.length > 0) {
      console.error(`Version consistency check failed (expected ${canonicalVersion}):`);
      for (const line of mismatches) {
        console.error(`  - ${line}`);
      }
      process.exit(1);
    }
    console.log(
      `OK: ${entries.length} authoritative files (${totalSites} version sites) and npm provenance metadata match ${canonicalVersion}`
    );
    return;
  }

  if (metaIssues.length > 0) {
    for (const line of metaIssues) {
      console.error(`error: ${line}`);
    }
    process.exit(1);
  }

  // Compute all updated file contents in memory first.
  const planned = entries.map(({ target, absPath, raw, sites }) => {
    const next = target.apply(raw, canonicalVersion);
    const beforeSet = [...new Set(sites.map((s) => s.current))];
    return {
      relPath: target.relPath,
      absPath,
      before: beforeSet.join(", "),
      changed: next !== raw,
      siteCount: sites.length,
      next,
    };
  });

  if (dryRun) {
    console.log(`[dry-run] Target version: ${canonicalVersion}`);
    for (const item of planned) {
      const status = item.changed ? `${item.before} -> ${canonicalVersion}` : `${canonicalVersion} (unchanged)`;
      console.log(`  ${item.relPath} (${item.siteCount} site${item.siteCount > 1 ? "s" : ""}): ${status}`);
    }
    return;
  }

  let updatedFiles = 0;
  for (const item of planned) {
    if (item.changed) {
      writeAtomic(item.absPath, item.next);
      updatedFiles++;
      console.log(`updated ${item.relPath}: ${item.before} -> ${canonicalVersion}`);
    } else {
      console.log(`unchanged ${item.relPath}: ${canonicalVersion}`);
    }
  }
  console.log(`Synced ${updatedFiles}/${planned.length} authoritative files to ${canonicalVersion}`);
}

try {
  main();
} catch (err) {
  console.error(`error: ${err.message}`);
  process.exit(1);
}
