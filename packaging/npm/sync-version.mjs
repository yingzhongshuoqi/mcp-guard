#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgPath = path.join(__dirname, "wardcage", "package.json");

function parseArgs(argv) {
  let version = "";
  let checkOnly = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--check") {
      checkOnly = true;
    } else if (arg === "--version" && i + 1 < argv.length) {
      version = argv[++i];
    } else if (!arg.startsWith("-") && !version) {
      version = arg;
    } else {
      console.error(`Unknown or incomplete argument: ${arg}`);
      process.exit(2);
    }
  }
  return { version: version.replace(/^v/, "").trim(), checkOnly };
}

function main() {
  const { version, checkOnly } = parseArgs(process.argv.slice(2));
  const raw = fs.readFileSync(pkgPath, "utf8");
  const pkg = JSON.parse(raw);

  const targetVersion = version || pkg.version;
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(targetVersion)) {
    console.error(`Invalid semver version: "${targetVersion}"`);
    process.exit(2);
  }

  const optDeps = pkg.optionalDependencies || {};
  const depNames = Object.keys(optDeps).filter((k) => k.startsWith("@wardcage/cli-"));
  if (depNames.length !== 6) {
    console.error(`Expected 6 @wardcage/cli-* optionalDependencies, found ${depNames.length}`);
    process.exit(1);
  }

  if (checkOnly) {
    let mismatch = pkg.version !== targetVersion;
    for (const dep of depNames) {
      if (optDeps[dep] !== targetVersion) {
        console.error(`Mismatch: ${dep} is ${optDeps[dep]}, expected ${targetVersion}`);
        mismatch = true;
      }
    }
    if (mismatch) {
      process.exit(1);
    }
    console.log(`npm package versions match ${targetVersion}`);
    return;
  }

  pkg.version = targetVersion;
  for (const dep of depNames) {
    optDeps[dep] = targetVersion;
  }
  pkg.optionalDependencies = optDeps;

  fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`, "utf8");
  console.log(`Synced wardcage npm package and ${depNames.length} platform optionalDependencies to ${targetVersion}`);
}

main();
