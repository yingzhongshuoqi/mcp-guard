#!/usr/bin/env node
"use strict";

const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const PLATFORM_PACKAGES = {
  "darwin:arm64": "@wardcage/cli-darwin-arm64",
  "darwin:x64": "@wardcage/cli-darwin-x64",
  "linux:arm64": "@wardcage/cli-linux-arm64",
  "linux:x64": "@wardcage/cli-linux-x64",
  "win32:arm64": "@wardcage/cli-win32-arm64",
  "win32:x64": "@wardcage/cli-win32-x64"
};

function printInstallHelp(reason) {
  console.error(`wardcage: ${reason}`);
  console.error("");
  console.error("Supported prebuilt platforms: darwin/linux/win32 on x64 and arm64.");
  console.error("If optionalDependencies were skipped (e.g. --omit=optional or --ignore-optional),");
  console.error("reinstall without omitting optional dependencies or install WardCage directly:");
  console.error("  Homebrew (macOS/Linux): brew tap yingzhongshuoqi/tap && brew install wardcage");
  console.error("  Scoop (Windows)       : scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket && scoop install yingzhongshuoqi/wardcage");
  console.error("  WinGet (Windows)      : winget install Yingzhongshuoqi.WardCage");
  console.error("  uvx (Python)          : uvx wardcage scan");
  console.error("  Releases              : https://github.com/yingzhongshuoqi/wardcage/releases");
}

function resolveBinaryPath() {
  const key = `${process.platform}:${process.arch}`;
  const pkgName = PLATFORM_PACKAGES[key];
  if (!pkgName) {
    printInstallHelp(`unsupported platform/architecture (${process.platform}/${process.arch}).`);
    process.exit(1);
  }

  let pkgJsonPath;
  try {
    pkgJsonPath = require.resolve(`${pkgName}/package.json`);
  } catch (err) {
    printInstallHelp(`platform binary package "${pkgName}" is not installed (${err.code || err.message}).`);
    process.exit(1);
  }

  const ext = process.platform === "win32" ? ".exe" : "";
  const binPath = path.join(path.dirname(pkgJsonPath), "bin", `wardcage${ext}`);
  if (!fs.existsSync(binPath)) {
    printInstallHelp(`expected binary not found at "${binPath}".`);
    process.exit(1);
  }

  return binPath;
}

function main() {
  const binPath = resolveBinaryPath();
  const child = spawn(binPath, process.argv.slice(2), {
    stdio: "inherit",
    windowsHide: false
  });

  const forwardSignal = (signal) => {
    if (!child.killed) {
      try {
        child.kill(signal);
      } catch {
        // Ignore if child already exited.
      }
    }
  };

  process.on("SIGINT", () => forwardSignal("SIGINT"));
  process.on("SIGTERM", () => forwardSignal("SIGTERM"));
  if (process.platform !== "win32") {
    process.on("SIGHUP", () => forwardSignal("SIGHUP"));
  }

  child.on("error", (err) => {
    console.error(`wardcage: failed to launch "${binPath}": ${err.message}`);
    process.exit(1);
  });

  child.on("exit", (code, signal) => {
    if (signal) {
      try {
        process.kill(process.pid, signal);
      } catch {
        process.exit(1);
      }
      return;
    }
    process.exit(code === null ? 1 : code);
  });
}

main();
