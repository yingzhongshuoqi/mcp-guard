# WardCage (`wardcage`)

**Zero-trust local MCP security gateway and policy control plane for AI coding agents.**

WardCage audits local MCP client configurations across 9 AI coding clients (Claude Desktop, Claude Code, Cursor, VS Code / Copilot, Windsurf / Devin, Codex CLI, OpenCode, Antigravity, Hermes) and protects local STDIO and remote Streamable HTTP MCP servers with RFC 8785 JCS tool pinning, static poisoning detection, dynamic taint tracking, secret redaction, OS-level sandboxing, and a hash-chained SQLite audit ledger.

## Quick Start (Zero `postinstall` Scripts)

```bash
# 3-second read-only audit with shareable redacted security card
npx wardcage scan --card

# Interactive offline sandbox demo (touches zero real configs)
npx wardcage demo

# Protect detected MCP clients transactionally (reversible anytime)
npx wardcage setup
```

## Supply-Chain Design

This npm wrapper uses the `optionalDependencies` pattern (`@wardcage/cli-{darwin,linux,win32}-{x64,arm64}`) with **zero `postinstall` or `install` lifecycle scripts**. Only the static `CGO_ENABLED=0` Go binary matching your OS and CPU architecture is downloaded from npm.

## License

Apache-2.0 — see [yingzhongshuoqi/wardcage](https://github.com/yingzhongshuoqi/wardcage).
