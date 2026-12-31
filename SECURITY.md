# Security Policy

## Supported Versions

| Version | Status | Support |
| :--- | :--- | :--- |
| **`0.5.x`** | Active | Security fixes, release checksums, and SLSA build provenance |
| `0.4.x` | Maintenance | Security fixes and upgrade guidance to `0.5.x` |
| `< 0.4.0` | End of Life | Unsupported; upgrade to `0.5.x` |

## Reporting a Vulnerability

Do not open public GitHub issues, discussions, or pull requests for unpatched security vulnerabilities.

Submit reports privately through GitHub Security Advisories:

- <https://github.com/yingzhongshuoqi/wardcage/security/advisories/new>

Include:

1. **Version and build details**: output of `wardcage version` or commit SHA.
2. **Environment**: OS, architecture, sandbox mode (`os`/`docker`/`none`), transport (`stdio`/`streamable-http`).
3. **Reproduction**: minimal sanitized `wardcage.yaml`, JSON-RPC payload, or hook input.
4. **Impact**: e.g., policy bypass, path traversal/TOCTOU, secret leakage, SSRF, taint bypass, or privilege escalation.

## Disclosure Process

| Milestone | Target SLA | Details |
| :--- | :--- | :--- |
| Initial acknowledgement | Within 48 hours | Confirm receipt of the advisory report. |
| Triage and severity | Within 5 business days | Reproduce the issue and assess scope/severity. |
| Remediation target (High/Critical) | Within 14 days | Prepare fix, regression tests, and patch release. |
| Advisory publication | Upon fix release | Publish advisory with reporter credit unless anonymity is requested. |

## Release Verification

Official `wardcage` binaries are built with `CGO_ENABLED=0` and `-trimpath` on GitHub-hosted runners:

- **`SHA256SUMS.txt`**: verified by `scripts/install.sh`, `scripts/install.ps1`, and `action.yml`.
- **SLSA Build Provenance**: tag releases emit attestations via `actions/attest-build-provenance@v2` bound to `SHA256SUMS.txt`:

```bash
gh attestation verify SHA256SUMS.txt --repo yingzhongshuoqi/wardcage
```

## Privacy and Zero-Telemetry

`wardcage` runs locally. Prompts, tool arguments, credentials, and audit logs do not leave your machine by default.

- **No default outbound connections**: `daemon`, `wrap`, `proxy`, `scan`, `hook`, and `ui` make no network connections unless you explicitly configure a remote `streamable-http` upstream, a webhook classifier, or an OpenTelemetry endpoint.
- **No analytics or runtime update checks**: no telemetry beacons, crash reporters, or background version checks.
- **Local state**: tool pins (`tool_pins`), scoped HITL leases (`scoped_leases`), and the hash-chained SQLite WAL audit ledger (`ledger.db`) reside locally under `~/.wardcage`.
- **In-memory control token**: the Web UI `#token=` is held in process/browser memory (`history.replaceState(null, "", "/")`) on `127.0.0.1` loopback only.
- **Opt-in integrations**: `observability.otel_endpoint` and `security.classifier_hook` are disabled by default and guarded by anti-DNS-rebinding SSRF checks when configured.
