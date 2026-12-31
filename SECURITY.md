# Security Policy & Privacy Pledge

> **Brand Transition Note**: **WardCage** was formerly known as **MCP-Guard** (`0.2.x`). Starting with `0.3.0`, the project module, CLI (`wardcage`), and release artifacts use the **WardCage** name, while preserving a 2-minor-version compatibility layer for existing `mcp-guard` configurations and aliases.

---

## 1. Supported Versions

| Version | Brand | Status | Security Support |
| :--- | :--- | :--- | :--- |
| **`0.4.x`** | **WardCage** | Active | Full security fixes, release provenance attestations, and patch releases |
| `0.3.x` | WardCage | Maintenance | Security fixes and upgrade path to `0.4.x` (`wardcage`) |
| `0.2.x` | MCP-Guard (legacy) | Transition | 2-minor-version compatibility guidance; please upgrade to `0.4.x` (`wardcage`) |
| `< 0.2.0` | MCP-Guard (legacy) | End of Life | No longer supported; upgrade to `0.4.x` |

---

## 2. Private Vulnerability Reporting

Please **do NOT** open public GitHub Issues, Discussions, or Pull Requests for unpatched security vulnerabilities.

Report security issues privately via GitHub Security Advisories:

- **Advisory Portal**: <https://github.com/yingzhongshuoqi/wardcage/security/advisories/new>

When submitting a report, please include as much of the following as possible:

1. **Affected component & version** (output of `wardcage version` or `CGO_ENABLED=0 go build` commit SHA).
2. **Environment details** (OS, architecture, sandbox mode `os`/`docker`/`none`, transport `stdio`/`streamable-http`).
3. **Minimal reproduction steps or PoC** (sanitized `wardcage.yaml`, MCP JSON-RPC payload, or hook input).
4. **Impact assessment** (e.g., policy bypass, path traversal/TOCTOU, secret leakage, SSRF, taint bypass, or privilege escalation).

---

## 3. Coordinated Disclosure Process & Response SLAs

We follow coordinated vulnerability disclosure and commit to the following response targets:

| Milestone | Target SLA | Details |
| :--- | :--- | :--- |
| **Initial Acknowledgement** | **Within 48 hours** | Confirm receipt of your private advisory report. |
| **Triage & Severity Assessment** | **Within 5 business days** | Reproduce the issue, verify scope, and assign severity (CVSS / impact tier). |
| **Critical / High Remediation Target** | **Within 14 days** | Develop, test (including regression/adversarial cases), and prepare a coordinated patch release. |
| **Advisory Publication** | **Upon fix release** | Publish a GitHub Security Advisory with credit to the reporter (unless anonymity is requested). |

---

## 4. Release Integrity & Build Provenance

Official `WardCage` releases are built with `CGO_ENABLED=0` and `-trimpath` on GitHub-hosted runners and provide:

1. **`SHA256SUMS.txt`**: Verified automatically by `scripts/install.sh`, `scripts/install.ps1`, and `action.yml`.
2. **SLSA Build Provenance Attestation**: Tag releases generate verifiable provenance via `actions/attest-build-provenance@v2` bound to `dist/SHA256SUMS.txt`. You can verify downloaded checksums with the GitHub CLI:
   ```bash
   gh attestation verify SHA256SUMS.txt --repo yingzhongshuoqi/wardcage
   ```

---

## 5. Privacy & Zero-Telemetry Pledge

**WardCage is designed as a 100% local-first security boundary. Your prompts, tool arguments, credentials, and audit logs never leave your machine by default.**

1. **Zero Default Outbound Connections**: `wardcage` (`daemon`, `wrap`, `proxy`, `scan`, `hook`, `ui`) makes **zero** network connections on startup or during normal operation unless you explicitly configure a remote upstream MCP server (`streamable-http`), an explicit webhook classifier, or an explicit telemetry endpoint.
2. **Zero Analytics or Phone-Home**: WardCage contains **no** usage analytics, crash-reporting beacons, license-check pings, update-check calls at runtime, or third-party tracking SDKs.
3. **Local-Only State & Audit Ledger**: Tool pins (`tool_pins`), scoped HITL leases (`scoped_leases`), and the tamper-evident SHA-256 hash-chained SQLite WAL audit ledger (`ledger.db`) are stored strictly locally under `~/.wardcage` (with read-only migration compatibility for legacy `~/.mcp-guard`).
4. **In-Memory Control Plane Token**: The Web Console `#token=` is held in process/browser memory (`history.replaceState(null, "", "/")`) and is never logged or transmitted off-host (`127.0.0.1` loopback only).
5. **Opt-In Telemetry Only**: OpenTelemetry (`observability.otel_endpoint`) and secondary webhook classifiers (`security.classifier_hook`) are **disabled by default** and only emit data to destinations explicitly configured by you in `wardcage.yaml` (and webhook URLs are protected by anti-DNS-rebinding SSRF checks).
