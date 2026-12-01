# Security Policy

Kovo is a security tool, so we hold its own boundaries to a high bar. Thank you for helping keep Kovo and its users safe.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report privately through either channel:

- **Preferred:** [Open a private GitHub Security Advisory](https://github.com/kovo-sh/kovo/security/advisories/new)
- **Email:** [security@kovo.sh](mailto:security@kovo.sh)

### What to include

- **Affected version or commit:** release tag (e.g. `v0.0.3`), image digest, or commit SHA, plus deployment mode (Docker Compose or from source) and host OS.
- **Reproduction steps:** a minimal, step-by-step reproduction, including any relevant configuration, scope settings, and execution tier.
- **Impact:** which boundary is affected and how, for example:
  - **Host Request Broker:** scope allowlist bypass, tier escalation, or rate-limit evasion
  - **Worker isolation:** escape from the `--network=none` / UID `10001` container, or network egress that bypasses the broker
  - **Persona vault:** test credentials, cookies, or tokens exposed to the model, logs, reports, or workers
  - **Authentication:** bootstrap or session bypass on the Kovo web UI or API
- Any suggested mitigation, if you have one.

Please never include real third-party credentials or data in your report.

### What to expect

- **Acknowledgement within 48 hours** of your report.
- An initial assessment and severity estimate, followed by regular updates while we work on a fix.
- **Coordinated disclosure:** once a patched release is available, we publish a GitHub Security Advisory (with a CVE where appropriate) and credit you, unless you prefer to stay anonymous.

Please give us a reasonable chance to release a fix before any public disclosure.

## Security Architecture & Scope

Kovo's guardrails are enforced by the host, not by prompts. In-scope security boundaries include:

- **Air-gapped workers:** agent workers run in hardened `--read-only --network=none --cap-drop=ALL` containers as UID `10001`, with no secrets and no raw sockets.
- **Host Request Broker scope wall:** every outbound request is mediated by the host broker, which enforces the approved scope allowlist, execution tiers (Tiers 0–3), and RPS rate limits. Requests to out-of-scope or third-party hosts are blocked.
- **Opaque persona vault:** test-account credentials and sessions stay sealed on the host. The broker injects them into approved requests; the model and workers only see opaque placeholders.
- **Fail-closed bootstrap auth:** the web UI requires a one-time bootstrap secret that sets an `HttpOnly`, `SameSite=Strict` session cookie. Unauthenticated requests fail closed with `401`.

See [ARCHITECTURE.md](ARCHITECTURE.md) and [docs/DOCKER.md](docs/DOCKER.md) for details.

**Generally out of scope:** findings that require an already-compromised host or Docker daemon, vulnerabilities in your own target applications discovered *by* Kovo, and issues in third-party LLM providers.

## Authorized Use Policy

Kovo is built for defensive security testing. **Only scan systems you own or have explicit written authorization to test.** You are responsible for complying with all applicable laws and agreements when running Kovo.

## Previous Security Disclosures

Published advisories are listed on [GitHub Security Advisories](https://github.com/kovo-sh/kovo/security/advisories).

| Date | Advisory | Summary | Fixed in |
| --- | --- | --- | --- |
| — | — | — | — |

*No published security advisories yet. Published advisories will be archived here and on GitHub Security Advisories.*
