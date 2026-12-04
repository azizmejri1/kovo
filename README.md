# Kovo

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/kovo-sh/kovo?sort=semver)](https://github.com/kovo-sh/kovo/releases/latest)
[![Verify Kovo](https://github.com/kovo-sh/kovo/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/kovo-sh/kovo/actions/workflows/verify.yml)
[![Website](https://img.shields.io/badge/website-kovo.sh-black)](https://kovo.sh)

**Open-source AI pentester that won't break prod.**

*Catch the real-world vulnerabilities attackers find with ARTEX—backed by host-enforced guardrails, not prompts.*

Self-hosted · Apache 2.0 · [Watch the interactive replay on kovo.sh](https://kovo.sh) · [Docker guide](docs/DOCKER.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

> [!IMPORTANT]
> **Authorized testing only.** Only assess applications you own or have explicit written authorization to test.

---

## Why Kovo

ARTEX proved autonomous AI agents can run real pentests end to end—but red-team tools are easy to misuse on your own software. Kovo brings that same autonomous depth with host-enforced guardrails, so you never probe third-party hosts, wreck production data, or leak test credentials.

- **Air-gapped workers (`--network=none`)** — Workers run in hardened `--read-only --network=none --cap-drop=ALL` containers (UID `10001`). They cannot open a raw socket. Every outbound request passes through the **Host Request Broker**, which enforces your scope allowlist, execution tiers (**Tiers 0–3**, starting read-only), and RPS rate limits.
- **Opaque persona vault (`0 creds to LLM`)** — Test multi-user and cross-tenant authorization without ever showing cookies, tokens, or JWTs to the model. Sessions stay sealed on the host; the broker injects them, and agents only see opaque placeholders like `[redacted:user_b]`.
- **Code-aware + zero-LLM replay proof (`/repos:ro`, `Verify fix`)** — Mount your repositories read-only (`/repos`) so agents read your actual routes and handlers. Every confirmed finding carries a replayable proof you can re-run after shipping a fix.

### Locked to your apps, by design

```mermaid
flowchart LR
    W["Worker Container<br/>--network=none · UID 10001"]
    B["Host Request Broker<br/>Scope Allowlist · Tiers 0–3 · Opaque Persona Vault"]
    T["Approved Target App"]
    X["Out-of-Scope / Third-Party Host"]

    W -->|"every request"| B
    B -->|"allowed"| T
    B -.->|"blocked"| X

    classDef allowed fill:#e6f4ea,stroke:#1e8e3e,color:#0d652d
    classDef blocked fill:#fce8e6,stroke:#d93025,color:#a50e0e
    class T allowed
    class X blocked
```

1. **Isolated** — Worker containers run with `--network=none` and no secrets; raw sockets die at the container wall.
2. **Brokered** — Approved requests pass through the Host Request Broker, which swaps persona placeholders for sealed credentials before contacting your app.
3. **Blocked** — Any request targeting an out-of-scope or third-party host hits the scope wall and never gets a packet.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full technical design.

---

## Receipts, not hallucinated reports

AI pentesters are notorious for confident-sounding findings that don't reproduce. Kovo doesn't take the model's word for it:

- **Control vs. variant proof** — A finding is only marked confirmed when the host confirmation kernel verifies its stored replay assertions: a benign control request and a variant request whose difference demonstrates the vulnerability.
- **Verified by the host, not the LLM** — Confirmation runs deterministically on the host. The model can propose; only the kernel can confirm.
- **Verify fix with zero LLM tokens** — Ship a patch, click **Verify fix**, and Kovo replays the stored assertions against your live app. No model calls, no new tokens, a clear pass/fail.

---

## Getting started

First pentest in five minutes—run with Docker Compose (recommended) or build from source.

### 1. Start Kovo

#### Option A — Docker Compose (recommended)

Runs Kovo as two unprivileged containers (`kovo` + `docker-socket-proxy`, no `--privileged` and no Docker-in-Docker) using prebuilt multi-arch (`linux/amd64`, `linux/arm64`) images from GHCR:

```sh
curl -fsSLO https://raw.githubusercontent.com/kovo-sh/kovo/main/docker-compose.yml && \
curl -fsSL --create-dirs -o docker/chromium-seccomp.json https://raw.githubusercontent.com/kovo-sh/kovo/main/docker/chromium-seccomp.json && \
docker compose up --pull always
```

The compose file loads its Chromium sandbox profile from `./docker/chromium-seccomp.json`, so fetch both files into the same directory.

`--pull always` fetches the latest `ghcr.io/kovo-sh/kovo:latest` on every start; the hardened `ghcr.io/kovo-sh/kovo-worker` image is pulled automatically on first run (`KOVO_WORKER_AUTO_PULL=1`).

To run a pinned release or prerelease tag, set `KOVO_VERSION`:

```sh
KOVO_VERSION=v0.0.5-rc.1 docker compose up
```

Works out of the box on **macOS Docker Desktop**, **WSL2**, and **Linux** (worker scratch space uses named-volume subpaths, which require Docker Engine 26.0+).

Then open the **one-time bootstrap URL** printed in the `kovo` logs (for example, `http://127.0.0.1:8000/?bootstrap=...`). Opening it once consumes the secret and sets a local `HttpOnly`, `SameSite=Strict` session cookie; every unauthenticated request fails closed with `401`.

See [docs/DOCKER.md](docs/DOCKER.md) for `KOVO_PORT`, `KOVO_VERSION`, the `KOVO_HOST_SCRATCH_DIR` bind-mount alternative, and the `docker-socket-proxy` security model.

#### CLI Quickstart — `@kovo-sh/cli`

To use the same Compose topology without downloading files by hand, run the zero-dependency CLI (requires Node.js 20.11+ and Docker). It writes the compose and seccomp files to `~/.kovo`, pulls the `kovo` and `kovo-worker` images that match its own version, waits for `/health`, and prints a one-time sign-in link:

```sh
npx @kovo-sh/cli up          # start Kovo
npx @kovo-sh/cli doctor      # check Docker, compose, health, and isolation (docker-proxy EXEC=0, no docker.sock in kovo)
npx @kovo-sh/cli scan --origin https://staging.example.com --fail-on high --sarif kovo.sarif
```

`kovo login` creates a new sign-in link, `kovo runs list|inspect|export` browses results, and `kovo down` stops the stack without deleting your data. See [packages/cli/README.md](packages/cli/README.md) for details.

To work on findings from a coding agent, register the CLI's MCP server. It provides `kovo_list_findings`, `kovo_get_finding`, `kovo_verify_fix`, and `kovo_triage_finding`, and it redacts secrets from every result. For Cursor, Windsurf, and Antigravity setup, see [Coding agents (MCP)](packages/cli/README.md#coding-agents-mcp).

```sh
claude mcp add kovo -- npx -y @kovo-sh/cli mcp   # Claude Code; uses the session from `kovo login`
```

#### Upgrading Kovo

When a new release is out, a small **Update** pill appears in the sidebar. Kovo never updates itself from inside its container. Run the upgrade on the host instead:

```sh
npx @kovo-sh/cli@latest upgrade      # CLI installs: refuses while a scan is running (--force to override)
docker compose up -d --pull always   # Option A installs: run in the directory that holds docker-compose.yml
```

`kovo upgrade` refreshes `docker-compose.yml` and `docker/chromium-seccomp.json`, pulls the pinned `kovo` and `kovo-worker` images, recreates the containers, and waits for `/health`. Your `.env`, `compose.override.yml`, and data volumes are kept. To roll back, run `kovo upgrade --tag <previous tag>`. The release check is a single anonymous request to the GitHub Releases API, cached for 6 hours. Set `KOVO_DISABLE_UPDATE_CHECK=1` to turn it off.

#### Option B — Run from source

Requires **Node.js 24.13.1+** and a local Docker daemon for isolated `--network=none` worker containers:

```sh
git clone https://github.com/kovo-sh/kovo.git
cd kovo
npm ci
npm run worker:install
npm run worker:build
npx playwright install chromium
npm run build
npm start
```

Open the one-time `http://127.0.0.1:8000/?bootstrap=...` URL printed on startup (also written to `${KOVO_DATA_DIR:-.kovo}/bootstrap`, mode `0600`). Set `PORT` or `KOVO_DATA_DIR` to customize the port or data directory.

Prefer the terminal or CI? The same engine runs headless:

```sh
npm run scan -- --help
```

The CLI takes approved `--origin` URLs and read-only `--repo` paths, and can write SARIF reports and exit non-zero on findings above a `--fail-on` severity.

### 2. Bring your own model

Open **Model settings** in the UI and plug in any **OpenAI-compatible** (Responses API) or **Anthropic** (Messages API) key:

| Setting | Recommended default |
| --- | --- |
| **Provider** | OpenRouter |
| **Model** | DeepSeek v4.1 Flash (`deepseek/deepseek-v4.1-flash-1017`) |
| **Also works** | Any OpenAI Responses or Anthropic Messages-compatible endpoint |

Why DeepSeek v4.1 Flash? It offers the best speed-to-cost ratio for security testing: pentest runs are long, tool-heavy agent sessions, so fast, inexpensive tokens let Kovo explore more of your app within the same budget.

### 3. Launch your first pentest

1. Paste your target website URL.
2. Review and approve the discovered domains in scope.
3. Optionally connect read-only GitHub repos (`/repos`) and test accounts in the opaque persona vault.
4. Launch the run, inspect confirmed replay proofs, and click **Verify fix** after shipping patches.

---

## How it stacks up

| Dimension | **Kovo** | ARTEX | Strix | Classic DAST (ZAP / Nuclei) |
| --- | --- | --- | --- | --- |
| **Safety & guardrails** | Air-gapped worker, host broker, Tiers 0–3, opaque vault | Built for red-teaming; easy to misuse on your own apps | Containerized; operator-managed safety | Rule/template driven; manual auth and scope tuning |
| **Finding proof** | Zero-LLM replay proof + Verify Fix | Agent-generated PoCs and reports | Agent exploit scripts and PoCs | Signature match; manual false-positive triage |
| **Code context** | Full read-only `/repos` mounts | Primarily external / black-box | Source + dynamic hybrid | Black-box HTTP only |
| **Interface** | Self-hosted end-to-end management UI | Self-hosted web UI | CLI-first | Desktop GUI (ZAP) / CLI (Nuclei) |
| **License** | Apache 2.0 | Open-source / source-available | Apache 2.0 | Apache 2.0 / MIT |

---

## Security

Found a vulnerability in Kovo itself? Please **do not open a public issue**. Report it privately:

- **[GitHub Security Advisories](https://github.com/kovo-sh/kovo/security/advisories/new)** (preferred)
- Email **[security@kovo.sh](mailto:security@kovo.sh)**

See [SECURITY.md](SECURITY.md) for what to include, response expectations, and our security boundaries. Published fixes are listed under [Previous Security Disclosures](SECURITY.md#previous-security-disclosures).

---

## FAQ

- **Is Kovo free? What are the restrictions?**
  100% free and open source under **Apache 2.0**. Unlimited runs across all your apps—you only pay your own LLM provider.
- **Can it really not break production?**
  Workers run with `--network=none`, so every request passes through the host broker. You control the domain allowlist, RPS rate limits, and execution tier (Tiers 0–3, starting read-only), and test credentials stay sealed in the host vault—never shown to the LLM.
- **Enterprise Edition (in development):**
  SSO, configurable roles and RBAC, and scheduled routine pentest runs with automated email and Slack reports. Contact [will@kovo.sh](mailto:will@kovo.sh?subject=Kovo%20Enterprise).

---

## Built in the open

Built under the [Apache 2.0 License](LICENSE) by **Will Chen** (ex-Google Staff Software Engineer, creator of [Dyad](https://github.com/dyad-sh/dyad) and [Mesop](https://github.com/mesop-dev/mesop)).

---

## Developing Kovo

### Prerequisites & setup

- **Node.js `>= 24.13.1`** and a local **Docker** daemon (`docker` CLI reachable by your shell, e.g. via the `docker` group)
- Install dependencies, the worker's dependencies, the local hardened worker image, and Playwright Chromium:

```sh
npm ci
npm run worker:install
npm run worker:build
npx playwright install chromium
```

### Development & verification commands

```sh
npm run check                        # TypeScript typecheck (tsc --noEmit)
npm run build                        # Production Vite/TanStack Start build
bash scripts/sim-gate.sh             # Fast zero-LLM flight gate: static boundary checks + simulator & cassette-replay suites
bash scripts/worker-gate.sh          # Full pre-handoff gate: static ratchets + tsc + fast zero-LLM suites
npm run test:boundaries              # Security boundary & broker tests
npm run test:e2e                     # Playwright UI tier (tests/ui/ + pinned real-Chromium suites)
bash scripts/docker-smoke.sh         # Verify worker UID 10001 + --network=none bridge handshake
```

To verify the full Docker Compose sibling-container stack locally:

```sh
docker build -t kovo:local --build-arg KOVO_WORKER_IMAGE=kovo-worker:v4 .
bash scripts/docker-compose-smoke.sh
```

After editing anything under `worker/`, rebuild the local image with `npm run worker:build`. See [docs/DOCKER.md](docs/DOCKER.md) for the human-approved container release process and [docs/SMOKE-BATTERY.md](docs/SMOKE-BATTERY.md) for the agentic inner-loop smoke battery.
