# @kovo-sh/cli

Launch [Kovo](https://github.com/kovo-sh/kovo) on your machine and run headless security scans from a
terminal or CI. The CLI starts the hardened Docker Compose stack (the `kovo` server plus a
`docker-socket-proxy` sidecar with `EXEC=0`) and drives scans through the server's Web-RPC.

```sh
npx @kovo-sh/cli up        # start Kovo and print a one-time sign-in link
# or install it globally
npm i -g @kovo-sh/cli
kovo doctor                # check Node, Docker, compose, stack files, health, and isolation
```

Requirements: Node.js >= 20.11 and Docker with the Compose v2 plugin.

## Commands

| Command | What it does |
| --- | --- |
| `kovo up [--port 8000] [--bind 127.0.0.1] [--tag vX.Y.Z] [--pull] [--no-wait] [--timeout 180] [--json]` | Writes `docker-compose.yml` and `docker/chromium-seccomp.json` into the Kovo home, pulls the pinned `kovo` and `kovo-worker` images, starts the stack, waits for `/health`, and prints a sign-in link. |
| `kovo upgrade [--tag vX.Y.Z] [--force] [--url <url>] [--no-wait] [--timeout 180] [--json]` | Upgrades an existing stack in place. Run it as `npx @kovo-sh/cli@latest upgrade` to get the newest release. It refuses while a scan is running or queued (unless you pass `--force`), refreshes the stack files, always pulls the pinned `kovo` and `kovo-worker` images, recreates the containers, and waits for `/health`. |
| `kovo down [--volumes]` | Stops the stack. Your data volumes are kept unless you pass `--volumes`. |
| `kovo status [--url <url>] [--json]` | Shows `docker compose ps` and the `/health` result. |
| `kovo logs [--service kovo\|docker-proxy] [--follow] [--tail <n>]` | Shows or follows container logs. |
| `kovo login [--url <url>] [--token <hex>] [--json] [--no-save]` | Creates a one-time sign-in link that expires after 5 minutes and saves the CLI session to `session.json` (mode `0600`). |
| `kovo doctor [--url <url>] [--json]` | Shows a PASS/WARN/FAIL table and exits 1 if any required check fails. |
| `kovo scan --origin <url> [...]` | Creates a project and a run, approves the requested origins, waits for the run to finish, and can write SARIF or Markdown reports. |
| `kovo runs list \| inspect <run-id> \| export <run-id>` | Lists runs, prints a run summary with verified findings, or exports a report as `sarif`, `markdown`, or `json`. |
| `kovo mcp [--url <url>] [--token <hex>]` | Runs a stdio MCP server so coding agents (Claude Code, Cursor, Windsurf, Antigravity, …) can read, fix, verify, and triage Kovo findings. See [Coding agents (MCP)](#coding-agents-mcp). |

Every command accepts `--dir <path>` (the Kovo home) and `--help`.

### Scanning in CI

```sh
kovo up --no-wait && kovo status
kovo scan --origin https://staging.example.com --fail-on high --sarif kovo.sarif
```

Exit codes:

- `0`: the run completed with no verified findings at or above `--fail-on` (default `high`).
- `2`: the run has verified findings at or above `--fail-on`.
- `1`: an error, timeout, auth failure, or incomplete run.

Before you scan, configure an AI model in Kovo Settings. Open the link from `kovo login` to do this.

## Coding agents (MCP)

`kovo mcp` is a zero-dependency [Model Context Protocol](https://modelcontextprotocol.io) server on
stdio (JSON-RPC 2.0, one message per line). It talks to your running Kovo server over the same
Web-RPC the web UI uses, so run `kovo up` (or point `--url` at a remote server) and `kovo login`
first. stdout carries protocol messages only; diagnostics go to stderr.

| Tool | What it does |
| --- | --- |
| `kovo_list_findings` | Lists confirmed findings from `runId`, the latest run of `projectId`, or the most recent run. Filters: `severity` (minimum), `status` (`confirmed` \| `all`), `limit`. |
| `kovo_get_finding` | Returns finding details, code locations, structured proof (replay verdict, oracle facts such as signed-URL upload policy fields or X-Forwarded-For quota progression, composite hop chain), a redacted cURL reproduction, retest history, and a Markdown fix brief. |
| `kovo_verify_fix` | Re-runs the finding's recorded replay spec on the Kovo server (Verify Fix) and waits for the verdict: `fixed: true`, `fixed: false` (still vulnerable), or `null` (inconclusive, pending, or queued with `wait: false`). |
| `kovo_triage_finding` | Sets the triage status (`open`, `confirmed_by_operator`, `accepted_risk`, `false_positive`, `fixed`) and an optional note. |

Every tool result is secret-redacted: `Authorization`, `Cookie`/`Set-Cookie`, API-key and CSRF
headers, bearer tokens and JWTs, and secret-bearing query parameters (`token=`, `key=`, `signature=`,
`X-Goog-Signature=`, …) are replaced with `[redacted]`. Authenticated steps in the cURL repro use a
`<session for persona …>` placeholder rather than a real credential.

**Claude Code**

```sh
claude mcp add kovo -- npx -y @kovo-sh/cli mcp
```

**Cursor** (`~/.cursor/mcp.json` or `.cursor/mcp.json`), **Windsurf** (`~/.codeium/windsurf/mcp_config.json`),
and **Antigravity** (*Manage MCP Servers → View raw config*) all use the same `mcpServers` entry:

```json
{
  "mcpServers": {
    "kovo": { "command": "npx", "args": ["-y", "@kovo-sh/cli", "mcp"] }
  }
}
```

The server uses the session that `kovo login` saved to `~/.kovo/session.json` (mode `0600`). For a
remote server, add `"--url", "https://kovo.example.com"` to `args` and run `kovo login --url …` once.
Avoid putting `KOVO_TOKEN` in a shared or committed MCP config file.

A typical loop: *"List my high-severity Kovo findings, fix the top one, then verify the fix."* The
agent calls `kovo_list_findings`, uses the fix brief from `kovo_get_finding`, deploys your change
to the scanned environment, and calls `kovo_verify_fix`. `KOVO_MCP_POLL_MS` sets how often
`kovo_verify_fix` polls for the verdict (default 3000 ms).

## Environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `KOVO_HOME` | `~/.kovo` | Holds the stack files, CLI state, and `session.json`. |
| `KOVO_URL` | saved session, or `http://127.0.0.1:8000` | Kovo server for `scan`, `runs`, and `login`. |
| `KOVO_TOKEN` | saved session | Owner session token (64 hex characters) for a remote server. |
| `KOVO_PORT`, `KOVO_BIND_HOST` | `8000`, `127.0.0.1` | Port and bind address for `kovo up`. |
| `KOVO_DISABLE_UPDATE_CHECK` | unset | Set to `1` to turn off the update hint in `kovo doctor` / `kovo status`. |

`kovo up` and `kovo upgrade` never touch the Docker volumes, `.env`, or `compose.override.yml` in the Kovo
home. If you edit one of the CLI-managed stack files, it is backed up before the CLI resyncs it.

## Upgrading

```sh
npx @kovo-sh/cli@latest upgrade      # recommended
docker compose up -d --pull always   # Compose-only installs (run in the directory with docker-compose.yml)
```

`kovo upgrade` targets the release that matches the CLI version, so run it with `@latest`. It checks
the running server for active scans first and stops with exit code 1 if any are running or queued.
Pass `--force` to upgrade anyway, which interrupts those scans. To roll back, run
`kovo upgrade --tag <previous tag>`.

In text mode, `kovo doctor` and `kovo status` print a one-line hint when a newer release exists. The
check is one anonymous GitHub API request with a 1.5 s limit. It never changes the exit code and
stays silent when you are offline, use `--json`, run in CI, or pipe the output.

## Security and provenance

- **Zero runtime dependencies.** The package uses only Node.js built-ins and has no install scripts.
- **Pinned images.** Each CLI release pins `ghcr.io/kovo-sh/kovo` and `ghcr.io/kovo-sh/kovo-worker` to
  the release tag it shipped with (`@kovo-sh/cli@X.Y.Z` runs `vX.Y.Z`). Pass `--tag` to use a
  different tag.
- **Isolation.** The `kovo` container never mounts `/var/run/docker.sock`. Worker containers are
  spawned only through `docker-socket-proxy` with `EXEC=0`, and `kovo doctor` checks this.
- **Provenance.** Releases are published from GitHub Actions with npm Trusted Publishing (OIDC) and
  SLSA build provenance. No long-lived npm token is involved. To verify the package, run
  `npm audit signatures`.
- **Secret handling.** Session secrets are saved only to `session.json` with owner-only permissions,
  and they are redacted from error output.

## License

Apache-2.0
