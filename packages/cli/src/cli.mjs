// `kovo` command-line entry: argument parsing, help/version, dispatch, and exit-code policy.
//   0 = success; 1 = error / timeout / auth failure / failed checks; 2 = scan found verified findings >= --fail-on.
import { parseArgs } from 'node:util'
import { runDoctor } from './doctor.mjs'
import { cmdMcp } from './mcp.mjs'
import { cmdRunsExport, cmdRunsInspect, cmdRunsList, cmdScan } from './runs.mjs'
import { cmdDown, cmdLogin, cmdLogs, cmdStatus, cmdUp, cmdUpgrade } from './stack.mjs'
import { CliError, createContext, redactSecrets } from './util.mjs'
import { CLI_VERSION, DEFAULT_IMAGE_TAG, DEFAULT_KOVO_IMAGE, DEFAULT_WORKER_IMAGE } from './version.mjs'

const str = { type: 'string' }
const bool = { type: 'boolean' }
const DIR = { dir: str }
const CONN = { url: str, token: str }
const HELP = { help: { type: 'boolean', short: 'h' } }

const MAIN_HELP = `kovo ${CLI_VERSION} — launch Kovo and run headless security scans

Usage: kovo <command> [options]

Stack (Docker Compose: kovo + docker-proxy with EXEC=0):
  up        Start Kovo (pins ${DEFAULT_KOVO_IMAGE})
  upgrade   Upgrade Kovo to this CLI's release (refuses while scans are running)
  down      Stop Kovo (data volumes are kept unless --volumes)
  status    Show container state and /health
  logs      Show or follow container logs
  login     Mint a one-time browser sign-in link and save the CLI session
  doctor    Diagnose Node, Docker, compose, stack files, health, and isolation

Scanning (Web-RPC against the running server):
  scan      Create a project + run for --origin URLs and wait for results
  runs      list | inspect <run-id> | export <run-id>

Coding agents:
  mcp       Serve Kovo findings to Claude Code, Cursor, Windsurf, … as an MCP server (stdio)

Options:
  -h, --help       Show help (also: kovo <command> --help)
  -v, --version    Print the CLI version

Upgrade:     npx @kovo-sh/cli@latest upgrade   (or: docker compose up -d --pull always)
Environment: KOVO_HOME (default ~/.kovo), KOVO_URL, KOVO_TOKEN, KOVO_DISABLE_UPDATE_CHECK=1
Exit codes:  0 ok · 1 error/timeout/auth · 2 scan found verified findings >= --fail-on`

const COMMANDS = {
  up: {
    options: { ...DIR, port: str, bind: str, tag: str, pull: bool, 'no-wait': bool, timeout: str, json: bool },
    run: cmdUp,
    help: `Usage: kovo up [options]

Materialize docker-compose.yml + docker/chromium-seccomp.json into the Kovo home, pull the pinned
server and worker images, start the stack, wait for /health, and print a one-time sign-in link.

Options:
  --port <n>        Host port (default 8000; or KOVO_PORT)
  --bind <ip>       Host bind address (default 127.0.0.1; or KOVO_BIND_HOST)
  --tag <vX.Y.Z>    Image tag (default ${DEFAULT_IMAGE_TAG}, pins ${DEFAULT_WORKER_IMAGE})
  --dir <path>      Kovo home (default ~/.kovo; or KOVO_HOME)
  --pull            Re-pull images even if present locally
  --no-wait         Return right after \`docker compose up -d\`
  --timeout <sec>   Health wait timeout (default 180)
  --json            Machine-readable output`,
  },
  upgrade: {
    options: { ...DIR, port: str, bind: str, tag: str, url: str, force: bool, 'no-wait': bool, timeout: str, json: bool },
    run: cmdUpgrade,
    help: `Usage: kovo upgrade [options]

Upgrade an existing stack in place (run it as \`npx @kovo-sh/cli@latest upgrade\` to get the newest
release). Refuses while a scan is running or queued, refreshes docker-compose.yml +
docker/chromium-seccomp.json (your .env, compose.override.yml, and data volumes are kept), always
pulls the pinned server + worker images, recreates the containers, and waits for /health.

Options:
  --tag <vX.Y.Z>    Image tag (default ${DEFAULT_IMAGE_TAG}; also how you roll back)
  --force           Upgrade even if scans are running (they are interrupted)
  --url <url>       Server to check for active scans (default: the local stack)
  --port <n>        Host port (default: saved / 8000)
  --bind <ip>       Host bind address (default: saved / 127.0.0.1)
  --dir <path>      Kovo home (default ~/.kovo; or KOVO_HOME)
  --no-wait         Return right after \`docker compose up -d\`
  --timeout <sec>   Health wait timeout (default 180)
  --json            Machine-readable output

Docker Compose without the CLI: \`docker compose up -d --pull always\` in your compose directory.`,
  },
  down: {
    options: { ...DIR, volumes: bool },
    run: cmdDown,
    help: `Usage: kovo down [--dir <path>] [--volumes]

Stop the stack. Data volumes (projects, runs, findings) are kept unless --volumes is passed.`,
  },
  status: {
    options: { ...DIR, url: str, json: bool },
    run: cmdStatus,
    help: `Usage: kovo status [--dir <path>] [--url <url>] [--json]

Show \`docker compose ps\` and the /health result. Exits 1 when Kovo is not healthy.`,
  },
  logs: {
    options: { ...DIR, service: str, follow: { type: 'boolean', short: 'f' }, tail: str },
    run: cmdLogs,
    help: `Usage: kovo logs [--dir <path>] [--service kovo|docker-proxy] [--follow] [--tail <n>]`,
  },
  login: {
    options: { ...DIR, ...CONN, json: bool, 'no-save': bool },
    run: cmdLogin,
    help: `Usage: kovo login [--dir <path>] [--url <url>] [--token <hex>] [--json] [--no-save]

Mint a fresh one-time (5-minute) browser sign-in link from the running stack and save the CLI
session to <home>/session.json (mode 0600) for \`kovo scan\` / \`kovo runs\`. For a remote server,
pass --url and --token (or KOVO_TOKEN).`,
  },
  doctor: {
    options: { ...DIR, url: str, json: bool },
    run: runDoctor,
    help: `Usage: kovo doctor [--dir <path>] [--url <url>] [--json]

Checks: Node.js >= 20.11, Docker daemon, docker compose v2, stack files, /health, isolation
(docker-proxy EXEC=0 and no /var/run/docker.sock in kovo), and the pinned kovo-worker image.
Exits 1 if any required check fails.`,
  },
  scan: {
    options: {
      ...DIR, ...CONN,
      origin: { type: 'string', multiple: true },
      project: str, name: str, repo: str, goal: str, tier: str,
      'budget-usd': str, 'max-rps': str, wait: bool, 'no-wait': bool, timeout: str,
      sarif: str, markdown: str, json: bool, 'fail-on': str,
    },
    run: cmdScan,
    help: `Usage: kovo scan --origin <url> [--origin <url> ...] [options]

Create a project and run on the running Kovo server, approve the requested origins, wait for the
run to finish, and gate on verified findings.

Options:
  --origin <url>        Origin to scan (repeatable)
  --project <id>        Reuse an existing project (new --origin values are added to it)
  --name <text>         Project name for a new project
  --repo <url>          Source repository URL recorded as run context
  --goal <text>         Run goal (default: find and verify exploitable vulnerabilities)
  --tier <0-3>          Capability tier
  --budget-usd <n>      LLM budget in USD
  --max-rps <n>         Max requests per second per origin
  --no-wait             Print the run id and return immediately
  --timeout <sec>       Overall timeout (default 3600); the run is stopped on timeout
  --sarif <path>        Write a SARIF report
  --markdown <path>     Write a Markdown report
  --fail-on <level>     critical|high|medium|low (default high)
  --json                Machine-readable summary
  --url, --token        Server and session (default: saved session / KOVO_URL / KOVO_TOKEN)

Exit codes: 0 complete with no verified findings >= --fail-on · 2 verified findings >= --fail-on ·
            1 error, timeout, auth failure, or incomplete run`,
  },
  runs: {
    subcommands: {
      list: { options: { ...DIR, ...CONN, project: str, limit: str, json: bool }, run: cmdRunsList },
      inspect: { options: { ...DIR, ...CONN, json: bool }, run: cmdRunsInspect },
      export: { options: { ...DIR, ...CONN, format: str, out: str }, run: cmdRunsExport },
    },
    help: `Usage:
  kovo runs list [--project <id>] [--limit <n>] [--json]
  kovo runs inspect <run-id> [--json]
  kovo runs export <run-id> [--format sarif|markdown|json] [--out <path>]

Common options: --url <url>, --token <hex>, --dir <path>`,
  },
  mcp: {
    options: { ...DIR, ...CONN },
    run: cmdMcp,
    help: `Usage: kovo mcp [--url <url>] [--token <hex>] [--dir <path>]

Run a Model Context Protocol server on stdio (JSON-RPC 2.0, newline-delimited) so coding agents can
read and act on Kovo findings over the running server's Web-RPC. stdout carries protocol messages
only; diagnostics go to stderr. Every tool result is secret-redacted (cookies, Authorization, API keys,
signed-URL signatures).

Tools:
  kovo_list_findings    List confirmed findings (runId | projectId | latest run; severity, status, limit)
  kovo_get_finding      Finding detail, code locations, proof, redacted cURL repro, Markdown fix brief
  kovo_verify_fix       Re-run the finding's replay spec server-side and report fixed / still vulnerable
  kovo_triage_finding   Set triage status (open|confirmed_by_operator|accepted_risk|false_positive|fixed) + note

Session: --url/--token, KOVO_URL/KOVO_TOKEN, or <home>/session.json from \`kovo login\` (mode 0600).

Example (Claude Code):  claude mcp add kovo -- npx -y @kovo-sh/cli mcp`,
  },
}

function normalizeFlags(values) {
  const flags = { ...values }
  if (flags['no-wait']) flags.wait = false
  if (flags['no-save']) flags.save = false
  delete flags['no-wait']
  delete flags['no-save']
  return flags
}

function parse(argv, options, allowPositionals) {
  try {
    return parseArgs({ args: argv, options: { ...options, ...HELP }, strict: true, allowPositionals })
  } catch (error) {
    throw new CliError(String(error?.message ?? error).replace(/\s*To specify a positional argument.*$/s, ''), { hint: 'See `--help`.' })
  }
}

/** Run the CLI with `argv` (without node/script). Returns the process exit code. */
export async function runCli(argv, overrides = {}) {
  const ctx = createContext(overrides)
  // Test seam for the passive "newer release" hint (doctor/status/upgrade); see maybePrintUpdateHint.
  if (typeof overrides.latestRelease === 'function') ctx.latestRelease = overrides.latestRelease
  try {
    const [command, ...rest] = argv
    if (command === undefined || command === '--help' || command === '-h' || command === 'help') {
      ctx.out(MAIN_HELP)
      return command === undefined ? 1 : 0
    }
    if (command === '--version' || command === '-v' || command === 'version') {
      ctx.out(CLI_VERSION)
      return 0
    }
    const spec = COMMANDS[command]
    if (!spec) throw new CliError(`Unknown command "${command}".`, { hint: 'Run `kovo --help` for the command list.' })

    if (spec.subcommands) {
      const [sub, ...subArgs] = rest
      if (sub === undefined || sub === '--help' || sub === '-h') {
        ctx.out(spec.help)
        return sub === undefined ? 1 : 0
      }
      const subSpec = spec.subcommands[sub]
      if (!subSpec) throw new CliError(`Unknown subcommand "${command} ${sub}".`, { hint: `Run \`kovo ${command} --help\`.` })
      const { values, positionals } = parse(subArgs, subSpec.options, true)
      if (values.help) {
        ctx.out(spec.help)
        return 0
      }
      if (sub === 'list' && positionals.length) throw new CliError(`Unexpected argument "${positionals[0]}".`)
      if (sub !== 'list' && positionals.length > 1) throw new CliError(`Unexpected argument "${positionals[1]}".`)
      return await subSpec.run(ctx, normalizeFlags(values), positionals)
    }

    const { values } = parse(rest, spec.options, false)
    if (values.help) {
      ctx.out(spec.help)
      return 0
    }
    return await spec.run(ctx, normalizeFlags(values), [])
  } catch (error) {
    if (error instanceof CliError) {
      ctx.err(`kovo: ${redactSecrets(error.message)}`)
      if (error.hint) ctx.err(`hint: ${error.hint}`)
      return error.exitCode
    }
    ctx.err(`kovo: unexpected error: ${redactSecrets(error?.message ?? error)}`)
    if (ctx.env.KOVO_DEBUG) ctx.err(redactSecrets(error?.stack ?? ''))
    return 1
  }
}
