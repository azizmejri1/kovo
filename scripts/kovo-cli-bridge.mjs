#!/usr/bin/env node
/**
 * Kovo Generic Read-Only Agent Bridge — host CLI entrypoint (opt-in).
 *
 * Serves `scripts/lib/cli-bridge-core.mjs` on a mode-0600 Unix socket or loopback-only TCP so a Dockerized
 * Kovo can borrow the user's locally authenticated `claude` / `codex` / `gemini` CLI for strictly read-only
 * source reasoning, with zero CLI credentials mounted into Docker. The bearer token is written to a mode-0600
 * `--token-file` (or taken from `KOVO_CLI_BRIDGE_TOKEN`) and is never printed.
 */
import { randomBytes } from 'node:crypto'
import { chmodSync, mkdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  CLI_BRIDGE_PROVIDERS,
  createCliBridgeServer,
  listenCliBridge,
} from './lib/cli-bridge-core.mjs'

/** Default concurrent missions: two concurrent scans x 8 frontier missions fit without `bridge_busy`. */
export const DEFAULT_MAX_CONCURRENCY = 16
/** Hard ceiling (matches the core's clamp). */
export const MAX_CONCURRENCY_CEILING = 16 // kovo-cap: physical:CLI_BRIDGE_MAX_CONCURRENCY

const USAGE = `Usage: node scripts/kovo-cli-bridge.mjs (--socket <path> | --port <n>) [options]

Opt-in host bridge letting Kovo invoke your locally authenticated CLI agent (claude, codex, gemini) for
strictly read-only source reasoning. Read-only tools + native sandbox are enforced on the host.

Options:
  --socket <path>          Serve on a Unix socket (created mode 0600; a stale socket is replaced)
  --port <n>               Serve on 127.0.0.1:<n> (loopback only; 0 = ephemeral)
  --snapshots-root <dir>   Directory holding repo snapshots (default: \${KOVO_DATA_DIR:-~/.kovo}/scratch)
  --token-file <path>      Write the per-launch bearer token here (mode 0600). Required unless
                           KOVO_CLI_BRIDGE_TOKEN (>= 32 chars) is set.
  --max-concurrency <n>    Concurrent missions (1..16, default 16; env KOVO_CLI_BRIDGE_MAX_CONCURRENCY)
  -h, --help               Show this help

Docker example (socket mount; no CLI credentials enter the container):
  node scripts/kovo-cli-bridge.mjs --socket ~/.kovo/cli-bridge.sock --token-file ~/.kovo/cli-bridge.token
  docker run -v ~/.kovo/cli-bridge.sock:/run/kovo/cli-bridge.sock \\
             -v ~/.kovo/cli-bridge.token:/run/kovo/cli-bridge.token:ro ... kovo
`

/** @param {string} raw @param {string} label */
function parseConcurrency(raw, label) {
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1 || n > MAX_CONCURRENCY_CEILING)
    throw new Error(`${label} must be an integer 1..${MAX_CONCURRENCY_CEILING}`)
  return n
}

/** @param {string[]} argv @param {Record<string, string | undefined>} [env] */
export function parseBridgeArgs(argv, env = process.env) {
  const { values } = parseArgs({
    args: argv,
    strict: true,
    options: {
      socket: { type: 'string' },
      port: { type: 'string' },
      'snapshots-root': { type: 'string' },
      'token-file': { type: 'string' },
      'max-concurrency': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) return { help: true }
  if (Boolean(values.socket) === (values.port !== undefined))
    throw new Error('pass exactly one of --socket or --port')
  /** @type {number | undefined} */
  let port
  if (values.port !== undefined) {
    if (!/^\d{1,5}$/.test(values.port) || Number(values.port) > 65_535)
      throw new Error('--port must be an integer 0..65535')
    port = Number(values.port)
  }
  const envConcurrency = env.KOVO_CLI_BRIDGE_MAX_CONCURRENCY?.trim()
  const maxConcurrency =
    values['max-concurrency'] !== undefined
      ? parseConcurrency(values['max-concurrency'], '--max-concurrency')
      : envConcurrency
        ? parseConcurrency(envConcurrency, 'KOVO_CLI_BRIDGE_MAX_CONCURRENCY')
        : DEFAULT_MAX_CONCURRENCY
  return {
    help: false,
    socket: values.socket ? resolve(values.socket) : undefined,
    port,
    snapshotsRoot: values['snapshots-root'] ? resolve(values['snapshots-root']) : undefined,
    tokenFile: values['token-file'] ? resolve(values['token-file']) : undefined,
    maxConcurrency,
  }
}

/** @param {Record<string, string | undefined>} env */
function defaultSnapshotsRoot(env) {
  const dataDir = env.KOVO_DATA_DIR?.trim() || join(homedir(), '.kovo')
  return join(dataDir, 'scratch')
}

/** @param {string} file @param {string} token */
function writeTokenFile(file, token) {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  writeFileSync(file, `${token}\n`, { mode: 0o600 })
  chmodSync(file, 0o600)
}

async function main() {
  let parsed
  try {
    parsed = parseBridgeArgs(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(
      `[kovo-cli-bridge] ${err instanceof Error ? err.message : String(err)}\n\n${USAGE}`,
    )
    process.exit(2)
  }
  if (parsed.help) {
    process.stdout.write(USAGE)
    return
  }
  const envToken = process.env.KOVO_CLI_BRIDGE_TOKEN?.trim()
  if (envToken !== undefined && envToken !== '' && envToken.length < 32) {
    process.stderr.write('[kovo-cli-bridge] KOVO_CLI_BRIDGE_TOKEN must be >= 32 chars\n')
    process.exit(2)
  }
  if (!envToken && !parsed.tokenFile) {
    process.stderr.write(
      '[kovo-cli-bridge] --token-file is required unless KOVO_CLI_BRIDGE_TOKEN is set\n',
    )
    process.exit(2)
  }
  const token = envToken || randomBytes(32).toString('hex')
  if (parsed.tokenFile) writeTokenFile(parsed.tokenFile, token)

  const snapshotsRoot = parsed.snapshotsRoot ?? defaultSnapshotsRoot(process.env)
  mkdirSync(snapshotsRoot, { recursive: true, mode: 0o700 })
  const bridge = createCliBridgeServer({
    token,
    snapshotsRoot,
    maxConcurrency: parsed.maxConcurrency,
  })
  const addr = await listenCliBridge(bridge, { socket: parsed.socket, port: parsed.port })

  let stopping = false
  const shutdown = async (/** @type {string} */ signal) => {
    if (stopping) return
    stopping = true
    process.stderr.write(`[kovo-cli-bridge] ${signal}: shutting down\n`)
    await bridge.close()
    if (parsed.socket) rmSync(parsed.socket, { force: true })
    process.exit(0)
  }
  process.on('SIGINT', () => void shutdown('SIGINT'))
  process.on('SIGTERM', () => void shutdown('SIGTERM'))

  const available = bridge.providers()
  const providerLabel = CLI_BRIDGE_PROVIDERS.map(
    p => `${p}:${available[p]?.available ? 'yes' : 'no'}`,
  ).join(',')
  const tokenLabel = parsed.tokenFile ?? 'env:KOVO_CLI_BRIDGE_TOKEN'
  process.stdout.write(
    `[kovo-cli-bridge] listening addr=${addr} snapshotsRoot=${snapshotsRoot} providers=${providerLabel} ` +
      `maxConcurrency=${bridge.maxConcurrency} tokenFile=${tokenLabel}\n`,
  )
}

const invokedDirectly =
  process.argv[1] !== undefined &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
if (invokedDirectly)
  main().catch(err => {
    const code = /** @type {{ code?: string }} */ (err)?.code
    process.stderr.write(
      `[kovo-cli-bridge] fatal: ${code ?? (err instanceof Error ? err.message : String(err))}\n`,
    )
    process.exit(1)
  })
