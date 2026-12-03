// Docker Compose lifecycle for the README topology (kovo + docker-socket-proxy with EXEC=0).
//
// Layout of the Kovo home (`~/.kovo`, `KOVO_HOME`, or `--dir`):
//   docker-compose.yml            bundled copy of the repo's compose file (CLI-managed)
//   docker/chromium-seccomp.json  bundled Chromium userns seccomp profile (CLI-managed)
//   compose.kovo-cli.yml          generated image pins for this CLI version (CLI-managed)
//   compose.override.yml          optional user customizations (never touched; auto-included)
//   .env                          optional user settings/secrets (never touched)
//   kovo-cli.json                 non-secret CLI state (tag, port, bind, managed file hashes)
//   session.json                  owner-only (0600) session for `kovo scan` / `kovo runs`
import { createHash } from 'node:crypto'
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { httpRequest } from './http.mjs'
import { CliError, parseIntOption, redactSecrets } from './util.mjs'
import { CLI_VERSION, DEFAULT_IMAGE_TAG, IMAGE_TAG_RE, compareVersions, imagesForTag } from './version.mjs'
import { checkHealth, listWorkspace, mintPairingLink, normalizeServerUrl, resolveConnection, resolveHome, writeSession, TOKEN_RE } from './rpc.mjs'

const ASSETS_DIR = fileURLToPath(new URL('../assets/', import.meta.url))
export const BUNDLED_COMPOSE = join(ASSETS_DIR, 'docker-compose.yml')
export const BUNDLED_SECCOMP = join(ASSETS_DIR, 'chromium-seccomp.json')

export const COMPOSE_FILE = 'docker-compose.yml'
export const SECCOMP_FILE = join('docker', 'chromium-seccomp.json')
export const PIN_FILE = 'compose.kovo-cli.yml'
export const USER_OVERRIDE_FILE = 'compose.override.yml'
export const STATE_FILE = 'kovo-cli.json'
export const DEFAULT_PORT = 8000
export const DEFAULT_BIND = '127.0.0.1'
export const DEFAULT_PROJECT = 'kovo'
export const SERVICES = Object.freeze(['kovo', 'docker-proxy'])

const sha256 = buf => createHash('sha256').update(buf).digest('hex')

export function stackPaths(home) {
  return {
    home,
    compose: join(home, COMPOSE_FILE),
    seccomp: join(home, SECCOMP_FILE),
    pin: join(home, PIN_FILE),
    userOverride: join(home, USER_OVERRIDE_FILE),
    state: join(home, STATE_FILE),
    env: join(home, '.env'),
  }
}

export function readState(home) {
  try {
    const parsed = JSON.parse(readFileSync(stackPaths(home).state, 'utf8'))
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

function writeAtomic(file, content, mode = 0o644) {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(tmp, content, { mode })
  try {
    renameSync(tmp, file)
    chmodSync(file, mode)
  } catch (error) {
    rmSync(tmp, { force: true })
    throw error
  }
}

function writeState(home, patch) {
  const next = { ...readState(home), ...patch, cliVersion: CLI_VERSION, updatedAt: new Date().toISOString() }
  writeAtomic(stackPaths(home).state, `${JSON.stringify(next, null, 2)}\n`, 0o600)
  return next
}

/** Minimal `.env` reader (KEY=VALUE, optional quotes, `#` comments) — read-only, never rewritten. */
export function readDotEnv(file) {
  const out = {}
  let raw
  try {
    raw = readFileSync(file, 'utf8')
  } catch {
    return out
  }
  for (const line of raw.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line)
    if (!m) continue
    let value = m[2]
    if (/^(['"]).*\1$/.test(value)) value = value.slice(1, -1)
    else value = value.replace(/\s+#.*$/, '')
    out[m[1]] = value
  }
  return out
}

/**
 * Materialize the bundled compose + seccomp files into `home`. CLI-managed files are kept in sync
 * with the bundled version (so a CLI upgrade upgrades the topology); a file the user edited by hand
 * is backed up to `<file>.bak-<timestamp>` before being replaced. `.env`, `compose.override.yml`,
 * session/state files, and Docker volumes are never touched.
 */
export function materializeStack(home, { now = Date.now } = {}) {
  const paths = stackPaths(home)
  mkdirSync(home, { recursive: true, mode: 0o700 })
  const state = readState(home)
  const managed = state.managedFiles ?? {}
  const result = { created: [], updated: [], unchanged: [], backups: [] }
  const nextManaged = {}
  for (const [rel, src, dest] of [[COMPOSE_FILE, BUNDLED_COMPOSE, paths.compose], [SECCOMP_FILE, BUNDLED_SECCOMP, paths.seccomp]]) {
    const bundled = readFileSync(src)
    const bundledHash = sha256(bundled)
    nextManaged[rel] = bundledHash
    if (!existsSync(dest)) {
      mkdirSync(dirname(dest), { recursive: true, mode: 0o755 })
      writeAtomic(dest, bundled)
      result.created.push(rel)
      continue
    }
    const currentHash = sha256(readFileSync(dest))
    if (currentHash === bundledHash) {
      result.unchanged.push(rel)
      continue
    }
    if (managed[rel] !== currentHash) {
      const backup = `${dest}.bak-${new Date(now()).toISOString().replace(/[:.]/g, '-')}`
      copyFileSync(dest, backup)
      result.backups.push(backup)
    }
    writeAtomic(dest, bundled)
    result.updated.push(rel)
  }
  writeState(home, { managedFiles: nextManaged })
  return result
}

/** Generated compose overlay pinning the server image and the worker image the server spawns. */
export function renderPinFile({ kovoImage, workerImage }) {
  return [
    '# Generated by @kovo-sh/cli — pins the Kovo images for this CLI version. Regenerated by `kovo up`;',
    '# put your own customizations in compose.override.yml instead (it is auto-included).',
    'services:',
    '  kovo:',
    `    image: ${JSON.stringify(kovoImage)}`,
    '    environment:',
    `      KOVO_WORKER_IMAGE: ${JSON.stringify(workerImage)}`,
    '',
  ].join('\n')
}

const BIND_RE = /^(?:\d{1,3}(?:\.\d{1,3}){3}|::1?|localhost)$/

/** Resolve stack settings: flag > process env > `<home>/.env` > saved state > default. */
export function resolveStackConfig(ctx, home, flags = {}, { forUp = false } = {}) {
  const dotenv = readDotEnv(stackPaths(home).env)
  const state = readState(home)
  const pick = (...vals) => vals.find(v => v !== undefined && v !== null && String(v).trim() !== '')
  const portRaw = pick(flags.port, ctx.env.KOVO_PORT, dotenv.KOVO_PORT, state.port, DEFAULT_PORT)
  const port = parseIntOption('port', String(portRaw), { min: 1, max: 65535 })
  const bind = String(pick(flags.bind, ctx.env.KOVO_BIND_HOST, ctx.env.KOVO_BIND, dotenv.KOVO_BIND_HOST, state.bind, DEFAULT_BIND))
  if (!BIND_RE.test(bind)) throw new CliError(`--bind must be an IP address such as 127.0.0.1 (got "${bind}").`)
  // `kovo up` always pins the images released with this CLI unless --tag is explicit.
  const tag = String(forUp ? pick(flags.tag, DEFAULT_IMAGE_TAG) : pick(flags.tag, state.tag, DEFAULT_IMAGE_TAG))
  if (!IMAGE_TAG_RE.test(tag)) throw new CliError(`--tag must be a Docker image tag such as ${DEFAULT_IMAGE_TAG} (got "${tag}").`)
  const images = imagesForTag(tag)
  const kovoImage = pick(ctx.env.KOVO_IMAGE, images.kovoImage)
  const workerImage = pick(ctx.env.KOVO_WORKER_IMAGE, images.workerImage)
  const project = String(pick(ctx.env.KOVO_COMPOSE_PROJECT, state.project, DEFAULT_PROJECT))
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(project)) throw new CliError('KOVO_COMPOSE_PROJECT must be a lowercase compose project name.')
  const connectHost = bind === '0.0.0.0' || bind === '::' || bind === 'localhost' ? '127.0.0.1' : bind.includes(':') ? `[${bind}]` : bind
  return {
    home,
    port,
    bind,
    tag,
    kovoImage,
    workerImage,
    project,
    url: `http://${connectHost}:${port}`,
    // Kovo only answers on loopback origins (or KOVO_PUBLIC_ORIGIN); the Host/Origin we present.
    origin: `http://127.0.0.1:${port}`,
  }
}

/** Environment passed to `docker compose` (exact variable names used by docker-compose.yml). */
export function composeEnv(ctx, config) {
  return {
    ...ctx.env,
    KOVO_VERSION: config.tag,
    KOVO_IMAGE: config.kovoImage,
    KOVO_WORKER_IMAGE: config.workerImage,
    KOVO_PORT: String(config.port),
    KOVO_BIND_HOST: config.bind,
  }
}

export function composeArgs(config) {
  const paths = stackPaths(config.home)
  const args = ['compose', '--project-name', config.project, '--project-directory', config.home, '-f', paths.compose]
  if (existsSync(paths.pin)) args.push('-f', paths.pin)
  if (existsSync(paths.userOverride)) args.push('-f', paths.userOverride)
  return args
}

export async function compose(ctx, config, args, options = {}) {
  return ctx.runner('docker', [...composeArgs(config), ...args], { cwd: config.home, env: composeEnv(ctx, config), ...options })
}

function requireStack(config) {
  const paths = stackPaths(config.home)
  if (!existsSync(paths.compose)) {
    throw new CliError(`No Kovo stack found in ${config.home}.`, { hint: 'Run `kovo up` first (or pass --dir).' })
  }
}

function dockerFailure(what, res) {
  const detail = String(res.stderr || res.stdout || '').trim().split('\n').slice(-3).join(' | ').slice(0, 400)
  return new CliError(`${what} failed (exit ${res.code})${detail ? `: ${detail}` : ''}.`, { hint: 'Run `kovo doctor` to diagnose Docker.' })
}

async function imagePresent(ctx, image) {
  const res = await ctx.runner('docker', ['image', 'inspect', '--format', '{{.Id}}', image], {})
  return res.code === 0
}

/** Read the owner session token from the running `kovo` container (`/data/local-session`). */
export async function readContainerSessionToken(ctx, config) {
  const res = await compose(ctx, config, ['exec', '-T', 'kovo', 'cat', '/data/local-session'])
  const token = String(res.stdout ?? '').trim()
  if (res.code !== 0 || !TOKEN_RE.test(token)) {
    throw new CliError('Could not read the Kovo session from the running container.', {
      hint: 'Is the stack running? Check `kovo status` / `kovo logs`.',
    })
  }
  return token
}

/** Read the per-start bootstrap secret (fallback when pairing links cannot be minted). */
async function readContainerBootstrap(ctx, config) {
  const res = await compose(ctx, config, ['exec', '-T', 'kovo', 'cat', '/data/bootstrap'])
  const secret = String(res.stdout ?? '').trim()
  return res.code === 0 && TOKEN_RE.test(secret) ? secret : null
}

export async function waitForHealth(ctx, conn, timeoutSec) {
  const deadline = ctx.now() + timeoutSec * 1000
  let last
  for (;;) {
    last = await checkHealth(ctx, conn, { timeoutMs: 3_000 })
    if (last.ok) return last
    if (ctx.now() >= deadline) return last
    await ctx.sleep(ctx.pollMs ?? 1_000)
  }
}

/** Mint a one-click pairing link (and persist the CLI session) for the local stack. */
export async function loginLocal(ctx, config, { save = true, token, bootstrapFallback = true } = {}) {
  const sessionToken = token ?? await readContainerSessionToken(ctx, config)
  const conn = { url: config.url, origin: config.origin, token: sessionToken }
  let pairing
  try {
    pairing = await mintPairingLink(ctx, conn)
  } catch (error) {
    const secret = bootstrapFallback ? await readContainerBootstrap(ctx, config) : null
    if (!secret) throw error
    pairing = { url: `${config.origin}/?bootstrap=${secret}`, expiresAt: null, ttlSeconds: null, kind: 'bootstrap' }
  }
  const sessionFile = save ? writeSession(config.home, { url: config.url, origin: config.origin, token: sessionToken }) : null
  return { pairing, sessionFile }
}

export async function cmdUp(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags, { forUp: true })
  const timeoutSec = parseIntOption('timeout', flags.timeout ?? '180', { min: 1, max: 3600 })
  const log = flags.json ? () => {} : ctx.err

  const version = await ctx.runner('docker', ['compose', 'version', '--short'], {})
  if (version.code !== 0) throw dockerFailure('`docker compose version`', version)

  const files = materializeStack(home, { now: ctx.now })
  for (const backup of files.backups) log(`[kovo] Backed up your edited stack file to ${backup}`)
  writeAtomic(stackPaths(home).pin, renderPinFile(config))
  writeState(home, { tag: config.tag, port: config.port, bind: config.bind, project: config.project, kovoImage: config.kovoImage, workerImage: config.workerImage })

  const pulled = []
  for (const image of [config.kovoImage, config.workerImage]) {
    if (!flags.pull && await imagePresent(ctx, image)) continue
    log(`[kovo] Pulling ${image} ...`)
    const res = await ctx.runner('docker', ['pull', image], { stdio: flags.json ? 'pipe' : 'inherit' })
    if (res.code !== 0) throw dockerFailure(`docker pull ${image}`, res)
    pulled.push(image)
  }
  log(`[kovo] Starting stack in ${home} (${config.kovoImage}) ...`)
  const up = await compose(ctx, config, ['up', '-d', '--no-build', '--remove-orphans'])
  if (up.code !== 0) throw dockerFailure('`docker compose up -d`', up)

  const summary = { dir: home, url: config.origin, tag: config.tag, kovoImage: config.kovoImage, workerImage: config.workerImage, pulled, files }
  if (flags.wait === false) {
    emitUp(ctx, flags, { ...summary, healthy: null, pairingUrl: null })
    return 0
  }
  log(`[kovo] Waiting for ${config.url}/health (timeout ${timeoutSec}s) ...`)
  const health = await waitForHealth(ctx, { url: config.url, origin: config.origin }, timeoutSec)
  if (!health.ok) {
    throw new CliError(`Kovo did not become healthy within ${timeoutSec}s (last: ${health.status || health.error || 'no response'}).`, {
      hint: 'Inspect `kovo logs --service kovo` and `kovo doctor`.',
    })
  }
  let pairing = null
  try {
    pairing = (await loginLocal(ctx, config)).pairing
  } catch (error) {
    log(`[kovo] Could not mint a pairing link: ${error.message}`)
  }
  emitUp(ctx, flags, { ...summary, healthy: true, pairingUrl: pairing?.url ?? null, pairingExpiresAt: pairing?.expiresAt ?? null })
  return 0
}

function emitUp(ctx, flags, summary) {
  if (flags.json) {
    ctx.out(JSON.stringify(summary, null, 2))
    return
  }
  ctx.out('')
  ctx.out(`  Kovo ${summary.tag} is ${summary.healthy === null ? 'starting' : 'running'}`)
  ctx.out(`  URL        : ${summary.url}`)
  if (summary.pairingUrl) {
    ctx.out(`  Sign in    : ${summary.pairingUrl}`)
    ctx.out('               (one-time link, expires in 5 minutes — run `kovo login` for a new one)')
  } else if (summary.healthy === null) {
    ctx.out('  Sign in    : run `kovo login` once the stack is healthy')
  }
  ctx.out(`  Stack dir  : ${summary.dir}`)
  ctx.out('')
}

export async function cmdDown(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  requireStack(config)
  const args = ['down', '--remove-orphans']
  if (flags.volumes === true) args.push('--volumes')
  const res = await compose(ctx, config, args, { stdio: 'inherit' })
  if (res.code !== 0) throw dockerFailure('`docker compose down`', res)
  ctx.err(flags.volumes === true
    ? '[kovo] Stack stopped and volumes removed (all scan data deleted).'
    : '[kovo] Stack stopped. Data volumes kept (pass --volumes to delete them).')
  return 0
}

/** Parse `docker compose ps --format json` (JSON array or JSON-lines, depending on compose version). */
export function parseComposePs(text) {
  const trimmed = String(text ?? '').trim()
  if (!trimmed) return []
  let rows
  if (trimmed.startsWith('[')) {
    rows = JSON.parse(trimmed)
  } else {
    rows = trimmed.split('\n').filter(Boolean).map(line => JSON.parse(line))
  }
  return rows.map(r => ({ service: r.Service, name: r.Name, state: r.State, health: r.Health ?? '', status: r.Status ?? '', id: r.ID ?? '' }))
}

export async function cmdStatus(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  let services = []
  let composeError = null
  if (existsSync(stackPaths(home).compose)) {
    const ps = await compose(ctx, config, ['ps', '--all', '--format', 'json'])
    if (ps.code === 0) {
      try {
        services = parseComposePs(ps.stdout)
      } catch {
        composeError = 'unparseable `docker compose ps` output'
      }
    } else {
      composeError = String(ps.stderr || '').trim().split('\n').at(-1) || `exit ${ps.code}`
    }
  } else {
    composeError = `no stack in ${home} (run \`kovo up\`)`
  }
  const conn = flags.url ? { url: flags.url, origin: flags.url } : { url: config.url, origin: config.origin }
  const health = await checkHealth(ctx, conn)
  const result = { dir: home, url: conn.origin, tag: config.tag, services, composeError, health }
  if (flags.json) {
    ctx.out(JSON.stringify(result, null, 2))
  } else {
    ctx.out(`Stack dir : ${home}`)
    ctx.out(`Images    : ${config.kovoImage}, ${config.workerImage}`)
    if (composeError) ctx.out(`Compose   : ${composeError}`)
    for (const s of services) ctx.out(`  ${s.service.padEnd(13)} ${s.state}${s.health ? ` (${s.health})` : ''}  ${s.status}`)
    ctx.out(`Health    : ${conn.origin}/health -> ${health.ok ? 'ok' : health.status || health.error || 'unreachable'}`)
    await maybePrintUpdateHint(ctx, flags, config.tag)
  }
  return health.ok ? 0 : 1
}

export async function cmdLogs(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  requireStack(config)
  if (flags.service !== undefined && !SERVICES.includes(flags.service)) {
    throw new CliError(`--service must be one of: ${SERVICES.join(', ')}.`)
  }
  const tail = parseIntOption('tail', flags.tail, { min: 0, max: 1_000_000 })
  const args = ['logs']
  if (flags.follow) args.push('--follow')
  if (tail !== undefined) args.push('--tail', String(tail))
  if (flags.service) args.push(flags.service)
  const res = await compose(ctx, config, args, { stdio: 'inherit' })
  return res.code === 0 ? 0 : 1
}

export async function cmdLogin(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  const explicitToken = flags.token ?? ctx.env.KOVO_TOKEN
  if (explicitToken !== undefined && !TOKEN_RE.test(String(explicitToken).trim())) {
    throw new CliError('The session token is malformed (expected 64 lowercase hex characters).')
  }
  let target = config
  if (flags.url) {
    const origin = normalizeServerUrl(flags.url)
    target = { ...config, url: origin, origin }
  }
  if (flags.url && !explicitToken && !existsSync(stackPaths(home).compose)) {
    throw new CliError(`Cannot read a session for ${target.url} without a local stack.`, { hint: 'Pass --token or set KOVO_TOKEN.' })
  }
  const { pairing, sessionFile } = await loginLocal(ctx, target, {
    save: flags.save !== false,
    token: explicitToken?.trim(),
    bootstrapFallback: !flags.url,
  })
  if (flags.json) {
    ctx.out(JSON.stringify({ url: target.origin, pairingUrl: pairing.url, expiresAt: pairing.expiresAt ?? null, sessionFile }, null, 2))
  } else {
    ctx.out(`Open this one-time sign-in link${pairing.ttlSeconds ? ` (expires in ${Math.round(pairing.ttlSeconds / 60)} min)` : ''}:`)
    ctx.out(`  ${pairing.url}`)
    if (sessionFile) ctx.err(`[kovo] CLI session saved to ${sessionFile} (mode 0600).`)
  }
  return 0
}

// --- `kovo upgrade` + passive update hint ---------------------------------------------------------

export const RELEASES_LATEST_API = 'https://api.github.com/repos/kovo-sh/kovo/releases/latest'
export const UPGRADE_COMMAND = 'npx @kovo-sh/cli@latest upgrade'
const ACTIVE_RUN_STATUSES = new Set(['running', 'queued'])
const RELEASE_TAG_RE = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/

/** `-1 | 0 | 1` with SemVer prerelease ordering at the core-version tie (`0.0.7-rc.1 < 0.0.7`). */
export function compareReleaseTags(a, b) {
  const core = compareVersions(a, b)
  if (core !== 0) return core
  const preA = String(a).includes('-')
  const preB = String(b).includes('-')
  return preA === preB ? 0 : preA ? -1 : 1
}

/**
 * Latest published Kovo release tag (`vX.Y.Z`) from the public GitHub API, or null. One anonymous
 * GET (no tokens, no telemetry), hard `timeoutMs` deadline, never throws.
 */
export async function fetchLatestReleaseTag(ctx, { timeoutMs = 1_500 } = {}) {
  const request = ctx.request ?? httpRequest
  let timer
  const deadline = new Promise(resolve => { timer = setTimeout(() => resolve(null), timeoutMs) })
  const attempt = (async () => {
    try {
      const res = await request(RELEASES_LATEST_API, {
        method: 'GET',
        headers: { accept: 'application/vnd.github+json', 'user-agent': 'kovo' },
        timeoutMs,
      })
      if (res.status !== 200 || String(res.text ?? '').length > 512 * 1024) return null
      const body = JSON.parse(res.text)
      const tag = typeof body?.tag_name === 'string' ? body.tag_name.trim() : ''
      if (body?.draft === true || body?.prerelease === true || !RELEASE_TAG_RE.test(tag)) return null
      return tag.startsWith('v') ? tag : `v${tag}`
    } catch {
      return null
    }
  })()
  try {
    return await Promise.race([attempt, deadline])
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Whether the passive update hint may hit the network. Opt-outs: `--json`, `KOVO_DISABLE_UPDATE_CHECK=1`,
 * `KOVO_OFFLINE=1`. Without an injected `ctx.latestRelease`, the real lookup only runs for interactive
 * terminals (never in CI, pipes, or `node --test`).
 */
function updateHintEnabled(ctx, flags) {
  if (flags.json) return false
  const env = ctx.env ?? {}
  if (env.KOVO_DISABLE_UPDATE_CHECK === '1' || process.env.KOVO_DISABLE_UPDATE_CHECK === '1') return false
  if (env.KOVO_OFFLINE === '1') return false
  if (typeof ctx.latestRelease === 'function') return true
  return Boolean(process.stdout.isTTY) && !process.env.NODE_TEST_CONTEXT && !env.CI
}

/** 1-line non-blocking "newer release available" hint for text-mode `doctor` / `status` / `upgrade`. */
export async function maybePrintUpdateHint(ctx, flags, currentTag) {
  if (!updateHintEnabled(ctx, flags)) return null
  let latest = null
  try {
    latest = typeof ctx.latestRelease === 'function' ? await ctx.latestRelease() : await fetchLatestReleaseTag(ctx)
  } catch {
    return null
  }
  if (typeof latest !== 'string' || !RELEASE_TAG_RE.test(latest)) return null
  const current = RELEASE_TAG_RE.test(String(currentTag ?? '')) ? String(currentTag) : DEFAULT_IMAGE_TAG
  if (compareReleaseTags(latest, current) <= 0) return null
  const tag = latest.startsWith('v') ? latest : `v${latest}`
  ctx.err(`[kovo] Update available: Kovo ${tag} (you have ${current.startsWith('v') ? current : `v${current}`}) — run \`${UPGRADE_COMMAND}\``)
  return tag
}

function activeRuns(workspace) {
  const seen = new Map()
  for (const run of [...workspace.recentRuns, ...workspace.projects.map(p => p?.latestRun)]) {
    if (run && typeof run.id === 'string' && ACTIVE_RUN_STATUSES.has(run.status)) seen.set(run.id, { id: run.id, status: run.status })
  }
  return [...seen.values()]
}

/**
 * Ask the running server whether any scan is running/queued. Never throws: a stopped stack reports
 * `{ reachable: false }`, and an unauthenticated/failed lookup reports `{ checked: false, reason }`.
 * Session: KOVO_TOKEN > saved session.json for this URL > the container's local session (local stack).
 */
export async function detectActiveScans(ctx, config, flags = {}) {
  let conn
  try {
    conn = flags.url ? { url: normalizeServerUrl(flags.url), origin: normalizeServerUrl(flags.url) } : { url: config.url, origin: config.origin }
  } catch (error) {
    return { reachable: false, checked: false, reason: redactSecrets(error?.message ?? error), active: [] }
  }
  const health = await checkHealth(ctx, conn, { timeoutMs: 3_000 })
  if (!health.ok) return { reachable: false, checked: true, reason: 'not running', active: [] }
  let token
  try {
    token = resolveConnection(ctx, { url: conn.url, home: config.home }).token
  } catch {
    token = undefined
  }
  if (!token && !flags.url) {
    try {
      token = await readContainerSessionToken(ctx, config)
    } catch {
      token = undefined
    }
  }
  if (!token) return { reachable: true, checked: false, reason: 'not signed in', active: [] }
  try {
    const workspace = await listWorkspace(ctx, { ...conn, token })
    return { reachable: true, checked: true, active: activeRuns(workspace) }
  } catch (error) {
    return { reachable: true, checked: false, reason: redactSecrets(error?.message ?? error).slice(0, 200), active: [] }
  }
}

/**
 * `kovo upgrade`: refuse while scans are active (unless --force), refresh the CLI-managed stack files
 * (compose + seccomp; `.env`, compose.override.yml, and Docker volumes are never touched), always pull
 * the pinned kovo + kovo-worker images, recreate the containers with `docker compose up -d`, and wait
 * for /health. Kovo never updates itself from inside the container.
 */
export async function cmdUpgrade(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags, { forUp: true })
  const timeoutSec = parseIntOption('timeout', flags.timeout ?? '180', { min: 1, max: 3600 })
  const log = flags.json ? () => {} : ctx.err
  requireStack(config)
  const previousTag = readState(home).tag ?? null

  const version = await ctx.runner('docker', ['compose', 'version', '--short'], {})
  if (version.code !== 0) throw dockerFailure('`docker compose version`', version)

  const scans = await detectActiveScans(ctx, config, flags)
  if (scans.active.length) {
    if (!flags.force) {
      throw new CliError('Active scan(s) in progress — wait until they finish or re-run with --force', {
        hint: `${scans.active.length} run(s) ${scans.active.map(r => `${r.id} (${r.status})`).join(', ')}. Upgrading restarts Kovo and interrupts them.`,
      })
    }
    log(`[kovo] --force: upgrading with ${scans.active.length} active scan(s); they will be interrupted.`)
  } else if (scans.reachable && !scans.checked) {
    log(`[kovo] Could not check for active scans (${scans.reason}); continuing.`)
  }

  if (!flags.tag) await maybePrintUpdateHint(ctx, flags, DEFAULT_IMAGE_TAG)

  const files = materializeStack(home, { now: ctx.now })
  for (const backup of files.backups) log(`[kovo] Backed up your edited stack file to ${backup}`)
  writeAtomic(stackPaths(home).pin, renderPinFile(config))
  writeState(home, { tag: config.tag, port: config.port, bind: config.bind, project: config.project, kovoImage: config.kovoImage, workerImage: config.workerImage })

  const pulled = []
  for (const image of [config.kovoImage, config.workerImage]) {
    log(`[kovo] Pulling ${image} ...`)
    const res = await ctx.runner('docker', ['pull', image], { stdio: flags.json ? 'pipe' : 'inherit' })
    if (res.code !== 0) throw dockerFailure(`docker pull ${image}`, res)
    pulled.push(image)
  }
  log(`[kovo] Recreating containers in ${home} (data volumes kept) ...`)
  const up = await compose(ctx, config, ['up', '-d', '--no-build', '--remove-orphans'])
  if (up.code !== 0) throw dockerFailure('`docker compose up -d`', up)

  let healthy = null
  if (flags.wait !== false) {
    log(`[kovo] Waiting for ${config.url}/health (timeout ${timeoutSec}s) ...`)
    const health = await waitForHealth(ctx, { url: config.url, origin: config.origin }, timeoutSec)
    if (!health.ok) {
      throw new CliError(`Kovo did not become healthy within ${timeoutSec}s after upgrading to ${config.tag} (last: ${health.status || health.error || 'no response'}).`, {
        hint: 'Inspect `kovo logs --service kovo`; roll back with `kovo upgrade --tag <previous tag>`.',
      })
    }
    healthy = true
  }

  const summary = {
    dir: home,
    url: config.origin,
    from: previousTag,
    tag: config.tag,
    kovoImage: config.kovoImage,
    workerImage: config.workerImage,
    pulled,
    files,
    healthy,
    activeScans: { checked: scans.checked, count: scans.active.length },
    forced: Boolean(flags.force && scans.active.length),
  }
  if (flags.json) {
    ctx.out(JSON.stringify(summary, null, 2))
    return 0
  }
  ctx.out('')
  ctx.out(`  ${healthy ? 'Upgraded' : 'Upgrading'} Kovo to ${config.tag}${previousTag && previousTag !== config.tag ? ` (from ${previousTag})` : ''}`)
  ctx.out(`  URL        : ${config.origin}${healthy ? '' : '  (starting — check `kovo status`)'}`)
  ctx.out(`  Images     : ${config.kovoImage}, ${config.workerImage}`)
  ctx.out(`  Stack dir  : ${home} (.env and data volumes kept)`)
  ctx.out('')
  return 0
}
