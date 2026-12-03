// Thin authenticated Web-RPC client for a running Kovo server.
//
// Transport contract (scripts/serve.ts + TanStack Start):
//   - Session: `Cookie: kovo_local=<64-hex owner session token>` (the `/data/local-session` value the
//     bootstrap / pairing handshake sets as an HttpOnly cookie).
//   - Mutations must carry `Origin: <exact server origin>`; we also send `Sec-Fetch-Site: same-origin`.
//   - RPC: `/_serverFn/<sha256 id>` with `x-tsr-serverFn: true`; GET uses `?payload=<seroval JSON>`,
//     POST sends the seroval JSON body. Responses are seroval cross-JSON `{ result | error }`.
//   - Health: unauthenticated `GET /health` -> 200 `ok`.
//   - Pairing: authenticated `POST /_kovo/auth/pairing-link` -> `{ url, expiresAt, ttlSeconds }`.
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { randomBytes, randomUUID } from 'node:crypto'
import { isAbsolute, join, resolve } from 'node:path'
import { httpRequest } from './http.mjs'
import { CliError, redactSecrets } from './util.mjs'
import { SERVER_FN_METHODS, SERVER_FN_MODULES, decodeNode, encodePayload, serverFnId } from './wire.mjs'

export const DEFAULT_URL = 'http://127.0.0.1:8000'
export const SESSION_FILE = 'session.json'
export const TOKEN_RE = /^[0-9a-f]{64}$/
const FRAMED_CONTENT_TYPE = 'application/x-tss-framed'

/** Kovo home: `--dir` > `KOVO_HOME` > `~/.kovo`. */
export function resolveHome(ctx, dirOption) {
  const raw = dirOption ?? ctx.env.KOVO_HOME ?? join(ctx.homedir, '.kovo')
  return isAbsolute(raw) ? raw : resolve(ctx.cwd, raw)
}

export function sessionPath(home) {
  return join(home, SESSION_FILE)
}

/** Read `<home>/session.json`, enforcing owner-only (0600) permissions. Returns `null` when absent. */
export function readSession(ctx, home) {
  const file = sessionPath(home)
  if (!existsSync(file)) return null
  if (ctx.platform !== 'win32') {
    const mode = statSync(file).mode & 0o777
    if ((mode & 0o077) !== 0) {
      throw new CliError(`${file} has insecure permissions (${mode.toString(8).padStart(4, '0')}); it holds a Kovo session secret.`, {
        hint: `chmod 600 ${file}`,
      })
    }
  }
  let parsed
  try {
    parsed = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    throw new CliError(`${file} is not valid JSON.`, { hint: 'Run `kovo login` to recreate it.' })
  }
  return parsed && typeof parsed === 'object' ? parsed : null
}

/** Atomically write `<home>/session.json` with mode 0600 (dir 0700). */
export function writeSession(home, session) {
  mkdirSync(home, { recursive: true, mode: 0o700 })
  const file = sessionPath(home)
  const tmp = join(home, `.${SESSION_FILE}.${randomBytes(6).toString('hex')}.tmp`)
  writeFileSync(tmp, `${JSON.stringify({ version: 1, ...session, savedAt: new Date().toISOString() }, null, 2)}\n`, { mode: 0o600, flag: 'wx' })
  try {
    chmodSync(tmp, 0o600)
    renameSync(tmp, file)
    chmodSync(file, 0o600)
  } catch (error) {
    rmSync(tmp, { force: true })
    throw error
  }
  return file
}

/** Normalize a server URL to its origin (`http://host:port`), rejecting paths/credentials. */
export function normalizeServerUrl(raw) {
  let parsed
  try {
    parsed = new URL(String(raw))
  } catch {
    throw new CliError(`Invalid Kovo URL "${String(raw)}" (expected e.g. ${DEFAULT_URL}).`)
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new CliError('Kovo URL must use http:// or https://.')
  if (parsed.username || parsed.password) throw new CliError('Kovo URL must not embed credentials.')
  return parsed.origin
}

/**
 * Resolve the server URL and session token.
 * URL: `--url` > `KOVO_URL` > session.json > fallback (stack-derived) > http://127.0.0.1:8000.
 * Token: `--token` > `KOVO_TOKEN` > session.json.
 */
export function resolveConnection(ctx, { url, token, home, fallback } = {}) {
  const session = readSession(ctx, home)
  const pick = (...vals) => vals.find(v => typeof v === 'string' && v.trim() !== '')
  const urlSource = url ? '--url' : ctx.env.KOVO_URL ? 'KOVO_URL' : session?.url ? 'session' : fallback?.url ? 'stack' : 'default'
  const rawUrl = pick(url, ctx.env.KOVO_URL, session?.url, fallback?.url, DEFAULT_URL)
  const resolvedUrl = normalizeServerUrl(rawUrl)
  // A logical origin (Host/Origin headers) only differs from the connect URL for non-loopback binds.
  const origin = urlSource === 'session' && session?.origin
    ? normalizeServerUrl(session.origin)
    : urlSource === 'stack' && fallback?.origin ? normalizeServerUrl(fallback.origin) : resolvedUrl
  const rawToken = pick(token, ctx.env.KOVO_TOKEN, session && normalizeServerUrl(session.url ?? DEFAULT_URL) === resolvedUrl ? session.token : undefined)
  const tokenSource = token ? '--token' : ctx.env.KOVO_TOKEN ? 'KOVO_TOKEN' : rawToken ? 'session' : 'none'
  if (rawToken !== undefined && !TOKEN_RE.test(rawToken.trim())) {
    throw new CliError(`The Kovo session token from ${tokenSource} is malformed (expected 64 lowercase hex characters).`, {
      hint: 'Run `kovo login` to mint a fresh session.',
    })
  }
  return { url: resolvedUrl, origin, token: rawToken?.trim(), urlSource, tokenSource }
}

function hostHeaders(conn) {
  const origin = new URL(conn.origin)
  return { host: origin.host, origin: conn.origin }
}

/** Unauthenticated `GET /health`; resolves `{ ok, status, error? }` and never throws. */
export async function checkHealth(ctx, conn, { timeoutMs = 5_000 } = {}) {
  const request = ctx.request ?? httpRequest
  try {
    const res = await request(`${conn.url}/health`, { method: 'GET', headers: { host: hostHeaders(conn).host }, timeoutMs })
    return { ok: res.status === 200, status: res.status }
  } catch (error) {
    return { ok: false, status: 0, error: redactSecrets(error?.code ?? error?.message ?? String(error)) }
  }
}

function authHint(status) {
  if (status === 401) return 'Run `kovo login` (or pass --token / KOVO_TOKEN) to refresh the session.'
  if (status === 403) return 'The server rejected the request origin; pass --url with the exact origin Kovo serves.'
  if (status === 421) return 'Kovo only answers on its configured origin (e.g. http://127.0.0.1:8000 or KOVO_PUBLIC_ORIGIN).'
  return undefined
}

function requireToken(conn) {
  if (!conn.token) {
    throw new CliError(`Not signed in to ${conn.url}.`, { hint: 'Run `kovo login` (or set KOVO_TOKEN) first.' })
  }
}

/** Authenticated `POST /_kovo/auth/pairing-link` -> one-click 5-minute single-use browser link. */
export async function mintPairingLink(ctx, conn) {
  requireToken(conn)
  const request = ctx.request ?? httpRequest
  const res = await request(`${conn.url}/_kovo/auth/pairing-link`, {
    method: 'POST',
    headers: {
      ...hostHeaders(conn),
      accept: 'application/json',
      'sec-fetch-site': 'same-origin',
      cookie: `kovo_local=${conn.token}`,
      'content-length': '0',
    },
    timeoutMs: 10_000,
  })
  if (res.status !== 200) {
    throw new CliError(`Kovo refused to mint a pairing link (HTTP ${res.status}).`, { hint: authHint(res.status) })
  }
  let body
  try {
    body = JSON.parse(res.text)
  } catch {
    throw new CliError('Kovo returned an unreadable pairing-link response.')
  }
  if (typeof body?.url !== 'string') throw new CliError('Kovo returned no pairing link.')
  return { url: body.url, expiresAt: body.expiresAt, ttlSeconds: body.ttlSeconds }
}

/**
 * Server functions defined outside `src/actions.ts` (TanStack Start hashes the defining module into the id,
 * so these need their own module path). `triageFindingAction` lives in `src/actions-triage.ts`.
 */
export const EXTRA_SERVER_FNS = Object.freeze({
  triageFindingAction: Object.freeze({ module: 'src/actions-triage.ts', method: 'POST' }),
})

/** `{ id, method, module }` for a known Kovo server function, or `null`. */
export function resolveServerFn(name) {
  if (Object.hasOwn(SERVER_FN_METHODS, name)) return { id: serverFnId(name), method: SERVER_FN_METHODS[name], module: SERVER_FN_MODULES[name] }
  const extra = Object.hasOwn(EXTRA_SERVER_FNS, name) ? EXTRA_SERVER_FNS[name] : undefined
  return extra ? { id: serverFnId(name, extra.module), method: extra.method, module: extra.module } : null
}

/** Call a Kovo server function by name and return its decoded `result`. */
export async function rpcCall(ctx, conn, name, data) {
  requireToken(conn)
  const fn = resolveServerFn(name)
  if (!fn) throw new CliError(`Unknown Kovo RPC method ${name}.`)
  const { method } = fn
  const request = ctx.request ?? httpRequest
  const payload = JSON.stringify(encodePayload({ data }))
  const base = `${conn.url}/_serverFn/${fn.id}`
  const headers = {
    ...hostHeaders(conn),
    accept: 'application/json',
    'x-tsr-serverfn': 'true',
    'sec-fetch-site': 'same-origin',
    cookie: `kovo_local=${conn.token}`,
  }
  let res
  try {
    res = method === 'GET'
      ? await request(`${base}?payload=${encodeURIComponent(payload)}`, { method, headers, timeoutMs: 60_000 })
      : await request(base, {
        method,
        headers: { ...headers, 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(payload)) },
        body: payload,
        timeoutMs: 60_000,
      })
  } catch (error) {
    if (error instanceof CliError) throw error
    throw new CliError(`Cannot reach Kovo at ${conn.url} (${redactSecrets(error?.code ?? error?.message ?? error)}).`, {
      hint: 'Is the stack running? Try `kovo status` or `kovo up`.',
    })
  }
  if ([401, 403, 421].includes(res.status)) {
    throw new CliError(`${name}: HTTP ${res.status} from Kovo (session/origin gate).`, { hint: authHint(res.status) })
  }
  const contentType = String(res.headers?.['content-type'] ?? '')
  if (contentType.includes(FRAMED_CONTENT_TYPE)) {
    throw new CliError(`${name}: streaming RPC responses are not supported by this CLI version.`)
  }
  let decoded
  try {
    decoded = decodeNode(JSON.parse(res.text))
  } catch (error) {
    throw new CliError(`${name}: undecodable Kovo response (HTTP ${res.status}): ${redactSecrets(error?.message ?? error).slice(0, 200)}`, {
      hint: res.status === 404 || res.status === 500 ? 'The server may run a different Kovo version; match the CLI to the image tag.' : undefined,
    })
  }
  if (decoded instanceof Error) throw new CliError(`${name}: ${sanitizeMessage(decoded.message)}`, { hint: modelHint(decoded.message) })
  if (decoded && typeof decoded === 'object' && 'error' in decoded && decoded.error) {
    const message = decoded.error instanceof Error ? decoded.error.message : decoded.error?.message ?? String(decoded.error)
    throw new CliError(`${name}: ${sanitizeMessage(message)}`, { hint: modelHint(message) })
  }
  if (res.status >= 400) throw new CliError(`${name}: HTTP ${res.status} from Kovo.`)
  return decoded && typeof decoded === 'object' && 'result' in decoded ? decoded.result : decoded
}

function sanitizeMessage(message) {
  return redactSecrets(String(message ?? 'unknown error')).replace(/[^\x20-\x7e]/g, ' ').slice(0, 500)
}

function modelHint(message) {
  return /MODEL_REQUIRED/.test(String(message))
    ? 'Configure an AI model in Kovo Settings first (open the link from `kovo login`).'
    : undefined
}

// --- Findings Web-RPC helpers (used by `kovo mcp`) ------------------------------------------------
// Every helper is a thin wrapper over a real production server function; none invents a route.

/** `workspaceData` -> `{ projects, recentRuns }` (projects carry `latestRun`; recentRuns is newest-first). */
export async function listWorkspace(ctx, conn) {
  const ws = await rpcCall(ctx, conn, 'workspaceData', undefined)
  return {
    projects: Array.isArray(ws?.projects) ? ws.projects : [],
    recentRuns: Array.isArray(ws?.recentRuns) ? ws.recentRuns : [],
  }
}

/** `runData({ runId })` -> bounded run projection (run, findings, replaySpecs, retestRuns, assignments, ...). */
export function getRunData(ctx, conn, runId) {
  return rpcCall(ctx, conn, 'runData', { runId })
}

/** Queue a one-click Verify Fix replay retest: `commandRun({ action: 'retest_finding' })`. */
export function retestFinding(ctx, conn, { runId, findingId }) {
  return rpcCall(ctx, conn, 'commandRun', { requestId: randomUUID(), runId, action: 'retest_finding', findingId })
}

/** Operator triage: `triageFindingAction({ runId, findingId, status?, severityOverride?, notes? })` -> TriagedFinding. */
export function triageFinding(ctx, conn, { runId, findingId, status, severityOverride, notes }) {
  return rpcCall(ctx, conn, 'triageFindingAction', {
    runId,
    findingId,
    ...(status !== undefined ? { status } : {}),
    ...(severityOverride !== undefined ? { severityOverride } : {}),
    ...(notes !== undefined ? { notes } : {}),
  })
}
