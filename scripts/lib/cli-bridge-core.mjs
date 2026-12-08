/**
 * Generic Read-Only Agent Host Bridge (opt-in, host-side).
 *
 * Lets a Dockerized or local Kovo run ask the user's locally authenticated CLI agent (`claude`, `codex`,
 * `gemini`) for strictly read-only white-box source reasoning, WITHOUT mounting any CLI credential into
 * Docker. Kovo talks to this bridge over a mode-0600 Unix socket or loopback TCP with a per-launch bearer
 * token; the bridge spawns the CLI on the host with a hardcoded read-only tool allowlist + native sandbox.
 *
 * Host-enforced invariants (never overridable by a request):
 *   - opaque `repoSnapshotId` jail: realpath must stay strictly inside realpath(snapshotsRoot), OR the id names an
 *     owner-registered link `<snapshotsRoot>/.kovo-links/<id>` (Kovo auto-links an external / dotted checkout there;
 *     the links dir and link must be owned by the bridge user, and the target can never be `/`, the snapshots root
 *     or one of its ancestors); no snapshot => fresh empty temp dir (removed in `finally`);
 *   - read-only provider argv built here only (`buildProviderSpawnSpec`), `shell: false`;
 *   - Kovo-internal secrets stripped from the child env (native CLI auth env/home preserved);
 *   - timeouts kill the whole child process group (SIGTERM, then SIGKILL after a grace period).
 */
import { createHash, timingSafeEqual } from 'node:crypto'
import {
  accessSync,
  chmodSync,
  constants as fsConstants,
  lstatSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  statSync,
} from 'node:fs'
import { createServer } from 'node:http'
import { delimiter, isAbsolute, join, sep } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'

import {
  CLI_BRIDGE_PROVIDERS,
  DEFAULT_KILL_GRACE_MS,
  TURNS,
  buildProviderSpawnSpec,
  clampInt,
  isMissingFsError,
  parseJsonLoose,
  runProviderMission,
} from './cli-bridge-providers.mjs'

export {
  CLAUDE_READ_ONLY_TOOLS,
  CLI_BRIDGE_PROVIDERS,
  DEFAULT_KILL_GRACE_MS,
  buildProviderSpawnSpec,
} from './cli-bridge-providers.mjs'

export const CLI_BRIDGE_PROTOCOL_VERSION = 1
const MAX_BODY_BYTES = 512 * 1024
const TIMEOUT = Object.freeze({ min: 5_000, max: 600_000, fallback: 180_000 })
const CONCURRENCY = Object.freeze({ min: 1, max: 16, fallback: 4 })
const MODEL_RE = /^[a-zA-Z0-9._:/-]{1,80}$/
const SNAPSHOT_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/

/** @param {string} name @param {string | undefined} pathEnv */
function resolveExecutable(name, pathEnv) {
  const candidates = isAbsolute(name)
    ? [name]
    : String(pathEnv ?? '')
        .split(delimiter)
        .filter(Boolean)
        .map(d => join(d, name))
  for (const file of candidates) {
    try {
      accessSync(file, fsConstants.X_OK)
      if (statSync(file).isFile()) return file
    } catch (err) {
      if (!isMissingFsError(err)) throw err
    }
  }
  return null
}

/** Owner-registered snapshot links (`<snapshotsRoot>/.kovo-links/<id>`); ids can never contain a dot, so never collide. */
const SNAPSHOT_LINKS_DIR = '.kovo-links'

/** @param {import('node:fs').Stats} st */
const ownedByBridgeUser = st => typeof process.getuid !== 'function' || st.uid === process.getuid()

/**
 * Resolve a registered link `<root>/.kovo-links/<id>` (the links dir is a real owner-only directory, the link is
 * owned by the bridge user); its target must be a directory that is not `/`, `root` or an ancestor of `root`.
 * @param {string} root realpath of the snapshots root @param {string} id
 * @returns {{ ok: true, dir: string } | { ok: false, status: number, error: string }}
 */
function resolveRegisteredSnapshot(root, id) {
  const links = join(root, SNAPSHOT_LINKS_DIR)
  const link = join(links, id)
  let dir
  try {
    const dirStat = lstatSync(links)
    const linkStat = lstatSync(link)
    if (!dirStat.isDirectory() || !ownedByBridgeUser(dirStat) || (dirStat.mode & 0o022) !== 0)
      return { ok: false, status: 400, error: 'repo_snapshot_links_untrusted' }
    if (!linkStat.isSymbolicLink() || !ownedByBridgeUser(linkStat))
      return { ok: false, status: 400, error: 'repo_snapshot_links_untrusted' }
    dir = realpathSync(link)
  } catch (err) {
    if (isMissingFsError(err)) return { ok: false, status: 404, error: 'repo_snapshot_not_found' }
    throw err
  }
  if (dir === sep || dir === root || root.startsWith(dir + sep))
    return { ok: false, status: 400, error: 'repo_snapshot_escapes_root' }
  if (!statSync(dir).isDirectory())
    return { ok: false, status: 404, error: 'repo_snapshot_not_found' }
  return { ok: true, dir }
}

/**
 * Resolve an opaque snapshot id strictly inside `snapshotsRoot` (else an owner-registered `.kovo-links` entry).
 * @param {string | undefined} snapshotsRoot @param {string} id
 * @returns {{ ok: true, dir: string } | { ok: false, status: number, error: string }}
 */
function resolveSnapshotDir(snapshotsRoot, id) {
  if (!SNAPSHOT_ID_RE.test(id)) return { ok: false, status: 400, error: 'invalid_repo_snapshot_id' }
  if (!snapshotsRoot) return { ok: false, status: 404, error: 'snapshots_root_unconfigured' }
  let root
  let dir
  try {
    root = realpathSync(snapshotsRoot)
  } catch (err) {
    if (isMissingFsError(err)) return { ok: false, status: 404, error: 'repo_snapshot_not_found' }
    throw err
  }
  try {
    dir = realpathSync(join(root, id))
  } catch (err) {
    if (isMissingFsError(err)) return resolveRegisteredSnapshot(root, id)
    throw err
  }
  if (!dir.startsWith(root + sep))
    return { ok: false, status: 400, error: 'repo_snapshot_escapes_root' }
  if (!statSync(dir).isDirectory())
    return { ok: false, status: 404, error: 'repo_snapshot_not_found' }
  return { ok: true, dir }
}

/** @param {unknown} body */
function validateMission(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body))
    return { error: 'body_must_be_object' }
  const b = /** @type {Record<string, unknown>} */ (body)
  if (typeof b.taskId !== 'string' || !b.taskId.trim() || b.taskId.length > 200)
    return { error: 'invalid_task_id' }
  if (typeof b.provider !== 'string' || !CLI_BRIDGE_PROVIDERS.includes(b.provider))
    return { error: 'invalid_provider' }
  if (b.model !== undefined && (typeof b.model !== 'string' || !MODEL_RE.test(b.model)))
    return { error: 'invalid_model' }
  if (typeof b.systemPrompt !== 'string') return { error: 'invalid_system_prompt' }
  if (typeof b.userPrompt !== 'string' || !b.userPrompt) return { error: 'invalid_user_prompt' }
  const snap = b.repoSnapshotId
  if (snap !== undefined && snap !== null && typeof snap !== 'string')
    return { error: 'invalid_repo_snapshot_id' }
  const schema = b.outputJsonSchema
  if (schema !== undefined && (!schema || typeof schema !== 'object' || Array.isArray(schema))) {
    return { error: 'invalid_output_json_schema' }
  }
  for (const key of ['maxTurns', 'timeoutMs']) {
    if (b[key] !== undefined && (typeof b[key] !== 'number' || !Number.isFinite(b[key])))
      return { error: `invalid_${key}` }
  }
  return {
    mission: {
      taskId: b.taskId,
      provider: b.provider,
      model: /** @type {string | undefined} */ (b.model),
      systemPrompt: b.systemPrompt,
      userPrompt: b.userPrompt,
      repoSnapshotId: typeof snap === 'string' ? snap : null,
      outputJsonSchema: /** @type {Record<string, unknown> | undefined} */ (schema),
      maxTurns: clampInt(b.maxTurns, TURNS),
      timeoutMs: /** @type {number | undefined} */ (b.timeoutMs),
    },
  }
}

/** @param {string} token */
function digestToken(token) {
  return createHash('sha256').update(token, 'utf8').digest()
}

/**
 * @param {{ token: string, snapshotsRoot?: string, maxConcurrency?: number, bins?: Partial<Record<string, string>>,
 *   env?: Record<string, string | undefined>, tmpRoot?: string, killGraceMs?: number, minTimeoutMs?: number }} opts
 */
export function createCliBridgeServer(opts) {
  if (typeof opts?.token !== 'string' || opts.token.length < 32)
    throw new Error('cli bridge token must be >= 32 chars')
  const expected = digestToken(opts.token)
  const maxConcurrency = clampInt(opts.maxConcurrency, CONCURRENCY)
  const baseEnv = opts.env ?? process.env
  const timeoutRange = {
    ...TIMEOUT,
    min: Math.min(TIMEOUT.min, Math.max(1, opts.minTimeoutMs ?? TIMEOUT.min)),
  }
  /** @type {Set<import('node:child_process').ChildProcess>} */
  const children = new Set()
  let active = 0

  const binFor = (/** @type {string} */ provider) => opts.bins?.[provider] ?? provider
  const providers = () =>
    Object.fromEntries(
      CLI_BRIDGE_PROVIDERS.map(p => [
        p,
        { available: resolveExecutable(binFor(p), baseEnv.PATH) !== null },
      ]),
    )

  /** @param {import('node:http').IncomingMessage} req */
  const authorized = req => {
    const header = req.headers.authorization
    const bearer =
      typeof header === 'string' && header.startsWith('Bearer ') ? header.slice(7) : undefined
    const alt = req.headers['x-kovo-bridge-token']
    const presented = bearer ?? (typeof alt === 'string' ? alt : undefined)
    if (!presented) return false
    return timingSafeEqual(digestToken(presented), expected)
  }

  /** @param {import('node:http').ServerResponse} res @param {number} status @param {unknown} body */
  const send = (res, status, body) => {
    const payload = JSON.stringify(body)
    res.writeHead(status, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(payload),
    })
    res.end(payload)
  }

  /** @param {import('node:http').IncomingMessage} req */
  const readBody = req =>
    new Promise((resolve, reject) => {
      const declared = Number(req.headers['content-length'] ?? 0)
      if (declared > MAX_BODY_BYTES) return resolve({ tooLarge: true })
      /** @type {Buffer[]} */
      const chunks = []
      let size = 0
      let tooLarge = false
      req.on('data', chunk => {
        size += chunk.length
        if (size > MAX_BODY_BYTES) tooLarge = true
        else if (!tooLarge) chunks.push(chunk)
      })
      req.on('end', () =>
        resolve(tooLarge ? { tooLarge: true } : { text: Buffer.concat(chunks).toString('utf8') }),
      )
      req.on('error', reject)
    })

  /** @param {any} mission */
  const runMission = async mission => {
    const started = Date.now()
    /** @type {string | undefined} */
    let tempDir
    let cwd
    if (mission.repoSnapshotId) {
      const snap = resolveSnapshotDir(opts.snapshotsRoot, mission.repoSnapshotId)
      if (!snap.ok)
        return {
          httpStatus: snap.status,
          body: { status: 'error', taskId: mission.taskId, error: snap.error },
        }
      cwd = snap.dir
    } else {
      tempDir = mkdtempSync(join(opts.tmpRoot ?? resolveKovoTmpDir(baseEnv), 'cli-bridge-'))
      cwd = tempDir
    }
    try {
      const spec = buildProviderSpawnSpec({
        ...mission,
        cwd,
        env: baseEnv,
        bin: binFor(mission.provider),
      })
      const outcome = await runProviderMission(spec, {
        timeoutMs: clampInt(mission.timeoutMs, timeoutRange),
        killGraceMs: opts.killGraceMs ?? DEFAULT_KILL_GRACE_MS,
        hasSchema: Boolean(mission.outputJsonSchema),
        track: children,
      })
      const body = {
        ...outcome,
        taskId: mission.taskId,
        provider: mission.provider,
        durationMs: Date.now() - started,
      }
      return { httpStatus: 200, body }
    } finally {
      if (tempDir) rmSync(tempDir, { recursive: true, force: true })
    }
  }

  /** @param {import('node:http').IncomingMessage} req @param {import('node:http').ServerResponse} res */
  const handle = async (req, res) => {
    const path = (req.url ?? '').split('?')[0]
    if (!authorized(req)) {
      req.resume()
      return send(res, 401, { status: 'error', error: 'unauthorized' })
    }
    if (path === '/v1/health' && req.method === 'GET') {
      return send(res, 200, {
        ok: true,
        protocolVersion: CLI_BRIDGE_PROTOCOL_VERSION,
        providers: providers(),
        activeMissions: active,
        maxConcurrency,
      })
    }
    if (path !== '/v1/read-only-agent')
      return send(res, 404, { status: 'error', error: 'not_found' })
    if (req.method !== 'POST')
      return send(res, 405, { status: 'error', error: 'method_not_allowed' })
    const raw = /** @type {{ tooLarge?: boolean, text?: string }} */ (await readBody(req))
    if (raw.tooLarge) {
      res.setHeader('connection', 'close')
      return send(res, 413, { status: 'error', error: 'body_too_large' })
    }
    const parsed = parseJsonLoose(raw.text ?? '')
    if (!parsed.ok) return send(res, 400, { status: 'error', error: 'invalid_json_body' })
    const checked = validateMission(parsed.value)
    if (!checked.mission) return send(res, 400, { status: 'error', error: checked.error })
    const { mission } = checked
    if (active >= maxConcurrency) {
      return send(res, 429, {
        status: 'fallback',
        taskId: mission.taskId,
        provider: mission.provider,
        durationMs: 0,
        fallbackReason: 'bridge_busy',
      })
    }
    active += 1
    try {
      const { httpStatus, body } = await runMission(mission)
      send(res, httpStatus, body)
    } finally {
      active -= 1
    }
  }

  const server = createServer((req, res) => {
    handle(req, res).catch(err => {
      const code = /** @type {{ code?: string }} */ (err)?.code
      process.stderr.write(
        `[kovo-cli-bridge] request failed: ${code ?? (err instanceof Error ? err.name : 'unknown')}\n`,
      )
      if (!res.headersSent) send(res, 500, { status: 'error', error: 'internal_error' })
      else res.destroy()
    })
  })

  return {
    server,
    maxConcurrency,
    providers,
    get activeMissions() {
      return active
    },
    /** Stop accepting, kill every in-flight child process group, and close the listener. */
    close() {
      for (const child of children) {
        if (child.pid === undefined) continue
        try {
          process.kill(-child.pid, 'SIGKILL')
        } catch (err) {
          if (/** @type {{ code?: string }} */ (err)?.code !== 'ESRCH') throw err
        }
      }
      children.clear()
      server.closeAllConnections()
      return new Promise(resolve => server.close(() => resolve(undefined)))
    },
  }
}

/**
 * Bind a bridge: Unix socket (stale socket removed, created under umask 0177 then chmod 0600) or
 * loopback-only TCP (`127.0.0.1`, never all interfaces). Resolves to a secret-free address label.
 * @param {ReturnType<typeof createCliBridgeServer>} bridge @param {{ socket?: string, port?: number }} target
 * @returns {Promise<string>}
 */
export function listenCliBridge(bridge, target) {
  const { server } = bridge
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    if (target.socket) {
      const socket = target.socket
      removeStaleSocket(socket)
      const prev = process.umask(0o177)
      server.off('error', reject)
      const onError = (/** @type {Error} */ err) => {
        process.umask(prev)
        reject(err)
      }
      server.once('error', onError)
      server.listen(socket, () => {
        process.umask(prev)
        server.off('error', onError)
        chmodSync(socket, 0o600)
        resolve(`unix:${socket}`)
      })
    } else {
      const port = clampInt(target.port, { min: 0, max: 65_535, fallback: 0 })
      server.listen(port, '127.0.0.1', () => {
        server.off('error', reject)
        const addr = server.address()
        resolve(`http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : port}`)
      })
    }
  })
}

/** @param {string} socket */
function removeStaleSocket(socket) {
  let st
  try {
    st = lstatSync(socket)
  } catch (err) {
    if (isMissingFsError(err)) return
    throw err
  }
  if (!st.isSocket()) throw new Error('refusing to replace a non-socket file at the --socket path')
  rmSync(socket, { force: true })
}
