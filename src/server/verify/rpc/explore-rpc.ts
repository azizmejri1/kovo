/**
 * Council 17 Phase 2A — non-verdict exploration mode of `VerifyRpcServer` (`ExploreRpcServer`).
 *
 * Serves the `run_sandbox_script` REPL contract (`ctx.http`, `ctx.browser`, `ctx.race`, `ctx.oast`,
 * `ctx.canary`, `ctx.deriveCredential`, `ctx.repos.read`, `ctx.repos.list`) over the same Unix-socket
 * JSON-RPC transport, token/nonce gate, `RequestBroker` + grant scope, and host-side persona credential
 * injection as the verification bridge. Zero credentials ever enter the `--network none` container.
 *
 * Exploration never adjudicates: every verdict-bearing operation (`prove.*`, `composite.verify`,
 * `capability.seal`, `async.awaitResult`, raw `transcript` reads) is refused, so a script can never burn a
 * `VerdictGate` strike or a verify-script cap. Every broker exchange is captured verbatim under its real
 * host transcript id (`hostExchangeId`), mirrored into the run's `HostFactLog`, and counted on the
 * `swarm.repl.broker_exchanges_recorded` seam edge (C17-E5).
 *
 * Owner calls from the home tenant are auto-tagged `arm: 'setup'` (seeding the caller's own data is setup,
 * not a probe) unless the script set an explicit arm.
 */
import { readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { relative, resolve, sep } from 'node:path'
import type { HostFactLog } from '../../host-fact-log.ts'
import { redact } from '../../redact.ts'
import { asRecord } from '../../verify-claims.ts'
import type { VerifyTranscriptRecord } from '../../verify-claims.ts'
import { VerifyRpcServer } from './verify-rpc.ts'
import type { VerifyRpcSessionOptions, RpcPayload } from './verify-rpc-types.ts'

export const SWARM_REPL_BROKER_EXCHANGES_RECORDED = 'swarm.repl.broker_exchanges_recorded'
const EXPLORE_RPC_MODE = 'explore'

/** Exploration RPC surface (the container-side `ctx` prelude calls exactly these ops). */
const EXPLORE_RPC_OPS = [
  'ctx.hello',
  'ctx.http',
  'ctx.browser',
  'ctx.race',
  'ctx.oast',
  'ctx.canary',
  'ctx.deriveCredential',
  'ctx.repos.read',
  'ctx.repos.list',
] as const
export type ExploreRpcOp = (typeof EXPLORE_RPC_OPS)[number]

const EXPLORE_OP_SET: ReadonlySet<string> = new Set(EXPLORE_RPC_OPS)
const RECORDED_OPS: ReadonlySet<string> = new Set(['http', 'http2', 'race', 'browser'])
const EXPLICIT_ARM_KEYS = ['arm', 'sessionGroupRole'] as const
const MAX_REPO_READ_BYTES = 256 * 1024
// kovo-cap: render:per-exchange body preview in the model-facing exchange list (scripts get full bodies)
const BODY_PREVIEW_CHARS = 2048
// kovo-cap: physical:REPO_DIR_LIST_OOM_GUARD
const MAX_REPO_LIST_ENTRIES = 500
// kovo-cap: render:echoed unsupported-op label in the RPC error
const MAX_SAFE_OP_CHARS = 40

export interface ExploreSeamEvent {
  readonly name: typeof SWARM_REPL_BROKER_EXCHANGES_RECORDED
  readonly count: number
  readonly op: ExploreRpcOp
}

export interface ExploreRpcServerOptions extends VerifyRpcSessionOptions {
  /** Run fact log every broker exchange is mirrored into (keyed by its real host exchange id). */
  readonly factLog?: HostFactLog
  /** Home tenant of the exploring principal: its personas' calls auto-tag as `arm: 'setup'`. */
  readonly homeTenant?: string | null
  /** Persona handles that own the home tenant's objects (auto-tagged `arm: 'setup'`). */
  readonly ownerPersonas?: readonly string[]
  /** Host directory served read-only via `ctx.repos.*` (path-contained; never writable). */
  readonly reposDir?: string
  readonly onSeamEvent?: (event: ExploreSeamEvent) => void
}

/** One broker exchange as returned to the exploring script / model (worker-scrubbed). */
export interface ExploreExchangeSummary {
  readonly hostExchangeId: string
  readonly op: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly status: number | null
  readonly persona: string | null
  readonly arm: string | null
  readonly headers: Record<string, string>
  readonly bodyPreview: string
  readonly error?: string
}

export class ExploreRpcServer extends VerifyRpcServer {
  private readonly explore: ExploreRpcServerOptions
  private readonly exchangeLog: ExploreExchangeSummary[] = []
  private readonly recordedIds = new Set<string>()
  private readonly ownerSet: ReadonlySet<string>

  constructor(options: ExploreRpcServerOptions) {
    super(options)
    this.explore = options
    this.ownerSet = new Set(options.ownerPersonas ?? [])
  }

  /** Monotonic position in the exchange log (pass to `exchangesSince` to slice one script run). */
  get exchangeCursor(): number {
    return this.exchangeLog.length
  }

  exchangesSince(cursor: number): ExploreExchangeSummary[] {
    return this.exchangeLog.slice(Math.max(0, cursor))
  }

  /** Worker-plane redaction (persona secrets, sealed capabilities, generic secret shapes) for caller output. */
  redactForCaller(text: string): string {
    return redact(this.scrub(text))
  }

  protected override async dispatch(payload: RpcPayload, nonce: string): Promise<unknown> {
    const op = typeof payload.op === 'string' ? payload.op : ''
    if (!EXPLORE_OP_SET.has(op)) {
      const safeOp = op && op.length <= MAX_SAFE_OP_CHARS ? op : '<invalid>'
      throw new Error(
        `Exploration RPC does not serve "${this.scrub(safeOp)}" (exploration never adjudicates; ` +
          `use ${EXPLORE_RPC_OPS.join(', ')}).`,
      )
    }
    const exploreOp = op as ExploreRpcOp
    const args = asRecord(payload.args) ?? {}
    try {
      return await this.dispatchExplore(exploreOp, args, nonce)
    } finally {
      this.collectExchanges(exploreOp)
    }
  }

  private async dispatchExplore(
    op: ExploreRpcOp,
    args: Record<string, unknown>,
    nonce: string,
  ): Promise<unknown> {
    switch (op) {
      case 'ctx.hello':
        return {
          mode: EXPLORE_RPC_MODE,
          runId: this.options.runId,
          targetOrigins: this.options.targetOrigins ?? [],
          ops: EXPLORE_RPC_OPS,
        }
      case 'ctx.http':
        return args.http2 === true
          ? this.handleHttp2(this.withAutoArm(args), nonce)
          : this.handleHttp(this.withAutoArm(args), nonce, 'http')
      case 'ctx.browser':
        return this.handleBrowser(args, nonce)
      case 'ctx.race': {
        const reqs = Array.isArray(args.requests) ? args.requests : []
        const tagged = reqs.map(r => (asRecord(r) ? this.withAutoArm(asRecord(r)!) : r))
        return this.handleRace({ ...args, requests: tagged }, nonce)
      }
      case 'ctx.oast':
        return this.handleOob(args)
      case 'ctx.canary':
        return this.handleMintTenancyCanary(args)
      case 'ctx.deriveCredential':
        return this.deriveCredential(args, nonce)
      case 'ctx.repos.read':
        return this.readRepoFile(args)
      case 'ctx.repos.list':
        return this.listRepoDir(args)
    }
  }

  private deriveCredential(args: Record<string, unknown>, nonce: string): unknown {
    const kind = typeof args.kind === 'string' ? args.kind : 'hmac'
    if (kind === 'hmac') return this.handleCryptoHmacSign(args, nonce)
    if (kind === 'hash') return this.handleCryptoHash(args, nonce)
    if (kind === 'jwt') return this.handleCryptoJwtSign(args, nonce)
    throw new Error('ctx.deriveCredential kind must be "hmac", "hash", or "jwt".')
  }

  /** Home-tenant owner calls default to `arm: 'setup'`; an explicit arm/sessionGroupRole always wins. */
  private withAutoArm(args: Record<string, unknown>): Record<string, unknown> {
    if (EXPLICIT_ARM_KEYS.some(k => args[k] !== undefined)) return args
    const handle =
      (typeof args.persona === 'string' && args.persona.trim()) ||
      (typeof args.as === 'string' && args.as.trim()) ||
      ''
    if (!handle) return args
    const persona = this.options.grant.personas?.get(handle)
    if (!persona) return args
    const home = this.explore.homeTenant ?? null
    const isHomeOwner =
      this.ownerSet.has(handle) || (home !== null && (persona.tenantRef ?? null) === home)
    return isHomeOwner ? { ...args, arm: 'setup' } : args
  }

  /** Sweep new transcript records into the exchange log + `HostFactLog`, then emit the C17-E5 seam edge. */
  private collectExchanges(op: ExploreRpcOp): void {
    let count = 0
    for (const rec of this.transcript.list()) {
      if (this.recordedIds.has(rec.exchangeId) || !RECORDED_OPS.has(rec.op) || !rec.request)
        continue
      this.recordedIds.add(rec.exchangeId)
      this.exchangeLog.push(this.summarize(rec))
      this.mirrorToFactLog(rec)
      count += 1
    }
    if (count > 0)
      this.explore.onSeamEvent?.({ name: SWARM_REPL_BROKER_EXCHANGES_RECORDED, count, op })
  }

  private summarize(rec: VerifyTranscriptRecord): ExploreExchangeSummary {
    const req = rec.request!
    const raw = this.rawBodies.get(rec.exchangeId) ?? this.transcript.body(rec.exchangeId) ?? ''
    const rawHeaders = this.rawResponseHeaders.get(rec.exchangeId) ?? rec.response?.headers ?? {}
    return this.scrubRecord({
      hostExchangeId: rec.exchangeId,
      op: rec.op,
      origin: req.origin,
      method: req.method,
      path: this.scrub(req.pathAndQuery),
      status: rec.response?.status ?? null,
      persona: req.personaHandle ?? null,
      arm: req.sessionRole ?? null,
      headers: this.egress.sanitizeHttpHeaders(rawHeaders, 'worker_rpc'),
      bodyPreview: redact(this.workerBodyDigest(raw).scrubbedBody.slice(0, BODY_PREVIEW_CHARS)),
      ...(rec.error ? { error: this.scrub(rec.error).slice(0, 300) } : {}),
    })
  }

  private mirrorToFactLog(rec: VerifyTranscriptRecord): void {
    const log = this.explore.factLog
    const req = rec.request
    if (!log || !req || !rec.response) return
    const raw = this.rawBodies.get(rec.exchangeId) ?? this.transcript.body(rec.exchangeId) ?? null
    const prov = this.exchangeProvenance.get(rec.exchangeId)
    log.recordExchange({
      exchangeId: rec.exchangeId,
      op: rec.op,
      origin: req.origin,
      method: req.method,
      pathAndQuery: this.scrubKernel(req.pathAndQuery),
      status: rec.response.status,
      requestHeaders: this.scrubKernelHeaderMap(req.headers),
      ...(prov?.rawRequestBody !== undefined
        ? { rawRequestBody: this.scrubKernel(prov.rawRequestBody) }
        : {}),
      responseHeaders: rec.response.headers,
      rawResponseBody: raw === null ? null : this.scrubKernel(raw),
      actor: req.personaHandle ?? null,
      actorRoleLabel: req.actorRoleLabel ?? null,
      ...(req.actorTenant !== undefined ? { actorTenant: req.actorTenant } : {}),
      ...(req.actorPrivilege ? { actorPrivilege: req.actorPrivilege } : {}),
      sessionRole: req.sessionRole ?? null,
      startedAt: rec.startedAt,
      timestampMs: rec.startedAt,
      durationMs: rec.durationMs,
    })
  }

  private repoRoot(): string {
    const dir = this.explore.reposDir
    if (!dir)
      throw new Error('ctx.repos is unavailable: no repository snapshot is mounted for this run.')
    return realpathSync(dir)
  }

  /** Resolve a caller path strictly inside the repo snapshot (symlink escapes and `..` fail closed). */
  private resolveRepoPath(raw: unknown): { root: string; abs: string; rel: string } {
    const root = this.repoRoot()
    const input = typeof raw === 'string' ? raw.trim() : ''
    if (input.length > 4096 || input.includes('\0')) throw new Error('ctx.repos path is invalid.')
    const stripped = input.startsWith('/repos/')
      ? input.slice('/repos/'.length)
      : input === '/repos'
        ? ''
        : input
    const inside = (p: string): boolean => p === root || p.startsWith(root + sep)
    const lexical = resolve(root, stripped.startsWith('/') ? stripped.slice(1) : stripped)
    if (!inside(lexical)) throw new Error('ctx.repos path escapes the repository snapshot.')
    let abs: string
    try {
      abs = realpathSync(lexical)
    } catch {
      throw new Error(`ctx.repos path not found: ${relative(root, lexical) || '.'}`)
    }
    if (!inside(abs)) throw new Error('ctx.repos path escapes the repository snapshot.')
    return { root, abs, rel: relative(root, abs) }
  }

  private readRepoFile(args: Record<string, unknown>): unknown {
    const { abs, rel } = this.resolveRepoPath(args.path)
    const st = statSync(abs)
    if (!st.isFile()) throw new Error('ctx.repos.read requires a file path.')
    const truncated = st.size > MAX_REPO_READ_BYTES
    const buf = readFileSync(abs).subarray(0, MAX_REPO_READ_BYTES)
    return {
      path: rel,
      bytes: st.size,
      truncated,
      content: this.redactForCaller(buf.toString('utf8')),
    }
  }

  private listRepoDir(args: Record<string, unknown>): unknown {
    const { abs, rel } = this.resolveRepoPath(args.path ?? '')
    if (!statSync(abs).isDirectory()) throw new Error('ctx.repos.list requires a directory path.')
    const all = readdirSync(abs, { withFileTypes: true })
    const entries = all.slice(0, MAX_REPO_LIST_ENTRIES).map(d => ({
      name: d.name,
      kind: d.isDirectory() ? 'dir' : d.isFile() ? 'file' : 'other',
    }))
    return { path: rel, entries, truncated: all.length > entries.length }
  }
}
