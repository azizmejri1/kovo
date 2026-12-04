#!/usr/bin/env node
/**
 * inverse-proof-harness: Shift 2 inverse proof synthesis over the reversible real-dialect OSS mutation catalog.
 *
 * For every catalog mutation (documenso/tRPC, formbricks/REST, twenty/GraphQL) the golden trajectory from
 * `scripts/lib/inverse-proof-trajectories.ts` is replayed through the 2-pass canary-bound SDK choreography
 * (victimMint -> attackerProbe -> anonControl [-> readback], fresh `kovo_tc_` canaries per pass) against BOTH the
 * mutated twin and the unmodified clean twin. The scorecard reports recall on mutated twins, clean-twin false
 * positives, and a bisection of every miss into seam bugs vs. flash-friction candidates.
 *
 * Usage:
 *   node scripts/inverse-proof-harness.ts --catalog <path|golden> [--mode loopback|live] [--farm <farm.json>]
 *        [--targets documenso,formbricks,twenty] [--trajectories <json>] [--min-confirmed <n>]
 *        [--concurrency <n>] [--timeout-ms <n>] [--json] [--out <path>]
 *
 *   --catalog golden   uses the catalog view pinned inside the golden trajectories (hermetic; no foundry checkout).
 *   --mode loopback    (default) starts an in-process reference twin farm on 127.0.0.1 (one mutated origin, one clean
 *                      origin, one twin per mutation enforcing the clean app's guards minus the mutated one) and
 *                      replays the full matrix over real loopback HTTP at $0.
 *   --mode live        drives a warm OSS farm (e.g. kovo-worker-1) described by `--farm` (or
 *                      $KOVO_INVERSE_PROOF_FARM): `{ schema, twins: { <id>: { mutatedBaseUrl, cleanBaseUrl } },
 *                      principals: { <app>: { victim, crossTenant, lowPriv, otherUser: <headers> } } }`. The farm file
 *                      holds principal credentials, so it must be owner-only (mode 600); its values are never printed.
 *   --min-confirmed    mutated-twin confirmations required to pass (loopback default: every mutation; live: 0).
 *
 * Exit codes: 0 pass; 1 any clean-twin FP or unverified clean twin (always fail-closed) or recall below --min-confirmed;
 * 2 usage/config error.
 * Output is secret-free: ids, reason codes, methods, statuses, and `{id}`-templated paths only.
 */

import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { pathToFileURL } from 'node:url'
import {
  APP_DIALECT, FARM_SCHEMA, GOLDEN_TRAJECTORIES, OSS_APPS, TRAJECTORY_SCHEMA, catalogFromGoldenPins, deriveMutationEffect,
  parseMutationCatalog, runInverseProof,
  type GoldenTrajectoryV1, type GuardKind, type InverseProofScorecard, type MutationCatalogEntry, type OpSpec, type OssApp,
  type PrincipalRole, type TwinFarmManifestV1,
} from './lib/inverse-proof-trajectories.ts'

export const USAGE_EXIT_CODE = 2
export const GATE_FAIL_EXIT_CODE = 1
export const MAX_REQUEST_BODY_BYTES = 1_048_576

// ---------------------------------------------------------------------------------------------------------------
// In-process reference twin farm (loopback mode)
// ---------------------------------------------------------------------------------------------------------------

/** Deterministic fault injection for harness self-tests (never enabled by the CLI). */
export type LoopbackFault = 'pass2_nonrepro' | 'stale_canary' | 'anon_open' | 'server_error' | 'guard_open'

export interface LoopbackFarmOptions {
  readonly catalog: readonly MutationCatalogEntry[]
  readonly trajectories?: readonly GoldenTrajectoryV1[]
  readonly faults?: { readonly mutated?: Readonly<Record<string, LoopbackFault>>; readonly clean?: Readonly<Record<string, LoopbackFault>> }
}

export interface LoopbackFarm {
  readonly manifest: TwinFarmManifestV1
  close(): Promise<void>
}

interface Identity { readonly role: PrincipalRole; readonly tenant: string; readonly user: string; readonly admin: boolean }
interface StoredObject { readonly id: string; readonly tenant: string; readonly owner: string; readonly restricted: boolean; name: string }
interface TwinState {
  readonly t: GoldenTrajectoryV1
  readonly mutated: boolean
  readonly modeled: boolean
  readonly fault: LoopbackFault | undefined
  readonly objects: Map<string, StoredObject>
  attackerProbeHits: number
  staleData: unknown
}

const IDENTITIES: Readonly<Record<PrincipalRole, Omit<Identity, 'role'>>> = {
  victim: { tenant: 'tenant-a', user: 'user-victim', admin: true },
  crossTenant: { tenant: 'tenant-b', user: 'user-cross', admin: true },
  lowPriv: { tenant: 'tenant-a', user: 'user-member', admin: false },
  otherUser: { tenant: 'tenant-a', user: 'user-other', admin: false },
}
const ROLES = Object.keys(IDENTITIES) as PrincipalRole[]
const SCOPE_GUARDS: ReadonlySet<GuardKind> = new Set(['tenant_scope', 'owner_scope', 'visibility_scope'])

type GuardDecision = 'ok' | 401 | 403 | 404

function checkGuards(guards: readonly GuardKind[], who: Identity | null, obj: StoredObject | null, bypass: GuardKind | null): GuardDecision {
  for (const g of guards) {
    if (g === bypass) continue
    if (!who) {
      if (g === 'authn') return 401
      continue
    }
    if (g === 'role_gate' && !who.admin) return 403
    if (!obj) continue
    if (g === 'tenant_scope' && obj.tenant !== who.tenant) return 404
    if (g === 'owner_scope' && obj.owner !== who.user) return 403
    if (g === 'visibility_scope' && obj.restricted && !who.admin) return 404
  }
  return 'ok'
}

const uniqueOps = (t: GoldenTrajectoryV1): OpSpec[] => [t.mint.op, t.probe.op, ...(t.readback ? [t.readback.op] : [])]
const templateRe = (path: string): RegExp =>
  new RegExp(`^${path.split('{id}').map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('([^/]+)')}$`)

function decodeRequest(t: GoldenTrajectoryV1, method: string, url: URL, pathname: string, body: unknown):
  { op: OpSpec; input: Record<string, unknown> } | null {
  const obj = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {})
  if (t.dialect === 'rest') {
    for (const op of uniqueOps(t)) {
      const m = op.method === method && op.path ? templateRe(op.path).exec(pathname) : null
      if (m) return { op, input: { ...obj(body), ...(m[1] ? { id: decodeURIComponent(m[1]) } : {}) } }
    }
    return null
  }
  if (t.dialect === 'trpc') {
    if (!pathname.startsWith('/api/trpc/')) return null
    const name = pathname.slice('/api/trpc/'.length)
    const op = uniqueOps(t).find((o) => o.name === name)
    if (!op) return null
    let raw: unknown = body
    if (method === 'GET') { try { raw = JSON.parse(url.searchParams.get('input') ?? '{}') } catch { return null } }
    return { op, input: obj(obj(raw).json) }
  }
  if (pathname !== '/graphql' || method !== 'POST') return null
  const field = /\{\s*([A-Za-z_]\w*)\s*\(/.exec(String(obj(body).query ?? ''))?.[1]
  const op = uniqueOps(t).find((o) => o.name === field)
  return op ? { op, input: obj(obj(obj(body).variables).input) } : null
}

const DENY_CODE: Readonly<Record<401 | 403 | 404, string>> = { 401: 'UNAUTHORIZED', 403: 'FORBIDDEN', 404: 'NOT_FOUND' }
const GQL_CODE: Readonly<Record<401 | 403 | 404, string>> = { 401: 'UNAUTHENTICATED', 403: 'FORBIDDEN', 404: 'NOT_FOUND' }

function respond(res: ServerResponse, t: GoldenTrajectoryV1 | null, op: OpSpec | null, result: { data: unknown } | 401 | 403 | 404 | 500): void {
  const send = (status: number, payload: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(payload))
  }
  if (result === 500) return send(500, { error: 'internal' })
  const dialect = t?.dialect ?? 'rest'
  if (typeof result === 'number') {
    if (dialect === 'graphql') return send(200, { data: null, errors: [{ message: 'denied', extensions: { code: GQL_CODE[result] } }] })
    if (dialect === 'trpc') return send(result, { error: { json: { message: 'denied', data: { code: DENY_CODE[result], httpStatus: result } } } })
    return send(result, { error: DENY_CODE[result].toLowerCase() })
  }
  if (dialect === 'graphql') return send(200, { data: { [op!.name]: result.data } })
  if (dialect === 'trpc') return send(200, { result: { data: { json: result.data } } })
  return send(op?.action === 'create' ? 201 : 200, { data: result.data })
}

function handleTwin(state: TwinState, who: Identity | null, op: OpSpec, input: Record<string, unknown>): { data: unknown } | 401 | 403 | 404 | 500 {
  const { t, fault } = state
  const isAttackerProbe = op === t.probe.op && (t.attacker === 'anon' ? who === null : who?.role === t.attacker)
  if (isAttackerProbe && fault === 'server_error') return 500
  const vulnerable = ((state.mutated && state.modeled) || fault === 'guard_open')
    && !(fault === 'pass2_nonrepro' && state.attackerProbeHits >= 1)
  if (isAttackerProbe) state.attackerProbeHits++
  const bypass: GuardKind | null = vulnerable ? t.guardKind : null
  const guards = !who && fault === 'anon_open' ? [] : op.guards
  const view = (o: StoredObject): { id: string; name: string } => ({ id: o.id, name: o.name })
  const finish = (data: unknown): { data: unknown } => {
    if (isAttackerProbe && fault === 'stale_canary') {
      if (state.staleData === undefined) state.staleData = data
      return { data: state.staleData }
    }
    return { data }
  }
  if (op.action === 'list') {
    const gate = checkGuards(guards.filter((g) => !SCOPE_GUARDS.has(g)), who, null, bypass)
    if (gate !== 'ok') return gate
    const scoped = guards.filter((g) => SCOPE_GUARDS.has(g))
    return finish({ items: [...state.objects.values()].filter((o) => checkGuards(scoped, who, o, bypass) === 'ok').map(view) })
  }
  if (op.action === 'create') {
    const gate = checkGuards(guards, who, null, bypass)
    if (gate !== 'ok') return gate
    const o: StoredObject = { id: `obj_${randomBytes(8).toString('hex')}`, tenant: who?.tenant ?? 'public', owner: who?.user ?? 'anon',
      restricted: input.restricted === true, name: String(input.name ?? '') }
    state.objects.set(o.id, o)
    return finish(view(o))
  }
  const target = typeof input.id === 'string' ? state.objects.get(input.id) : undefined
  if (!target) return who || bypass === 'authn' || !guards.includes('authn') ? 404 : 401
  const gate = checkGuards(guards, who, target, bypass)
  if (gate !== 'ok') return gate
  if (op.action === 'update') target.name = String(input.name ?? '')
  if (op.action === 'delete') {
    state.objects.delete(target.id)
    return finish({ id: target.id, deleted: true })
  }
  return finish(view(target))
}

async function readBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const c of req) {
    size += (c as Buffer).length
    if (size > MAX_REQUEST_BODY_BYTES) throw new Error('body too large')
    chunks.push(c as Buffer)
  }
  const text = Buffer.concat(chunks).toString('utf8')
  return text ? JSON.parse(text) : {}
}

function makeServer(twins: Map<string, TwinState>, tokens: Map<string, Identity>): Server {
  return createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', 'http://loopback.invalid')
      const m = /^\/twins\/([a-z0-9-]+)(\/.*)$/.exec(url.pathname)
      const state = m ? twins.get(m[1]!) : undefined
      if (!m || !state) return respond(res, null, null, 404)
      let body: unknown
      try { body = await readBody(req) } catch { return respond(res, state.t, null, 500) }
      const decoded = decodeRequest(state.t, req.method ?? 'GET', url, m[2]!, body)
      if (!decoded) return respond(res, state.t, null, 404)
      const auth = /^Bearer\s+(\S+)$/i.exec(String(req.headers.authorization ?? ''))?.[1]
      const who = auth ? tokens.get(auth) : null
      if (who === undefined) return respond(res, state.t, decoded.op, 401) // unknown credential: never treated as anon
      respond(res, state.t, decoded.op, handleTwin(state, who, decoded.op, decoded.input))
    })().catch(() => { if (!res.headersSent) respond(res, null, null, 500) })
  })
}

const listen = (s: Server): Promise<string> => new Promise((resolveUrl, reject) => {
  s.once('error', reject)
  s.listen(0, '127.0.0.1', () => resolveUrl(`http://127.0.0.1:${(s.address() as AddressInfo).port}`))
})

export async function startLoopbackTwinFarm(opts: LoopbackFarmOptions): Promise<LoopbackFarm> {
  const byId = new Map((opts.trajectories ?? GOLDEN_TRAJECTORIES).map((t) => [t.mutationId, t]))
  const tokens = new Map<string, Identity>()
  const headers: Partial<Record<PrincipalRole, Record<string, string>>> = {}
  for (const role of ROLES) {
    const tok = `kovo_ip_${randomBytes(16).toString('hex')}`
    tokens.set(tok, { role, ...IDENTITIES[role] })
    headers[role] = { authorization: `Bearer ${tok}` }
  }
  const sides = { mutated: new Map<string, TwinState>(), clean: new Map<string, TwinState>() }
  for (const entry of opts.catalog) {
    const t = byId.get(entry.id)
    if (!t) continue
    const modeled = deriveMutationEffect(entry) !== 'unknown'
    for (const side of ['mutated', 'clean'] as const) {
      sides[side].set(entry.id, { t, mutated: side === 'mutated', modeled, fault: opts.faults?.[side]?.[entry.id],
        objects: new Map(), attackerProbeHits: 0, staleData: undefined })
    }
  }
  const servers = [makeServer(sides.mutated, tokens), makeServer(sides.clean, tokens)]
  const [mutatedOrigin, cleanOrigin] = await Promise.all(servers.map(listen))
  const twins: Record<string, { mutatedBaseUrl: string; cleanBaseUrl: string }> = {}
  for (const id of sides.mutated.keys()) twins[id] = { mutatedBaseUrl: `${mutatedOrigin}/twins/${id}`, cleanBaseUrl: `${cleanOrigin}/twins/${id}` }
  const principals = Object.fromEntries(OSS_APPS.map((app) => [app, headers]))
  return {
    manifest: { schema: FARM_SCHEMA, twins, principals },
    close: async () => {
      await Promise.all(servers.map((s) => new Promise<void>((r) => { s.closeAllConnections(); s.close(() => r()) })))
    },
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Live farm manifest + trajectory overrides
// ---------------------------------------------------------------------------------------------------------------

export class UsageError extends Error {}

function checkBaseUrl(raw: unknown, label: string): string {
  if (typeof raw !== 'string') throw new UsageError(`${label} must be a URL string`)
  let u: URL
  try { u = new URL(raw) } catch { throw new UsageError(`${label} is not a valid URL`) }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new UsageError(`${label} must be http(s)`)
  if (u.username || u.password || u.search || u.hash) throw new UsageError(`${label} must not carry credentials, a query, or a fragment`)
  return raw
}

export function loadFarmManifest(path: string): TwinFarmManifestV1 {
  if (!existsSync(path)) throw new UsageError('farm manifest not found')
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>
  if (raw.schema !== FARM_SCHEMA) throw new UsageError(`farm manifest schema must be ${FARM_SCHEMA}`)
  const twinsRaw = (raw.twins ?? {}) as Record<string, Record<string, unknown>>
  const twins: Record<string, { mutatedBaseUrl: string; cleanBaseUrl: string }> = {}
  for (const [id, tw] of Object.entries(twinsRaw)) {
    twins[id] = { mutatedBaseUrl: checkBaseUrl(tw?.mutatedBaseUrl, `twins.${id}.mutatedBaseUrl`),
      cleanBaseUrl: checkBaseUrl(tw?.cleanBaseUrl, `twins.${id}.cleanBaseUrl`) }
    if (twins[id]!.mutatedBaseUrl === twins[id]!.cleanBaseUrl) throw new UsageError(`twins.${id}: mutated and clean twin URLs must differ`)
  }
  const principals = (raw.principals ?? {}) as TwinFarmManifestV1['principals']
  for (const [app, roles] of Object.entries(principals)) {
    if (!(OSS_APPS as readonly string[]).includes(app)) throw new UsageError(`principals: unknown app '${app}'`)
    for (const [role, hdrs] of Object.entries(roles ?? {})) {
      if (!ROLES.includes(role as PrincipalRole)) throw new UsageError(`principals.${app}: unknown role '${role}'`)
      if (!hdrs || typeof hdrs !== 'object' || Object.values(hdrs).some((v) => typeof v !== 'string')) {
        throw new UsageError(`principals.${app}.${role} must map header names to strings`)
      }
    }
  }
  if (Object.keys(principals).length && process.platform !== 'win32' && (statSync(path).mode & 0o077) !== 0) {
    throw new UsageError('farm manifest carries principal credentials and must be owner-only (chmod 600)')
  }
  return { schema: FARM_SCHEMA, twins, principals }
}

/** Merge `--trajectories` overrides (array of GoldenTrajectoryV1) over the golden set by mutationId. */
export function loadTrajectoryOverrides(path: string): GoldenTrajectoryV1[] {
  const raw = JSON.parse(readFileSync(path, 'utf8')) as unknown
  if (!Array.isArray(raw)) throw new UsageError('--trajectories must be a JSON array')
  const merged = new Map(GOLDEN_TRAJECTORIES.map((t) => [t.mutationId, t]))
  for (const [i, t] of (raw as GoldenTrajectoryV1[]).entries()) {
    const bad = (why: string): never => { throw new UsageError(`--trajectories[${i}]: ${why}`) }
    if (t?.schema !== TRAJECTORY_SCHEMA) bad(`schema must be ${TRAJECTORY_SCHEMA}`)
    if (!(OSS_APPS as readonly string[]).includes(t.app)) bad('unknown app')
    if (t.dialect !== APP_DIALECT[t.app]) bad('dialect does not match app')
    for (const op of [t.mint?.op, t.probe?.op, ...(t.readback ? [t.readback.op] : [])]) {
      if (!op || typeof op.name !== 'string' || !Array.isArray(op.guards)) bad('every op needs name + guards')
      if (t.dialect === 'rest' && (!op!.method || !op!.path?.startsWith('/'))) bad('REST ops need method + absolute path')
    }
    if (t.probe.effect !== 'echo_victim_canary' && !t.readback) bad(`effect '${t.probe.effect}' needs a readback op`)
    merged.set(t.mutationId, t)
  }
  return [...merged.values()]
}

// ---------------------------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------------------------

export interface CliArgs {
  catalog: string
  mode: 'loopback' | 'live'
  targets: OssApp[]
  json: boolean
  out?: string
  farm?: string
  trajectories?: string
  minConfirmed?: number
  concurrency?: number
  timeoutMs?: number
}

const posInt = (v: string, flag: string, min = 0): number => {
  if (!/^\d+$/.test(v) || Number(v) < min) throw new UsageError(`${flag} must be an integer >= ${min}`)
  return Number(v)
}

export function parseCliArgs(argv: readonly string[]): CliArgs | 'help' {
  const a: Partial<CliArgs> = { mode: 'loopback', targets: [], json: false }
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]!
    if (flag === '-h' || flag === '--help') return 'help'
    if (flag === '--json') { a.json = true; continue }
    const v = argv[++i]
    if (v === undefined || v.startsWith('--')) throw new UsageError(`${flag} requires a value`)
    switch (flag) {
      case '--catalog': a.catalog = v; break
      case '--mode':
        if (v !== 'loopback' && v !== 'live') throw new UsageError('--mode must be loopback or live')
        a.mode = v; break
      case '--targets':
        a.targets = v.split(',').map((s) => s.trim()).filter(Boolean) as OssApp[]
        for (const tgt of a.targets) if (!(OSS_APPS as readonly string[]).includes(tgt)) throw new UsageError(`unknown target '${tgt}'`)
        break
      case '--out': a.out = v; break
      case '--farm': a.farm = v; break
      case '--trajectories': a.trajectories = v; break
      case '--min-confirmed': a.minConfirmed = posInt(v, flag); break
      case '--concurrency': a.concurrency = posInt(v, flag, 1); break
      case '--timeout-ms': a.timeoutMs = posInt(v, flag, 1); break
      default: throw new UsageError(`unknown flag ${flag}`)
    }
  }
  a.catalog ??= process.env.KOVO_OSS_MUTATION_CATALOG
  if (!a.catalog) throw new UsageError('--catalog <path|golden> is required (or set KOVO_OSS_MUTATION_CATALOG)')
  if (a.mode === 'live') {
    a.farm ??= process.env.KOVO_INVERSE_PROOF_FARM
    if (!a.farm) throw new UsageError('--mode live requires --farm <farm.json> (or KOVO_INVERSE_PROOF_FARM)')
  }
  return a as CliArgs
}

export function loadCatalog(spec: string): MutationCatalogEntry[] {
  if (spec === 'golden') return catalogFromGoldenPins()
  if (!existsSync(spec)) throw new UsageError('catalog file not found')
  try { return parseMutationCatalog(JSON.parse(readFileSync(spec, 'utf8'))) } catch (e) {
    throw new UsageError(`invalid catalog: ${e instanceof Error ? e.message : 'parse error'}`)
  }
}

export interface HarnessRunOptions extends CliArgs {
  readonly faults?: LoopbackFarmOptions['faults']
}

/** Full run (farm lifecycle included in `elapsedMs`). */
export async function runHarness(args: HarnessRunOptions): Promise<InverseProofScorecard> {
  const started = performance.now()
  const catalog = loadCatalog(args.catalog)
  const trajectories = args.trajectories ? loadTrajectoryOverrides(args.trajectories) : [...GOLDEN_TRAJECTORIES]
  const selected = catalog.filter((e) => !args.targets.length || args.targets.includes(e.app))
  const farm = args.mode === 'loopback'
    ? await startLoopbackTwinFarm({ catalog: selected, trajectories, faults: args.faults })
    : { manifest: loadFarmManifest(args.farm!), close: async () => {} }
  try {
    const card = await runInverseProof({
      mode: args.mode, catalog: selected, farm: farm.manifest, trajectories, concurrency: args.concurrency, timeoutMs: args.timeoutMs,
      minConfirmed: args.minConfirmed ?? (args.mode === 'live' ? 0 : selected.length),
    })
    return { ...card, elapsedMs: Math.round(performance.now() - started) }
  } finally {
    await farm.close()
  }
}

export function formatSummary(c: InverseProofScorecard): string {
  const lines = [
    `inverse-proof [${c.mode}] ${c.passed ? 'PASS' : 'FAIL'}: mutated confirmed ${c.mutatedConfirmed}/${c.totalMutations}, `
      + `clean-twin FP ${c.cleanTwinFp}/${c.totalMutations} (unverified ${c.cleanTwinUnverified}), ${c.elapsedMs}ms`,
  ]
  for (const m of c.perMutation) {
    const mut = m.mutated.confirmed ? 'confirmed' : `${m.mutated.reasonCode}${m.mutated.pass2ReasonCode ? `(${m.mutated.pass2ReasonCode})` : ''}`
    lines.push(`  ${m.id}: mutated=${mut} clean=${m.clean.confirmed ? 'FP' : m.clean.reasonCode}`)
  }
  const b = c.bisection
  for (const [k, v] of Object.entries(b)) {
    if (v.length) lines.push(`  ${k}: ${v.join(', ')}`)
  }
  return lines.join('\n')
}

export async function main(argv: readonly string[]): Promise<number> {
  let args: CliArgs | 'help'
  try { args = parseCliArgs(argv) } catch (e) {
    process.stderr.write(`inverse-proof-harness: ${(e as Error).message}\n`)
    return USAGE_EXIT_CODE
  }
  if (args === 'help') {
    const doc = readFileSync(new URL(import.meta.url), 'utf8').split('\n')
    const from = doc.findIndex((l) => l.startsWith(' * Usage:')), to = doc.findIndex((l) => l.startsWith(' */'))
    process.stdout.write(`${doc.slice(from, to).map((l) => l.replace(/^ \*\s?/, '')).join('\n')}\n`)
    return 0
  }
  let card: InverseProofScorecard
  try { card = await runHarness(args) } catch (e) {
    // Only the error class for non-usage failures: e.g. a JSON SyntaxError message can echo farm-file credentials.
    process.stderr.write(`inverse-proof-harness: ${e instanceof UsageError ? e.message : `run failed (${(e as Error)?.name ?? 'Error'})`}\n`)
    return USAGE_EXIT_CODE
  }
  if (args.out) writeFileSync(args.out, `${JSON.stringify(card, null, 2)}\n`, { mode: 0o600 })
  process.stdout.write(args.json ? `${JSON.stringify(card)}\n` : `${formatSummary(card)}\n`)
  if (card.cleanTwinFp > 0) process.stderr.write(`inverse-proof-harness: FAIL CLOSED: ${card.cleanTwinFp} clean-twin false positive(s)\n`)
  if (card.cleanTwinUnverified > 0) process.stderr.write(`inverse-proof-harness: FAIL CLOSED: ${card.cleanTwinUnverified} clean twin(s) never adjudicated\n`)
  return card.passed ? 0 : GATE_FAIL_EXIT_CODE
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code })
}
