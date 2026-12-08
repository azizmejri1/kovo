/**
 * Event-driven Lead Coordinator (experiment `lead-coordinator`).
 *
 * The coordinator never polls: it wakes only on (a) the post-bootstrap mark, (b) a high-signal bulletin —
 * `confirmed_pattern`, `auth_quirk`, `cross_principal_access`, `role_denial_pair`, `unguarded_handler`,
 * `template_sink`, `query_sink`, `investigation_lead`, or a `chained_lead` structurally joining an opposite-role
 * lead (same link key, different operation), and (c) a spend checkpoint crossing of the operator's USD budget.
 * Each wake hands the brain (LLM when `rt.llm` is wired, plus deterministic structural joins) the fresh bulletins
 * plus the prefix-stable board digest and returns deduplicated steering directives. Full-stack worker slices drive
 * `rt.broker` across configured authenticated personas, read `rt.repo`, collaborate via `FactsLeadsBoard`, and confirm
 * strictly through `rt.kernel.prove` — slices never self-assert a verdict.
 */
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import {
  areaOf,
  chainJoin,
  fillPath,
  HIGH_SIGNAL_FACT_KINDS,
  pathParams,
  scalarFields,
} from './facts-leads-board.ts'
import type {
  BoardDigest,
  BoardEntry,
  BoardEntryInput,
  FactsLeadsBoard,
} from './facts-leads-board.ts'
import { runCoordinatorLlmTurn, runWorkerAgentSlice } from './worker-agent.ts'
import type {
  LeadCoordinatorRuntime,
  LeadPersonaSummary,
  WorkerRuntimeState,
  WorkerSliceSpec,
} from './worker-agent.ts'

export interface SliceOp {
  readonly method: string
  readonly pathTemplate: string
  readonly opId: string
}

export type SteeringDirective =
  | {
      readonly kind: 'spawn_chain_slice'
      readonly area: string
      readonly via: string
      readonly producerOp: string
      readonly consumerOp: string
    }
  | { readonly kind: 'spawn_variant_sweep'; readonly area: string; readonly seedOp: string }
  | {
      readonly kind: 'dispatch_lead'
      readonly area: string
      readonly title: string
      readonly goal: string
      readonly targetOp?: string
      readonly oracleHint?: string
      readonly personas?: readonly string[]
      readonly priority?: 'high' | 'normal' | 'low'
    }
  | { readonly kind: 'reprioritize'; readonly area: string }
  | { readonly kind: 'retire_cold_area'; readonly area: string }
  | { readonly kind: 'stop_early'; readonly reason: string }

export type WakeReason = 'post_bootstrap' | 'bulletin' | 'spend_checkpoint'

export interface CoordinatorWake {
  readonly reason: WakeReason
  readonly fresh: readonly BoardEntry[]
  readonly all: readonly BoardEntry[]
  readonly digest: BoardDigest
  readonly spendUsd: number
  readonly budgetUsd: number
}

/** Fractions of the operator USD budget at which the coordinator wakes for a spend checkpoint. */
const SPEND_CHECKPOINT_FRACTIONS = [0.5, 0.8, 1] as const
/** The default kernel oracle for deterministic chain-pivot hypotheses. */
export const CHAIN_ORACLE = 'cross_surface_pivot'

const AUTHZ_ORACLES = new Set([
  'bola',
  'idor',
  'bfla',
  'authorization',
  'dual_tenant_abac',
  'missing_authentication',
])

const FOLLOW_UP_FACT_KINDS = new Set([
  'cross_principal_access',
  'role_denial_pair',
  'unguarded_handler',
  'template_sink',
  'query_sink',
  'investigation_lead',
])

/** Default deterministic brain: structural joins & high-signal follow-up dispatch (no wordlists). */
export function defaultLeadDecide(wake: CoordinatorWake): SteeringDirective[] {
  const out: SteeringDirective[] = []
  for (const e of wake.fresh) {
    if (e.kind === 'chained_lead') {
      for (const p of wake.all) {
        const via = chainJoin(e, p)
        if (via === undefined) continue
        const [prod, cons] = e.role === 'produces' ? [e, p] : [p, e]
        const chain = { area: cons.area, producerOp: prod.opId!, consumerOp: cons.opId!, via }
        out.push({ kind: 'spawn_chain_slice', ...chain })
      }
    } else if (e.kind === 'confirmed_pattern' && e.opId) {
      out.push({ kind: 'spawn_variant_sweep', area: e.area, seedOp: e.opId })
      out.push({ kind: 'reprioritize', area: e.area })
    } else if (e.kind === 'auth_quirk') {
      out.push({ kind: 'reprioritize', area: e.area })
    } else if (FOLLOW_UP_FACT_KINDS.has(e.kind)) {
      out.push({
        kind: 'dispatch_lead',
        area: e.area,
        title: `verify ${e.kind} in ${e.area}`,
        goal:
          e.note ?? `Follow up on ${e.kind} in ${e.area} across personas and confirm via kernel.`,
        ...(e.opId ? { targetOp: e.opId } : {}),
        ...(e.oracleHint ? { oracleHint: e.oracleHint } : {}),
        priority: e.priority ?? 'high',
      })
      out.push({ kind: 'reprioritize', area: e.area })
    } else if (
      e.kind === 'dead_end' &&
      wake.all.every(o => o.area !== e.area || o.kind === e.kind)
    ) {
      out.push({ kind: 'retire_cold_area', area: e.area })
    }
  }
  if (wake.reason === 'spend_checkpoint' && wake.spendUsd >= wake.budgetUsd) {
    out.push({ kind: 'stop_early', reason: 'spend_budget_exhausted' })
  }
  return out
}

export class LeadCoordinator {
  private readonly board: FactsLeadsBoard
  private readonly budgetUsd: number
  private readonly issued = new Set<string>()
  private readonly unsubscribe: () => void
  private pending: WakeReason | null = null
  private cursor = 0
  private checkpoint = 0
  private wakeCount = 0

  constructor(board: FactsLeadsBoard, opts: { readonly budgetUsd: number }) {
    this.board = board
    this.budgetUsd = opts.budgetUsd
    this.unsubscribe = board.subscribe(e => {
      const high = HIGH_SIGNAL_FACT_KINDS.has(e.kind) || e.kind === 'investigation_lead'
      if (high || board.readSince(0).some(p => chainJoin(e, p) !== undefined)) {
        this.pending ??= 'bulletin'
      }
    })
  }

  get wakes(): number {
    return this.wakeCount
  }

  markBootstrapped(): void {
    this.pending = 'post_bootstrap'
  }

  private consumeWake(spendUsd: number): CoordinatorWake | null {
    let reason = this.pending
    const marks = SPEND_CHECKPOINT_FRACTIONS.map(f => f * this.budgetUsd)
    while (this.checkpoint < marks.length && spendUsd >= marks[this.checkpoint]!) {
      this.checkpoint += 1
      reason = spendUsd >= this.budgetUsd ? 'spend_checkpoint' : (reason ?? 'spend_checkpoint')
    }
    if (reason === null) return null
    this.pending = null
    this.wakeCount += 1
    const fresh = this.board.readSince(this.cursor)
    this.cursor = this.board.headSeq
    const all = this.board.readSince(0)
    return {
      reason,
      fresh,
      all,
      digest: this.board.digest(),
      spendUsd,
      budgetUsd: this.budgetUsd,
    }
  }

  private dedupe(directives: readonly SteeringDirective[]): SteeringDirective[] {
    return directives.filter(d => {
      const key = JSON.stringify(d)
      return !this.issued.has(key) && Boolean(this.issued.add(key))
    })
  }

  /** Wake only when a real event is pending; returns the new (never re-issued) directives, else `[]`. */
  pump(spendUsd: number): SteeringDirective[] {
    const wake = this.consumeWake(spendUsd)
    if (wake === null) return []
    return this.dedupe(defaultLeadDecide(wake))
  }

  /** Event-driven wake combining LLM Coordinator reasoning (when `rt.llm` is wired) with structural joins. */
  async pumpAsync(
    spendUsd: number,
    ctx: SliceContext,
    knownOps: readonly string[],
  ): Promise<SteeringDirective[]> {
    const wake = this.consumeWake(spendUsd)
    if (wake === null) return []
    const deterministic = defaultLeadDecide(wake)
    const llmDirectives: SteeringDirective[] = []
    if (ctx.rt.llm && !ctx.budgetExhausted) {
      const raw = await runCoordinatorLlmTurn(ctx, {
        reason: wake.reason,
        fresh: wake.fresh,
        digest: wake.digest,
        spendUsd: wake.spendUsd,
        budgetUsd: wake.budgetUsd,
        knownOps,
      })
      for (const d of raw) {
        if (d.kind === 'dispatch_lead' && d.area && d.title && d.goal) {
          llmDirectives.push({
            kind: 'dispatch_lead',
            area: d.area,
            title: d.title,
            goal: d.goal,
            ...(d.targetOp ? { targetOp: d.targetOp } : {}),
            ...(d.oracleHint ? { oracleHint: d.oracleHint } : {}),
            ...(d.personas ? { personas: d.personas } : {}),
            ...(d.priority ? { priority: d.priority } : {}),
          })
        } else if (d.kind === 'reprioritize' && d.area) {
          llmDirectives.push({ kind: 'reprioritize', area: d.area })
        } else if (d.kind === 'retire_cold_area' && d.area) {
          llmDirectives.push({ kind: 'retire_cold_area', area: d.area })
        } else if (d.kind === 'stop_early') {
          llmDirectives.push({ kind: 'stop_early', reason: d.reason ?? 'coordinator_stop' })
        }
      }
    }
    return this.dedupe([...llmDirectives, ...deterministic])
  }

  dispose(): void {
    this.unsubscribe()
    this.issued.clear()
  }
}

// ── Investigator slices

export type SliceKind = 'investigate' | 'chain' | 'variant_sweep' | 'lead_investigation'

export interface Slice extends WorkerSliceSpec {
  readonly kind: SliceKind
}

export interface SliceContext extends WorkerRuntimeState {
  readonly persona: string
}

function resolvePersonas(rt: LeadCoordinatorRuntime): readonly LeadPersonaSummary[] {
  const configured = rt.personas
  if (configured && configured.length > 0) return configured
  return [{ id: 'anonymous', tenant: null, role: null, authenticated: false }]
}

export function createSliceContext(
  rt: KovoScanRuntime,
  board: FactsLeadsBoard,
  target: string,
  budgetUsd = 4,
): SliceContext {
  const ext = rt as LeadCoordinatorRuntime
  const personas = resolvePersonas(ext)
  const primary = personas.find(p => p.authenticated)?.id ?? personas[0]?.id ?? 'anonymous'
  return {
    rt: ext,
    board,
    personas,
    primaryPersona: primary,
    persona: primary,
    target,
    budgetUsd,
    ok2xxOps: new Set(),
    confirmedOps: new Set(),
    confirmedByOracle: {},
    sends: 0,
    sends2xx: 0,
    llmCalls: 0,
    budgetExhausted: false,
  }
}

/** Kernel-verdict totals of a finished run (authz vs non-authz separated accurately). */
export function sliceTotals(ctx: SliceContext) {
  let confirmedCount = 0
  let nonAuthzConfirmedCount = 0
  for (const [oracle, count] of Object.entries(ctx.confirmedByOracle)) {
    confirmedCount += count
    if (!AUTHZ_ORACLES.has(oracle)) nonAuthzConfirmedCount += count
  }
  const twoXxRate = ctx.sends > 0 ? ctx.sends2xx / ctx.sends : 0
  const confirmedByOracle = { ...ctx.confirmedByOracle }
  return {
    confirmedCount,
    nonAuthzConfirmedCount,
    confirmedByOracle,
    distinct2xxOps: ctx.ok2xxOps.size,
    twoXxRate,
  }
}

const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
const LINK_RE = /["'](\/[\w\-./{}:%]*)["']/g
const REPO_ROUTE_RE =
  /(?:app|router|routes)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*["'`](\/[^"'`\s]+)["'`]/gi
const REPO_SEED_BYTES = 8_192
const is2xx = (s: number): boolean => s >= 200 && s < 300

type Bulletin = Omit<BoardEntryInput, 'sliceId' | 'area'>
const post = (ctx: SliceContext, slice: Slice, b: Bulletin): BoardEntry =>
  ctx.board.post({ sliceId: slice.id, area: slice.area, ...b })

/** Seed route operations and architectural facts from `rt.repo` when white-box source is attached. */
async function seedFromRepo(
  ctx: SliceContext,
  add: (method: string, pathTemplate: string, opId?: string) => void,
): Promise<void> {
  const repo = ctx.rt.repo
  if (!repo || !repo.listFiles) return
  const files = await repo.listFiles()
  if (files.length === 0) return
  let bytesRead = 0
  for (const file of files) {
    if (bytesRead >= REPO_SEED_BYTES) break
    let slice: string
    try {
      slice = await repo.readSlice(file, 1, 120)
    } catch {
      continue
    }
    bytesRead += Buffer.byteLength(slice, 'utf8')
    let matchedAny = false
    for (const m of slice.matchAll(REPO_ROUTE_RE)) {
      const method = m[1]!.toUpperCase()
      const path = m[2]!.split('?')[0]!
      add(method, path)
      matchedAny = true
    }
    if (matchedAny) {
      ctx.board.post({
        kind: 'repo_fact',
        sliceId: 'bootstrap',
        area: '/',
        note: `routes_in=${file}`,
      })
    }
  }
}

/** Bootstrap the route map: vault/templates seeds, repo slices, entry navigation, and root links. */
export async function bootstrapOps(ctx: SliceContext): Promise<Map<string, SliceOp>> {
  const ops = new Map<string, SliceOp>()
  const add = (method: string, pathTemplate: string, opId = `${method} ${pathTemplate}`): void => {
    const normMethod = method.toUpperCase()
    const key = opId || `${normMethod} ${pathTemplate}`
    if (!ops.has(key)) ops.set(key, { method: normMethod, pathTemplate, opId: key })
  }
  for (const t of ctx.rt.vault.listTemplates()) add(t.method, t.pathTemplate, t.opId)
  await seedFromRepo(ctx, add)
  try {
    const nav = await ctx.rt.browser.navigate(ctx.primaryPersona, ctx.target)
    if (nav.status >= 300) {
      ctx.board.post({
        kind: 'global_middleware',
        sliceId: 'bootstrap',
        area: '/',
        note: `entry_status=${nav.status}`,
      })
    }
  } catch {
    ctx.rt.telemetry.recordCounter('lead_coordinator.bootstrap.nav_error')
  }
  try {
    const root = await ctx.rt.broker.send(ctx.primaryPersona, { method: 'GET', url: ctx.target })
    for (const m of root.body.matchAll(LINK_RE)) add('GET', m[1]!.split('?')[0]!)
  } catch {
    ctx.rt.telemetry.recordCounter('lead_coordinator.bootstrap.root_error')
  }
  for (const t of ctx.rt.vault.listTemplates()) add(t.method, t.pathTemplate, t.opId)
  return ops
}

async function get(ctx: SliceContext, path: string, opId: string, persona = ctx.primaryPersona) {
  const url = new URL(path, ctx.target).href
  const res = await ctx.rt.broker.send(persona, { method: 'GET', url })
  ctx.sends += 1
  if (is2xx(res.status)) {
    ctx.sends2xx += 1
    ctx.ok2xxOps.add(opId)
  }
  return { ...res, exchangeId: res.headers[EXCHANGE_ID_HEADER] ?? null }
}

async function prove(
  ctx: SliceContext,
  slice: Slice,
  opId: string,
  hypothesis: string,
  refs: (string | null)[],
  oracle = CHAIN_ORACLE,
) {
  if (ctx.confirmedOps.has(opId)) return
  const evidenceRefs = refs.filter((r): r is string => r !== null)
  const verdict = await ctx.rt.kernel.prove({
    oracle,
    hypothesis,
    opId,
    evidenceRefs,
  })
  const outcome = verdict.confirmed ? 'confirmed' : verdict.reasonCode
  ctx.rt.telemetry.recordCounter(`lead_coordinator.prove.${outcome}`)
  if (!verdict.confirmed) return
  ctx.confirmedOps.add(opId)
  ctx.confirmedByOracle[verdict.oracle] = (ctx.confirmedByOracle[verdict.oracle] ?? 0) + 1
  post(ctx, slice, { kind: 'confirmed_pattern', opId, note: verdict.oracle })
}

async function investigateDeterministic(ctx: SliceContext, slice: Slice): Promise<void> {
  let ok = 0
  let denied = 0
  let probed = 0
  for (const op of slice.ops) {
    const params = pathParams(op.pathTemplate)
    if (params.length > 0) {
      post(ctx, slice, { kind: 'chained_lead', opId: op.opId, role: 'consumes', links: params })
      continue
    }
    if (op.method !== 'GET') continue
    const res = await get(ctx, op.pathTemplate, op.opId)
    probed += 1
    if (res.status === 401 || res.status === 403) denied += 1
    if (!is2xx(res.status)) continue
    ok += 1
    const bindings = scalarFields(res.body)
    const links = Object.keys(bindings)
    if (links.length > 0) {
      post(ctx, slice, { kind: 'chained_lead', opId: op.opId, role: 'produces', links, bindings })
    }
  }
  if (ok > 0 && denied > 0) post(ctx, slice, { kind: 'auth_quirk', note: `denied=${denied}` })
  if (probed > 0 && ok === 0) post(ctx, slice, { kind: 'dead_end' })
}

/** Execute one slice: full-stack LLM worker when `rt.llm` is attached, else deterministic fallback. */
export async function executeSlice(ctx: SliceContext, slice: Slice): Promise<void> {
  if (ctx.rt.llm) {
    return runWorkerAgentSlice(ctx, slice)
  }
  if (slice.kind === 'investigate') return investigateDeterministic(ctx, slice)
  const bindings = ctx.board.producedBindings()
  if (slice.kind === 'chain') {
    const [producer, consumer] = slice.ops
    if (!producer || !consumer) return
    const pRes = await get(ctx, producer.pathTemplate, producer.opId)
    if (is2xx(pRes.status))
      for (const [k, v] of Object.entries(scalarFields(pRes.body))) bindings.set(k, v)
    const path = fillPath(consumer.pathTemplate, bindings)
    if (path === null) return
    const cRes = await get(ctx, path, consumer.opId)
    if (!is2xx(cRes.status)) return
    const hypothesis = `chain ${producer.opId} -> ${consumer.opId} via ${slice.via ?? ''}`
    return prove(ctx, slice, consumer.opId, hypothesis, [pRes.exchangeId, cRes.exchangeId])
  }
  for (const op of slice.ops) {
    const path = op.method === 'GET' ? fillPath(op.pathTemplate, bindings) : null
    if (path === null) continue
    const res = await get(ctx, path, op.opId)
    if (is2xx(res.status))
      await prove(ctx, slice, op.opId, `variant of ${op.opId}`, [res.exchangeId])
  }
}
