/**
 * Event-driven Lead Coordinator (experiment `lead-coordinator`).
 *
 * The coordinator never polls: it wakes only on (a) the post-bootstrap mark, (b) a high-signal bulletin — every
 * `confirmed_pattern` / `auth_quirk`, and a `chained_lead` only when it structurally joins an opposite-role lead
 * (same link key, different operation), and (c) a spend checkpoint crossing of the operator's USD budget. Each wake
 * hands the brain the fresh bulletins plus the prefix-stable board digest and returns structured steering
 * directives, deduplicated across wakes. Investigator slices only issue read requests through `rt.broker`; every
 * confirmation comes from `rt.kernel.prove` — slices never self-assert a verdict.
 */
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { chainJoin, fillPath, pathParams, scalarFields } from './facts-leads-board.ts'
import type {
  BoardDigest,
  BoardEntry,
  BoardEntryInput,
  FactsLeadsBoard,
} from './facts-leads-board.ts'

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
/** The one kernel oracle this engine routes cross-module chain hypotheses to. */
export const CHAIN_ORACLE = 'cross_surface_pivot'

/** Default deterministic brain: structural joins only (link keys, operations, areas) — no wordlists. */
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
      const high = e.kind === 'confirmed_pattern' || e.kind === 'auth_quirk'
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

  /** Wake only when a real event is pending; returns the new (never re-issued) directives, else `[]`. */
  pump(spendUsd: number): SteeringDirective[] {
    let reason = this.pending
    const marks = SPEND_CHECKPOINT_FRACTIONS.map(f => f * this.budgetUsd)
    while (this.checkpoint < marks.length && spendUsd >= marks[this.checkpoint]!) {
      this.checkpoint += 1
      reason = spendUsd >= this.budgetUsd ? 'spend_checkpoint' : (reason ?? 'spend_checkpoint')
    }
    if (reason === null) return []
    this.pending = null
    this.wakeCount += 1
    const fresh = this.board.readSince(this.cursor)
    this.cursor = this.board.headSeq
    const all = this.board.readSince(0)
    const wake = {
      reason,
      fresh,
      all,
      digest: this.board.digest(),
      spendUsd,
      budgetUsd: this.budgetUsd,
    }
    return defaultLeadDecide(wake).filter(d => {
      const key = JSON.stringify(d)
      return !this.issued.has(key) && Boolean(this.issued.add(key))
    })
  }

  dispose(): void {
    this.unsubscribe()
    this.issued.clear()
  }
}

// ── Investigator slices

export type SliceKind = 'investigate' | 'chain' | 'variant_sweep'

export interface Slice {
  readonly id: string
  readonly kind: SliceKind
  readonly area: string
  readonly ops: readonly SliceOp[]
  /** Board digest frozen at launch (the slice's Turn-0 prompt prefix; never mutated while it runs). */
  readonly turn0Digest: BoardDigest
  readonly via?: string
}

export interface SliceContext {
  readonly rt: KovoScanRuntime
  readonly board: FactsLeadsBoard
  readonly persona: string
  readonly target: string
  readonly ok2xxOps: Set<string>
  /** Operations already kernel-confirmed (a variant sweep never double-counts a proven operation). */
  readonly confirmedOps: Set<string>
  readonly confirmedByOracle: Record<string, number>
  sends: number
  sends2xx: number
}

export function createSliceContext(
  rt: KovoScanRuntime,
  board: FactsLeadsBoard,
  target: string,
): SliceContext {
  const ok2xxOps = new Set<string>()
  return {
    rt,
    board,
    persona: 'anonymous',
    target,
    ok2xxOps,
    confirmedOps: new Set(),
    confirmedByOracle: {},
    sends: 0,
    sends2xx: 0,
  }
}

/** Kernel-verdict totals of a finished run (the only oracle routed here, chain pivots, is not an authz oracle). */
export function sliceTotals(ctx: SliceContext) {
  const confirmedCount = Object.values(ctx.confirmedByOracle).reduce((a, b) => a + b, 0)
  const twoXxRate = ctx.sends > 0 ? ctx.sends2xx / ctx.sends : 0
  const confirmedByOracle = { ...ctx.confirmedByOracle }
  return {
    confirmedCount,
    nonAuthzConfirmedCount: confirmedCount,
    confirmedByOracle,
    distinct2xxOps: ctx.ok2xxOps.size,
    twoXxRate,
  }
}

const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
const LINK_RE = /["'](\/[\w\-./{}:%]*)["']/g
const is2xx = (s: number): boolean => s >= 200 && s < 300

type Bulletin = Omit<BoardEntryInput, 'sliceId' | 'area'>
const post = (ctx: SliceContext, slice: Slice, b: Bulletin): BoardEntry =>
  ctx.board.post({ sliceId: slice.id, area: slice.area, ...b })

/** Bootstrap the route map: entry navigation (global gate), entry-body links, and live vault templates. */
export async function bootstrapOps(ctx: SliceContext): Promise<Map<string, SliceOp>> {
  const ops = new Map<string, SliceOp>()
  const add = (method: string, pathTemplate: string, opId = `${method} ${pathTemplate}`): void => {
    if (!ops.has(opId)) ops.set(opId, { method, pathTemplate, opId })
  }
  const nav = await ctx.rt.browser.navigate(ctx.persona, ctx.target)
  if (nav.status >= 300) {
    const note = `entry_status=${nav.status}`
    ctx.board.post({ kind: 'global_middleware', sliceId: 'bootstrap', area: '/', note })
  }
  const root = await ctx.rt.broker.send(ctx.persona, { method: 'GET', url: ctx.target })
  for (const m of root.body.matchAll(LINK_RE)) add('GET', m[1]!.split('?')[0]!)
  for (const t of ctx.rt.vault.listTemplates()) add(t.method, t.pathTemplate, t.opId)
  return ops
}

async function get(ctx: SliceContext, path: string, opId: string) {
  const url = new URL(path, ctx.target).href
  const res = await ctx.rt.broker.send(ctx.persona, { method: 'GET', url })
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
) {
  if (ctx.confirmedOps.has(opId)) return
  const evidenceRefs = refs.filter((r): r is string => r !== null)
  const verdict = await ctx.rt.kernel.prove({
    oracle: CHAIN_ORACLE,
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

async function investigate(ctx: SliceContext, slice: Slice): Promise<void> {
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

/** Execute one slice (one worker turn): read-only probes, structural bulletins, kernel-only confirmation. */
export async function executeSlice(ctx: SliceContext, slice: Slice): Promise<void> {
  if (slice.kind === 'investigate') return investigate(ctx, slice)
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
