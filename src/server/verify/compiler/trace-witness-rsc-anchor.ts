/**
 * Unified host RSC Flight anchoring for witness replay (pure, zero I/O): canary-guided `rscProps` at host fact ingress
 * (`withRoundRscJson`), victim-scoped `RSC: 1` page readback synthesis with no recorded page `GET`
 * (`synthesizeVictimRscReadback`), the kernel owner anchor decoupled from the delete readback pair (`ownerArmOf`), and
 * destructive-delete mode resolution usable before readback selection (`resolveWitnessReplayMode`).
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { decodeTemplate } from '../../protocol/request-compiler.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'
import { projectRscFlightProps } from '../inline/rsc-flight-projection.ts'
import type {
  TracePlanWitnessMode,
  TraceReplayMode,
  TraceStep,
} from './trace-witness-plan-types.ts'
import type { WitnessReplayRound, WitnessReplaySuccess } from './trace-witness-replayer.ts'
import { hasFreeTextBodySlot } from './trace-witness-seed-slots.ts'

/** Request headers never carried onto a synthesized bodiless page read (body framing, action routing, credentials). */
const DROPPED_HEADERS: ReadonlySet<string> = new Set(
  'content-length content-type transfer-encoding next-action next-router-state-tree cookie authorization'.split(
    ' ',
  ),
)
/** A path segment naming a scope collection (`environments`, `org`, `projects`), never an id value. */
const STATIC_SEG_RE = /^[a-z][a-z_-]{1,40}$/i
const SYNTH_FACTS = new WeakSet<object>()

const scopeKey = (raw: string): string =>
  raw
    .trim()
    .toLowerCase()
    .replace(/[_-]?ids?$/, '')
    .replace(/[_-]/g, '')
    .replace(/s$/, '')
const pagePathOf = (f: Readonly<HostExchangeFact>): string =>
  f.pathAndQuery.split(/[?#]/, 1)[0] ?? '/'

/** True when `step` is a host-synthesized victim RSC page readback (identity survives template re-canonicalization). */
export const isSynthesizedRscReadback = (step: TraceStep | null | undefined): boolean =>
  Boolean(step && SYNTH_FACTS.has(step.fact))

/**
 * Victim scope bindings from the victim persona's recorded steps: `<collection>/<value>` path pairs plus `<name>Id`
 * request-body leaves, keyed by singular scope name. A key bound to two different victim values is ambiguous and dropped.
 */
function victimScopeBindings(victimSteps: readonly TraceStep[]): Map<string, string> {
  const seen = new Map<string, Set<string>>()
  const add = (key: string, value: string) =>
    key && value && (seen.get(key) ?? seen.set(key, new Set()).get(key)!).add(value)
  for (const s of victimSteps) {
    const segs = pagePathOf(s.fact).split('/')
    for (let i = 1; i < segs.length; i += 1)
      if (STATIC_SEG_RE.test(segs[i - 1]!) && segs[i]) add(scopeKey(segs[i - 1]!), segs[i]!)
    for (const l of s.tpl.tree.leaves) {
      const name = l.path.split('.').at(-1) ?? ''
      if (l.location === 'body' && /[_-]?id$/i.test(name) && typeof l.value === 'string')
        add(scopeKey(name), l.value)
    }
  }
  const out = new Map<string, string>()
  for (const [k, vals] of seen) if (vals.size === 1) out.set(k, [...vals][0]!)
  return out
}

/**
 * Victim-scoped `GET` readback on a Server Action terminal's page path, or `null` for a non-Server-Action / read
 * terminal. Scope segments (`/<collection>/<value>`) are rebound to the victim persona's unique recorded value;
 * `keepIds` (setup-minted / bound target ids) are never rewritten.
 */
export function synthesizeVictimRscReadback(
  terminal: TraceStep,
  victimPersona: string,
  victimSteps: readonly TraceStep[],
  keepIds: ReadonlySet<string>,
): TraceStep | null {
  const { decoded } = terminal.tpl
  if (decoded.transport !== 'next-action' || decoded.isReadOperation) return null
  const scope = victimScopeBindings(victimSteps.filter(s => s.persona === victimPersona))
  const segs = pagePathOf(terminal.fact).split('/')
  const path = segs
    .map((seg, i) => {
      const prev = segs[i - 1] ?? ''
      if (i === 0 || !seg || keepIds.has(seg) || !STATIC_SEG_RE.test(prev)) return seg
      return scope.get(scopeKey(prev)) ?? seg
    })
    .join('/')
  const headers = Object.fromEntries(
    Object.entries(terminal.tpl.tree.headers).filter(
      ([k]) => !DROPPED_HEADERS.has(k.trim().toLowerCase()),
    ),
  )
  const tpl = decodeTemplate({ origin: terminal.tpl.origin, method: 'GET', path, headers })
  const fact: Readonly<HostExchangeFact> = Object.freeze({
    ...terminal.fact,
    exchangeId: `${terminal.fact.exchangeId}:rsc-readback`,
    method: 'GET',
    url: `${terminal.tpl.origin}${path}`,
    pathAndQuery: path,
    requestHeaders: headers,
    rawRequestBody: null,
    responseHeaders: {},
    rawResponseBody: null,
    actor: victimPersona,
  })
  SYNTH_FACTS.add(fact)
  return { fact, persona: victimPersona, tpl }
}

/** Raw-body or canary-guided projected-RSC-props presence of `token` in a recorded response. */
export function rscFactCarries(
  f: Pick<HostExchangeFact, 'responseHeaders' | 'rawResponseBody'>,
  token: string,
): boolean {
  if (!token) return false
  if ((f.rawResponseBody ?? '').includes(token)) return true
  const rsc = projectRscFlightProps(f.responseHeaders, f.rawResponseBody, undefined, {
    anchors: [token],
  })
  return Boolean(rsc && JSON.stringify(rsc.rscProps).includes(token))
}

/**
 * Echo view of a readback for seed-slot selection: a recorded RSC page stream is matched against its projected props
 * (escaped / row-referenced Flight values) in addition to the raw body. Non-RSC readbacks pass through unchanged.
 */
export function rscEchoView(
  readback: TraceStep | null,
  anchors: readonly string[],
): TraceStep | null {
  if (!readback) return readback
  const f = readback.fact
  const rsc = projectRscFlightProps(f.responseHeaders, f.rawResponseBody, undefined, { anchors })
  if (!rsc) return readback
  const rawResponseBody = `${f.rawResponseBody ?? ''}\n${JSON.stringify(rsc.rscProps)}`
  return { ...readback, fact: { ...f, rawResponseBody } }
}

/** Canary-guided `rscProps` `responseJson` for recorded RSC page streams of a replay round (kernel ingress). */
export function withRoundRscJson(
  round: Pick<WitnessReplayRound, 'victimCanary' | 'mintLedger'>,
  exchanges: RecordedRequestExchange[],
): RecordedRequestExchange[] {
  const anchors = [round.victimCanary, ...round.mintLedger.map(m => m.canary)].filter(Boolean)
  return exchanges.map(ex => {
    const body = typeof ex.responseBody === 'string' ? ex.responseBody : null
    const rsc = projectRscFlightProps(ex.responseHeaders, body, undefined, { anchors })
    return rsc ? { ...ex, responseJson: { rscProps: rsc.rscProps } } : ex
  })
}

/**
 * Kernel owner anchor of a witness round, decoupled from the delete readback pair: read / Mode 3 rounds anchor on
 * `victim_setup`; write rounds on `readback_before` (else setup); delete rounds on a `readback_before` that carries the
 * victim canary (raw or projected RSC props), else on `victim_setup`.
 */
export function ownerArmOf(
  replay: Pick<WitnessReplaySuccess, 'mode' | 'witnessMode'>,
  round: Pick<WitnessReplayRound, 'arms' | 'factLog' | 'victimCanary'>,
): string | undefined {
  const { readback_before: before, victim_setup: setup } = round.arms
  if (replay.mode === 'read' || replay.witnessMode === 'secondary_fk_write') return setup
  if (replay.mode !== 'delete' || !before) return before ?? setup
  const fact = round.factLog.getExchange(before)
  return fact && rscFactCarries(fact, round.victimCanary) ? before : (setup ?? before)
}

/**
 * Replay mode with destructive state-deletion resolved up front: a cross-tenant, non-RBAC, non-Mode-3 mutating terminal
 * with no free-text writable body slot cannot ride a mutation canary, so it replays as `delete`. Read-semantics Server
 * Action detection (echoed victim seeds) stays with the replayer.
 */
export function resolveWitnessReplayMode(
  plan: { readonly mode: TraceReplayMode; readonly witnessMode: TracePlanWitnessMode },
  terminal: TraceStep,
  opts: { readonly oracle?: string; readonly sameTenant?: boolean } = {},
): TraceReplayMode {
  const { mode, witnessMode } = plan
  if (mode !== 'write' || witnessMode === 'secondary_fk_write' || witnessMode === 'rbac_setup_free')
    return mode
  if (opts.oracle === 'intra_tenant_rbac_bfla' || opts.sameTenant) return plan.mode
  if (terminal.tpl.decoded.isReadOperation || hasFreeTextBodySlot(terminal.tpl)) return plan.mode
  return 'delete'
}
