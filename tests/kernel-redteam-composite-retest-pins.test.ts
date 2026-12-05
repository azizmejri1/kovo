/**
 * @kernel R3-05 red-team composite-receipt & retest-health hardening pins (findings #1, #2, #4).
 *
 *  #2 composite-receipt: a digest-only `value_binding` (`valueDigest`, no capability handle) is causal only when the
 *     digest is first emitted by its source exchange AND consumed in a host-attested position (`injectedRequestDigests`
 *     or a consumed source capability) or backed by a same-credential refused ablation; otherwise it is `decorative`
 *     and never counts toward `hasExpEdge` / `hasTermEdge`.
 *  #1 verify-fix-predicate: a compiled retest whose probe is target-gone-shaped (404 / 409 / 400) is never `fixed`
 *     without a served entitled/liveness arm on the same target.
 *  #4 retest-health: declarative and agent-script adapters fail closed (`baseline_unhealthy`) on an all-404 access read.
 *
 * Every rejecting pin has a vulnerable / clean-twin counterpart proving the guard is not a blanket reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { augmentCompositeReceiptWithAutoDag } from '../src/server/composite-autodag.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import type { ScriptProofExchange } from '../src/server/proof-receipt.ts'
import {
  assessDeclarativeRetestHealth,
  assessRetestHealth,
  buildAgentScriptRetestInputs,
} from '../src/server/retest-health.ts'
import '../src/server/terminal-oracle-registry.ts'
import {
  compileVerifyFixPredicate,
  evaluateCompiledVerifyFixPredicate,
  type CompiledVerifyFixPredicate,
} from '../src/server/verify-fix-predicate.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const ORIGIN = 'https://api.redteam-pins.test'
const KEY = 'redteam-pins-signing-key-0123456789abcdef'
const RETEST_KEY = 'redteam-pins-retest-key-fedcba9876543210'

interface CorpusPersona {
  handle: string
  roleLabel: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusExchange {
  id: string
  arm: ImpactStep['arm']
  role?: string
  method: string
  pathAndQuery: string
  persona?: string
  status: number
  responseHeaders: Record<string, string>
  body: string
}
interface CorpusCase {
  id: string
  side: string
  personas: CorpusPersona[]
  exchanges: CorpusExchange[]
  retest?: { scenario: string; expectedVerdict: string; expectedFailureReason: string }
  composite?: {
    chainId: string
    terminalVulnClass: string
    claimedDelta: string
    preChainControlIds?: string[]
  }
  explicitDigestEdge?: { value: string; sourceExchangeId: string; targetExchangeId: string }
  verifyFix?: {
    originalStatuses: Record<string, number>
    originalProbeBody: string
    consumedProbeStatus: number
  }
}
const loadCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase

interface EntryOverrides {
  status?: number
  body?: string
  persona?: string
  pathAndQuery?: string
  key?: string
  stepId?: string
  exchangeId?: string
  arm?: ImpactStep['arm']
}
function signedEntry(
  c: CorpusCase,
  ex: CorpusExchange,
  ts: number,
  extra: Partial<HostTranscriptEntry> = {},
  o: EntryOverrides = {},
): HostTranscriptEntry {
  const handle = o.persona ?? ex.persona
  const p = c.personas.find(x => x.handle === handle)
  const body = o.body ?? ex.body,
    pathAndQuery = o.pathAndQuery ?? ex.pathAndQuery
  let json: unknown
  try {
    json = JSON.parse(body)
  } catch {
    json = undefined
  }
  const step: ImpactStep = {
    id: o.stepId ?? ex.id,
    arm: o.arm ?? ex.arm,
    method: ex.method,
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    status: o.status ?? ex.status,
    actor: {
      handle: p?.handle ?? null,
      role: (p?.role ?? null) as never,
      tenant: p?.tenant ?? null,
      auth: p ? 'bearer' : 'unknown',
      sameSite: null,
    },
    ...(json !== undefined ? { json } : {}),
    body,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    responseHeaders: ex.responseHeaders,
  }
  const base: HostTranscriptEntry = {
    exchangeId: o.exchangeId ?? ex.id,
    seq: ts,
    origin: ORIGIN,
    timestampMs: ts,
    cleanSession: true,
    actorPersona: p?.handle ?? null,
    actorRoleLabel: p?.roleLabel ?? null,
    step,
    ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, o.key ?? KEY) }
}

/* ───────────────────────── #2 composite: inert echoed digest-only value_binding ───────────────────────── */

const ECHO = loadCase('composite-inert-echo-value-binding-fp')
const echoEx = (id: string): CorpusExchange => ECHO.exchanges.find(e => e.id === id)!

function echoReceipt(explicitEdge: boolean): CompositeProofReceipt {
  const comp = ECHO.composite!,
    edge = ECHO.explicitDigestEdge!,
    h1 = echoEx('hop1_ex'),
    h2 = echoEx('hop2_prb')
  const hop = (hopId: string, ex: CorpusExchange, exchangeIds: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method: ex.method, pathAndQuery: ex.pathAndQuery },
    exchangeIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: hopId === 'hop_1' ? 'Read own profile.' : comp.claimedDelta,
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  return {
    chainId: comp.chainId,
    terminalVulnClass: comp.terminalVulnClass,
    replayMode: 'fresh_clean_replay',
    hops: [hop('hop_1', h1, ['hop1_ex']), hop('hop_2', h2, ['hop2_ctl', 'hop2_prb'])],
    causalEdges: explicitEdge
      ? [
          {
            kind: 'value_binding',
            fromHopId: 'hop_1',
            toHopId: 'hop_2',
            valueDigest: sha256Hex(edge.value),
            sourceExchangeId: edge.sourceExchangeId,
            targetExchangeId: edge.targetExchangeId,
          },
        ]
      : [],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'hop2_prb',
      claimedImpact: comp.claimedDelta,
      summary: comp.claimedDelta,
      preChainControlExchangeIds: comp.preChainControlIds ?? ['hop2_ctl'],
      postChainReadbackExchangeIds: [],
    },
  }
}

/** hop1 → peer control → (optional pre-entries / ablation) → probe; `probeExtra` stamps host attestations on the terminal probe. */
function echoTranscript(
  opts: { probeExtra?: Partial<HostTranscriptEntry>; ablation?: boolean; preLeak?: boolean } = {},
): HostTranscriptEntry[] {
  const out: HostTranscriptEntry[] = []
  let ts = 1_000
  if (opts.preLeak) {
    // The "minted" value already travelled in an earlier attacker request: hop_1 did not first-emit it.
    out.push(
      signedEntry(
        ECHO,
        echoEx('hop2_prb'),
        (ts += 100),
        {},
        {
          exchangeId: 'pre_leak',
          stepId: 'pre_leak',
          arm: 'setup',
          pathAndQuery: echoEx('hop2_prb').pathAndQuery.replace('/invoices/inv_a9', '/search'),
        },
      ),
    )
  }
  out.push(signedEntry(ECHO, echoEx('hop1_ex'), (ts += 100)))
  out.push(signedEntry(ECHO, echoEx('hop2_ctl'), (ts += 100)))
  if (opts.ablation) {
    // Same credential, same route WITHOUT the value → refused: the bound parameter demonstrably matters.
    out.push(
      signedEntry(
        ECHO,
        echoEx('hop2_ctl'),
        (ts += 100),
        {},
        {
          exchangeId: 'hop2_abl',
          stepId: 'hop2_abl',
          persona: 'member_b',
          pathAndQuery: '/api/v1/invoices/inv_a9',
        },
      ),
    )
  }
  out.push(signedEntry(ECHO, echoEx('hop2_prb'), (ts += 100), opts.probeExtra ?? {}))
  return out
}
const verifyEcho = (receipt: CompositeProofReceipt, entries: HostTranscriptEntry[]) =>
  verifyCompositeReceipt(
    receipt,
    { entries },
    { signingKey: KEY, autoDagAugmenter: augmentCompositeReceiptWithAutoDag },
  )
const digestModes = (res: ReturnType<typeof verifyEcho>) =>
  res.verifiedEdges
    .filter(e => e.kind === 'value_binding' && e.evidence?.valueDigest)
    .map(e => e.evidence?.bindingMode ?? 'causal')

test('#2 composite: an inert echoed digest-only value_binding is decorative and cannot unlock the same-tenant peer control', () => {
  for (const cls of ['cross_tenant_read', 'bola', 'idor']) {
    const receipt = {
      ...echoReceipt(true),
      terminalVulnClass: cls,
      chainId: `${ECHO.composite!.chainId}-${cls}`,
    }
    const res = verifyEcho(receipt, echoTranscript())
    assert.equal(res.confirmed, false, `${cls}: inert echo must not confirm (${res.reason})`)
    assert.equal(res.failedStage, 'terminal_impact', `${cls}: ${res.reason}`)
    assert.deepEqual(
      digestModes(res),
      ['decorative'],
      `${cls}: explicit digest-only edge must be marked decorative`,
    )
  }
  // Generic auto-DAG corpus harness shape (no explicit edge) stays rejected too.
  assert.equal(verifyEcho(echoReceipt(false), echoTranscript()).confirmed, false)
})

test('#2 composite twins: host-injected digest or same-credential refused ablation keeps the edge causal and the TP confirms', () => {
  const injected = verifyEcho(
    echoReceipt(true),
    echoTranscript({
      probeExtra: { injectedRequestDigests: [sha256Hex(ECHO.explicitDigestEdge!.value)] },
    }),
  )
  assert.equal(injected.confirmed, true, `host-injected digest: ${injected.reason}`)
  assert.deepEqual(digestModes(injected), ['causal'])
  const ablated = verifyEcho(echoReceipt(true), echoTranscript({ ablation: true }))
  assert.equal(ablated.confirmed, true, `same-credential ablation: ${ablated.reason}`)
  assert.deepEqual(digestModes(ablated), ['causal'])
})

test('#2 composite: a digest the attacker already sent before the source hop is not first-emitted (decorative even when injected)', () => {
  const res = verifyEcho(
    echoReceipt(true),
    echoTranscript({
      preLeak: true,
      probeExtra: { injectedRequestDigests: [sha256Hex(ECHO.explicitDigestEdge!.value)] },
    }),
  )
  assert.equal(res.confirmed, false, res.reason)
  assert.deepEqual(digestModes(res), ['decorative'])
})

test('#2 composite: a peer-credential ablation does not prove the bound parameter matters', () => {
  // The only refused exchange without the value belongs to a DIFFERENT persona → no same-credential ablation.
  const entries = echoTranscript()
  const peerAbl = signedEntry(
    ECHO,
    echoEx('hop2_ctl'),
    1_350,
    {},
    { exchangeId: 'peer_abl', stepId: 'peer_abl', pathAndQuery: '/api/v1/invoices/inv_a9' },
  )
  const res = verifyEcho(echoReceipt(true), [...entries.slice(0, 2), peerAbl, ...entries.slice(2)])
  assert.equal(res.confirmed, false, res.reason)
  assert.deepEqual(digestModes(res), ['decorative'])
})

test('R3-05 review: a same-credential refused ablation that swaps the object id does not make an inert digest causal', () => {
  // Bypass variant: the "ablation" drops the echoed value but ALSO targets another invoice (same route family, 404),
  // so the refusal is explained by the swapped object. A valid ablation replays the target request minus the value.
  const REV = loadCase('r305-rt-composite-review-bypass-fp'),
    abl = REV.exchanges.find(e => e.id === 'hop2_abl')!
  assert.equal(REV.side, 'fp')
  const entries = echoTranscript()
  for (const status of [404, 403]) {
    const swapped = signedEntry(REV, abl, 1_350, {}, { status })
    const res = verifyEcho(echoReceipt(true), [
      ...entries.slice(0, 2),
      swapped,
      ...entries.slice(2),
    ])
    assert.equal(res.confirmed, false, `${status}: ${res.reason}`)
    assert.deepEqual(digestModes(res), ['decorative'])
  }
  // Cross-origin twin of the valid same-object ablation is not an ablation either.
  const crossOrigin = signedEntry(
    REV,
    abl,
    1_350,
    { origin: 'https://other.redteam-pins.test' },
    { status: 403, pathAndQuery: '/api/v1/invoices/inv_a9' },
  )
  const res = verifyEcho(echoReceipt(true), [
    ...entries.slice(0, 2),
    crossOrigin,
    ...entries.slice(2),
  ])
  assert.equal(res.confirmed, false, res.reason)
})

/* ───────────────────────── #1 compiled Verify Fix: gone / consumed target ───────────────────────── */

const GONE = loadCase('verify-fix-gone-object-not-fixed-fp')
const goneEx = (id: string): CorpusExchange => GONE.exchanges.find(e => e.id === id)!

function originalTranscript(ids: readonly string[]): HostTranscriptEntry[] {
  const vf = GONE.verifyFix!
  return ids.map((id, i) =>
    signedEntry(
      GONE,
      goneEx(id),
      1_000 + i * 100,
      {},
      {
        status: vf.originalStatuses[id],
        body: vf.originalStatuses[id] === 200 ? vf.originalProbeBody : goneEx(id).body,
      },
    ),
  )
}
function accessReceipt(withEntitledReadback: boolean): CompositeProofReceipt {
  return {
    chainId: 'vf-gone',
    terminalVulnClass: 'idor',
    replayMode: 'fresh_clean_replay',
    causalEdges: [],
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: goneEx('prb').pathAndQuery },
        exchangeIds: ['prb'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Cross-tenant read.',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_1',
      claimedImpact: 'Cross-tenant read.',
      summary: 'Cross-tenant read.',
      preChainControlExchangeIds: ['denied'],
      postChainReadbackExchangeIds: withEntitledReadback ? ['entitled'] : [],
    },
  } as CompositeProofReceipt
}
function compileAccess(withEntitledReadback: boolean): CompiledVerifyFixPredicate {
  const ids = withEntitledReadback ? ['denied', 'prb', 'entitled'] : ['denied', 'prb']
  const p = compileVerifyFixPredicate(
    accessReceipt(withEntitledReadback),
    { entries: originalTranscript(ids) },
    { confirmed: true, signingKey: KEY },
  )
  assert.ok(p, 'confirmed access receipt compiles')
  assert.equal(p.primitive, 'access_differential')
  return p
}
/** Retest transcript for `predicate`: corpus retest responses (entitled 404, denied 403, probe 404) unless overridden per step. */
function retestOf(
  predicate: CompiledVerifyFixPredicate,
  statusOverride: Record<string, number> = {},
): { entries: HostTranscriptEntry[] } {
  return {
    entries: predicate.steps.map((s, i) => {
      const status = statusOverride[s.id] ?? goneEx(s.id).status
      const body =
        status === 200
          ? GONE.verifyFix!.originalProbeBody
          : status === 403
            ? '{"error":"forbidden"}'
            : goneEx(s.id).body
      return signedEntry(
        GONE,
        goneEx(s.id),
        10_000 + i * 100,
        {},
        { status, body, key: RETEST_KEY, exchangeId: `rt-${s.id}` },
      )
    }),
  }
}

test('#1 compiled Verify Fix: a gone target (denied 403, probe 404, no entitled arm) is inconclusive, never fixed', () => {
  const p = compileAccess(false)
  const gone = evaluateCompiledVerifyFixPredicate(p, retestOf(p), RETEST_KEY)
  assert.equal(gone.verdict, 'inconclusive', gone.reason)
  assert.equal(gone.health?.failureReason, 'baseline_unhealthy')
  // Twin: a typed 403 refusal on the probe still proves remediation without a liveness witness.
  const fixed = evaluateCompiledVerifyFixPredicate(p, retestOf(p, { prb: 403 }), RETEST_KEY)
  assert.equal(fixed.verdict, 'fixed', fixed.reason)
  assert.equal(
    evaluateCompiledVerifyFixPredicate(p, retestOf(p, { prb: 200 }), RETEST_KEY).verdict,
    'reproduced',
  )
})

test('#1 compiled Verify Fix: a served entitled readback on the same target makes a 404 probe a fix; a 404 entitled arm does not', () => {
  const p = compileAccess(true)
  const live = evaluateCompiledVerifyFixPredicate(p, retestOf(p, { entitled: 200 }), RETEST_KEY)
  assert.equal(live.verdict, 'fixed', live.reason)
  const gone = evaluateCompiledVerifyFixPredicate(p, retestOf(p), RETEST_KEY)
  assert.equal(gone.verdict, 'inconclusive', gone.reason)
  assert.equal(gone.health?.failureReason, 'baseline_unhealthy')
})

test('R3-05 review: a served liveness arm on a query-selected sibling object is no witness for a 404 probe', () => {
  // Bypass variant of #1: the object is selected by query (`?id=`), and the entitled readback reads ANOTHER object on the
  // same path. Stripping the query made it a liveness witness, so a deleted victim object read as `fixed`.
  const saved = GONE.exchanges.map(e => e.pathAndQuery)
  try {
    for (const ex of GONE.exchanges)
      ex.pathAndQuery = `/api/invoices?id=${ex.id === 'entitled' ? 'inv_own_3' : 'inv_victim_9'}`
    const p = compileAccess(true)
    const sibling = evaluateCompiledVerifyFixPredicate(
      p,
      retestOf(p, { entitled: 200 }),
      RETEST_KEY,
    )
    assert.equal(sibling.verdict, 'inconclusive', sibling.reason)
    assert.equal(sibling.health?.failureReason, 'baseline_unhealthy')
  } finally {
    GONE.exchanges.forEach((e, i) => (e.pathAndQuery = saved[i]!))
  }
})

test('#1 compiled Verify Fix: an already-consumed one-shot action (probe 409) is inconclusive without a same-method liveness arm', () => {
  const vf = GONE.verifyFix!
  const at = (base: CorpusExchange, o: Partial<CorpusExchange>): CorpusExchange => ({
    ...base,
    ...o,
  })
  const walletEx = at(goneEx('entitled'), {
    id: 'wb0',
    arm: 'setup',
    persona: 'member_b',
    pathAndQuery: '/api/wallet',
  })
  const redeemEx = at(goneEx('prb'), {
    method: 'POST',
    pathAndQuery: '/api/coupons/cpn_once_7/redeem',
  })
  const peerEx = at(goneEx('denied'), {
    id: 'peer',
    method: 'POST',
    pathAndQuery: '/api/coupons/cpn_once_7/redeem',
  })
  const transcript = (
    key: string,
    t0: number,
    probeStatus: number,
    before: number,
    after: number,
  ): HostTranscriptEntry[] => {
    const id = (x: string) => (key === KEY ? x : `rt-${x}`)
    return [
      signedEntry(
        GONE,
        walletEx,
        t0,
        {},
        { key, exchangeId: id('wb0'), status: 200, body: JSON.stringify({ balance: before }) },
      ),
      signedEntry(
        GONE,
        peerEx,
        t0 + 100,
        {},
        { key, exchangeId: id('peer'), status: 403, body: '{"error":"forbidden"}' },
      ),
      signedEntry(
        GONE,
        redeemEx,
        t0 + 200,
        {},
        {
          key,
          exchangeId: id('prb'),
          status: probeStatus,
          body: JSON.stringify(
            probeStatus === 200 ? { redeemed: true } : { error: 'already_redeemed' },
          ),
        },
      ),
      signedEntry(
        GONE,
        at(walletEx, { id: 'wb1', arm: 'probe' }),
        t0 + 300,
        {},
        { key, exchangeId: id('wb1'), status: 200, body: JSON.stringify({ balance: after }) },
      ),
    ]
  }
  const hop = (hopId: string, ids: string[], ex: CorpusExchange) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method: ex.method, pathAndQuery: ex.pathAndQuery },
    exchangeIds: ids,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'Coupon redeemed twice.',
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'vf-consumed',
    terminalVulnClass: 'state_delta_and_conservation',
    replayMode: 'fresh_clean_replay',
    causalEdges: [],
    hops: [hop('hop_0', ['wb0'], walletEx), hop('hop_1', ['prb'], redeemEx)],
    terminalImpact: {
      terminalHopId: 'hop_1',
      claimedImpact: 'Coupon redeemed twice.',
      summary: 'Coupon redeemed twice.',
      preChainControlExchangeIds: ['peer'],
      postChainReadbackExchangeIds: ['wb1'],
    },
  }
  const p = compileVerifyFixPredicate(
    receipt,
    { entries: transcript(KEY, 1_000, 200, 10, 60) },
    { confirmed: true, signingKey: KEY },
  )
  assert.ok(p, 'state-delta receipt compiles')
  assert.equal(p.primitive, 'state_delta_and_conservation')
  assert.equal(p.steps.find(s => s.id === 'peer')?.expectDenied, true)
  const consumed = evaluateCompiledVerifyFixPredicate(
    p,
    { entries: transcript(RETEST_KEY, 10_000, vf.consumedProbeStatus, 60, 60) },
    RETEST_KEY,
  )
  assert.equal(
    consumed.verdict,
    'inconclusive',
    `consumed one-shot action must not read as fixed (${consumed.reason})`,
  )
  assert.equal(consumed.health?.failureReason, 'baseline_unhealthy')
  // Twin: a typed 403 refusal of the action is still remediation.
  const refused = evaluateCompiledVerifyFixPredicate(
    p,
    { entries: transcript(RETEST_KEY, 10_000, 403, 60, 60) },
    RETEST_KEY,
  )
  assert.notEqual(refused.health?.failureReason, 'baseline_unhealthy', refused.reason)
})

/* ───────────────────────── #4 declarative + agent-script adapters: all arms 404 ───────────────────────── */

const ALL404 = loadCase('retest-declarative-all-arms-404-fp')

function declarativeHealth(statusOf: (ex: CorpusExchange) => number) {
  const steps = Object.fromEntries(
    ALL404.exchanges.map(ex => [
      ex.id,
      {
        role: ex.role ?? ex.arm,
        status: statusOf(ex),
        personaHandle: ex.persona,
        method: ex.method,
        pathAndQuery: ex.pathAndQuery,
        body: ex.body,
        headers: ex.responseHeaders,
      },
    ]),
  )
  const spec = {
    kind: 'http_chain',
    category: 'bola',
    cwe: 'CWE-639',
    title: 'Cross-tenant invoice read',
    steps: ALL404.exchanges.map(ex => ({
      id: ex.id,
      role: ex.arm,
      request: { method: ex.method, persona: ex.persona },
    })),
  }
  return assessDeclarativeRetestHealth(
    spec,
    {
      verdict: 'dismissed',
      outcome: { confirmed: false, controlPassed: true },
      evidencePayload: { steps },
    },
    { receiptBuildable: true },
  )
}
function agentScriptHealth(statusOf: (ex: CorpusExchange) => number) {
  const exchanges: ScriptProofExchange[] = ALL404.exchanges.map(
    ex =>
      ({
        exchangeId: ex.id,
        method: ex.method,
        pathAndQuery: ex.pathAndQuery,
        origin: ORIGIN,
        status: statusOf(ex),
        personaHandle: ex.persona ?? null,
        sessionRole: ex.arm,
        body: ex.body,
        responseHeaders: ex.responseHeaders,
      }) as ScriptProofExchange,
  )
  const inputs = buildAgentScriptRetestInputs({
    confirmed: false,
    verdictReason: 'claim_not_reproduced',
    attempts: [{ exitCode: 0, signaturesValid: true, nonceMismatch: false, oraclePassed: false }],
    exchanges,
    vulnClass: 'bola',
  })
  return assessRetestHealth(inputs.baseline, inputs.probeArms, inputs.session)
}

test('#4 declarative + agent-script retest: every arm 404 (target deleted) fails closed to baseline_unhealthy', () => {
  assert.equal(ALL404.retest?.expectedFailureReason, 'baseline_unhealthy')
  for (const [name, health] of [
    ['declarative', declarativeHealth(ex => ex.status)],
    ['agent-script', agentScriptHealth(ex => ex.status)],
  ] as const) {
    assert.equal(health.healthy, false, `${name}: all-404 access read must not be fixed-eligible`)
    assert.equal(health.failureReason, 'baseline_unhealthy', `${name}: ${health.reason}`)
  }
})

test('#4 twins: a served entitled control with a 404/403 probe stays fixed-eligible; denied-only 403 probe stays fixed-eligible', () => {
  const entitledServed = (ex: CorpusExchange) => (ex.id === 'entitled' ? 200 : ex.status)
  const deniedOnly403 = (ex: CorpusExchange) =>
    ex.id === 'prb' || ex.id === 'denied' ? 403 : ex.status
  for (const statusOf of [
    entitledServed,
    (ex: CorpusExchange) => (ex.id === 'entitled' ? 200 : 403),
  ]) {
    assert.equal(
      declarativeHealth(statusOf).healthy,
      true,
      declarativeHealth(statusOf).reason ?? '',
    )
    assert.equal(
      agentScriptHealth(statusOf).healthy,
      true,
      agentScriptHealth(statusOf).reason ?? '',
    )
  }
  // Typed 403 refusal on the probe, entitled arm absent from the retest (no served control): unchanged, still healthy.
  const noEntitled = (ex: CorpusExchange) => (ex.id === 'entitled' ? 403 : deniedOnly403(ex))
  assert.equal(
    declarativeHealth(noEntitled).healthy,
    true,
    declarativeHealth(noEntitled).reason ?? '',
  )
})
