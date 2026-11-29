/**
 * Universal Primitive 2 wiring guard (`agents/fix-p2-quotient`): the `RootViolationEdge` quotient is wired at
 * the store chokepoint (`findDuplicateChainFinding` / `upsertChainFinding`), at composite supersession and
 * superseded-row restoration, and at the live frontier (`postVerificationVerdict` -> `FrontierPort` ->
 * step dispatch). Hermetic: temp SQLite store, structural fixtures, no network, no model.
 *
 * Invariants (class-level, app-agnostic):
 *  a) one anchored root mint hop + different terminal classes / origins / routes -> 1 canonical finding + blastRadius[]
 *  b) one anchored root mint hop + the same terminal route on two origins -> 1 canonical finding
 *  c) different root mint hops (same CWE, same origin) never collapse or supersede
 *  d) a confirmed anchored root edge closes on the live FrontierPort and suppresses re-dispatch of its steps
 *  e) restored superseded rows re-dedup; the root is the LAST capability mint, not a derived-crypto lookup
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { eq } from 'drizzle-orm'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import {
  chainFindingRootViolationKey,
  classifyRootViolationQuotientPair,
  extractRootViolationEdge,
  isAnchoredRootEdge,
  rootViolationEdgeKey,
  rootViolationEdgesEquivalent,
  DEFAULT_DEDUP_POLICY,
} from '../src/server/core/dedup/index.ts'
import type { BlastRadiusImpact } from '../src/server/core/dedup/index.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { CompositeProofReceipt, HostSignedTranscript } from '../src/server/composite-receipt.ts'
import { dispatchFrontierWave } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { ExecBoardManager, type ExecBoardHost } from '../src/server/orchestration/frontier/exec-board.ts'
import { findings as findingsTable } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { ExecVerifier, type ExecVerifyHost } from '../src/server/verify/inline/exec-verify.ts'
import type { AgentScriptProofResult, V8CompositeProofBundle } from '../src/server/verify/script/agent-script-proof.ts'
import { makeLabGrant, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const EDGE = 'http://127.0.0.1:4811'
const API = 'http://127.0.0.1:4812'
type EvidenceFinding = Finding & { evidence?: Record<string, unknown> }

// ---------------------------------------------------------------------------------------------
// Structural fixtures
// ---------------------------------------------------------------------------------------------

interface ChainOpts {
  chainId: string
  rootOrigin?: string
  rootPath?: string
  terminalOrigin?: string
  terminalMethod?: string
  terminalPath: string
  terminalVulnClass: string
  rootVulnClass?: string
  /** Hop actors keyed by hop id (host-resolved personas); default anchors the mint hop to `attacker`. */
  hopActors?: Record<string, string | null>
}

/** lookup (derived-crypto prerequisite) -> capability/session mint -> terminal. */
function chainReceipt(o: ChainOpts): CompositeProofReceipt {
  const rootOrigin = o.rootOrigin ?? EDGE
  return {
    chainId: o.chainId,
    terminalVulnClass: o.terminalVulnClass,
    replayMode: 'fresh_clean_replay',
    hops: [
      { hopId: 'h0', surface: 'http', target: { origin: rootOrigin, method: 'GET', pathAndQuery: '/v1/keys/discovery' }, exchangeIds: [`${o.chainId}-h0`], oobEventIds: [], browserTraceIds: [], claimedDelta: 'key material lookup', producedCapabilities: ['cap:signing_key'], consumedCapabilities: [] },
      {
        hopId: 'h1', surface: 'http', target: { origin: rootOrigin, method: 'POST', pathAndQuery: o.rootPath ?? '/v1/sessions/mint' }, exchangeIds: [`${o.chainId}-h1`], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'capability minted past the boundary', producedCapabilities: ['cap:session'], consumedCapabilities: ['cap:signing_key'],
        ...(o.rootVulnClass ? { proofReceipt: { vulnClass: o.rootVulnClass } as never } : {}),
      },
      { hopId: 'h2', surface: 'http', target: { origin: o.terminalOrigin ?? EDGE, method: o.terminalMethod ?? 'GET', pathAndQuery: o.terminalPath }, exchangeIds: [`${o.chainId}-h2`], oobEventIds: [], browserTraceIds: [], claimedDelta: 'terminal effect', producedCapabilities: [], consumedCapabilities: ['cap:session'] },
    ],
    causalEdges: [
      { kind: 'derived_crypto_binding', fromHopId: 'h0', toHopId: 'h1', sourceCapabilityId: 'cap:signing_key' },
      { kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: 'cap:session' },
    ],
    terminalImpact: {
      terminalHopId: 'h2', claimedImpact: 'Terminal impact verified.', summary: 'Terminal impact verified.', terminalExchangeId: `${o.chainId}-h2`,
      preChainControlExchangeIds: [], postChainReadbackExchangeIds: [],
    },
  } as CompositeProofReceipt
}

function chainEvidence(o: ChainOpts): Record<string, unknown> {
  return {
    compositeReceipt: chainReceipt(o),
    hopActors: o.hopActors ?? { h0: 'attacker', h1: 'attacker', h2: 'cap:session' },
    terminalEndpoint: `${o.terminalMethod ?? 'GET'} ${o.terminalPath}`,
    hopCount: 3, multiStepChain: true,
  }
}

function chainFinding(id: string, o: ChainOpts, cls: { cwe: string; category: string; severity: Finding['severity'] }, status: Finding['status'] = 'confirmed'): EvidenceFinding {
  return {
    id, origin: o.terminalOrigin ?? EDGE, title: `chain ${o.chainId}`, status, severity: cls.severity, category: cls.category as Finding['category'], cwe: cls.cwe,
    reason: `${id} reason`, remediation: 'Enforce the boundary at the minting hop.', confidence: 'high', evidenceIds: [`ev-${id}`], exchangeIds: [],
    scopeRevision: 1, findingKind: 'multi_step_chain', fingerprintHash: `fp-${id}`, evidence: chainEvidence(o),
  } as EvidenceFinding
}

const BUSINESS_LOGIC = { cwe: 'CWE-840', category: 'business-logic-race', severity: 'critical' as const }
const BOLA = { cwe: 'CWE-639', category: 'broken-access-control', severity: 'high' as const }
const AUTHZ = { cwe: 'CWE-285', category: 'broken-access-control', severity: 'high' as const }

const primaryOpts: ChainOpts = { chainId: 'payout', terminalOrigin: EDGE, terminalMethod: 'POST', terminalPath: '/payouts/77', terminalVulnClass: 'business_logic' }
const lateralOpts: ChainOpts = { chainId: 'invoice', terminalOrigin: API, terminalMethod: 'GET', terminalPath: '/invoices/12', terminalVulnClass: 'bola' }

function makeStore(t: test.TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-p2-quotient-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    try { rmSync(dir, { recursive: true, force: true }) } catch { /* temp dir cleanup is best-effort */ }
  })
  return storage
}

async function setup(t: test.TestContext) {
  const storage = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { seeds: [EDGE, API], environment: 'local-lab', tier: 3 })
  const run = storage.run(runId)
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Worker', 'p2 quotient wiring')
  return { storage, run, worker }
}

function specFor(origin: string, path: string): DeclarativeReplaySpec {
  return {
    version: 1, kind: 'http_chain', origin, title: 'chain', category: 'broken-access-control', cwe: 'CWE-639', severity: 'high',
    severityRationale: 'boundary', impact: 'impact', remediation: 'fix', recheckInstructions: 'replay', assertionsJq: '.status == 200', spaCatchallControl: false,
    steps: [{ id: 'probe-1', role: 'probe', description: 'terminal', request: { origin, method: 'GET', pathAndQuery: path, followRedirects: false } }],
  } as DeclarativeReplaySpec
}

/** Persist a confirmed (or held) chain finding through the real store chokepoint with confirming spec evidence. */
function upsert(ctx: Awaited<ReturnType<typeof setup>>, f: EvidenceFinding): EvidenceFinding {
  const spec = ctx.storage.createReplaySpec(ctx.run, ctx.worker, f.id, specFor(f.origin, '/x'), [f.origin], { verifiedInline: true, lastVerificationDiff: { verdict: 'confirmed' } as never })
  return ctx.storage.upsertChainFinding(ctx.run, ctx.run.candidates[0]!.id, f, spec.id, [f.origin]) as EvidenceFinding
}

const chainRows = (storage: Store, runId: string) =>
  storage.db.select().from(findingsTable).where(eq(findingsTable.runId, runId)).all().filter(r => r.findingKind === 'multi_step_chain')
const rowOf = (storage: Store, id: string) => storage.db.select().from(findingsTable).where(eq(findingsTable.id, id)).get()!
const blastOf = (f: { evidence?: Record<string, unknown> } | Finding): BlastRadiusImpact[] =>
  ((f as EvidenceFinding).evidence?.blastRadius as BlastRadiusImpact[] | undefined) ?? []

const dummyBackend: WorkerBackend = {
  async run() { return { exitCode: 0, stdout: '', stderr: '', outputs: {}, durationMs: 1, timedOut: false } },
  async verifyStaticAst() {
    return { verified: false, engine: 'ast-grep', repo: 'app', file: 'src/a.ts', startLine: 1, endLine: 1, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
  },
  async openSession() { throw new Error('openSession is not used by persistence tests') },
}

function makeBoard(storage: Store): ExecBoardManager {
  return new ExecBoardManager({
    storage,
    warm: { evictRun: () => {}, register: () => {} },
    boardHandleByAssignment: new Map<string, string>(),
    approvedOriginsSet: () => new Set<string>(),
    scheduleWake: () => {},
  } as unknown as ExecBoardHost)
}

function makeVerifier(storage: Store, board: ExecBoardManager, verdicts: Array<{ rootViolationKey?: string | null; findingId?: string | null }>): ExecVerifier {
  const host: ExecVerifyHost = {
    storage,
    broker: new RequestBroker({ rejectUnauthorized: false }),
    browser: null as unknown as ExecVerifyHost['browser'],
    canaryBroker: new CanaryBroker({ storage }),
    backend: dummyBackend,
    approvedOriginsSet: run => new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)),
    permitted: (run, origin) => run.candidates.some(c => run.approved.includes(c.id) && c.origin === origin),
    check: job => storage.run(job.assignment.runId),
    buildGrant: (_job, run, permitted) => ({ grant: makeLabGrant([...permitted][0] ?? run.candidates[0]!.origin), secrets: [], currentSecrets: () => [] }),
    projectReposMount: () => ({ reposDir: undefined, mountedRepos: [] }),
    isCanaryDnsConfigured: () => false,
    isCanaryListenerConfigured: () => false,
    markEndpointCoverage: () => undefined,
    markReplaySpecCoverage: () => undefined,
    waitForTier3Approval: async () => ({ approved: true }),
    postVerificationVerdict: (run, opts) => { verdicts.push(opts); return board.postVerificationVerdict(run, opts) },
    cancelSiblingTrialsOnConfirmation: () => undefined,
    scheduleVariantSweepForFinding: () => undefined,
    completeWorker: () => undefined,
    recordSpecVerification: () => undefined,
    resolveInlineVerdictRow: (_runId, row) => row,
  }
  return new ExecVerifier(host)
}

/** A confirmed 2-hop composite script proof: an anchored mint hop (`/v1/grants`) feeding a distinct terminal. */
function scriptProof(origin: string, chainId: string, terminalPath: string): AgentScriptProofResult {
  const ids = [`${chainId}-h1`, `${chainId}-h2`, `${chainId}-ctrl`, `${chainId}-rb`]
  const receipt = {
    chainId, terminalVulnClass: 'dual_tenant_abac', replayMode: 'fresh_clean_replay',
    hops: [
      { hopId: 'h1', surface: 'http', target: { origin, method: 'GET', pathAndQuery: '/setup/grants/9' }, exchangeIds: [ids[0]!], oobEventIds: [], browserTraceIds: [], claimedDelta: 'grant minted', producedCapabilities: ['cap:grant'], consumedCapabilities: [] },
      { hopId: 'h2', surface: 'http', target: { origin, method: 'GET', pathAndQuery: terminalPath }, exchangeIds: [ids[1]!], oobEventIds: [], browserTraceIds: [], claimedDelta: 'terminal read', producedCapabilities: [], consumedCapabilities: [] },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'h2', claimedImpact: 'Terminal impact verified.', summary: 'Terminal impact verified.', terminalExchangeId: ids[1]!,
      oracleFamily: 'dual_tenant_abac', preChainControlExchangeIds: [ids[2]!], postChainReadbackExchangeIds: [ids[3]!],
    },
  } as unknown as CompositeProofReceipt
  const bundle: V8CompositeProofBundle = {
    receipt,
    verification: {
      confirmed: true, chainId, terminalVulnClass: 'dual_tenant_abac', replayMode: 'fresh_clean_replay', modeBVerified: false, hopCount: 2,
      verifiedEdges: [], reason: 'Composite chain verified.', terminalOracleFamily: 'dual_tenant_abac', terminalEndpoint: terminalPath,
    },
    hopActors: { h1: 'member_a', h2: 'member_a' },
  }
  const ex = (id: string, path: string, status: number, role: 'control' | 'probe') => ({
    exchangeId: id, op: 'http', method: 'GET', pathAndQuery: path, origin, status, durationMs: 3, personaHandle: 'member_a', sessionRole: role,
    actorRoleLabel: 'member', body: '{}', requestHeaders: {}, responseHeaders: { 'content-type': 'application/json' },
  })
  const exchanges = [ex(ids[2]!, terminalPath, 403, 'control'), ex(ids[0]!, '/setup/grants/9', 200, 'control'), ex(ids[1]!, terminalPath, 200, 'probe'), ex(ids[3]!, terminalPath, 200, 'control')]
  const hostTranscript: HostSignedTranscript = {
    entries: exchanges.map((e, idx) => ({
      exchangeId: e.exchangeId, origin, seq: idx + 1, timestampMs: 1_700_000_000_000 + idx * 10,
      step: { id: e.exchangeId, arm: e.sessionRole === 'probe' ? 'probe' : 'control', method: e.method, pathAndQuery: e.pathAndQuery, status: e.status, actor: { handle: 'member_a', role: 'member', tenant: 'tenant_a', auth: 'bearer', sameSite: null } },
    })),
  } as HostSignedTranscript
  const attempt = (n: 1 | 2) => ({
    attempt: n, nonce: `nonce-${chainId}-${n}`, exitCode: 0, durationMs: 8, oraclePassed: true, failures: [], claimCount: 1, exchangeCount: 2, transcriptDigest: `${chainId}-${n}`,
    signaturesValid: true, causal: [], title: null, nonceMismatch: false, rejectedBy: null, missingEvidence: [], transcriptSummary: [],
  })
  return {
    verdict: { confirmed: true, reason: 'confirmed', detail: 'Two fresh runs confirmed the proof.', attempts: [attempt(1), attempt(2)], disagreements: [], claimTitle: `proof ${chainId}`, rejectedBy: null, missingEvidence: [], transcriptSummary: [] },
    exchanges, transcriptDigests: [`${chainId}-1`, `${chainId}-2`], sealedCapabilities: [], transcriptRecords: [], claimTitle: `proof ${chainId}`, severity: 'high',
    description: 'Behavioral fixture proof.', receipt: null, compositeReceipt: bundle, vulnClass: 'dual_tenant_abac', hostTranscript,
  } as unknown as AgentScriptProofResult
}

// ---------------------------------------------------------------------------------------------
// (e) Terminal-independent root-hop identity
// ---------------------------------------------------------------------------------------------

test('(e) root hop is the LAST capability mint in causal ancestry, not the earlier derived-crypto lookup; family + principal are root-hop / host derived', () => {
  const ev = chainEvidence({ ...primaryOpts, rootVulnClass: 'bola' })
  const edge = extractRootViolationEdge({ origin: EDGE, compositeReceipt: ev.compositeReceipt, hopActors: ev.hopActors as Record<string, string> })
  assert.ok(edge)
  assert.equal(edge.rootStepRouteTemplate, '/v1/sessions/mint', 'the session mint, not the /v1/keys/discovery lookup')
  assert.equal(edge.rootStepMethod, 'POST')
  assert.equal(edge.sourcePrincipal, 'attacker', 'host-resolved hopActors anchor the principal')
  assert.equal(edge.vulnFamily, 'authorization', 'family comes from the root hop proofReceipt, not the business_logic terminal')
  assert.ok(isAnchoredRootEdge(edge))
  const noFamily = extractRootViolationEdge({ origin: EDGE, compositeReceipt: chainReceipt(primaryOpts), hopActors: { h1: 'attacker' } })
  assert.equal(noFamily?.vulnFamily, null, 'absent root-hop class is a wildcard')
  // Per-run opaque capability handles never anchor an edge.
  const opaque = extractRootViolationEdge({ origin: EDGE, compositeReceipt: chainReceipt(primaryOpts), hopActors: { h1: 'cap:session-7f3a' } })
  assert.equal(opaque?.sourcePrincipal, null)
  assert.equal(isAnchoredRootEdge(opaque), false)
  assert.equal(rootViolationEdgeKey(opaque), null)
  // Without any causal edge, ancestry falls back deterministically to the hops before the terminal.
  const noEdges = { ...chainReceipt(primaryOpts), causalEdges: [] }
  assert.equal(extractRootViolationEdge({ origin: EDGE, compositeReceipt: noEdges, hopActors: { h1: 'attacker' } })?.rootStepRouteTemplate, '/v1/sessions/mint')
  // The serialized key is terminal-independent.
  const k1 = chainFindingRootViolationKey(chainFinding('a', primaryOpts, BUSINESS_LOGIC))
  const k2 = chainFindingRootViolationKey(chainFinding('b', lateralOpts, BOLA))
  assert.ok(k1 && k1 === k2)
})

test('(a/c) rootViolationEdgesEquivalent: compatible root-hop families collapse; distinct root endpoints / origins / families never do', () => {
  const edgeOf = (o: ChainOpts) => extractRootViolationEdge({ origin: o.terminalOrigin ?? EDGE, compositeReceipt: chainReceipt(o), hopActors: { h1: 'attacker' } })!
  const p = DEFAULT_DEDUP_POLICY
  assert.equal(rootViolationEdgesEquivalent(edgeOf(primaryOpts), edgeOf(lateralOpts), p), true, 'CWE-840 primary + CWE-639 lateral share one root')
  assert.equal(rootViolationEdgesEquivalent(edgeOf({ ...primaryOpts, rootVulnClass: 'bola' }), edgeOf(lateralOpts), p), true, 'wildcard vs concrete family')
  assert.equal(rootViolationEdgesEquivalent(edgeOf({ ...primaryOpts, rootVulnClass: 'bola' }), edgeOf({ ...lateralOpts, rootVulnClass: 'sqli' }), p), false)
  const authorize = edgeOf({ ...primaryOpts, rootPath: '/oauth/authorize' })
  const scim = edgeOf({ ...primaryOpts, rootPath: '/scim/v2/tokens' })
  assert.equal(rootViolationEdgesEquivalent(authorize, scim, p), false, 'distinct root mint endpoints on one origin')
  assert.equal(rootViolationEdgesEquivalent(edgeOf(primaryOpts), edgeOf({ ...lateralOpts, rootOrigin: API }), p), false, 'strict D2=B on the ROOT-hop origin')
  assert.equal(classifyRootViolationQuotientPair(chainFinding('x', primaryOpts, BUSINESS_LOGIC), chainFinding('y', lateralOpts, BOLA)), 'lateral')
  assert.equal(classifyRootViolationQuotientPair(chainFinding('x', primaryOpts, BUSINESS_LOGIC), chainFinding('y', primaryOpts, BUSINESS_LOGIC)), 'same_terminal')
  // Unanchored roots (no host principal, no entity) never collapse.
  const unanchored = { h0: null, h1: null, h2: null }
  assert.equal(classifyRootViolationQuotientPair(chainFinding('x', { ...primaryOpts, hopActors: unanchored }, BUSINESS_LOGIC), chainFinding('y', { ...lateralOpts, hopActors: unanchored }, BOLA)), 'none')
})

// ---------------------------------------------------------------------------------------------
// (a/b/c) Store chokepoint
// ---------------------------------------------------------------------------------------------

test('(a) store: CWE-840 edge primary + CWE-639 api lateral on one anchored root collapse into 1 finding with a deduplicated blastRadius[]', async t => {
  const ctx = await setup(t)
  const primary = upsert(ctx, chainFinding(randomUUID(), primaryOpts, BUSINESS_LOGIC))
  const lateral = chainFinding(randomUUID(), lateralOpts, BOLA)
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, lateral)?.id, primary.id, 'quotient matches before the class gate')
  const merged = upsert(ctx, lateral)
  assert.equal(merged.id, primary.id)
  const again = upsert(ctx, chainFinding(randomUUID(), lateralOpts, BOLA))
  assert.equal(again.id, primary.id)
  assert.equal(chainRows(ctx.storage, ctx.run.id).length, 1, 'one canonical finding')
  const stored = rowOf(ctx.storage, primary.id).finding
  assert.equal(stored.cwe, 'CWE-840', 'confirmed identity preserved')
  assert.deepEqual(blastOf(stored).map(e => [e.origin, e.method, e.routeTemplate]), [[API, 'GET', '/invoices/:id']], 'lateral rolled up exactly once')
  // A held (non-confirmed) lateral never collapses through the quotient.
  const held = chainFinding(randomUUID(), { ...lateralOpts, chainId: 'held', terminalPath: '/statements/4' }, BOLA, 'needs_review')
  assert.equal(ctx.storage.findDuplicateChainFinding(ctx.run.id, ctx.run.goalRevision, held), undefined)
})

test('(b) store: the same terminal route on edge vs api over one anchored root collapses into 1 finding', async t => {
  const ctx = await setup(t)
  const onEdge = upsert(ctx, chainFinding(randomUUID(), { ...lateralOpts, terminalOrigin: EDGE }, BOLA))
  const onApi = upsert(ctx, chainFinding(randomUUID(), { ...lateralOpts, terminalOrigin: API }, BOLA))
  assert.equal(onApi.id, onEdge.id)
  assert.equal(chainRows(ctx.storage, ctx.run.id).length, 1)
})

test('(c) store: distinct root mint hops (/oauth/authorize vs /scim/v2/tokens, same CWE-285, same origin) stay distinct', async t => {
  const ctx = await setup(t)
  const a = upsert(ctx, chainFinding(randomUUID(), { ...primaryOpts, rootPath: '/oauth/authorize', terminalPath: '/admin/users', terminalVulnClass: 'privilege_escalation' }, AUTHZ))
  const b = upsert(ctx, chainFinding(randomUUID(), { ...lateralOpts, rootPath: '/scim/v2/tokens', terminalOrigin: EDGE, terminalVulnClass: 'privilege_escalation' }, AUTHZ))
  assert.notEqual(a.id, b.id)
  assert.equal(chainRows(ctx.storage, ctx.run.id).length, 2)
  assert.equal(blastOf(rowOf(ctx.storage, a.id).finding).length, 0)
})

// ---------------------------------------------------------------------------------------------
// (a/c/e) Supersession + restoration hygiene
// ---------------------------------------------------------------------------------------------

/** Two confirmed rows that the store never merged (the lateral arrived held, then confirmed in place). */
function seedSeparateRows(ctx: Awaited<ReturnType<typeof setup>>, primaryF: EvidenceFinding, lateralF: EvidenceFinding) {
  const primary = upsert(ctx, primaryF)
  const lateral = upsert(ctx, { ...lateralF, status: 'needs_review' })
  assert.notEqual(lateral.id, primary.id)
  ctx.storage.updateProposedFinding(ctx.run, lateral.id, { finding: { status: 'confirmed' } })
  return { primary, lateral }
}

type HostExchange = { exchangeId: string; origin: string; method: string; pathAndQuery: string; status: number | null; personaHandle: string | null }
type Supersede = (run: unknown, id: string, receipt: CompositeProofReceipt, hosts: ReadonlyMap<string, HostExchange>, v?: unknown) => string[]

/** Host-recorded exchanges for every hop of a receipt (what the verifier indexes from the signed transcript). */
function hostExchangesFor(receipt: CompositeProofReceipt): Map<string, HostExchange> {
  return new Map(receipt.hops.flatMap(h => h.exchangeIds.map(id => [id, {
    exchangeId: id, origin: h.target.origin, method: h.target.method ?? 'GET', pathAndQuery: h.target.pathAndQuery ?? '/', status: 200, personaHandle: 'attacker',
  }] as const)))
}
type Restore = (run: unknown, id: string) => string[]

test('(a) supersession: a cross-class lateral of one anchored root is superseded by the higher-impact primary with blastRadius rollup', async t => {
  const ctx = await setup(t)
  const { primary, lateral } = seedSeparateRows(ctx, chainFinding(randomUUID(), primaryOpts, BUSINESS_LOGIC), chainFinding(randomUUID(), lateralOpts, BOLA))
  const verifier = makeVerifier(ctx.storage, makeBoard(ctx.storage), [])
  const supersede = (verifier as unknown as { supersedeUpstreamCompositeFindings: Supersede }).supersedeUpstreamCompositeFindings.bind(verifier)
  const receipt = chainReceipt(lateralOpts)
  supersede(ctx.run, lateral.id, receipt, hostExchangesFor(receipt), { terminalOrigin: API, terminalEndpoint: 'GET /invoices/12' })
  assert.equal(rowOf(ctx.storage, lateral.id).supersededByFindingId, primary.id, 'POST payout (mutation) outranks the GET read')
  assert.deepEqual(blastOf(rowOf(ctx.storage, primary.id).finding).map(e => e.routeTemplate), ['/invoices/:id'])
})

test('(c) supersession: distinct root mint hops never supersede each other', async t => {
  const ctx = await setup(t)
  const { primary, lateral } = seedSeparateRows(ctx,
    chainFinding(randomUUID(), { ...primaryOpts, rootPath: '/oauth/authorize' }, AUTHZ),
    chainFinding(randomUUID(), { ...lateralOpts, rootPath: '/scim/v2/tokens' }, AUTHZ))
  const verifier = makeVerifier(ctx.storage, makeBoard(ctx.storage), [])
  const supersede = (verifier as unknown as { supersedeUpstreamCompositeFindings: Supersede }).supersedeUpstreamCompositeFindings.bind(verifier)
  const receipt = chainReceipt({ ...lateralOpts, rootPath: '/scim/v2/tokens' })
  supersede(ctx.run, lateral.id, receipt, hostExchangesFor(receipt), { terminalOrigin: API, terminalEndpoint: 'GET /invoices/12' })
  assert.equal(rowOf(ctx.storage, lateral.id).supersededByFindingId ?? null, null)
  assert.equal(rowOf(ctx.storage, primary.id).supersededByFindingId ?? null, null)
})

test('(e) restoreSupersededDependents re-dedups restored rows onto a still-confirmed canonical finding; unmatched rows are restored', async t => {
  const ctx = await setup(t)
  const { primary, lateral } = seedSeparateRows(ctx, chainFinding(randomUUID(), primaryOpts, BUSINESS_LOGIC), chainFinding(randomUUID(), lateralOpts, BOLA))
  const unrelated = upsert(ctx, chainFinding(randomUUID(), { ...primaryOpts, chainId: 'other', rootPath: '/scim/v2/tokens', terminalPath: '/exports/3' }, AUTHZ))
  const demoted = upsert(ctx, chainFinding(randomUUID(), { ...primaryOpts, chainId: 'demoted', rootPath: '/v1/partners/link', terminalPath: '/ledger/1' }, AUTHZ))
  for (const id of [lateral.id, unrelated.id]) ctx.storage.updateProposedFinding(ctx.run, id, { supersededByFindingId: demoted.id })
  ctx.storage.updateProposedFinding(ctx.run, demoted.id, { finding: { status: 'inconclusive' }, verificationTier: null })
  const verifier = makeVerifier(ctx.storage, makeBoard(ctx.storage), [])
  const restore = (verifier as unknown as { restoreSupersededDependents: Restore }).restoreSupersededDependents.bind(verifier)
  assert.deepEqual(restore(ctx.run, demoted.id), [unrelated.id])
  assert.equal(rowOf(ctx.storage, lateral.id).supersededByFindingId, primary.id, 'restored lateral re-collapses onto the canonical root finding')
  assert.equal(rowOf(ctx.storage, unrelated.id).supersededByFindingId ?? null, null)
  assert.deepEqual(blastOf(rowOf(ctx.storage, primary.id).finding).map(e => e.routeTemplate), ['/invoices/:id'])
})

// ---------------------------------------------------------------------------------------------
// (d) Live frontier closure
// ---------------------------------------------------------------------------------------------

test('(d) persistAgentScriptProof closes the anchored root edge on the live FrontierPort and binds a lateral to the canonical findingId', async t => {
  const ctx = await setup(t)
  const board = makeBoard(ctx.storage)
  const verdicts: Array<{ rootViolationKey?: string | null; findingId?: string | null }> = []
  const verifier = makeVerifier(ctx.storage, board, verdicts)
  const first = verifier.persistAgentScriptProof({ run: ctx.run, assignment: ctx.worker, script: '// proof', runtime: 'ts', proof: scriptProof(EDGE, 'p2-a', '/resource/11'), secrets: [] })
  assert.equal(first.findingStatus, 'confirmed')
  const key = verdicts.at(-1)?.rootViolationKey
  assert.ok(key, 'a confirmed anchored root edge is serialized onto the verdict')
  assert.equal(verdicts.at(-1)?.findingId, first.findingId)
  assert.equal(board.frontierPortFor(ctx.run.id).isRootViolationEdgeClosed(key), true)
  const second = verifier.persistAgentScriptProof({ run: ctx.run, assignment: ctx.worker, script: '// proof', runtime: 'ts', proof: scriptProof(EDGE, 'p2-b', '/resource/12/secrets'), secrets: [] })
  assert.equal(second.findingId, first.findingId, 'the lateral binds to the canonical findingId')
  const stored = rowOf(ctx.storage, first.findingId).finding
  assert.equal(blastOf(stored).length, 1, 'the lateral terminal is rolled into blastRadius[]')
})

test('(d) closure sweep cancels queued steps on the closed edge and dispatch never re-spawns them', async t => {
  const ctx = await setup(t)
  const board = makeBoard(ctx.storage)
  const key = 'rve|http://127.0.0.1:4811|post|/v1/sessions/mint|acquired_capability_lineage|*|attacker|*'
  const add = (title: string, extra: { skills?: string[]; trialGroupId?: string; trialIndex?: number } = {}) =>
    ctx.storage.addChainStep(ctx.run, { title, hypothesis: title, targetAssetIds: [ctx.run.candidates[0]!.id], sourceOrigins: [EDGE], ...extra })
  const source = add('confirming step', { trialGroupId: 'tg-1', trialIndex: 0 })
  const sibling = add('sibling trial', { trialGroupId: 'tg-1', trialIndex: 1 })
  const tagged = add('lateral spray', { skills: [`kovo:root_violation:${key}`] })
  const unrelated = add('unrelated hypothesis')
  ctx.storage.updateChainStep(source.id, { status: 'running' })
  board.postVerificationVerdict(ctx.run, { replaySpecId: 'spec-1', findingId: 'finding-1', rootViolationKey: key, title: 'confirmed chain', status: 'confirmed', refStepId: source.id })
  assert.equal(board.isRootViolationEdgeClosed(ctx.run.id, key), true)
  const steps = new Map(ctx.storage.listChainSteps(ctx.run.id, ctx.run.goalRevision).map(s => [s.id, s]))
  assert.equal(steps.get(source.id)!.status, 'running', 'the confirming worker finishes normally')
  assert.ok(steps.get(source.id)!.skills.includes('kovo:root_violation_closed'))
  assert.equal(steps.get(sibling.id)!.status, 'canceled')
  assert.equal(steps.get(tagged.id)!.status, 'canceled')
  assert.equal(steps.get(unrelated.id)!.status === 'canceled', false)
  // A retry that copies the confirming step's skills is skipped at dispatch, as is any step whose key the live port closed.
  const retry = { id: 'retry', seq: 9, priority: 50, title: 'retry', skills: steps.get(source.id)!.skills, sourceOrigins: [EDGE] }
  const liveTagged = { id: 'live', seq: 10, priority: 50, title: 'live', skills: [`kovo:root_violation:${key}`], sourceOrigins: [EDGE] }
  const free = { id: 'free', seq: 11, priority: 50, title: 'free', skills: [], sourceOrigins: [EDGE] }
  const plan = dispatchFrontierWave([retry, liveTagged, free], 4, { isRootViolationEdgeClosed: k => board.isRootViolationEdgeClosed(ctx.run.id, k) })
  assert.deepEqual(plan.ordered.map(s => s.id), ['free'])
})
