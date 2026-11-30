/**
 * Stream 1 (`agents/fix-p2-handle-and-mint-dedup`): hardening & regression guards for W2-P2
 * `RootViolationEdge` handle scrubbing, broken credential-mint root equivalence, and post-upsert
 * supersession parity (`hopPrincipals` + `callerDenials`). Hermetic: temp SQLite store + structural
 * fixtures, no network, no model.
 *
 * Covers:
 *  1. Opaque `cap:*` handles never leak into `acquiredCapabilityKind`; distinct per-script handles
 *     (`cap:hop_2:finTok` vs `cap:h1:ownTok`) collapse into 1 finding with `blastRadius[]` rolled up,
 *     while semantic capability kinds remain distinct and cap-only hops still count as mints.
 *  2. Any two callers (`'unauthenticated'`, `'viewer_a'`, `'member_b'`) on the same host-anchored
 *     broken mint route collapse cleanly and share one `rootViolationEdgeKey`, while non-mint
 *     boundaries (`authz_boundary`, `forged_principal`, `revoked_credential_reuse`), unanchored
 *     edges, distinct target tenants, and distinct routes stay separate.
 *  3. Same target tenant across roles (`principal:org_a:finance` vs `principal:org_a:owner`) collapses
 *     and shares one `rootViolationEdgeKey`, while distinct target tenants (`principal:org_a:owner` vs
 *     `principal:org_b:owner`) and distinct `rootStepRouteTemplate` stay separate; authenticated mint
 *     roots anchor on the `value_binding` descendant's tenant, never the caller's own hop tenant.
 *  4. Post-upsert supersession (`resolveCompositeSupersessionMatch` + `ExecVerifier.supersedeUpstreamCompositeFindings`)
 *     threads `hopPrincipals` & `callerDenials` identically to the store chokepoint.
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
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import {
  chainFindingCallerDenials,
  chainFindingHopPrincipals,
  chainFindingRootViolationKey,
  classifyRootViolationQuotientPair,
  DEFAULT_DEDUP_POLICY,
  extractRootViolationEdge,
  isAnchoredRootEdge,
  resolveCompositeSupersessionMatch,
  rootViolationEdgeKey,
  rootViolationEdgesEquivalent,
  rootViolationQuotientMatches,
  selectPersonaRootMintHop,
  UNAUTHENTICATED_HOP_ACTOR,
  type BlastRadiusImpact,
  type CallerDenial,
  type HopPrincipalMap,
  type RootMintSubject,
  type RootViolationEdge,
  type UpstreamSupersessionEndpointLike,
} from '../src/server/core/dedup/index.ts'
import { ExecBoardManager, type ExecBoardHost } from '../src/server/orchestration/frontier/exec-board.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { findings as findingsTable } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { ExecVerifier, type ExecVerifyHost } from '../src/server/verify/inline/exec-verify.ts'
import { makeLabGrant, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4961'
const API = 'http://127.0.0.1:4962'
type EvidenceFinding = Finding & { evidence?: Record<string, unknown> }

// ---------------------------------------------------------------------------------------------
// Structural fixtures
// ---------------------------------------------------------------------------------------------

interface MintChainOpts {
  chainId: string
  mintHopId?: string
  termHopId?: string
  rootOrigin?: string
  rootMethod?: string
  rootPath?: string
  producedCaps: string[]
  edgeCap?: string
  omitCausalEdges?: boolean
  terminalOrigin?: string
  terminalMethod?: string
  terminalPath: string
  terminalVulnClass?: string
  hopActors: Record<string, string | null>
  hopPrincipals?: HopPrincipalMap
  callerDenials?: readonly CallerDenial[]
}

function mintReceipt(o: MintChainOpts): CompositeProofReceipt {
  const mintId = o.mintHopId ?? 'h1'
  const termId = o.termHopId ?? 'h2'
  const edgeCap = o.edgeCap ?? o.producedCaps[0] ?? 'cap:hop_h1:tok'
  return {
    chainId: o.chainId,
    terminalVulnClass: o.terminalVulnClass ?? 'privilege_escalation',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: mintId,
        surface: 'http',
        target: { origin: o.rootOrigin ?? ORIGIN, method: o.rootMethod ?? 'POST', pathAndQuery: o.rootPath ?? '/v1/tokens/mint' },
        exchangeIds: [`${o.chainId}-${mintId}`],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'minted cross-boundary credential',
        producedCapabilities: o.producedCaps,
        consumedCapabilities: [],
      },
      {
        hopId: termId,
        surface: 'http',
        target: { origin: o.terminalOrigin ?? ORIGIN, method: o.terminalMethod ?? 'GET', pathAndQuery: o.terminalPath },
        exchangeIds: [`${o.chainId}-${termId}`],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'terminal effect',
        producedCapabilities: [],
        consumedCapabilities: o.producedCaps,
      },
    ],
    causalEdges: o.omitCausalEdges ? [] : [{ kind: 'value_binding', fromHopId: mintId, toHopId: termId, capabilityHandle: edgeCap }],
    terminalImpact: {
      terminalHopId: termId,
      claimedImpact: 'Terminal impact verified.',
      summary: 'Terminal impact verified.',
      terminalExchangeId: `${o.chainId}-${termId}`,
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
  } as CompositeProofReceipt
}

function mintSubject(o: MintChainOpts): RootMintSubject {
  return {
    origin: o.terminalOrigin ?? ORIGIN,
    method: o.terminalMethod ?? 'GET',
    endpoint: o.terminalPath,
    vulnClass: o.terminalVulnClass ?? 'privilege_escalation',
    compositeReceipt: mintReceipt(o),
    hopActors: o.hopActors,
    ...(o.hopPrincipals ? { hopPrincipals: o.hopPrincipals } : {}),
    ...(o.callerDenials ? { callerDenials: o.callerDenials } : {}),
  }
}

function mintFinding(
  id: string,
  o: MintChainOpts,
  cls: { cwe: string; category: string; severity: Finding['severity'] } = { cwe: 'CWE-269', category: 'broken-access-control', severity: 'high' },
  status: Finding['status'] = 'confirmed',
): EvidenceFinding {
  return {
    id,
    origin: o.terminalOrigin ?? ORIGIN,
    title: `chain ${o.chainId}`,
    status,
    severity: cls.severity,
    category: cls.category as Finding['category'],
    cwe: cls.cwe,
    reason: `${id} reason`,
    remediation: 'Enforce authorization on the credential mint endpoint.',
    confidence: 'high',
    evidenceIds: [`ev-${id}`],
    exchangeIds: [],
    scopeRevision: 1,
    findingKind: 'multi_step_chain',
    fingerprintHash: `fp-${id}`,
    evidence: {
      compositeReceipt: mintReceipt(o),
      hopActors: o.hopActors,
      ...(o.hopPrincipals ? { hopPrincipals: o.hopPrincipals } : {}),
      ...(o.callerDenials ? { callerDenials: o.callerDenials } : {}),
      terminalEndpoint: `${o.terminalMethod ?? 'GET'} ${o.terminalPath}`,
      hopCount: 2,
      multiStepChain: true,
    },
  } as EvidenceFinding
}

function makeStore(t: test.TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-p2-handle-mint-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    try { rmSync(dir, { recursive: true, force: true }) } catch { /* temp dir cleanup is best-effort */ }
  })
  return storage
}

async function setup(t: test.TestContext) {
  const storage = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN, API], environment: 'local-lab', tier: 3 })
  const run = storage.run(runId)
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Worker', 'p2 handle+mint dedup')
  return { storage, run, worker }
}

function specFor(origin: string, path: string): DeclarativeReplaySpec {
  return {
    version: 1, kind: 'http_chain', origin, title: 'chain', category: 'broken-access-control', cwe: 'CWE-269', severity: 'high',
    severityRationale: 'boundary', impact: 'impact', remediation: 'fix', recheckInstructions: 'replay', assertionsJq: '.status == 200', spaCatchallControl: false,
    steps: [{ id: 'probe-1', role: 'probe', description: 'terminal', request: { origin, method: 'GET', pathAndQuery: path, followRedirects: false } }],
  } as DeclarativeReplaySpec
}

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

function makeVerifier(storage: Store): ExecVerifier {
  const board = new ExecBoardManager({
    storage,
    warm: { evictRun: () => {}, register: () => {} },
    boardHandleByAssignment: new Map<string, string>(),
    approvedOriginsSet: () => new Set<string>(),
    scheduleWake: () => {},
  } as unknown as ExecBoardHost)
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
    postVerificationVerdict: (run, opts) => board.postVerificationVerdict(run, opts),
    cancelSiblingTrialsOnConfirmation: () => undefined,
    scheduleVariantSweepForFinding: () => undefined,
    completeWorker: () => undefined,
    recordSpecVerification: () => undefined,
    resolveInlineVerdictRow: (_runId, row) => row,
  }
  return new ExecVerifier(host)
}

type HostExchange = { exchangeId: string; origin: string; method: string; pathAndQuery: string; status: number | null; personaHandle: string | null }
type Supersede = (run: unknown, id: string, receipt: CompositeProofReceipt, hosts: ReadonlyMap<string, HostExchange>, v?: unknown) => string[]

function hostExchangesFor(receipt: CompositeProofReceipt, persona: string | null): Map<string, HostExchange> {
  return new Map(receipt.hops.flatMap(h => h.exchangeIds.map(id => [id, {
    exchangeId: id, origin: h.target.origin, method: h.target.method ?? 'GET', pathAndQuery: h.target.pathAndQuery ?? '/', status: 200, personaHandle: persona,
  }] as const)))
}

// ---------------------------------------------------------------------------------------------
// 1. Opaque `cap:*` handle scrubbing in `acquiredCapabilityKind`
// ---------------------------------------------------------------------------------------------

test('1: opaque cap:* handles never leak into acquiredCapabilityKind; distinct per-script handles collapse into 1 finding with blastRadius[]', async t => {
  const finOpts: MintChainOpts = {
    chainId: 'script-fin',
    mintHopId: 'hop_2',
    termHopId: 'hop_3',
    producedCaps: ['cap:hop_2:finTok'],
    terminalMethod: 'POST',
    terminalPath: '/v1/payouts/77/approve',
    terminalVulnClass: 'business_logic',
    hopActors: { hop_2: 'member_b', hop_3: 'cap:hop_2:finTok' },
    hopPrincipals: { hop_2: 'principal:org_b:member', hop_3: 'principal:org_a:finance' },
  }
  const ownOpts: MintChainOpts = {
    chainId: 'script-own',
    mintHopId: 'h1',
    termHopId: 'h2',
    producedCaps: ['cap:h1:ownTok'],
    terminalOrigin: API,
    terminalMethod: 'GET',
    terminalPath: '/v1/invoices/12',
    terminalVulnClass: 'bola',
    hopActors: { h1: 'member_b', h2: 'cap:h1:ownTok' },
    hopPrincipals: { h1: 'principal:org_b:member', h2: 'principal:org_a:owner' },
  }

  const eFin = extractRootViolationEdge(mintSubject(finOpts))!
  const eOwn = extractRootViolationEdge(mintSubject(ownOpts))!
  assert.equal(eFin.acquiredCapabilityKind, null, 'opaque cap:hop_2:finTok must not populate acquiredCapabilityKind')
  assert.equal(eOwn.acquiredCapabilityKind, null, 'opaque cap:h1:ownTok must not populate acquiredCapabilityKind')
  assert.equal(eFin.targetAuthority, 'principal:org_a:finance', 'authenticated mint anchors on descendant lineage principal, not caller org_b')
  assert.equal(eOwn.targetAuthority, 'principal:org_a:owner', 'authenticated mint anchors on descendant lineage principal, not caller org_b')
  assert.equal(rootViolationEdgesEquivalent(eFin, eOwn, DEFAULT_DEDUP_POLICY), true)

  // Hops with ONLY opaque cap:* handles and NO causalEdges are still recognized as capability mints.
  const noEdges = extractRootViolationEdge(mintSubject({ ...finOpts, omitCausalEdges: true }))!
  assert.equal(noEdges.rootStepRouteTemplate, '/v1/tokens/mint')
  assert.equal(noEdges.acquiredCapabilityKind, null)

  // Mixed opaque + semantic labels keep only the semantic label; distinct semantic kinds stay separate.
  const mixed = extractRootViolationEdge(mintSubject({ ...finOpts, producedCaps: ['cap:hop_2:finTok', 'session_token'] }))!
  const otherKind = extractRootViolationEdge(mintSubject({ ...ownOpts, producedCaps: ['cap:h1:ownTok', 'api_key'] }))!
  assert.equal(mixed.acquiredCapabilityKind, 'session_token')
  assert.equal(otherKind.acquiredCapabilityKind, 'api_key')
  assert.equal(rootViolationEdgesEquivalent(mixed, otherKind, DEFAULT_DEDUP_POLICY), false, 'distinct semantic capability kinds stay separate')

  // Store chokepoint collapses the two scripts with different opaque handles into 1 canonical finding + blastRadius[].
  const ctx = await setup(t)
  const first = upsert(ctx, mintFinding(randomUUID(), finOpts, { cwe: 'CWE-840', category: 'business-logic-race', severity: 'critical' }))
  const second = upsert(ctx, mintFinding(randomUUID(), ownOpts, { cwe: 'CWE-639', category: 'broken-access-control', severity: 'high' }))
  assert.equal(second.id, first.id)
  assert.equal(chainRows(ctx.storage, ctx.run.id).length, 1)
  assert.deepEqual(blastOf(rowOf(ctx.storage, first.id).finding).map(e => [e.origin, e.method, e.routeTemplate]), [[API, 'GET', '/v1/invoices/:id']])
})

// ---------------------------------------------------------------------------------------------
// 2 & 3. Unauthenticated vs low-priv caller + same-tenant vs cross-tenant authority
// ---------------------------------------------------------------------------------------------

test('2/3: unauthenticated vs low-priv persona and finance vs owner in same tenant collapse; distinct tenants & distinct routes stay separate', async t => {
  const unauthFin: MintChainOpts = {
    chainId: 'unauth-fin',
    mintHopId: 'hop_2',
    termHopId: 'hop_3',
    producedCaps: ['cap:hop_2:finTok'],
    terminalMethod: 'POST',
    terminalPath: '/v1/payouts/99/approve',
    terminalVulnClass: 'business_logic',
    hopActors: { hop_2: UNAUTHENTICATED_HOP_ACTOR, hop_3: 'cap:hop_2:finTok' },
    hopPrincipals: { hop_3: 'principal:org_a:finance' },
    callerDenials: [{ principal: UNAUTHENTICATED_HOP_ACTOR, method: 'POST', route: '/v1/payouts/:id/approve' }],
  }
  const memberOwn: MintChainOpts = {
    chainId: 'member-own',
    mintHopId: 'h1',
    termHopId: 'h2',
    producedCaps: ['cap:h1:ownTok'],
    terminalMethod: 'GET',
    terminalPath: '/v1/org/secrets',
    terminalVulnClass: 'bola',
    hopActors: { h1: 'member_b', h2: 'cap:h1:ownTok' },
    hopPrincipals: { h1: 'principal:org_b:member', h2: 'principal:org_a:owner' },
    callerDenials: [{ principal: 'member_b', method: 'GET', route: '/v1/org/secrets' }],
  }
  const distinctTenant: MintChainOpts = {
    ...memberOwn,
    chainId: 'member-org-b',
    producedCaps: ['cap:h1:orgBTok'],
    terminalPath: '/v1/org-b/secrets',
    hopActors: { h1: 'member_b', h2: 'cap:h1:orgBTok' },
    hopPrincipals: { h1: 'principal:org_c:member', h2: 'principal:org_b:owner' },
    callerDenials: [{ principal: 'member_b', method: 'GET', route: '/v1/org-b/secrets' }],
  }
  const distinctRoute: MintChainOpts = {
    ...memberOwn,
    chainId: 'member-other-route',
    rootPath: '/v1/invites/redeem',
    terminalPath: '/v1/org/audit',
    callerDenials: [{ principal: 'member_b', method: 'GET', route: '/v1/org/audit' }],
  }

  const sUnauthFin = mintSubject(unauthFin)
  const sMemberOwn = mintSubject(memberOwn)
  const sDistinctTenant = mintSubject(distinctTenant)
  const sDistinctRoute = mintSubject(distinctRoute)

  // Same broken mint root: unauthenticated->org_a:finance == member_b->org_a:owner.
  assert.equal(rootViolationQuotientMatches(sUnauthFin, sMemberOwn, DEFAULT_DEDUP_POLICY), true)
  assert.equal(rootViolationQuotientMatches(sMemberOwn, sUnauthFin, DEFAULT_DEDUP_POLICY), true, 'symmetric')

  // Live frontier key canonicalizes role within target tenant while keeping distinct tenants separate.
  const kFin = rootViolationEdgeKey(extractRootViolationEdge(mintSubject({ ...memberOwn, hopPrincipals: { h1: 'principal:org_b:member', h2: 'principal:org_a:finance' } })))
  const kOwn = rootViolationEdgeKey(extractRootViolationEdge(sMemberOwn))
  const kOrgB = rootViolationEdgeKey(extractRootViolationEdge(sDistinctTenant))
  assert.ok(kFin && kFin === kOwn, 'same-tenant role variants share one frontier key')
  assert.notEqual(kOwn, kOrgB, 'distinct target tenants never share a frontier key')

  // Anti-over-collapse guards: distinct tenants & distinct routes stay SEPARATE.
  assert.equal(rootViolationQuotientMatches(sUnauthFin, sDistinctTenant, DEFAULT_DEDUP_POLICY), false, 'unauth org_a vs member_b org_b stay separate')
  assert.equal(rootViolationQuotientMatches(sMemberOwn, sDistinctTenant, DEFAULT_DEDUP_POLICY), false, 'org_a:owner vs org_b:owner stay separate')
  assert.equal(rootViolationQuotientMatches(sUnauthFin, sDistinctRoute, DEFAULT_DEDUP_POLICY), false, 'distinct rootStepRouteTemplate stay separate')
  assert.equal(rootViolationQuotientMatches(sMemberOwn, sDistinctRoute, DEFAULT_DEDUP_POLICY), false, 'distinct rootStepRouteTemplate stay separate')

  // Non-mint boundaries and unanchored credentialless edges stay strict.
  const baseEdge: RootViolationEdge = {
    origin: ORIGIN, rootStepMethod: 'POST', rootStepRouteTemplate: '/v1/tokens/mint',
    boundaryClass: 'acquired_capability_lineage', sourcePrincipal: UNAUTHENTICATED_HOP_ACTOR,
    targetAuthority: 'principal:org_a:finance', acquiredCapabilityKind: null, vulnFamily: null, identityEvidenceKey: null,
  }
  assert.equal(rootViolationEdgesEquivalent(baseEdge, { ...baseEdge, sourcePrincipal: 'member_b', targetAuthority: 'principal:org_a:owner' }, DEFAULT_DEDUP_POLICY), true)
  assert.equal(rootViolationEdgesEquivalent({ ...baseEdge, targetAuthority: null }, { ...baseEdge, sourcePrincipal: 'member_b', targetAuthority: null }, DEFAULT_DEDUP_POLICY), false, 'unanchored credentialless edge never matches')
  assert.equal(isAnchoredRootEdge({ ...baseEdge, targetAuthority: null }), false)
  for (const nonMint of ['authz_boundary', 'forged_principal', 'revoked_credential_reuse'] as const) {
    assert.equal(
      rootViolationEdgesEquivalent(
        { ...baseEdge, boundaryClass: nonMint },
        { ...baseEdge, boundaryClass: nonMint, sourcePrincipal: 'member_b' },
        DEFAULT_DEDUP_POLICY,
      ),
      false,
      `${nonMint} keeps unauthenticated vs authenticated distinct`,
    )
    assert.equal(
      rootViolationEdgesEquivalent(
        { ...baseEdge, boundaryClass: nonMint, sourcePrincipal: 'member_a' },
        { ...baseEdge, boundaryClass: nonMint, sourcePrincipal: 'member_b' },
        DEFAULT_DEDUP_POLICY,
      ),
      false,
      `${nonMint} keeps distinct authenticated personas distinct`,
    )
  }
  assert.equal(
    rootViolationEdgesEquivalent(
      { ...baseEdge, sourcePrincipal: 'viewer_a', targetAuthority: 'principal:org_a:owner' },
      { ...baseEdge, sourcePrincipal: 'member_b', targetAuthority: 'principal:org_a:owner' },
      DEFAULT_DEDUP_POLICY,
    ),
    true,
    'two distinct authenticated callers hitting the same host-anchored broken mint route & tenant collapse',
  )
  assert.equal(
    rootViolationEdgesEquivalent(
      { ...baseEdge, sourcePrincipal: 'viewer_a', targetAuthority: null },
      { ...baseEdge, sourcePrincipal: 'member_b', targetAuthority: null },
      DEFAULT_DEDUP_POLICY,
    ),
    true,
    'two distinct authenticated callers hitting the same broken mint route with null targetAuthority collapse',
  )
  assert.equal(
    rootViolationEdgesEquivalent(
      { ...baseEdge, sourcePrincipal: 'viewer_a', targetAuthority: 'principal:org_a:owner' },
      { ...baseEdge, sourcePrincipal: 'member_b', targetAuthority: 'principal:org_b:owner' },
      DEFAULT_DEDUP_POLICY,
    ),
    false,
    'distinct target tenants stay separate across callers on a mint route',
  )
  assert.equal(
    rootViolationEdgeKey({ ...baseEdge, sourcePrincipal: 'viewer_a', targetAuthority: 'principal:org_a:owner' }),
    rootViolationEdgeKey({ ...baseEdge, sourcePrincipal: 'member_b', targetAuthority: 'principal:org_a:finance' }),
    'host-anchored mint rootViolationEdgeKey omits sourcePrincipal so distinct callers share one canonical key',
  )
  assert.notEqual(
    rootViolationEdgeKey({ ...baseEdge, boundaryClass: 'authz_boundary', sourcePrincipal: 'viewer_a' }),
    rootViolationEdgeKey({ ...baseEdge, boundaryClass: 'authz_boundary', sourcePrincipal: 'member_b' }),
    'non-mint rootViolationEdgeKey retains sourcePrincipal',
  )

  // End-to-end store chokepoint: unauthFin + memberOwn collapse to 1, while distinctTenant & distinctRoute stay separate (3 total).
  const ctx = await setup(t)
  const f1 = upsert(ctx, mintFinding(randomUUID(), unauthFin, { cwe: 'CWE-840', category: 'business-logic-race', severity: 'critical' }))
  const f2 = upsert(ctx, mintFinding(randomUUID(), memberOwn, { cwe: 'CWE-639', category: 'broken-access-control', severity: 'high' }))
  const f3 = upsert(ctx, mintFinding(randomUUID(), distinctTenant, { cwe: 'CWE-639', category: 'broken-access-control', severity: 'high' }))
  const f4 = upsert(ctx, mintFinding(randomUUID(), distinctRoute, { cwe: 'CWE-639', category: 'broken-access-control', severity: 'high' }))
  assert.equal(f2.id, f1.id, 'unauth + low-priv on same mint root & tenant collapse')
  assert.notEqual(f3.id, f1.id, 'distinct target tenant stays separate')
  assert.notEqual(f4.id, f1.id, 'distinct root route stays separate')
  assert.equal(chainRows(ctx.storage, ctx.run.id).length, 3)
  assert.equal(chainFindingRootViolationKey(f1)?.includes('principal:org_a'), true)
  assert.deepEqual(blastOf(rowOf(ctx.storage, f1.id).finding).map(e => e.routeTemplate), ['/v1/org/secrets'])
})

// ---------------------------------------------------------------------------------------------
// 4. Post-upsert supersession threads `hopPrincipals` & `callerDenials`
// ---------------------------------------------------------------------------------------------

test('4: resolveCompositeSupersessionMatch threads hopPrincipals & callerDenials identically to the store chokepoint', () => {
  const exact = (a: UpstreamSupersessionEndpointLike, b: UpstreamSupersessionEndpointLike) =>
    a.origin === b.origin && a.method === b.method && a.normalizedEndpoint === b.normalizedEndpoint

  const unauthOpts: MintChainOpts = {
    chainId: 'sup-unauth',
    mintHopId: 'hop_2',
    termHopId: 'hop_3',
    producedCaps: ['cap:hop_2:finTok'],
    terminalMethod: 'POST',
    terminalPath: '/v1/payouts/5/approve',
    terminalVulnClass: 'business_logic',
    hopActors: { hop_2: UNAUTHENTICATED_HOP_ACTOR, hop_3: 'cap:hop_2:finTok' },
    hopPrincipals: { hop_3: 'principal:org_a:finance' },
    callerDenials: [{ principal: UNAUTHENTICATED_HOP_ACTOR, method: 'POST', route: '/v1/payouts/:id/approve' }],
  }
  const lowPrivOpts: MintChainOpts = {
    chainId: 'sup-lowpriv',
    mintHopId: 'h1',
    termHopId: 'h2',
    producedCaps: ['cap:h1:ownTok'],
    terminalMethod: 'GET',
    terminalPath: '/v1/invoices/9',
    terminalVulnClass: 'bola',
    hopActors: { h1: 'member_b', h2: 'cap:h1:ownTok' },
    hopPrincipals: { h1: 'principal:org_b:member', h2: 'principal:org_a:owner' },
    callerDenials: [{ principal: 'member_b', method: 'GET', route: '/v1/invoices/:id' }],
  }

  const base = {
    incomingReceipt: mintReceipt(lowPrivOpts) as never,
    incomingOrigin: ORIGIN,
    incomingTerminalEndpoint: 'GET /v1/invoices/9',
    incomingUpstreamNonGeneric: [] as UpstreamSupersessionEndpointLike[],
    incomingVulnClass: 'bola',
    incomingCwe: 'CWE-639',
    incomingHopActors: lowPrivOpts.hopActors,
    earlierCompReceipt: mintReceipt(unauthOpts) as never,
    earlierOrigin: ORIGIN,
    earlierTerminalEndpoint: 'POST /v1/payouts/5/approve',
    earlierEndpoints: [] as UpstreamSupersessionEndpointLike[],
    earlierVulnClass: 'business_logic',
    earlierCwe: 'CWE-840',
    earlierHopActors: unauthOpts.hopActors,
    endpointsMatchExact: exact,
  }

  // Without hopPrincipals, the unauthenticated earlier edge is unanchored -> no supersession.
  assert.equal(resolveCompositeSupersessionMatch(base).direction, 'none')

  // With hopPrincipals & callerDenials threaded -> collapses, and POST mutation outranks GET read.
  const matched = resolveCompositeSupersessionMatch({
    ...base,
    incomingCallerDenials: lowPrivOpts.callerDenials,
    earlierCallerDenials: unauthOpts.callerDenials,
    incomingHopPrincipals: lowPrivOpts.hopPrincipals,
    earlierHopPrincipals: unauthOpts.hopPrincipals,
  })
  assert.equal(matched.direction, 'earlier_supersedes_incoming')
  assert.equal(matched.rootViolationQuotient, true)

  // Distinct target tenant (org_b vs org_a) -> rejected cleanly.
  const distinct = resolveCompositeSupersessionMatch({
    ...base,
    incomingCallerDenials: lowPrivOpts.callerDenials,
    earlierCallerDenials: unauthOpts.callerDenials,
    incomingHopPrincipals: { h1: 'principal:org_c:member', h2: 'principal:org_b:owner' },
    earlierHopPrincipals: unauthOpts.hopPrincipals,
  })
  assert.equal(distinct.direction, 'none')
})

test('4: ExecVerifier.supersedeUpstreamCompositeFindings threads hopPrincipals & callerDenials and rolls up blastRadius[]', async t => {
  const ctx = await setup(t)
  const unauthPrimaryOpts: MintChainOpts = {
    chainId: 'ver-unauth-primary',
    mintHopId: 'hop_2',
    termHopId: 'hop_3',
    producedCaps: ['cap:hop_2:finTok'],
    terminalMethod: 'POST',
    terminalPath: '/v1/payouts/77/approve',
    terminalVulnClass: 'business_logic',
    hopActors: { hop_2: UNAUTHENTICATED_HOP_ACTOR, hop_3: 'cap:hop_2:finTok' },
    hopPrincipals: { hop_3: 'principal:org_a:finance' },
    callerDenials: [{ principal: UNAUTHENTICATED_HOP_ACTOR, method: 'POST', route: '/v1/payouts/:id/approve' }],
  }
  const lowPrivLateralOpts: MintChainOpts = {
    chainId: 'ver-member-lateral',
    mintHopId: 'h1',
    termHopId: 'h2',
    producedCaps: ['cap:h1:ownTok'],
    terminalOrigin: API,
    terminalMethod: 'GET',
    terminalPath: '/v1/invoices/12',
    terminalVulnClass: 'bola',
    hopActors: { h1: 'member_b', h2: 'cap:h1:ownTok' },
    hopPrincipals: { h1: 'principal:org_b:member', h2: 'principal:org_a:owner' },
    callerDenials: [{ principal: 'member_b', method: 'GET', route: '/v1/invoices/:id' }],
  }
  const otherTenantOpts: MintChainOpts = {
    ...lowPrivLateralOpts,
    chainId: 'ver-org-b',
    producedCaps: ['cap:h1:orgBTok'],
    terminalPath: '/v1/org-b/invoices/12',
    hopActors: { h1: 'member_b', h2: 'cap:h1:orgBTok' },
    hopPrincipals: { h1: 'principal:org_c:member', h2: 'principal:org_b:owner' },
    callerDenials: [{ principal: 'member_b', method: 'GET', route: '/v1/org-b/invoices/:id' }],
  }

  // Seed separate rows (as when a lateral arrived held and was later confirmed in place).
  const primary = upsert(ctx, mintFinding(randomUUID(), unauthPrimaryOpts, { cwe: 'CWE-840', category: 'business-logic-race', severity: 'critical' }))
  const lateral = upsert(ctx, mintFinding(randomUUID(), lowPrivLateralOpts, { cwe: 'CWE-639', category: 'broken-access-control', severity: 'high' }, 'needs_review'))
  const otherTenant = upsert(ctx, mintFinding(randomUUID(), otherTenantOpts, { cwe: 'CWE-639', category: 'broken-access-control', severity: 'high' }))
  assert.notEqual(lateral.id, primary.id)
  assert.notEqual(otherTenant.id, primary.id)
  ctx.storage.updateProposedFinding(ctx.run, lateral.id, { finding: { status: 'confirmed' } })

  // Verify the exported finding-level extractors read the persisted facts cleanly.
  assert.deepEqual(chainFindingHopPrincipals(rowOf(ctx.storage, primary.id).finding), unauthPrimaryOpts.hopPrincipals)
  assert.deepEqual(chainFindingCallerDenials(rowOf(ctx.storage, primary.id).finding), unauthPrimaryOpts.callerDenials)
  assert.equal(classifyRootViolationQuotientPair(rowOf(ctx.storage, lateral.id).finding, rowOf(ctx.storage, primary.id).finding), 'lateral')

  const verifier = makeVerifier(ctx.storage)
  const supersede = (verifier as unknown as { supersedeUpstreamCompositeFindings: Supersede }).supersedeUpstreamCompositeFindings.bind(verifier)
  const latReceipt = mintReceipt(lowPrivLateralOpts)
  supersede(ctx.run, lateral.id, latReceipt, hostExchangesFor(latReceipt, 'member_b'), { terminalOrigin: API, terminalEndpoint: 'GET /v1/invoices/12' })

  assert.equal(rowOf(ctx.storage, lateral.id).supersededByFindingId, primary.id, 'unauth POST primary supersedes low-priv GET lateral via threaded hopPrincipals + callerDenials')
  assert.equal(rowOf(ctx.storage, otherTenant.id).supersededByFindingId ?? null, null, 'distinct target tenant is never superseded')
  assert.deepEqual(blastOf(rowOf(ctx.storage, primary.id).finding).map(e => [e.origin, e.method, e.routeTemplate]), [[API, 'GET', '/v1/invoices/:id']])
})

// ---------------------------------------------------------------------------------------------
// 5. Stream J Fix 4: R3-iii Cross-Principal Mint-Root Denial Equivalence
// ---------------------------------------------------------------------------------------------

test('5: R3-iii accepts unauthenticated auth-denial witness on value_binding lineage for authenticated mint caller, collapsing multi-mint chains cleanly while keeping non-mint & distinct tenants strict', async t => {
  const mkMultiMintReceipt = (chainId: string, secondaryMintPath: string, terminalMethod: string, terminalPath: string, cap1: string, cap2: string): CompositeProofReceipt => ({
    chainId,
    terminalVulnClass: terminalMethod === 'POST' ? 'business_logic' : 'bola',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'h1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/invites/resolve' },
        exchangeIds: [`${chainId}-h1`], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'minted tenant capability', producedCapabilities: [cap1], consumedCapabilities: [],
      },
      {
        hopId: 'h2', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: secondaryMintPath },
        exchangeIds: [`${chainId}-h2`], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'derived secondary capability', producedCapabilities: [cap2], consumedCapabilities: [cap1],
      },
      {
        hopId: 'h3', surface: 'http', target: { origin: ORIGIN, method: terminalMethod, pathAndQuery: terminalPath },
        exchangeIds: [`${chainId}-h3`], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'terminal effect', producedCapabilities: [], consumedCapabilities: [cap2],
      },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: cap1 },
      { kind: 'value_binding', fromHopId: 'h2', toHopId: 'h3', capabilityHandle: cap2 },
    ],
    terminalImpact: {
      terminalHopId: 'h3', claimedImpact: 'Verified.', summary: 'Verified.',
      terminalExchangeId: `${chainId}-h3`, preChainControlExchangeIds: [], postChainReadbackExchangeIds: [],
    },
  } as CompositeProofReceipt)

  // Chain A (58b942fb pattern): authenticated caller member_b on h1, pre-chain control denial recorded as 'unauthenticated' on h3
  const recA = mkMultiMintReceipt('chain-58b942fb', '/v1/payouts/77/sign', 'POST', '/v1/payouts/77/approve', 'cap:h1:tokA', 'cap:h2:sigA')
  const actorsA = { h1: 'member_b', h2: 'cap:h1:tokA', h3: 'cap:h2:sigA' }
  const denialsA: CallerDenial[] = [{ principal: UNAUTHENTICATED_HOP_ACTOR, method: 'POST', route: '/v1/payouts/:id/approve' }]
  const principalsA: HopPrincipalMap = { h1: 'principal:org_b:member', h3: 'principal:org_a:finance' }

  // Chain B (baa06472 pattern): unauthenticated caller on same h1 mint root, unauthenticated denial on different downstream terminal
  const recB = mkMultiMintReceipt('chain-baa06472', '/v1/exports/12/url', 'GET', '/v1/invoices/12', 'cap:h1:tokB', 'cap:h2:urlB')
  const actorsB = { h1: UNAUTHENTICATED_HOP_ACTOR, h2: 'cap:h1:tokB', h3: 'cap:h2:urlB' }
  const denialsB: CallerDenial[] = [{ principal: UNAUTHENTICATED_HOP_ACTOR, method: 'GET', route: '/v1/invoices/:id' }]
  const principalsB: HopPrincipalMap = { h3: 'principal:org_a:owner' }

  // R3-iii selects h1 (/v1/invites/resolve) for Chain A despite caller='member_b' and denial.principal='unauthenticated'
  assert.equal(selectPersonaRootMintHop(recA, actorsA, denialsA)?.hopId, 'h1', 'R3-iii accepts unauthenticated denial on value_binding lineage')
  assert.equal(selectPersonaRootMintHop(recB, actorsB, denialsB)?.hopId, 'h1')

  // Negative guards: another authenticated persona denied OR off-lineage unauthenticated denial STILL rejected!
  assert.equal(selectPersonaRootMintHop(recA, actorsA, [{ principal: 'viewer_c', method: 'POST', route: '/v1/payouts/:id/approve' }]), null, 'different authenticated persona denial rejected')
  assert.equal(selectPersonaRootMintHop(recA, actorsA, [{ principal: UNAUTHENTICATED_HOP_ACTOR, method: 'GET', route: '/v1/unrelated' }]), null, 'off-lineage unauthenticated denial rejected')

  const subjA: RootMintSubject = { origin: ORIGIN, method: 'POST', endpoint: '/v1/payouts/77/approve', vulnClass: 'business_logic', compositeReceipt: recA, hopActors: actorsA, hopPrincipals: principalsA, callerDenials: denialsA }
  const subjB: RootMintSubject = { origin: ORIGIN, method: 'GET', endpoint: '/v1/invoices/12', vulnClass: 'bola', compositeReceipt: recB, hopActors: actorsB, hopPrincipals: principalsB, callerDenials: denialsB }
  const subjOtherTenant: RootMintSubject = { ...subjB, hopPrincipals: { h3: 'principal:org_b:owner' } }

  assert.equal(extractRootViolationEdge(subjA)?.rootStepRouteTemplate, '/v1/invites/resolve')
  assert.equal(extractRootViolationEdge(subjB)?.rootStepRouteTemplate, '/v1/invites/resolve')
  assert.equal(rootViolationQuotientMatches(subjA, subjB, DEFAULT_DEDUP_POLICY), true, 'Chain A and Chain B collapse into 1 root finding')
  assert.equal(rootViolationQuotientMatches(subjA, subjOtherTenant, DEFAULT_DEDUP_POLICY), false, 'distinct target tenant stays strictly separate')

  // End-to-end store chokepoint collapses Chain A + Chain B into 1 finding with blastRadius[] rolled up, keeping org_b separate
  const ctx = await setup(t)
  const mkRow = (id: string, s: RootMintSubject, cwe: string, sev: Finding['severity']): EvidenceFinding => ({
    id, origin: ORIGIN, title: `chain ${id}`, status: 'confirmed', severity: sev, category: 'broken-access-control', cwe,
    reason: `${id} reason`, remediation: 'Enforce authorization on invite resolution.', confidence: 'high',
    evidenceIds: [`ev-${id}`], exchangeIds: [], scopeRevision: 1, findingKind: 'multi_step_chain', fingerprintHash: `fp-${id}`,
    evidence: { compositeReceipt: s.compositeReceipt, hopActors: s.hopActors, hopPrincipals: s.hopPrincipals, callerDenials: s.callerDenials, terminalEndpoint: `${s.method} ${s.endpoint}`, hopCount: 3, multiStepChain: true },
  } as EvidenceFinding)

  const fA = upsert(ctx, mkRow(randomUUID(), subjA, 'CWE-840', 'critical'))
  const fB = upsert(ctx, mkRow(randomUUID(), subjB, 'CWE-639', 'high'))
  const fOther = upsert(ctx, mkRow(randomUUID(), subjOtherTenant, 'CWE-639', 'high'))
  assert.equal(fB.id, fA.id, '58b942fb and baa06472 collapse cleanly into 1 canonical root finding')
  assert.notEqual(fOther.id, fA.id, 'distinct target tenant stays separate')
  assert.equal(chainRows(ctx.storage, ctx.run.id).length, 2)
  assert.deepEqual(blastOf(rowOf(ctx.storage, fA.id).finding).map(e => e.routeTemplate), ['/v1/invoices/:id'])
})
