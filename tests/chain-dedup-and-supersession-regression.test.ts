/**
 * Composite chain dedup, supersession, and race-chain promotion regression suite.
 *
 * Consolidates the former per-fix files for opaque capability-handle / persona mint dedup, root-hop
 * quotient wiring in the composite store, and 1-hop race-chain causal setup promotion plus its
 * telemetry. Each former file lives in its own `describe` block with its original cases and
 * assertions unchanged.
 */

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { COMPOSITE_PROOF_CALL_RE } from '../scripts/benchmark-multihop.ts'
import { newProject, newRun } from '../src/domain.ts'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { resetRunCustodyBudgets } from '../src/server/boundary/custody/derived.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { CompositeProofReceipt, HostSignedTranscript } from '../src/server/composite-receipt.ts'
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
} from '../src/server/core/dedup/index.ts'
import type {
  BlastRadiusImpact,
  CallerDenial,
  HopPrincipalMap,
  RootMintSubject,
  RootViolationEdge,
  UpstreamSupersessionEndpointLike,
} from '../src/server/core/dedup/index.ts'
import { resolveProofChainShape } from '../src/server/oracle-spec.ts'
import { dispatchFrontierWave } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { ExecBoardManager } from '../src/server/orchestration/frontier/exec-board.ts'
import type { ExecBoardHost } from '../src/server/orchestration/frontier/exec-board.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { findings as findingsTable } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { ExecVerifier } from '../src/server/verify/inline/exec-verify.ts'
import type { ExecVerifyHost } from '../src/server/verify/inline/exec-verify.ts'
import {
  VERIFY_NONCE_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import type { AgentScriptProofResult, V8CompositeProofBundle } from '../src/server/verify/script/agent-script-proof.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeLabGrant, setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/fix-p2-handle-and-mint-dedup.test.ts.
describe('capability handle and persona mint dedup', () => {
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
})

// Consolidated from tests/fix-p2-quotient-wiring.test.ts.
describe('root-hop quotient wiring', () => {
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
})

// Consolidated from tests/fix-race-chain-and-telemetry.test.ts.
describe('race-chain setup promotion and telemetry', () => {
  /**
   * Fast hermetic guards for three defensive-verification fixes:
   *   1. kovo_verify ChainBuilder: a 1-hop ch.race / ch.raceBurst terminal promotes prior in-script 2xx
   *      setup mutations (sent outside ch.hop) into upstream hops ONLY when a concrete identifier they
   *      returned appears in a later hop's request path — linked with host-verifiable sha256
   *      value_binding edges and checked end-to-end against the real host composite verifier.
   *      Unrelated / read-only / non-2xx / control / cross-persona traffic is never promoted.
   *   2. upsertChainFinding keeps a caller-provided findingKind and does not stamp single-hop proof
   *      shapes (resolveProofChainShape: multiStepChain=false, hopCount<2) as multi_step_chain.
   *   3. benchmark-multihop telemetry counts ChainBuilder v2 `.prove(` calls as composite proofs.
   */

  const ENTITY = 'ord-99'
  const sha = (v: string) => createHash('sha256').update(v).digest('hex')

  function sendJson(res: ServerResponse, status: number, payload: unknown): void {
    const body = JSON.stringify(payload)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
    res.end(body)
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    return Buffer.concat(chunks).toString('utf8')
  }

  function persona(id: string, origin: string): ResolvedPersona {
    const secret = `${id}-race-chain-session-secret`
    return {
      id, handle: id, roleLabel: 'member (tenant-a)', originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization',
      secret, canaryMarkers: [], session: { headerType: 'bearer', value: secret, adapterUsed: 'static' },
    }
  }

  function makeGrant(origin: string, port: number): Grant {
    return {
      origin,
      canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
      audit: () => undefined,
      allowLocalLab: true,
      allowedPorts: [port],
      maxRpsPerOrigin: 300,
      tier: 3,
      isStateChangeApproved: () => true,
      personas: new Map([['member_a', persona('member_a', origin)], ['member_b', persona('member_b', origin)]]),
      secrets: [],
    }
  }

  /** Synthetic benign order ledger: setup routes mint/echo the order id; settle-race has a non-atomic TOCTOU check. */
  async function startFixture(t: TestContext, runId: string): Promise<VerifyContext> {
    resetRunCustodyBudgets(runId)
    t.after(() => resetRunCustodyBudgets(runId))
    const paidAmount = 100
    let refundedTotal = 0
    const httpServer = createServer(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1')
      const m = req.method ?? 'GET'
      if (u.pathname === '/v1/orders' && m === 'POST') return sendJson(res, 201, { id: ENTITY, status: 'pending' })
      if (u.pathname === '/v1/other' && m === 'POST') return sendJson(res, 201, { id: 'oth-555', status: 'created' })
      if (u.pathname === `/v1/orders/${ENTITY}` && m === 'GET') return sendJson(res, 200, { orderId: ENTITY, paidAmount, refundedTotal })
      if (u.pathname === `/v1/orders/${ENTITY}/reject`) return sendJson(res, 409, { id: ENTITY, error: 'conflict' })
      if (u.pathname === `/v1/orders/${ENTITY}/settle-race` && m === 'POST') {
        const snapshot = refundedTotal
        const body = JSON.parse((await readBody(req)) || '{}') as { amount?: number }
        const amt = Number(body.amount ?? 60)
        await new Promise(r => setTimeout(r, 25))
        if (snapshot + amt <= paidAmount) { refundedTotal += amt; return sendJson(res, 200, { ok: true, refunded: amt, refundedTotal }) }
        return sendJson(res, 409, { error: 'over_refund' })
      }
      if (u.pathname.startsWith(`/v1/orders/${ENTITY}/`) && (m === 'PATCH' || m === 'POST')) return sendJson(res, 200, { order: { id: ENTITY, step: u.pathname.split('/').pop() } })
      return sendJson(res, 404, { error: 'not_found' })
    }).listen(0, '127.0.0.1')
    t.after(() => new Promise<void>(r => { httpServer.closeAllConnections(); httpServer.close(() => r()) }))
    await once(httpServer, 'listening')
    const port = (httpServer.address() as AddressInfo).port
    const origin = `http://127.0.0.1:${port}`
    const server = new VerifyRpcServer({
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant: makeGrant(origin, port), runId, assignmentId: `asg-${runId}`, targetOrigins: [origin], maxSealsPerExchange: 40,
    })
    await server.start()
    t.after(() => server.close())
    const env = withEnv({
      [VERIFY_RPC_SOCKET_ENV]: server.socketPath,
      [VERIFY_RPC_TOKEN_ENV]: join(server.hostDir, 'token'),
      [VERIFY_RPC_CONTEXT_ENV]: join(server.hostDir, 'context.json'),
      [VERIFY_NONCE_ENV]: server.nonce,
    })
    t.after(() => env[Symbol.dispose]())
    return new VerifyContext()
  }

  const AS = { as: 'member_a' } as const
  const raceOpts = { request: { method: 'POST', path: `/v1/orders/${ENTITY}/settle-race`, as: 'member_a', body: { amount: 60 } }, count: 3 }

  test('Fix 1: 1-hop ch.race promotes causal in-script setup mutations and the host verifier confirms the 3-hop chain', async t => {
    const ctx = await startFixture(t, 'run-race-setup-promote')
    const created = await ctx.http_send('POST /v1/orders', { ...AS, body: { sku: 'benign-canary' } })
    const rebound = await ctx.http_send(`PATCH /v1/orders/${ENTITY}/rebind`, { ...AS, body: { bind: true } })
    assert.equal(created.status, 201)
    assert.equal(rebound.status, 200)
    const ch = ctx.chain('race-setup-promote', 'economic_conservation')
    const base = await ch.control(`GET /v1/orders/${ENTITY}`, AS)
    const burst = await ch.race(raceOpts)
    const fin = await ch.readback(`GET /v1/orders/${ENTITY}`, AS)
    assert.ok((fin.json as { refundedTotal: number }).refundedTotal > 100, 'fixture must exhibit the concurrent over-settlement')

    const built = ch.build({ claimedImpact: 'Concurrent settlement exceeded the paid amount.' })
    assert.deepEqual(built.hops.map(h => h.hopId), ['setup_1', 'setup_2', 'hop_1'])
    assert.deepEqual(built.hops.map(h => h.exchangeIds), [[created.exchangeId], [rebound.exchangeId], burst.results.map(r => r.exchangeId)])
    assert.deepEqual(built.causalEdges, [
      { kind: 'value_binding', fromHopId: 'setup_1', toHopId: 'setup_2', valueDigest: sha(ENTITY), sourceExchangeId: created.exchangeId, targetExchangeId: rebound.exchangeId },
      { kind: 'value_binding', fromHopId: 'setup_2', toHopId: 'hop_1', valueDigest: sha(ENTITY), sourceExchangeId: rebound.exchangeId },
    ])
    assert.equal(built.terminalImpact.terminalHopId, 'hop_1')
    assert.deepEqual(built.terminalImpact.oracleInput, {
      baselineReadbackExchangeId: base.exchangeId, finalReadbackExchangeId: fin.exchangeId, actionExchangeIds: burst.results.map(r => r.exchangeId),
    })
    // Idempotent: build twice, then prove — promotion never accumulates.
    assert.deepEqual(ch.build({ claimedImpact: 'x' }).hops.map(h => h.hopId), ['setup_1', 'setup_2', 'hop_1'])

    const proved = await ch.prove({ claimedImpact: 'Concurrent settlement exceeded the paid amount.' })
    assert.equal(proved.confirmed, true, `host verifier must confirm the promoted chain: ${proved.reason}`)
    assert.equal(proved.hopCount, 3)
    assert.equal(resolveProofChainShape({ receipt: { hops: built.hops }, verification: { confirmed: proved.confirmed } }).multiStepChain, true)
  })

  test('Fix 1: more than 4 causal setup mutations are capped at 4 (clean-session root + 3 nearest the race), in chronological order', async t => {
    const ctx = await startFixture(t, 'run-race-setup-cap')
    const muts = [await ctx.http_send('POST /v1/orders', AS)]
    for (let i = 1; i <= 5; i++) muts.push(await ctx.http_send(`PATCH /v1/orders/${ENTITY}/adjust-${i}`, AS))
    const ch = ctx.chain('race-setup-cap', 'economic_conservation')
    await ch.control(`GET /v1/orders/${ENTITY}`, AS)
    await ch.race(raceOpts)
    await ch.readback(`GET /v1/orders/${ENTITY}`, AS)
    const built = ch.build()
    assert.equal(built.hops.length, 5)
    assert.deepEqual(built.hops.slice(0, 4).map(h => h.exchangeIds?.[0]), [muts[0], ...muts.slice(3)].map(m => m!.exchangeId))
    assert.equal(built.causalEdges?.length, 4)
    const proved = await ch.prove()
    assert.equal(proved.confirmed, true, proved.reason)
    assert.equal(proved.hopCount, 5)
  })

  test('Fix 1 (no fabrication): unrelated, read-only, non-2xx, control, cross-persona, and post-race traffic is never promoted', async t => {
    const ctx = await startFixture(t, 'run-race-setup-negative')
    // Zero prior mutations stays a 1-hop race.
    const ch0 = ctx.chain('race-none', 'economic_conservation')
    await ch0.race(raceOpts)
    const b0 = ch0.build()
    assert.deepEqual(b0.hops.map(h => h.hopId), ['hop_1'])
    assert.deepEqual(b0.causalEdges, [])

    await ctx.http_send('POST /v1/other', AS) // different entity id, never referenced by the race path
    await ctx.http_send(`GET /v1/orders/${ENTITY}`, AS) // read-only
    await ctx.http_send(`POST /v1/orders/${ENTITY}/reject`, AS) // 409 mutation
    await ctx.http_send(`PATCH /v1/orders/${ENTITY}/rebind`, { ...AS, role: 'control' }) // control arm
    await ctx.http_send(`PATCH /v1/orders/${ENTITY}/rebind`, { as: 'member_b' }) // different actor than the race
    const ch = ctx.chain('race-unrelated', 'economic_conservation')
    await ch.race(raceOpts)
    await ctx.http_send(`PATCH /v1/orders/${ENTITY}/after`, AS) // after the race: not causal setup
    const b1 = ch.build()
    assert.deepEqual(b1.hops.map(h => h.hopId), ['hop_1'])
    assert.deepEqual(b1.causalEdges, [])
  })

  test('Fix 1 (no fabrication): an earlier unlinkable mutation on the same entity blocks promotion (no dirty-session root)', async t => {
    const ctx = await startFixture(t, 'run-race-setup-dirty-root')
    await ctx.http_send(`PATCH /v1/orders/${ENTITY}/rebind`, { as: 'member_b' }) // touches the entity under another actor
    await ctx.http_send(`PATCH /v1/orders/${ENTITY}/rebind`, AS) // linkable, but not the first mutation of the entity
    const ch = ctx.chain('race-dirty-root', 'economic_conservation')
    await ch.race(raceOpts)
    assert.deepEqual(ch.build().hops.map(h => h.hopId), ['hop_1'])
  })

  test('Fix 1: chains that are already multi-hop are never altered by setup promotion', async t => {
    const ctx = await startFixture(t, 'run-race-setup-multihop')
    await ctx.http_send('POST /v1/orders', AS)
    const ch = ctx.chain('race-multihop', 'economic_conservation')
    await ch.step(`PATCH /v1/orders/${ENTITY}/rebind`, AS)
    await ch.race(raceOpts)
    const built = ch.build()
    assert.deepEqual(built.hops.map(h => h.hopId), ['hop_1', 'hop_2'])
    assert.ok(!built.hops.some(h => h.hopId.startsWith('setup_')))
  })

  function setupStore(t: TestContext) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-race-chain-kind-'))
    const store = new Store(dir)
    t.after(() => { try { store.close() } catch { /* already closed */ } rmSync(dir, { recursive: true, force: true }) })
    const origin = 'https://kind.example.test'
    const proj = store.createProject(newProject.parse({ requestId: randomUUID(), name: 'Kind App', environment: 'public', seeds: [origin] }))
    const created = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: proj.id, goal: 'Assess Kind App', capabilityTier: 1 }))
    store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
    const discovered = store.run(created.id)
    store.command({ requestId: randomUUID(), runId: created.id, action: 'scope', assetIds: discovered.candidates.map(c => c.id), expectedScopeRevision: discovered.scopeRevision, consent: true, saveProject: true, capabilityTier: 1 })
    const run = store.run(created.id)
    const asset = run.candidates[0]!
    const worker = store.makeWorker(run, 'investigation', asset, 'Kind Worker', 'Verify controls')
    const spec = (title: string) => store.createReplaySpec(run, worker, randomUUID(), {
      version: 1, kind: 'http_chain', origin, title, category: 'broken-access-control', cwe: 'CWE-639', severity: 'high', severityRationale: 'r', impact: 'i', remediation: 'm', recheckInstructions: 'replay', assertionsJq: '.status == 200', spaCatchallControl: false,
      steps: [{ id: 'probe-1', role: 'probe', description: 'probe', request: { origin, method: 'GET', pathAndQuery: '/api/items/1', followRedirects: false } }],
    } as never, [origin])
    const finding = (title: string, extra: Partial<Finding> & { evidence?: Record<string, unknown> } = {}): Finding => ({
      id: randomUUID(), origin, title, status: 'needs_review', severity: 'high', category: 'broken-access-control', cwe: 'CWE-639', reason: 'r', remediation: 'm', evidenceIds: [], scopeRevision: run.scopeRevision, ...extra,
    } as Finding)
    return { store, run, asset, origin, spec, finding }
  }

  test('Fix 2: upsertChainFinding accepts kind-less single-hop proof shapes and preserves explicit/legacy multi_step_chain', t => {
    const { store, run, asset, origin, spec, finding } = setupStore(t)
    const singleShape = resolveProofChainShape({ receipt: { hops: [{}] }, verification: { confirmed: true } })
    assert.equal(singleShape.findingKind, undefined)
    // Single-hop proof (exec-verify leaves findingKind undefined and records the shape in evidence).
    const single = finding('Single-hop proof', { evidence: { hopCount: singleShape.hopCount, multiStepChain: singleShape.multiStepChain } })
    const s1 = spec('single')
    store.upsertChainFinding(run, asset.id, single, s1.id, [origin])
    const updated = store.upsertChainFinding(run, asset.id, { ...single, reason: 'r2' }, s1.id, [origin])
    assert.equal(updated.reason, 'r2')
    const rawJson = (id: string) => JSON.parse((store.client.prepare('SELECT finding FROM findings WHERE id = ?').get(id) as { finding: string }).finding) as Finding

    // Explicit multi-hop proof keeps its kind.
    const multiShape = resolveProofChainShape({ receipt: { hops: [{}, {}] }, verification: { confirmed: true } })
    const multi = finding('Multi-hop proof', { findingKind: multiShape.findingKind, evidence: { hopCount: multiShape.hopCount, multiStepChain: true } })
    const m1 = spec('multi')
    assert.equal(store.upsertChainFinding(run, asset.id, multi, m1.id, [origin]).findingKind, 'multi_step_chain')
    assert.equal(store.upsertChainFinding(run, asset.id, { ...multi, reason: 'r2' }, m1.id, [origin]).findingKind, 'multi_step_chain')

    // Legacy chain callers (no findingKind, no chain-shape evidence) still default to multi_step_chain.
    const legacy = finding('Legacy chain')
    const l1 = spec('legacy')
    assert.equal(store.upsertChainFinding(run, asset.id, legacy, l1.id, [origin]).findingKind, 'multi_step_chain')
    assert.equal(store.upsertChainFinding(run, asset.id, { ...legacy, reason: 'r2' }, l1.id, [origin]).findingKind, 'multi_step_chain')
    assert.equal(rawJson(legacy.id).findingKind, 'multi_step_chain')
  })

  test('Fix 3: composite-proof telemetry pattern counts prove_composite(, proveComposite(, composite.verify, and ChainBuilder .prove(', () => {
    const count = (text: string) => text.match(COMPOSITE_PROOF_CALL_RE)?.length ?? 0
    assert.equal(count('await ctx.prove_composite(r)'), 1)
    assert.equal(count('await ctx.proveComposite(r)'), 1)
    assert.equal(count(`callRpc('composite.verify', norm)`), 1)
    assert.equal(count('const res = await ch.prove({ claimedImpact: "x" })'), 1)
    assert.equal(count('await chain\n  .prove()'), 1)
    assert.equal(count('ctx.prove_composite(a); ctx.proveComposite(b); "composite.verify"; ch.prove(); ch2 . prove ()'), 5)
    assert.equal(count('ctx.prove_idor(x); approve(); ch.proveIt(); improve()'), 0)
  })
})
