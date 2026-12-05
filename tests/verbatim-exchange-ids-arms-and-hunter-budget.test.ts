/**
 * C17 Phase 1B — verbatim host exchange ids + `arm` preservation + un-caged hunters + exact kernel rejection feedback.
 *
 *   1. `http_send` records the broker's host exchange id VERBATIM (no `ex_N` re-mint) and threads it to the verifier.
 *   2. `setup` / `control` arm exchanges are never auto-verify terminals; the arm is recorded on the engine exchange.
 *   3. An untagged home-tenant owner (arm-only persona) `http_send` is auto-tagged `setup` — never PRINCIPAL_SCOPE_DENIED.
 *   4. Negative-knowledge / read-dedup hits are advisory (`previouslySeenStatus`), never a wire blocker.
 *   5. `verify_chain` rejections surface the exact kernel `failureCode` + `rejectedBy` + redacted response preview.
 *   6. Hunter live `http_send` calls never feed the lead-quiet window; there is no default hunter budget-share cap.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { CompiledReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import {
  resolveHunterBudgetShare,
  runMultiLensHunters,
} from '../src/server/engine/multi-lens-hunters.ts'
import {
  runOption7V9Engine,
  type ArmScopedPrincipalPolicy,
  type EngineHttpRequest,
  type EngineHttpResponse,
  type InvestigatorAction,
  type Option7EngineDeps,
} from '../src/server/engine/option7-coordinator.ts'
import {
  matchHostExchangeIds,
  selectAutoVerifyCandidates,
  type AutoVerifyExchangeView,
  type DerivedScriptRecordedExchange,
} from '../src/server/engine/option7-helpers.ts'
import { normalizePathTemplate } from '../src/server/engine/negative-knowledge.ts'
import { withRecordedTranscriptAdjudication } from '../src/server/engine/option7-tools.ts'
import { boundedRejectPreview } from '../src/server/engine/option7-reject-feedback.ts'
import {
  OPTION7_RECORDED_ADJUDICATION_MAX_CANDIDATES,
  OPTION7_REJECT_PREVIEW_CHARS,
} from '../src/server/run-safety-budgets.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import { SpendController } from '../src/server/engine/spend-controller.ts'
import { pinToWaveAsset } from './helpers/wave-asset-driver.ts'

const ORIGIN = 'http://127.0.0.1:4717'
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction
const gp = (
  id: string,
  tenantId: string,
  role: string,
  privilegeTier: GridPrincipal['privilegeTier'],
): GridPrincipal => ({ id, tenantId, role, privilegeTier, authState: 'active', multiTenant: false })
const SCOPE: ArmScopedPrincipalPolicy = {
  allowedPrincipalIds: ['anon', 'org_a_member', 'org_b_owner'],
  armOnlyPrincipalIds: ['org_a_owner'],
  policyName: 'v9-live-run-scope',
  stage: 'option7',
}
const PREVIEW = '{"tenant":"org-a","items":[]}'

test('engine: verbatim host ids, setup auto-tag, advisory dedup, and exact kernel rejection feedback', async () => {
  const wire: EngineHttpRequest[] = [],
    results: Record<string, unknown>[] = [],
    verifierHints: Array<Record<string, unknown> | undefined> = []
  const script: Record<number, InvestigatorAction[]> = {
    1: [
      act({
        tool: 'http_send',
        principalId: 'org_a_member',
        origin: ORIGIN,
        method: 'GET',
        path: '/api/tasks/1',
      }),
    ],
    2: [
      act({
        tool: 'http_send',
        principalId: 'org_a_member',
        origin: ORIGIN,
        method: 'GET',
        path: '/api/tasks/1',
      }),
    ],
    3: [
      act({
        tool: 'http_send',
        principalId: 'org_a_owner',
        origin: ORIGIN,
        method: 'POST',
        path: '/api/tasks',
        body: '{"title":"victim"}',
      }),
    ],
    4: [
      act({
        tool: 'verify_chain',
        terminalExchangeId: 'hx-1',
        oracle: 'tenancy_canary',
        mode: 'read',
      }),
    ],
  }
  await runOption7V9Engine({
    leadMarketEnabled: false,
    matrixSweepEnabled: false,
    runId: 'run_c17_ids',
    routes: [
      {
        routeKey: `${ORIGIN} GET /api/tasks/:id`,
        origin: ORIGIN,
        method: 'GET',
        pathTemplate: '/api/tasks/:id',
        authSchemes: [],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
    ],
    principals: [
      gp('anon', 'public', 'unauthenticated', 'anon'),
      gp('org_a_owner', 'org-a', 'owner', 'high'),
      gp('org_a_member', 'org-a', 'member', 'low'),
      gp('org_b_owner', 'org-b', 'owner', 'high'),
    ],
    allowedOrigins: [ORIGIN],
    principalScopePolicy: SCOPE,
    transport: async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
      wire.push(req)
      return {
        status: 200,
        exchangeId: `hx-${wire.length}`,
        headers: { 'content-type': 'application/json' },
        bodyText: PREVIEW,
        durationMs: 1,
      }
    },
    verifier: async request => {
      verifierHints.push((request as { oracleHints?: Record<string, unknown> }).oracleHints)
      return {
        verified: false,
        reason: 'Confirmation kernel rejected candidate draft (oracle failed).',
        evidence: {
          failedStage: 'kernel_oracle_failed',
          rejectedBy: 'tenancy_canary',
          responsePreview: PREVIEW,
        },
      }
    },
    draftCompiler: () => {
      throw new Error('direct oracle never compiles a causal draft')
    },
    turnDriver: pinToWaveAsset(async req => {
      const last = req.messages[req.messages.length - 1]
      if (last?.role === 'tool') results.push(JSON.parse(last.content) as Record<string, unknown>)
      return script[req.turn] ?? [act({ tool: 'complete', summary: 'done' })]
    }),
    maxAssets: 1,
    maxTurnsPerBranch: 6,
  } as Option7EngineDeps)

  const [first, repeat, setup, verify] = results
  assert.equal(
    first?.exchangeId,
    'hx-1',
    'http_send surfaces the broker host exchange id verbatim (no ex_N alias)',
  )
  assert.equal(
    setup?.errorCode,
    undefined,
    'home-tenant owner http_send is never PRINCIPAL_SCOPE_DENIED',
  )
  assert.deepEqual(
    [setup?.wireSent, setup?.arm, setup?.exchangeId],
    [true, 'setup', 'hx-3'],
    'untagged arm-only owner send is auto-tagged setup',
  )
  assert.equal(
    wire[2]?.arm,
    'setup',
    'the transport request carries the setup arm (never violation evidence)',
  )
  assert.equal(wire[0]?.arm, undefined, 'probe traffic stays untagged')
  assert.deepEqual(
    [repeat?.wireSent, repeat?.previouslySeenStatus, repeat?.previouslySeenExchangeId],
    [true, 200, 'hx-1'],
    'read dedup is advisory metadata, never a blocker',
  )
  assert.equal(
    wire.length,
    3,
    'every http_send reached the wire; zero hidden capability-probe traffic',
  )
  assert.equal(
    verifierHints[0]?.terminalExchangeId,
    'hx-1',
    'verbatim host id passes through to adjudication',
  )
  assert.deepEqual(
    [verify?.verified, verify?.failureCode, verify?.rejectedBy, verify?.responsePreview],
    [false, 'kernel_oracle_failed', 'tenancy_canary', PREVIEW],
    'exact kernel rejection feedback',
  )
  assert.notEqual(
    verify?.errorCode,
    'USE_PROVE_HYPOTHESIS',
    'verify_chain is never bounced to prove_hypothesis',
  )
})

test('auto-verify never picks a setup / control arm exchange as the terminal', () => {
  const ex = (
    exchangeId: string,
    seq: number,
    personaId: string,
    status: number,
    arm?: AutoVerifyExchangeView['arm'],
  ): AutoVerifyExchangeView => ({
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'POST',
    path: '/api/tasks/1/approve',
    status,
    personaId,
    ...(arm ? { arm } : {}),
  })
  const denial = ex('hx-1', 1, 'org_a_member', 403)
  const pick = (terminal: AutoVerifyExchangeView): string[] =>
    selectAutoVerifyCandidates({
      allExchanges: [denial, terminal],
      branchStartIndex: 0,
      alreadyVerifiedIds: new Set(),
      normalizePathTemplate,
    }).map(c => c.exchangeId)
  assert.deepEqual(
    pick(ex('hx-2', 2, 'org_a_owner', 200)),
    ['hx-2'],
    'probe arm (default) stays a candidate',
  )
  assert.deepEqual(pick(ex('hx-2', 2, 'org_a_owner', 200, 'probe')), ['hx-2'])
  assert.deepEqual(
    pick(ex('hx-2', 2, 'org_a_owner', 200, 'setup')),
    [],
    'setup arm is never a terminal',
  )
  assert.deepEqual(
    pick(ex('hx-2', 2, 'org_a_owner', 200, 'control')),
    [],
    'control arm is never a terminal',
  )
})

test('matchHostExchangeIds resolves the caller terminal id verbatim and never fuzzily re-matches a sibling', () => {
  const rec = (exchangeId: string): DerivedScriptRecordedExchange => ({
    exchangeId,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/tasks/1',
    persona: 'org_b_owner',
    status: 200,
  })
  const recorded = [rec('hx-1'), rec('hx-2'), rec('hx-3')]
  const node = { origin: ORIGIN, method: 'GET', path: '/api/tasks/1', status: 200 }
  const draft = {
    terminal: { ...node },
    hops: [{ hopId: 'hop_1', ...node, personaId: 'org_b_owner', derivations: [] }],
  } as unknown as Pick<CompiledReplayDraft, 'terminal' | 'hops' | 'control'>
  const exact = matchHostExchangeIds(draft, recorded, undefined, { terminalExchangeId: 'hx-1' })
  assert.equal(
    exact.terminalExchangeId,
    'hx-1',
    'cited id wins over the latest same-path sibling (no exchange_match_missing)',
  )
  assert.ok(exact.exchangeIds.includes('hx-1') && exact.exchangeIds.length > 0)
  assert.equal(
    matchHostExchangeIds(draft, recorded, undefined, { terminalExchangeId: 'hx-404' })
      .terminalExchangeId,
    undefined,
    'unknown verbatim id stays unbound (fail-closed)',
  )
  assert.equal(
    matchHostExchangeIds(draft, recorded).terminalExchangeId,
    'hx-3',
    'drafts without any host id keep the legacy path fallback',
  )
})

test('hunters: live http_send never feeds the lead-quiet window; no default budget-share cap', async () => {
  assert.equal(resolveHunterBudgetShare({}), 1, 'no default 0.25 hunter cap')
  let wire = 0
  const hunt = await runMultiLensHunters({
    routes: [],
    principals: [gp('org_a_member', 'org-a', 'member', 'low')],
    allowedOrigins: [ORIGIN],
    lenses: ['authz_tenancy_sessions'],
    quietSourceCalls: 1,
    spendController: new SpendController({}),
    executeLiveTool: async () => {
      wire += 1
      return JSON.stringify({ ok: true, status: 200, exchangeId: `hx-${wire}` })
    },
    liveToolNames: ['http_send'],
    turnDriver: async req =>
      req.turn <= 4
        ? [
            act({
              tool: 'http_send',
              principalId: 'org_a_member',
              origin: ORIGIN,
              method: 'GET',
              path: `/api/tasks/${req.turn}`,
            }),
          ]
        : [act({ tool: 'complete' })],
  })
  const s = hunt.summaries[0]!
  assert.deepEqual(
    [s.liveCalls, s.quietSourceCalls, s.stopReason],
    [4, 0, 'settled'],
    'probing hunter is never killed by lead_quiet_window',
  )
  assert.equal(wire, 4)
})

test('recorded-transcript adjudication reports the unscanned candidate tail (registered ceiling, never a silent drop)', async () => {
  const total = OPTION7_RECORDED_ADJUDICATION_MAX_CANDIDATES + 5
  const recorded = Array.from({ length: total }, (_, i) => ({
    exchangeId: `hx-${i + 1}`,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: `/api/tasks/${i + 1}`,
    persona: 'org_a_member',
    status: 200,
    timestampMs: i,
  }))
  const handler = Object.assign(
    async () => ({ confirmed: false, reason: 'no claims', failedStage: 'claims_missing' }),
    {},
  )
  const verifierCalls: unknown[] = []
  const wrapped = withRecordedTranscriptAdjudication(
    handler,
    async request => {
      verifierCalls.push(request)
      return { verified: false, reason: 'unused' }
    },
    recorded,
    new Map(),
  )
  const out = await wrapped({ script: 'export default async function () {}' })
  assert.equal(out.failedStage, 'exchange_capture_missing')
  assert.equal(
    out.adjudicationCandidatesTruncated,
    total - OPTION7_RECORDED_ADJUDICATION_MAX_CANDIDATES,
  )
  assert.equal(verifierCalls.length, 0, 'no evidenced candidate -> no verifier call')
  const small = withRecordedTranscriptAdjudication(
    handler,
    async () => ({ verified: false, reason: 'unused' }),
    recorded.slice(0, 3),
    new Map(),
  )
  assert.equal(
    (await small({ script: 'export default async function () {}' }))
      .adjudicationCandidatesTruncated,
    undefined,
  )
})

test('kernel reject preview is bounded by the registered ceiling and reports the dropped tail', () => {
  const long = 'x'.repeat(OPTION7_REJECT_PREVIEW_CHARS + 7)
  assert.deepEqual(boundedRejectPreview(long), {
    responsePreview: long.slice(0, OPTION7_REJECT_PREVIEW_CHARS),
    responsePreviewTruncatedChars: 7,
  })
  assert.deepEqual(boundedRejectPreview(PREVIEW), { responsePreview: PREVIEW })
  assert.deepEqual(boundedRejectPreview(undefined), {})
})
