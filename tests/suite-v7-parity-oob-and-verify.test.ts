
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { statSync } from 'node:fs'
import { createServer } from 'node:http'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { declarativeReplaySpecSchema } from '../src/replay-spec.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { buildWorldGraphSnapshot } from '../src/server/discovery/graph/world-graph.ts'
import type { EngineHypothesis } from '../src/server/floor-heuristics.ts'
import { buildAssignmentBrief } from '../src/server/orchestration/assignments/assignment-brief.ts'
import {
  buildAgentScriptReceipt,
  defaultHostMintedOracle,
  type ImpactStep,
  receiptRuleFor,
  type ReceiptTranscript,
  type ReceiptTranscriptEntry,
  type ScriptProofExchange,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'
import type { DifferentialResult } from '../src/server/surface-engine.ts'
import {
  planFloorRecipe,
  recipeSpecRecord,
  recipeVerificationResult,
  runPlannedRecipe,
} from '../src/server/verify/floor/floor-recipe-engine.ts'
import {
  type AccessBoundaryArgs,
  type BooleanOrTimingArgs,
  floorRecipe,
  type PersistedMutationArgs,
  runFloorRecipe,
  wiredRecipeForSpecKind,
} from '../src/server/verify/floor/floor-recipes.ts'
import { agentProofAttribution } from '../src/server/verify/inline/exec-verify.ts'
import {
  assertNotRecipeWiredLegacyCall,
  RecipeWiredLegacyCallError,
} from '../src/server/verify/replay/replay-verifier.ts'
import {
  createLocalAttemptFactory,
  prepareVerifyScript,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_TOKEN_NAME,
  VerifyRpcServer,
  verifyScript,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { KOVO_VERIFY_USAGE_HINT } from '../src/server/verify/script/verify-runner.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

describe('v7-cut3b-parity', () => {
  /**
   * v7 Cut 3b parity — the two receipt primitives the spec VM still needed.
   *
   *   1. `status_differential`: the paired status-boolean triangle (benign 2xx baseline, 2xx
   *      tautology, <500 contradiction) with a contrast check. A single malformed 200 -> 500 is
   *      rejected, exactly like the legacy status-divergence branch.
   *   2. Authorization receipts: a bogus-id / peer denial control plus a pre-mutation readback and a
   *      separate post-GET delta, confirmed by the shared `assessImpactEvidence` authorization oracle
   *      (never a second copy of the rules).
   *
   * The tests also pin the planner wiring: object access maps to `access_boundary` (reads) or
   * `persisted_mutation` (writes), and the no-fallback assertion refuses the legacy DSL for every
   * wired pair.
   */

  const ORIGIN = 'https://app.example.invalid'
  const grant = {} as Grant
  const signal = new AbortController().signal

  function step(partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
    return {
      id: partial.id,
      arm: partial.arm,
      method: partial.method,
      status: partial.status,
      actor: {
        handle: partial.actor?.handle ?? 'anon',
        role: partial.actor?.role ?? null,
        tenant: partial.actor?.tenant ?? null,
        auth: partial.actor?.auth ?? 'unknown',
        sameSite: null,
      },
      ...(partial.route !== undefined ? { route: partial.route } : {}),
      ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
      ...(partial.json !== undefined ? { json: partial.json } : {}),
      ...(partial.body !== undefined ? { body: partial.body } : {}),
      ...(partial.requestJson !== undefined ? { requestJson: partial.requestJson } : {}),
      ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
      ...(partial.evidenceRole !== undefined ? { evidenceRole: partial.evidenceRole } : {}),
    }
  }

  function entry(exchangeId: string, s: ImpactStep, extra: Partial<ReceiptTranscriptEntry> = {}): ReceiptTranscriptEntry {
    return { exchangeId, step: s, ...extra }
  }

  // ============================================================================
  // 1. status_differential receipt rule
  // ============================================================================

  type Triplet = { benign: Parameters<typeof step>[0]; tautology: Parameters<typeof step>[0]; contradiction: Parameters<typeof step>[0] }

  function statusTriangle(options: {
    rounds?: number
    contradictionStatus?: number
    benignStatus?: number
    tautologyStatus?: number
    dropBenign?: boolean
    ids?: string[]
  } = {}): { entries: ReceiptTranscriptEntry[]; exchangeIds: string[]; runId: string } {
    const rounds = options.rounds ?? 2
    const ids = options.ids ?? Array.from({ length: rounds * 3 }, (_, index) => `sd-${index + 1}`)
    const entries: ReceiptTranscriptEntry[] = []
    const exchangeIds: string[] = []
    const runId = 'run-v7-cut3b-status'
    for (let round = 0; round < rounds; round += 1) {
      const pair = defaultHostMintedOracle.mintBooleanPair('widget', { param: 'q', style: 'single_quote', binding: { runId, origin: ORIGIN, method: 'GET', route: '/api/search', param: 'q' } })
      const arms: Array<{ spec: Parameters<typeof step>[0]; pairArm: 'baseline' | 'true' | 'false' }> = [
        {
          pairArm: 'baseline',
          spec: {
            id: `b${round}`, arm: 'control', method: 'GET', status: options.benignStatus ?? 200,
            route: '/api/search',
            pathAndQuery: `/api/search?q=${encodeURIComponent(pair.baseValue)}&k${round}=${round}`,
            body: JSON.stringify({ rows: [{ id: 1 }], message: 'ok' }),
            evidenceRole: 'benign_baseline',
          },
        },
        {
          pairArm: 'true',
          spec: {
            id: `t${round}`, arm: 'probe', method: 'GET', status: options.tautologyStatus ?? 200,
            route: '/api/search',
            pathAndQuery: `/api/search?q=${encodeURIComponent(pair.trueValue)}&k${round}=${round}`,
            body: options.tautologyStatus && options.tautologyStatus >= 400
              ? '{"error":"invalid query"}'
              : JSON.stringify({ rows: [{ id: 1 }], message: 'ok' }),
            evidenceRole: 'tautology',
          },
        },
        {
          pairArm: 'false',
          spec: {
            id: `c${round}`, arm: 'probe', method: 'GET', status: options.contradictionStatus ?? 404,
            route: '/api/search',
            pathAndQuery: `/api/search?q=${encodeURIComponent(pair.falseValue)}&k${round}=${round}`,
            body: '{"error":"not_found"}',
            evidenceRole: 'contradiction',
          },
        },
      ]
      for (const { spec, pairArm } of arms) {
        if (options.dropBenign && spec.evidenceRole === 'benign_baseline') continue
        const id = ids[exchangeIds.length]!
        exchangeIds.push(id)
        entries.push(entry(id, step(spec), { hostBooleanPair: defaultHostMintedOracle.stampBooleanPairArm(pair, pairArm, { origin: ORIGIN, method: 'GET', route: '/api/search', param: 'q', exchangeId: id }) }))
      }
    }
    return { entries, exchangeIds, runId }
  }

  function statusReceipt(exchangeIds: readonly string[], vulnClass = 'sqli_status') {
    return {
      vulnClass,
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/search', param: 'q' },
      exchangeIds: [...exchangeIds],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'the tautology predicate kept the benign status while the contradiction predicate failed',
    }
  }

  test('status_differential confirms the benign/tautology/contradiction triangle across rounds', () => {
    assert.equal(receiptRuleFor('sqli_status').rule, 'status_differential')
    const triangle = statusTriangle()
    const result = verifyReceipt(statusReceipt(triangle.exchangeIds), { runId: triangle.runId, entries: triangle.entries }, { runId: triangle.runId })
    assert.equal(result.confirmed, true, result.reason)
    assert.equal(result.rule, 'status_differential')
    assert.match(result.reason, /benign baseline/)
  })

  test('status_differential rejects a single malformed 200 -> 500', () => {
    const single = statusTriangle({ rounds: 1, contradictionStatus: 500 })
    const result = verifyReceipt(statusReceipt(single.exchangeIds), { runId: single.runId, entries: single.entries }, { runId: single.runId })
    assert.equal(result.confirmed, false)
    assert.match(result.reason, /500|contradiction|2xx baseline|complete/i)
  })

  test('status_differential rejects a triangle with no benign baseline', () => {
    const triangle = statusTriangle({ dropBenign: true })
    const result = verifyReceipt(statusReceipt(triangle.exchangeIds), { runId: triangle.runId, entries: triangle.entries }, { runId: triangle.runId })
    assert.equal(result.confirmed, false)
  })

  test('status_differential rejects a 5xx contradiction even across rounds', () => {
    const triangle = statusTriangle({ contradictionStatus: 500 })
    const result = verifyReceipt(statusReceipt(triangle.exchangeIds), { runId: triangle.runId, entries: triangle.entries }, { runId: triangle.runId })
    assert.equal(result.confirmed, false)
  })

  test('status_differential rejects an unstable tautology/contradiction status pair', () => {
    const first = statusTriangle({ rounds: 1 })
    const second = statusTriangle({ rounds: 1, contradictionStatus: 403, ids: ['x2', 'x3', 'x4'] })
    const entries = [...first.entries, ...second.entries]
    const result = verifyReceipt(statusReceipt([...first.exchangeIds, ...second.exchangeIds]), { runId: first.runId, entries }, { runId: first.runId })
    assert.equal(result.confirmed, false)
    assert.match(result.reason, /unstable/i)
  })

  test('status_differential is not selectable by the structural sqli class', () => {
    assert.equal(receiptRuleFor('sqli').rule, 'boolean')
    assert.equal(receiptRuleFor('sqli_status').rule, 'status_differential')
  })

  // ============================================================================
  // 2. Fake broker for recipe-level authorization proofs
  // ============================================================================

  interface FakeReply {
    status: number
    body: string
    mediaType?: string
  }

  class FakeBroker {
    readonly requests: BrokerHttpRequest[] = []
    readonly exchanges: BrokerExchangeResult[] = []
    private readonly reply: (req: BrokerHttpRequest, index: number) => FakeReply
    private index = 0

    constructor(reply: (req: BrokerHttpRequest, index: number) => FakeReply) {
      this.reply = reply
    }

    async executeHttp(req: BrokerHttpRequest): Promise<BrokerExchangeResult> {
      this.requests.push(req)
      const reply = this.reply(req, this.index++)
      const exchange = {
        origin: req.origin,
        finalOrigin: req.origin,
        redirectOrigins: [],
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        personaHandle: req.persona ?? null,
        status: reply.status,
        mediaType: reply.mediaType ?? 'application/json',
        reqHeaders: req.headers ?? {},
        respHeaders: { 'content-type': reply.mediaType ?? 'application/json' },
        setCookies: [],
        bodyPreview: reply.body.slice(0, 256),
        body: reply.body,
        bodySha256: String(this.requests.length),
        bodyBytes: reply.body.length,
        bodyTruncated: false,
        durationMs: 5,
        observation: {},
      } as unknown as BrokerExchangeResult
      this.exchanges.push(exchange)
      return exchange
    }
  }

  function seq(): () => string {
    let n = 0
    return () => `ex-${++n}`
  }

  // ============================================================================
  // 3. Authorization read: bogus-id denial + cross-actor disclosure
  // ============================================================================

  const READ_OWNER = { handle: 'persona_a', role: 'member' as const, tenant: 'tenant-a', auth: 'cookie' as const }
  const READ_PROBE = { handle: 'persona_b', role: 'member' as const, tenant: 'tenant-b', auth: 'cookie' as const }

  function readBroker(): FakeBroker {
    const victim = 'b893388c-def6-4ab3-9779-2b0fd5cf23f4'
    return new FakeBroker(req => {
      const match = /^\/api\/v1\/orders\/([^/?]+)$/.exec(req.pathAndQuery)
      const id = match?.[1] ?? ''
      if (id === 'order-victim' || id === victim) {
        return {
          status: 200,
          body: JSON.stringify({ id, owner_id: 'persona_a', tenant_id: 'tenant-a', total: 4200, email: 'victim@example.invalid' }),
        }
      }
      return { status: 404, body: '{"error":"not found"}' }
    })
  }

  test('access_boundary confirms a cross-actor read behind an authenticated bogus-id denial', async () => {
    const broker = readBroker()
    const args: AccessBoundaryArgs = {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/v1/orders/order-victim',
      vulnClass: 'bola',
      owner: READ_OWNER,
      probe: READ_PROBE,
      denied: READ_OWNER,
      deniedPathAndQuery: '/api/v1/orders/order-bogus',
    }
    const execution = await runFloorRecipe(floorRecipe('access_boundary', args), {
      request: req => ({
        status: req.pathAndQuery.includes('order-bogus') ? 404
          : req.pathAndQuery.includes('order-victim') ? 200 : 404,
        json: req.pathAndQuery.includes('order-victim')
          ? { id: 'order-victim', owner_id: 'persona_a', tenant_id: 'tenant-a', total: 4200, email: 'victim@example.invalid' }
          : undefined,
        body: req.pathAndQuery.includes('order-victim')
          ? JSON.stringify({ id: 'order-victim', owner_id: 'persona_a', tenant_id: 'tenant-a', total: 4200, email: 'victim@example.invalid' })
          : '{"error":"not found"}',
        route: req.pathAndQuery.split('?')[0],
      }),
      runId: 'run-v7-cut3b-parity',
      nextExchangeId: seq(),
    })
    assert.equal(execution.result.confirmed, true, execution.failure?.message ?? execution.result.verification.reason)
    assert.equal(execution.result.verification.rule, 'impact')
    assert.deepEqual(execution.result.transcript.entries?.map(item => item.evidenceRole), ['entitled_read', 'denied_control', 'probe_request'])
    // The recipe itself never decides: the shared oracle confirms the cross-tenant disclosure.
    assert.match(execution.result.verification.reason, /Cross-tenant|disclos/i)
  })

  test('access_boundary rejects the same cross-actor read when the probe gets no victim data', async () => {
    const execution = await runFloorRecipe(floorRecipe('access_boundary', {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/v1/orders/order-victim',
      vulnClass: 'bola',
      owner: READ_OWNER,
      probe: READ_PROBE,
      denied: READ_OWNER,
      deniedPathAndQuery: '/api/v1/orders/order-bogus',
    }), {
      request: req => ({
        status: req.pathAndQuery.includes('order-bogus') ? 404 : 200,
        json: req.pathAndQuery.includes('order-bogus') ? undefined : { ok: true },
        body: req.pathAndQuery.includes('order-bogus') ? '{"error":"not found"}' : '{"ok":true}',
        route: req.pathAndQuery.split('?')[0],
      }),
      runId: 'run-v7-cut3b-parity',
      nextExchangeId: seq(),
    })
    assert.equal(execution.result.confirmed, false)
  })

  test('access_boundary accepts the collection-reference shape: a distinct 2xx control instead of a denial', async () => {
    const execution = await runFloorRecipe(floorRecipe('access_boundary', {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/assets?projectId=project-1',
      vulnClass: 'bola',
      owner: READ_OWNER,
      probe: READ_PROBE,
      denied: READ_OWNER,
      deniedPathAndQuery: '/api/assets?projectId=project-bogus',
      controlEvidence: 'denial_or_distinct',
    }), {
      request: req => {
        const bogus = req.pathAndQuery.includes('project-bogus')
        return {
          status: 200,
          json: bogus ? { assets: [] } : { assets: [{ id: 'a1', owner_id: 'persona_a', tenant_id: 'tenant-a', private_note: 'victim data' }] },
          body: bogus
            ? JSON.stringify({ assets: [] })
            : JSON.stringify({ assets: [{ id: 'a1', owner_id: 'persona_a', tenant_id: 'tenant-a', private_note: 'victim data' }] }),
          route: '/api/assets',
        }
      },
      runId: 'run-v7-cut3b-parity',
      nextExchangeId: seq(),
    })
    assert.equal(execution.result.confirmed, true, execution.failure?.message ?? execution.result.verification.reason)
  })

  test('access_boundary still rejects a distinct control when the recipe asked for a denial', async () => {
    const execution = await runFloorRecipe(floorRecipe('access_boundary', {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/assets?projectId=project-1',
      vulnClass: 'bola',
      owner: READ_OWNER,
      probe: READ_PROBE,
      denied: READ_OWNER,
      deniedPathAndQuery: '/api/assets?projectId=project-bogus',
    }), {
      request: req => ({
        status: 200,
        json: { assets: req.pathAndQuery.includes('bogus') ? [] : [{ id: 'a1', private_note: 'victim data' }] },
        body: req.pathAndQuery.includes('bogus') ? '{"assets":[]}' : '{"assets":[{"id":"a1","private_note":"victim data"}]}',
        route: '/api/assets',
      }),
      runId: 'run-v7-cut3b-parity',
      nextExchangeId: seq(),
    })
    assert.equal(execution.result.confirmed, false)
    assert.match(execution.failure?.message ?? '', /denial/i)
  })

  // ============================================================================
  // 4. Authorization write: baseline write + pre-read + mutation + post-read
  // ============================================================================

  const WRITE_OWNER = { handle: 'persona_a', role: 'member' as const, tenant: 'tenant-a', auth: 'cookie' as const }
  const WRITE_PROBE = { handle: 'persona_b', role: 'member' as const, tenant: 'tenant-b', auth: 'cookie' as const }

  function writeArgs(): PersistedMutationArgs {
    return {
      origin: ORIGIN,
      method: 'PATCH',
      pathAndQuery: '/api/v1/shipments/shipment-victim',
      vulnClass: 'cross_tenant_write',
      actor: WRITE_PROBE,
      body: { status: 'pending', external_id: 'ship-1' },
      baselineWrite: { body: { status: 'kovo-baseline', external_id: 'ship-1' }, actor: WRITE_OWNER, method: 'PATCH' },
      baselineMethod: 'GET',
      baselinePathAndQuery: '/api/v1/shipments',
      readbackMethod: 'GET',
      readbackPathAndQuery: '/api/v1/shipments',
      readbackActor: WRITE_OWNER,
    }
  }

  test('persisted_mutation confirms an authz write through a fresh baseline write and post-GET delta', async () => {
    let state = 'kovo-baseline'
    const execution = await runFloorRecipe(floorRecipe('persisted_mutation', writeArgs()), {
      request: req => {
        if (req.method === 'GET') {
          return {
            status: 200,
            json: { shipments: [{ id: 'shipment-victim', status: state }] },
            body: JSON.stringify({ shipments: [{ id: 'shipment-victim', status: state }] }),
            route: '/api/v1/shipments',
          }
        }
        const body = (req.jsonBody ?? {}) as { status?: string }
        state = body.status ?? state
        return { status: 204, body: '', route: '/api/v1/shipments/shipment-victim' }
      },
      runId: 'run-v7-cut3b-parity',
      nextExchangeId: seq(),
    })
    assert.equal(execution.result.confirmed, true, execution.failure?.message ?? execution.result.verification.reason)
    assert.equal(execution.result.verification.rule, 'impact')
    assert.deepEqual(execution.result.transcript.entries?.map(item => item.evidenceRole),
      ['baseline_write', 'baseline_read', 'mutation_probe', 'post_mutation_read'])
  })

  test('persisted_mutation rejects an idempotent authz write (identical post-get readback)', async () => {
    const execution = await runFloorRecipe(floorRecipe('persisted_mutation', {
      ...writeArgs(),
      baselineWrite: undefined,
    }), {
      request: req => {
        if (req.method === 'GET') {
          return {
            status: 200,
            json: { shipments: [{ id: 'shipment-victim', status: 'pending' }] },
            body: JSON.stringify({ shipments: [{ id: 'shipment-victim', status: 'pending' }] }),
            route: '/api/v1/shipments',
          }
        }
        return { status: 204, body: '', route: '/api/v1/shipments/shipment-victim' }
      },
      runId: 'run-v7-cut3b-parity',
      nextExchangeId: seq(),
    })
    assert.equal(execution.result.confirmed, false)
    assert.match(execution.failure?.message ?? '', /identical|delta|no.?op|persist/i)
  })

  test('persisted_mutation resets self-service state before the proof (bfla impersonation)', async () => {
    const sessions = new Map<string, string>()
    const execution = await runFloorRecipe(floorRecipe('persisted_mutation', {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/v1/admin/impersonate',
      vulnClass: 'bfla',
      actor: { handle: 'viewer', role: 'viewer', tenant: 'tenant-a', auth: 'cookie' },
      body: { store: 'target-store' },
      reset: { body: { store: 'own-store' }, actor: { handle: 'viewer', role: 'viewer', tenant: 'tenant-a', auth: 'cookie' }, method: 'POST' },
      baselineMethod: 'GET',
      baselinePathAndQuery: '/api/v1/session',
      readbackMethod: 'GET',
      readbackPathAndQuery: '/api/v1/session',
      readbackActor: { handle: 'viewer', role: 'viewer', tenant: 'tenant-a', auth: 'cookie' },
      requiredRole: 'admin',
      oracleEvents: ['privilege_escalation'],
    }), {
      request: req => {
        const persona = req.actor.handle
        if (req.method === 'GET') {
          const store = sessions.get(persona) ?? 'own-store'
          return {
            status: 200,
            json: { store, role: store === 'target-store' ? 'admin' : 'viewer' },
            body: JSON.stringify({ store, role: store === 'target-store' ? 'admin' : 'viewer' }),
            route: '/api/v1/session',
          }
        }
        const body = (req.jsonBody ?? {}) as { store?: string }
        sessions.set(persona, body.store ?? 'own-store')
        return { status: 200, body: '{"ok":true}', route: '/api/v1/admin/impersonate' }
      },
      runId: 'run-v7-cut3b-parity',
      nextExchangeId: seq(),
    })
    assert.equal(execution.result.confirmed, true, execution.failure?.message ?? execution.result.verification.reason)
    assert.match(execution.result.verification.reason, /role-gated function surface|persisted/i)
  })

  test('persisted_mutation confirms a DELETE when the post-read tombstone is 404 without a JSON body', async () => {
    let deleted = false
    const execution = await runFloorRecipe(floorRecipe('persisted_mutation', {
      origin: ORIGIN,
      method: 'DELETE',
      pathAndQuery: '/api/admin/people/person-victim',
      vulnClass: 'cross_tenant_write',
      actor: { handle: 'viewer', role: 'viewer', tenant: 'tenant-b', auth: 'cookie' },
      body: {},
      baselineMethod: 'GET',
      baselinePathAndQuery: '/api/people/person-victim',
      readbackMethod: 'GET',
      readbackPathAndQuery: '/api/people/person-victim',
      readbackActor: { handle: 'admin', role: 'admin', tenant: 'tenant-a', auth: 'cookie' },
      requiredRole: 'admin',
    }), {
      request: req => {
        if (req.method === 'GET') {
          return deleted
            ? { status: 404, body: '', route: '/api/people/person-victim' }
            : { status: 200, json: { id: 'person-victim', role: 'viewer' }, body: '{"id":"person-victim","role":"viewer"}', route: '/api/people/person-victim' }
        }
        deleted = true
        return { status: 204, body: '', route: '/api/admin/people/person-victim' }
      },
      runId: 'run-v7-cut3b-parity',
      nextExchangeId: seq(),
    })
    assert.equal(execution.result.confirmed, true, execution.failure?.message ?? execution.result.verification.reason)
  })

  test('persisted_mutation rejects a DELETE whose post-read still serves the resource', async () => {
    const execution = await runFloorRecipe(floorRecipe('persisted_mutation', {
      origin: ORIGIN,
      method: 'DELETE',
      pathAndQuery: '/api/admin/people/person-victim',
      vulnClass: 'cross_tenant_write',
      actor: { handle: 'viewer', role: 'viewer', tenant: 'tenant-b', auth: 'cookie' },
      body: {},
      baselineMethod: 'GET',
      baselinePathAndQuery: '/api/people/person-victim',
      readbackMethod: 'GET',
      readbackPathAndQuery: '/api/people/person-victim',
      readbackActor: { handle: 'admin', role: 'admin', tenant: 'tenant-a', auth: 'cookie' },
      requiredRole: 'admin',
    }), {
      request: req => req.method === 'GET'
        ? { status: 200, json: { id: 'person-victim' }, body: '{"id":"person-victim"}', route: '/api/people/person-victim' }
        : { status: 204, body: '', route: '/api/admin/people/person-victim' },
      runId: 'run-v7-cut3b-parity',
      nextExchangeId: seq(),
    })
    assert.equal(execution.result.confirmed, false)
  })

  // ============================================================================
  // 5. Planner wiring + no-fallback assertion
  // ============================================================================

  function authzHypothesis(read: boolean): EngineHypothesis {
    return {
      key: `authz:${read ? 'read' : 'write'}`,
      endpoint: { id: 'ep-authz', origin: ORIGIN, method: read ? 'GET' : 'PATCH', pathTemplate: read ? '/api/v1/orders/:orderId' : '/api/v1/shipments/:fulfillmentId', params: [] },
      probeClass: 'authz_matrix',
      intent: 'authz',
      method: read ? 'GET' : 'PATCH',
      pathAndQuery: read ? '/api/v1/orders/{{id}}' : '/api/v1/shipments/{{id}}',
      ownerPersona: 'persona_a',
      otherPersona: 'persona_b',
      resourceIds: ['b893388c-def6-4ab3-9779-2b0fd5cf23f4'],
      ...(read ? {} : { readbackPath: '/api/v1/shipments' }),
      risk: 60,
    }
  }

  function authzProbe(read: boolean): DifferentialResult {
    return {
      probeClass: 'authz_matrix',
      origin: ORIGIN,
      pathAndQuery: read ? '/api/v1/orders/{{id}}' : '/api/v1/shipments/{{id}}',
      verdict: 'signal',
      summary: 'unauthorized access',
      anomalies: [{
        type: 'unauthorized_access',
        method: read ? 'GET' : 'PATCH',
        resourceId: 'b893388c-def6-4ab3-9779-2b0fd5cf23f4',
        similarityToOwner: 0.95,
        ...(read ? {} : { bodyTemplate: { status: 'pending' } }),
      }],
      details: {},
      requestsSent: 6,
      exchangeIds: [],
      stoppedReason: null,
      notes: [],
      durationMs: 1,
    }
  }

  function personas() {
    return [
      { handle: 'persona_a', roleLabel: 'member (tenant-a)', privilege: 'member' as const, tenant: 'tenant-a' },
      { handle: 'persona_b', roleLabel: 'member (tenant-b)', privilege: 'member' as const, tenant: 'tenant-b' },
    ]
  }

  test('an authz DELETE plans against the reserved victim, not the consumed matrix id', () => {
    const hypothesis: EngineHypothesis = {
      ...authzHypothesis(false),
      method: 'DELETE',
      endpoint: { id: 'ep-delete', origin: ORIGIN, method: 'DELETE', pathTemplate: '/api/admin/people/:personId', params: [] },
      pathAndQuery: '/api/admin/people/{{id}}',
      readbackPath: '/api/people/{{id}}',
      functionLevel: false,
      resourceIds: ['consumed-id'],
      reservedVictimId: 'reserved-victim',
    }
    const plan = planFloorRecipe({
      hypothesis,
      probe: authzProbe(false),
      specKind: 'http_chain',
      vulnClass: 'bola',
      personas: personas(),
    })
    assert.ok(plan)
    assert.equal(plan.recipeId, 'persisted_mutation')
    const args = plan.args as PersistedMutationArgs
    assert.equal(args.pathAndQuery, '/api/admin/people/reserved-victim')
    assert.equal(args.baselinePathAndQuery, '/api/people/reserved-victim')
  })

  test('authz reads plan the access_boundary recipe with a bogus-id denial control', () => {
    const plan = planFloorRecipe({
      hypothesis: authzHypothesis(true),
      probe: authzProbe(true),
      specKind: 'http_chain',
      vulnClass: 'bola',
      personas: personas(),
    })
    assert.ok(plan)
    assert.equal(plan.recipeId, 'access_boundary')
    const args = plan.args as AccessBoundaryArgs
    assert.equal(args.deniedPathAndQuery !== undefined, true)
    assert.notEqual(args.deniedPathAndQuery, args.pathAndQuery)
    assert.equal(args.owner.handle, 'persona_a')
    assert.equal(args.probe.handle, 'persona_b')
  })

  test('authz writes plan the persisted_mutation recipe with a pre-read/post-read delta', () => {
    const plan = planFloorRecipe({
      hypothesis: authzHypothesis(false),
      probe: authzProbe(false),
      specKind: 'http_chain',
      vulnClass: 'bola',
      personas: personas(),
    })
    assert.ok(plan)
    assert.equal(plan.recipeId, 'persisted_mutation')
    const args = plan.args as PersistedMutationArgs
    assert.equal(args.baselinePathAndQuery, '/api/v1/shipments')
    assert.equal(args.readbackPathAndQuery, '/api/v1/shipments')
    assert.equal(args.baselineWrite !== undefined, true)
    assert.equal(args.body.status, 'pending')
  })

  test('a planned authz read produces a schema-valid persisted http_chain spec', async () => {
    const plan = planFloorRecipe({
      hypothesis: authzHypothesis(true),
      probe: authzProbe(true),
      specKind: 'http_chain',
      vulnClass: 'bola',
      personas: personas(),
    })!
    const execution = await runPlannedRecipe({
      plan,
      hypothesis: authzHypothesis(true),
      broker: readBroker() as unknown as RequestBroker,
      grant,
      signal,
      recordExchange: seq(),
    })
    assert.equal(execution.result.confirmed, true, execution.failure?.message ?? execution.result.verification.reason)
    const record = recipeSpecRecord(plan, execution)
    const parsed = declarativeReplaySpecSchema.safeParse(record.spec)
    assert.equal(parsed.success, true, parsed.success ? '' : JSON.stringify(parsed.error.issues))
    const result = recipeVerificationResult(plan, execution, execution.result.exchangeIds)
    assert.equal(result.verdict, 'confirmed')
    assert.equal(result.verificationTier, 'runtime_confirmed')
  })

  test('the no-fallback assertion refuses the legacy DSL for every wired authz pair', () => {
    for (const vulnClass of ['bola', 'idor', 'bfla', 'authorization', 'cross_tenant_read', 'cross_tenant_write']) {
      assert.equal(wiredRecipeForSpecKind('http_chain', vulnClass), 'access_boundary', `${vulnClass} must be wired`)
      assert.throws(
        () => assertNotRecipeWiredLegacyCall({ kind: 'http_chain', category: vulnClass }),
        (error: unknown) => error instanceof RecipeWiredLegacyCallError &&
          error.code === 'KOVO_RECIPE_WIRED_LEGACY_CALL',
        `${vulnClass} must not reach verifyReplaySpec`,
      )
    }
    // Graduated Track D Cut 1 families are wired and also refuse the legacy DSL.
    for (const [category, recipe] of [
      ['info_disclosure', 'disclosure'],
      ['mass_assignment', 'persisted_mutation'],
      ['csrf', 'persisted_mutation'],
    ] as const) {
      assert.equal(wiredRecipeForSpecKind('http_chain', category), recipe)
      assert.throws(() => assertNotRecipeWiredLegacyCall({ kind: 'http_chain', category }))
    }
    // Unmapped families stay legacy and stay silent.
    for (const [kind, category] of [
      ['http_chain', 'path_traversal'],
      ['http_chain', 'graphql_bola'],
      ['rce_proof', 'ssti'],
    ] as const) {
      assert.equal(wiredRecipeForSpecKind(kind, category), null)
      assert.doesNotThrow(() => assertNotRecipeWiredLegacyCall({ kind, category }))
    }
  })

  test('a wired status differential round-trips through the recipe surface', async () => {
    const args: BooleanOrTimingArgs = {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/search?q=widget',
      controlPathAndQuery: '/api/search?q=widget',
      probePathAndQuery: `/api/search?q=${encodeURIComponent("widget' AND 7919=7919-- -")}`,
      contradictionPathAndQuery: `/api/search?q=${encodeURIComponent("widget' AND 7919=7920-- -")}`,
      param: 'q',
      vulnClass: 'sqli',
      mode: 'status',
      rounds: 2,
    }
    const execution = await runFloorRecipe(floorRecipe('boolean_or_timing', args), {
      request: req => {
        const q = new URL(req.pathAndQuery, ORIGIN).searchParams.get('q') ?? ''
        if (!/AND/.test(q)) return { status: 200, body: JSON.stringify({ rows: [{ id: 1 }] }), route: '/api/search' }
        const match = /AND\s+['"]?(\d+)['"]?\s*=\s*['"]?(\d+)['"]?/.exec(q)
        const equal = match && match[1] === match[2]
        return equal
          ? { status: 200, body: JSON.stringify({ rows: [{ id: 1 }] }), route: '/api/search' }
          : { status: 404, body: '{"error":"not_found"}', route: '/api/search' }
      },
      runId: 'run-v7-cut3b-parity',
      nextExchangeId: seq(),
    })
    assert.equal(execution.result.confirmed, true, execution.failure?.message ?? execution.result.verification.reason)
    assert.equal(execution.result.verification.rule, 'status_differential')
    assert.equal(execution.receipt.vulnClass, 'sqli_status')
    assert.equal(execution.result.exchangeIds.length, 6)
  })
})

describe('v7-kovo-verify-default', () => {
  /**
   * v7 kovo-verify-default — verifies the live `kovo_verify` proof path: ProofReceipt claims,
   * inline TS script execution through `verifyScript` (fail-closed diagnostics), VerifyRpcServer
   * staging modes, and floor-confirmed route handoff into the World Graph snapshot and
   * assignment brief.
   */

  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const SDK_DIR = join(dirname(fileURLToPath(import.meta.url)), '../worker/kovo_verify')

  const ORIGIN = 'https://app.example.invalid'

  test('kovo_verify ProofReceipt cleanly supports BOLA (CWE-639) boundary claims and SSTI (CWE-1336) evaluated expressions with anti-reflection', () => {
    // 1. BOLA via ctx.prove_access_boundary (`kind: 'boundary'`)
    const bolaExchanges: ScriptProofExchange[] = [
      {
        exchangeId: 'ex-ctl', method: 'GET', pathAndQuery: '/api/v1/invoices/101', origin: ORIGIN,
        status: 403, personaHandle: 'anonymous', actorRoleLabel: 'anonymous', body: '{"error":"forbidden"}',
      },
      {
        exchangeId: 'ex-prb', method: 'GET', pathAndQuery: '/api/v1/invoices/101', origin: ORIGIN,
        status: 200, personaHandle: 'member_b', actorRoleLabel: 'member (tenant-b)',
        body: '{"id":"inv-101","owner_id":"owner-a","tenant_id":"tenant-a","email":"alice@tenant-a.example","total":4900}',
      },
    ]
    const bolaBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      title: 'Cross-tenant invoice BOLA read',
      exchanges: bolaExchanges,
      claims: [{ kind: 'boundary', boundaryClass: 'access', controlExchangeId: 'ex-ctl', probeExchangeId: 'ex-prb', expectControlDenied: true }],
    })
    assert.ok(bolaBuilt, 'boundary claim must build a BOLA ProofReceipt')
    assert.equal(bolaBuilt.receipt.vulnClass, 'bola')
    assert.equal(agentProofAttribution(bolaBuilt.receipt.vulnClass).cwe, 'CWE-639')
    const bolaVerdict = verifyReceipt(bolaBuilt.receipt, bolaBuilt.transcript)
    assert.equal(bolaVerdict.confirmed, true, bolaVerdict.reason)

    // 2. SSTI via R2-C-6 host-minted evaluated expression (`kind: 'host_evaluated_expression'`)
    const sstiRunId = 'run-v7-kovo-verify-ssti'
    const sstiChallenge = defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', {
      runId: sstiRunId, origin: ORIGIN, method: 'GET', route: '/api/v1/reports/render', param: 'tpl', armRole: 'probe', exchangeId: 'ex-p',
    })
    const sstiExchanges: ScriptProofExchange[] = [
      {
        exchangeId: 'ex-c', method: 'GET', pathAndQuery: '/api/v1/reports/render?tpl=hello', origin: ORIGIN,
        status: 200, body: '<h1>hello</h1>',
      },
      {
        exchangeId: 'ex-p', method: 'GET', pathAndQuery: `/api/v1/reports/render?tpl=${encodeURIComponent(`{{${sstiChallenge.expressionSyntax}}}`)}`, origin: ORIGIN,
        status: 200, body: `<h1>${sstiChallenge.expectedOutput}</h1>`,
        hostExpressionChallenge: sstiChallenge,
      },
    ]
    const sstiBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      runId: sstiRunId,
      title: 'Report SSTI template evaluation',
      exchanges: sstiExchanges,
      claims: [
        {
          kind: 'host_evaluated_expression',
          controlIds: ['ex-c'],
          probeIds: ['ex-p'],
          hostMintedChallengeIds: [sstiChallenge.challengeId],
        },
      ],
    })
    assert.ok(sstiBuilt, 'host-minted evaluated-expression claim must build an SSTI ProofReceipt')
    assert.equal(sstiBuilt.receipt.vulnClass, 'ssti')
    assert.equal(agentProofAttribution(sstiBuilt.receipt.vulnClass).cwe, 'CWE-1336')
    const sstiVerdict = verifyReceipt(sstiBuilt.receipt, sstiBuilt.transcript, { runId: sstiRunId })
    assert.equal(sstiVerdict.confirmed, true, sstiVerdict.reason)

    // 3. Anti-reflection: raw reflection where the request itself contained expectedOutput MUST fail closed,
    // and plain `body_contains` pairs downgrade to unconfirmed leads (return null).
    const reflectedExchanges: ScriptProofExchange[] = [
      sstiExchanges[0]!,
      {
        exchangeId: 'ex-p', method: 'GET', pathAndQuery: `/api/v1/reports/render?tpl=${sstiChallenge.expectedOutput}`, origin: ORIGIN,
        status: 200, body: `<h1>${sstiChallenge.expectedOutput}</h1>`,
      },
    ]
    const reflectedBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      title: 'Reflected echo is not SSTI',
      exchanges: reflectedExchanges,
      claims: [
        {
          kind: 'host_evaluated_expression',
          controlIds: ['ex-c'],
          probeIds: ['ex-p'],
          hostMintedChallengeIds: [sstiChallenge.challengeId],
        },
      ],
    })
    assert.ok(reflectedBuilt)
    const reflectedVerdict = verifyReceipt(reflectedBuilt.receipt, reflectedBuilt.transcript)
    assert.equal(reflectedVerdict.confirmed, false, 'raw reflection must fail closed')

    const plainBodyContainsBuilt = buildAgentScriptReceipt({
      origin: ORIGIN,
      title: 'Plain body_contains marker is a lead only',
      exchanges: sstiExchanges,
      claims: [
        { kind: 'body_contains', exchangeId: 'ex-c', text: sstiChallenge.expectedOutput, absent: true },
        { kind: 'body_contains', exchangeId: 'ex-p', text: sstiChallenge.expectedOutput, absent: false, message: 'ssti' },
      ],
    })
    assert.equal(plainBodyContainsBuilt, null, 'plain body_contains pair must downgrade to unconfirmed lead')
  })

  async function startBoundaryFixture(): Promise<{ origin: string; grant: Grant; close: () => Promise<void> }> {
    const server = createServer((req, res) => {
      const auth = req.headers.authorization ?? ''
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      res.setHeader('content-type', 'application/json')
      if (url.pathname === '/api/v1/items/1' && req.method === 'GET') {
        if (auth === 'Bearer tok-user-a') {
          res.statusCode = 200
          res.end(JSON.stringify({
            id: 'item-1',
            owner_id: 'owner-acme',
            tenant_id: 'acme',
            email: 'owner@acme.example',
            secretNote: 'private-acme-record-001',
          }))
          return
        }
        res.statusCode = 403
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }
      res.statusCode = 404
      res.end(JSON.stringify({ error: 'not found' }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const port = (server.address() as { port: number }).port
    const origin = `http://127.0.0.1:${port}`
    const persona = (handle: string, roleLabel: string, secret: string): ResolvedPersona => ({
      id: `persona-${handle}`,
      handle,
      roleLabel,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret,
      canaryMarkers: [],
    })
    const personas = new Map<string, ResolvedPersona>([
      ['user_a', persona('user_a', 'member (beta)', 'tok-user-a')],
      ['user_b', persona('user_b', 'member (beta)', 'tok-user-b')],
    ])
    const grant = makeLabGrant(origin, { tier: 2, personas })
    return {
      origin,
      grant,
      close: async () => {
        server.closeAllConnections()
        await new Promise<void>(resolve => server.close(() => resolve()))
      },
    }
  }

  test('inline TS kovo_verify scripts execute and confirm for bare ctx body, export default, and explicit import styles', async t => {
    const fixture = await startBoundaryFixture()
    t.after(() => fixture.close())
    const makeFactory = () => createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      createRpcOptions() {
        return {
          broker: new RequestBroker({ rejectUnauthorized: false }),
          grant: fixture.grant,
          runId: `run-inline-ts-${randomUUID().slice(0, 8)}`,
          assignmentId: 'assignment-inline-ts',
          targetOrigins: [fixture.origin],
        }
      },
    })

    // 1. Bare inline TS body (no imports, no export default, no runVerification)
    const bareVerdict = await verifyScript({
      candidate: {
        name: 'bare.ts',
        runtime: 'ts',
        code: `
const proof = await ctx.prove_access_boundary({
  controlPersona: 'user_b',
  probePersona: 'user_a',
  route: '/api/v1/items/1',
})
return ctx.result({ title: 'Cross-tenant item read (CWE-639)', severity: 'high' })
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(bareVerdict.confirmed, true, `${bareVerdict.reason}: ${bareVerdict.detail} | stderr=${bareVerdict.stderrPreview ?? ''}`)
    assert.equal(bareVerdict.attempts.length, 1)
    assert.equal(bareVerdict.attempts[0]!.oraclePassed, true)

    // 2. Bare inline TS body with snake_case keys and omitted return ctx.result(...)
    const bareNoReturnVerdict = await verifyScript({
      candidate: {
        name: 'bare-no-return.ts',
        runtime: 'ts',
        title: 'Cross-tenant item read auto-result',
        code: `
await ctx.prove_access_boundary({
  control_persona: 'user_b',
  probe_persona: 'user_a',
  route: '/api/v1/items/1',
})
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(bareNoReturnVerdict.confirmed, true, `${bareNoReturnVerdict.reason}: ${bareNoReturnVerdict.detail}`)
    assert.equal(bareNoReturnVerdict.claimTitle, 'Cross-tenant item read auto-result')

    // 3. `export default async (ctx) => { ... }` style (previously exited 0 with claims_missing)
    const exportDefaultVerdict = await verifyScript({
      candidate: {
        name: 'export-default.ts',
        runtime: 'ts',
        code: `
export default async (ctx) => {
  await ctx.prove_access_boundary({
    controlPersona: 'user_b',
    probePersona: 'user_a',
    route: '/api/v1/items/1',
  })
  return ctx.result({ title: 'Export default cross-tenant read (CWE-639)', severity: 'high' })
}
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(exportDefaultVerdict.confirmed, true, `${exportDefaultVerdict.reason}: ${exportDefaultVerdict.detail}`)
    assert.equal(exportDefaultVerdict.attempts[0]!.claimCount, 1)

    // 4. Explicit import (even extensionless `'kovo_verify'`) + `export default defineVerification(...)`
    const importExportVerdict = await verifyScript({
      candidate: {
        name: 'import-export.ts',
        runtime: 'ts',
        code: `
import { defineVerification } from 'kovo_verify'

export default defineVerification({
  async verify(ctx) {
    await ctx.prove_access_boundary({
      controlPersona: 'user_b',
      probePersona: 'user_a',
      route: '/api/v1/items/1',
    })
    return ctx.result({ title: 'Import/export defineVerification read (CWE-639)', severity: 'high' })
  },
})
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(importExportVerdict.confirmed, true, `${importExportVerdict.reason}: ${importExportVerdict.detail}`)

    // 5. prepareVerifyScript is idempotent across styles
    const onceWrapped = prepareVerifyScript(`await ctx.prove_access_boundary({ controlPersona: 'user_b', probePersona: 'user_a', route: '/api/v1/items/1' })`, 'ts')
    assert.equal(prepareVerifyScript(onceWrapped, 'ts'), onceWrapped)
  })

  test('failing and zero-claim inline TS scripts fail closed and surface bounded, redacted exitCode + stderrPreview + usageHint', async t => {
    const fixture = await startBoundaryFixture()
    t.after(() => fixture.close())
    const makeFactory = () => createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      createRpcOptions() {
        return {
          broker: new RequestBroker({ rejectUnauthorized: false }),
          grant: fixture.grant,
          runId: `run-inline-fail-${randomUUID().slice(0, 8)}`,
          assignmentId: 'assignment-inline-fail',
          targetOrigins: [fixture.origin],
        }
      },
    })

    // 1. Runtime error containing a secret-like token must be redacted and bounded to <= 400 chars
    const leakedToken = 'Bearer super_secret_inline_token_987654321'
    const noisyTail = 'X'.repeat(600)
    const runtimeFailVerdict = await verifyScript({
      candidate: {
        name: 'runtime-fail.ts',
        runtime: 'ts',
        code: `
await ctx.http('/api/v1/items/1', { as: 'user_a' })
throw new Error('custom_probe_boom ${leakedToken} ${noisyTail}')
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(runtimeFailVerdict.confirmed, false)
    assert.equal(runtimeFailVerdict.reason, 'claims_missing')
    assert.equal(runtimeFailVerdict.exitCode, 1)
    assert.ok(runtimeFailVerdict.stderrPreview && runtimeFailVerdict.stderrPreview.includes('custom_probe_boom'))
    assert.ok(runtimeFailVerdict.stderrPreview.length <= 400, `stderrPreview must be <= 400 chars, got ${runtimeFailVerdict.stderrPreview.length}`)
    assert.equal(runtimeFailVerdict.stderrPreview.includes('super_secret_inline_token_987654321'), false, 'stderrPreview must redact Bearer tokens')
    assert.match(runtimeFailVerdict.stderrPreview, /\[redacted\]/)
    assert.equal(runtimeFailVerdict.usageHint, KOVO_VERIFY_USAGE_HINT)

    // 2. Zero-claim script (makes an HTTP call but records no claims) still fails closed
    const zeroClaimsVerdict = await verifyScript({
      candidate: {
        name: 'zero-claims.ts',
        runtime: 'ts',
        code: `
await ctx.http('/api/v1/items/1', { as: 'user_a' })
console.log('confirmed: true')
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(zeroClaimsVerdict.confirmed, false)
    assert.equal(zeroClaimsVerdict.reason, 'claims_missing')
    assert.ok(zeroClaimsVerdict.usageHint, 'zero-claim failure must surface usageHint')

    // 3. Syntax error surfaces non-zero exitCode + bounded stderrPreview
    const syntaxFailVerdict = await verifyScript({
      candidate: {
        name: 'syntax-fail.ts',
        runtime: 'ts',
        code: `await ctx.prove_access_boundary({ unclosed: `,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(syntaxFailVerdict.confirmed, false)
    assert.equal(syntaxFailVerdict.reason, 'claims_missing')
    assert.notEqual(syntaxFailVerdict.exitCode, 0)
    assert.ok(syntaxFailVerdict.stderrPreview && syntaxFailVerdict.stderrPreview.length > 0 && syntaxFailVerdict.stderrPreview.length <= 400)
  })

  test('VerifyRpcServer stages hostDir, token, context.json, and verify.sock with container-UID-accessible modes even under umask 0077', async t => {
    const fixture = await startBoundaryFixture()
    t.after(() => fixture.close())
    const previousUmask = process.umask(0o077)
    const server = new VerifyRpcServer({
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant: fixture.grant,
      runId: `run-umask-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assignment-umask',
      targetOrigins: [fixture.origin],
    })
    t.after(async () => {
      process.umask(previousUmask)
      await server.close()
    })
    await server.start()
    const dirMode = statSync(server.hostDir).mode & 0o777
    const contextMode = statSync(join(server.hostDir, VERIFY_RPC_CONTEXT_NAME)).mode & 0o777
    const tokenMode = statSync(join(server.hostDir, VERIFY_RPC_TOKEN_NAME)).mode & 0o777
    const socketMode = statSync(server.socketPath).mode & 0o777
    assert.equal(dirMode, 0o750, `RPC hostDir must be group-scoped 0o750 for container --group-add (got 0${dirMode.toString(8)})`)
    assert.equal(contextMode, 0o640, `context.json must be group-scoped 0o640 (got 0${contextMode.toString(8)})`)
    assert.equal(tokenMode, 0o640, `token must be group-scoped 0o640 (got 0${tokenMode.toString(8)})`)
    assert.equal(socketMode, 0o660, `verify.sock must be group-scoped 0o660 (got 0${socketMode.toString(8)})`)
    assert.equal(dirMode & 0o007, 0, 'RPC hostDir must have zero world bits')
    assert.equal(contextMode & 0o007, 0, 'context.json must have zero world bits')
    assert.equal(tokenMode & 0o007, 0, 'token must have zero world bits')
    assert.equal(socketMode & 0o007, 0, 'verify.sock must have zero world bits')
  })

  test('TS wrapper edge cases (markdown fences, inline semicolon export default, standalone async fn)', async t => {
    const fixture = await startBoundaryFixture()
    t.after(() => fixture.close())
    const makeFactory = () => createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      createRpcOptions() {
        return {
          broker: new RequestBroker({ rejectUnauthorized: false }),
          grant: fixture.grant,
          runId: `run-edge-${randomUUID().slice(0, 8)}`,
          assignmentId: 'assignment-edge',
          targetOrigins: [fixture.origin],
        }
      },
    })

    // 1. Markdown-fenced TS script
    const fencedVerdict = await verifyScript({
      candidate: {
        name: 'fenced.ts',
        runtime: 'ts',
        code: [
          '```ts',
          "await ctx.prove_access_boundary({ controlPersona: 'user_b', probePersona: 'user_a', route: '/api/v1/items/1' })",
          "return ctx.result({ title: 'Fenced TS BOLA read (CWE-639)' })",
          '```',
        ].join('\n'),
      },
      openAttempt: makeFactory(),
    })
    assert.equal(fencedVerdict.confirmed, true, `${fencedVerdict.reason}: ${fencedVerdict.detail}`)

    // 2. Single-line statement followed by `; export default async (ctx) => ...`
    const inlineExportVerdict = await verifyScript({
      candidate: {
        name: 'inline-export.ts',
        runtime: 'ts',
        code: "const route = '/api/v1/items/1'; export default async (ctx) => { await ctx.prove_access_boundary({ controlPersona: 'user_b', probePersona: 'user_a', route }); return ctx.result({ title: 'Inline export default read (CWE-639)' }) }",
      },
      openAttempt: makeFactory(),
    })
    assert.equal(inlineExportVerdict.confirmed, true, `${inlineExportVerdict.reason}: ${inlineExportVerdict.detail}`)

    // 3. Standalone `async (ctx) => { ... }` and `async function(ctx) { ... }` without `export default`
    const standaloneFnVerdict = await verifyScript({
      candidate: {
        name: 'standalone-fn.ts',
        runtime: 'ts',
        code: "async function(ctx) { await ctx.prove_access_boundary({ controlPersona: 'user_b', probePersona: 'user_a', route: '/api/v1/items/1' }); return ctx.result({ title: 'Standalone async fn read (CWE-639)' }) }",
      },
      openAttempt: makeFactory(),
    })
    assert.equal(standaloneFnVerdict.confirmed, true, `${standaloneFnVerdict.reason}: ${standaloneFnVerdict.detail}`)
  })

  test('World Graph planner snapshot and worker assignment brief mark floor-confirmed routes as DO NOT RE-PROVE without 10-item truncation', () => {
    const confirmed = Array.from({ length: 14 }, (_, i) => ({
      origin: 'http://127.0.0.1:4101',
      method: 'GET',
      path: `/api/v1/resource-${i + 1}/:id`,
      cwe: 'CWE-639',
      probeClass: 'broken-access-control',
    }))

    // The World Graph planner input marks every floor-confirmed template confirmed (no 10-item cap)
    // and ranks the remaining unconfirmed surface first.
    const snapshot = buildWorldGraphSnapshot({
      runId: 'run-confirmed-refs',
      approvedOrigins: ['http://127.0.0.1:4101'],
      endpoints: [
        ...confirmed.map(ref => ({ origin: ref.origin, method: ref.method, pathTemplate: ref.path })),
        { origin: 'http://127.0.0.1:4101', method: 'POST', pathTemplate: '/api/v2/unconfirmed-action' },
      ],
      exchanges: [],
      confirmedRefs: confirmed,
    })
    const confirmedGroups = snapshot.groups.filter(group => group.confirmed)
    assert.equal(confirmedGroups.reduce((sum, group) => sum + group.endpointCount, 0), 14, 'must not truncate 14 floor hits at 10')
    assert.equal(snapshot.groups[0]?.confirmed, false, 'unconfirmed surfaces must lead the planner snapshot')

    const brief = JSON.parse(buildAssignmentBrief({
      missionKind: 'class_scan',
      origin: 'http://127.0.0.1:4101',
      routes: [{ method: 'POST', path: '/api/v1/unconfirmed-action', riskScore: 85 }],
      alreadyConfirmedOnOrigin: confirmed.slice(0, 4),
    })) as { alreadyConfirmedDirective?: string; alreadyConfirmedOnOrigin?: unknown[] }
    assert.match(brief.alreadyConfirmedDirective ?? '', /ALREADY CONFIRMED BY FLOOR — DO NOT RE-PROVE/)
    assert.equal(brief.alreadyConfirmedOnOrigin?.length, 4)
  })
})
