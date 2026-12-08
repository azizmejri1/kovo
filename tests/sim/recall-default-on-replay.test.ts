/**
 * C17 Default-ON Swarm + pre-swarm `$0` matrix-sweep handoff replay gate (auto-run by `scripts/sim-gate.sh`).
 *
 * Guards the REAL production default (zero pipeline feature flags):
 *   1. Seam defaults: zero Recall/pipeline env flags remain (retired opt-outs are inert).
 *   2. Engine flow (deterministic stub turn driver, in-process): the shared `$0`-LLM matrix-sweep pipeline finishes
 *      BEFORE the swarm (C24 `RunSession` pre-swarm stage) and hands off to SwarmCoordinator workers + unified
 *      `verify_finding` + byte-stable KV prefix + durable transcript invariant.
 *   3. Execution end-to-end: every `recallProfile: 'v10-default-on'` cassette replays through the real
 *      `Execution` + live loopback app at $0.00 / 0 tokens and kernel-confirms via `verify_finding`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  runOption7V9Engine,
  type EngineHttpRequest,
  type EngineHttpResponse,
  type InvestigatorAction,
  type Option7TurnRequest,
} from '../../src/server/engine/option7-coordinator.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import type { MissingRoleGuardLead } from '../../src/server/discovery/audit/policy-model-extractor.ts'
import {
  executeAutorizeReplay,
  type AutorizeReplayTransport,
} from '../../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../../src/server/engine/captured-wire-vault.ts'
import { PersonaObjectLedger } from '../../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../../src/server/engine/proxy-grid.ts'
import type { IntraTenantRolePremise } from '../../src/server/kernel/index.ts'
import { buildV9LiveRepoBashSeam } from '../../src/server/engine/repo-bash.ts'
import {
  Plane1ExchangeCapture,
  verifyPlane1Anomalies,
} from '../../src/server/orchestration/run-session-plane1-verify.ts'
import {
  applyEnv,
  DEFAULT_ON_RECALL_PROFILE,
  discoverCassettes,
  RECALL_PROFILE_ENV,
  replayCassetteThroughExecution,
  RETIRED_RECALL_FLAGS,
} from './cassette-replay-harness.ts'

function withDefaultOnEnv<T>(fn: () => Promise<T> | T): Promise<T> {
  const restore = applyEnv(RECALL_PROFILE_ENV[DEFAULT_ON_RECALL_PROFILE])
  return Promise.resolve().then(fn).finally(restore)
}

function parseVerifyPreview(preview: string): Record<string, unknown> {
  try {
    return JSON.parse(preview) as Record<string, unknown>
  } catch {
    /* truncated preview */
  }
  const out: Record<string, unknown> = {}
  for (const key of ['verified', 'confirmed']) {
    const m = new RegExp(`"${key}":(true|false)`).exec(preview)
    if (m) out[key] = m[1] === 'true'
  }
  const fid = /"findingId":"([^"]+)"/.exec(preview)
  if (fid) out.findingId = fid[1]
  return out
}

test('default profile: zero Recall env flags remain, and the retired opt-outs are inert', () =>
  withDefaultOnEnv(() => {
    assert.deepEqual(
      RECALL_PROFILE_ENV[DEFAULT_ON_RECALL_PROFILE],
      {},
      'the default profile pins no Recall env flag',
    )
    for (const optOut of ['0', 'false', 'off', 'no']) {
      const env = Object.fromEntries(RETIRED_RECALL_FLAGS.map(f => [f, optOut]))
      // Retired flags are inert: the live seam extras depend only on the repo + backend, never on a Recall env flag.
      assert.deepEqual(
        buildV9LiveRepoBashSeam({ repoDir: null, runId: 'run_sim_retired_opt_out', env }),
        {},
      )
    }
  }))

const ORIGIN = 'http://127.0.0.1:4702'
const ROUTES: readonly GridRoute[] = [
  {
    routeKey: `${ORIGIN} PATCH /membership`,
    origin: ORIGIN,
    method: 'PATCH',
    pathTemplate: '/membership',
    authSchemes: ['bearer'],
    isMutation: true,
    isAuthInfra: false,
    authoritative: true,
  },
  {
    routeKey: `${ORIGIN} POST /api/user-preferences`,
    origin: ORIGIN,
    method: 'POST',
    pathTemplate: '/api/user-preferences',
    authSchemes: ['bearer'],
    isMutation: true,
    isAuthInfra: false,
    authoritative: true,
  },
]
const PRINCIPALS: readonly GridPrincipal[] = [
  {
    id: 'org_a_owner',
    tenantId: 'org-a',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_a_member',
    tenantId: 'org-a',
    role: 'member',
    privilegeTier: 'low',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_b_owner',
    tenantId: 'org-b',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'anon',
    tenantId: 'public',
    role: 'anon',
    privilegeTier: 'low',
    authState: 'active',
    multiTenant: false,
  },
]

test('C17 default-ON engine flow: pre-swarm $0 matrix sweep handoff + SwarmCoordinator + verify_finding + byte-stable KV prefix', () =>
  withDefaultOnEnv(async () => {
    let membershipRole = 'member'
    let exSeq = 0
    const matrixConfirmed: string[] = []
    const transport = async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
      const exchangeId = `host_ex_${++exSeq}`
      const p = req.principalId ?? 'anon'
      if (p === 'anon') return { status: 401, exchangeId, bodyText: '{"error":"unauth"}' }
      if (p === 'org_b_owner') return { status: 403, exchangeId, bodyText: '{"error":"wrong_org"}' }
      if (req.path === '/membership') {
        if (req.method === 'PATCH') {
          try {
            const parsed = JSON.parse(req.body ?? '{}') as { role?: string }
            if (typeof parsed.role === 'string') membershipRole = parsed.role
          } catch {
            /* ignore */
          }
          return {
            status: 200,
            exchangeId,
            bodyText: JSON.stringify({ id: 'mem_a_2', role: membershipRole }),
            stateMutated: true,
          }
        }
        return {
          status: 200,
          exchangeId,
          bodyText: JSON.stringify({ id: 'mem_a_2', role: membershipRole }),
        }
      }
      if (req.path === '/api/user-preferences') {
        return { status: 200, exchangeId, bodyText: '{"ok":true}' }
      }
      return { status: 404, exchangeId, bodyText: '{"error":"not_found"}' }
    }

    const policyLeads: MissingRoleGuardLead[] = [
      {
        id: 'pl_1',
        language: 'typescript',
        resource: 'membership',
        file: 'routes/membership.ts',
        line: 10,
        enclosingSymbol: 'patchMembership',
        operationHint: 'PATCH /membership',
        routeHint: 'PATCH /membership',
        requiredRoles: ['owner'],
        guardedSiblings: [],
        confidence: 'high',
        reason: 'role_defining_mutation',
        rolePremise: {
          kind: 'whitebox_guard_premise',
          resource: 'membership',
          operationHint: 'PATCH /membership',
          requiredRoles: ['owner'],
          file: 'routes/membership.ts',
          line: 10,
          evidenceSummary: 'role write without owner check',
        },
      },
    ]
    // The shared Plane-1 pre-swarm stage (`RunSession`) runs Autorize replay + `verifyPlane1Anomalies` before the swarm launches.
    const vault = new CapturedWireVault()
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    const azTransport: AutorizeReplayTransport = async req => {
      const res = await transport({
        origin: req.origin,
        method: req.method,
        path: req.pathAndQuery,
        headers: req.headers,
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(req.persona ? { principalId: req.persona } : {}),
      })
      return {
        status: res.status,
        responseHeaders: res.headers ?? { 'content-type': 'application/json' },
        responseBody: res.bodyText ?? '',
        hostExchangeId: res.exchangeId,
      }
    }
    vault.record({
      origin: ORIGIN,
      method: 'PATCH',
      path: '/membership',
      requestHeaders: { accept: 'application/json', 'content-type': 'application/json' },
      requestBody: JSON.stringify({ role: 'owner' }),
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'mem_a_2', role: 'owner' }),
      personaLabel: 'org_a_owner',
      hostExchangeId: 'host_seed_1',
    })
    vault.record({
      origin: ORIGIN,
      method: 'GET',
      path: '/membership',
      requestHeaders: { accept: 'application/json' },
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'mem_a_2', role: 'member' }),
      personaLabel: 'org_a_owner',
      hostExchangeId: 'host_seed_2',
    })
    const hostRolePremises: readonly IntraTenantRolePremise[] = [
      {
        kind: 'whitebox_guard',
        hostVerified: true,
        operationKey: 'PATCH /membership',
        requiredRole: 'owner',
        file: 'routes/membership.ts',
        line: 10,
        symbol: 'patchMembership',
        guardPattern: 'requireRole("owner")',
        scope: 'target',
        routeTemplate: '/membership',
      },
    ]
    const capture = new Plane1ExchangeCapture()
    const capTransport = capture.wrap(azTransport)
    const replay = await executeAutorizeReplay({
      vault,
      personaLedger: ledger,
      principals: PRINCIPALS,
      personas: new Map(),
      allowedOrigins: [ORIGIN],
      transport: capTransport,
    })
    const plane1Personas = new Map<string, ResolvedPersona>(
      PRINCIPALS.filter(p => p.id !== 'anon').map(p => [
        p.id,
        {
          id: p.id,
          handle: p.id,
          roleLabel: `${p.id} (${p.tenantId} ${p.role})`,
          tenantRef: p.tenantId,
          privilege: p.role,
          originAllowlist: [ORIGIN],
        } as unknown as ResolvedPersona,
      ]),
    )
    const confirm = await verifyPlane1Anomalies({
      anomalies: replay.anomalies,
      capture,
      transport: capTransport,
      personas: plane1Personas,
      hostRolePremises,
      signal: new AbortController().signal,
      shouldStop: () => null,
      // Test persistence sink: attribute the receipt to the kernel-bound operation (`METHOD /path`).
      persist: async (out, _steps, vulnClass) => {
        const [method = '', path = ''] = (out.operationKey ?? '').split(' ')
        return {
          findingId: `mxs_persisted_${matrixConfirmed.length + 1}`,
          origin: ORIGIN,
          method,
          path,
          vulnClass,
        }
      },
      onConfirmed: (outcome, findingId) => {
        matrixConfirmed.push(`${findingId}:${outcome.method} ${outcome.path}`)
      },
    })
    capture.dispose()
    const reqsByBranch = new Map<string, Option7TurnRequest[]>()
    const verifyOuts: Array<Record<string, unknown>> = []
    const result = await runOption7V9Engine({
      hostRolePremises,
      runId: 'run_sim_c17_default_on_engine',
      routes: ROUTES,
      principals: PRINCIPALS,
      allowedOrigins: [ORIGIN],
      assetConcurrency: 2,
      maxTurnsPerBranch: 6,
      policyLeads,
      preSwarm: {
        matrixSweep: {
          sweepId: 'autorize-pre-swarm:run_sim_c17_default_on_engine',
          slotsPlanned: replay.framesConsidered,
          slotsExecuted: replay.armsSent,
          anomaliesFound: replay.anomalies.length,
          leadsProduced: [],
          confirmedCount: confirm.confirmed.length,
          elapsedMs: replay.elapsedMs + confirm.elapsedMs,
          aborted: replay.aborted,
        },
        confirmed: confirm.confirmed.map((outcome, i) => ({
          outcome,
          findingId: `mxs_persisted_${i + 1}`,
        })),
        autorizeDossiers: confirm.dossiers,
      },
      transport,
      onTurn: rec => {
        for (const e of rec.entries) {
          if (e.tool === 'verify_finding') {
            verifyOuts.push(JSON.parse(e.result) as Record<string, unknown>)
          }
        }
      },
      turnDriver: async req => {
        const list = reqsByBranch.get(req.branchId) ?? []
        list.push(req)
        reqsByBranch.set(req.branchId, list)
        if (req.turn === 1) {
          return [
            {
              tool: 'http_send',
              principalId: 'org_a_member',
              origin: ORIGIN,
              method: 'POST',
              path: '/api/user-preferences',
              body: '{"theme":"dark"}',
            } as InvestigatorAction,
          ]
        }
        if (req.turn === 2) {
          return [
            {
              tool: 'verify_finding',
              exchangeIds: ['host_ex_1'],
              oracle: 'intra_tenant_rbac_bfla',
            } as InvestigatorAction,
          ]
        }
        return [{ tool: 'complete', summary: 'c17 worker settled' }]
      },
    })

    // The pre-swarm matrix sweep ran default-ON, confirmed PATCH /membership, and rode into the engine result + ledgers.
    assert.ok(result.matrixSweep, 'default-ON C17 engine must carry the pre-swarm matrix sweep')
    assert.ok(
      result.matrixSweep.slotsExecuted > 0,
      `matrix sweep must execute slots, got ${JSON.stringify(result.matrixSweep)}`,
    )
    assert.deepEqual(matrixConfirmed, ['mxs_persisted_1:PATCH /membership'])
    assert.ok(
      result.confirmedFindings.some(f => f.findingId === 'mxs_persisted_1'),
      'pre-swarm confirmation on the engine ledger',
    )
    assert.ok(
      result.swarm.siblingSweepsSpawned >= 1,
      'a pre-swarm confirmation fans out its Sibling-Sweep worker',
    )

    // SwarmCoordinator ran workers, preserved durable transcripts, and rejected clean verify_finding calls cleanly.
    assert.ok(result.swarm.workers.length >= 1, 'SwarmCoordinator must run workers')
    assert.ok(result.swarm.turnsUsed > 0, 'swarm must execute turns')
    assert.equal(
      result.swarm.transcriptInvariantOk,
      true,
      'turnsUsed > 0 => durableTranscriptTurns > 0',
    )
    assert.ok(verifyOuts.length >= 1, 'verify_finding must be exercised')
    for (const v of verifyOuts)
      assert.equal(v.verified, false, 'unqualified preferences probe must reject')

    // KV-cache prefix stability: messages[0] (system) and messages[1] (worker kickoff) stay byte-identical across turns.
    for (const [branchId, reqs] of reqsByBranch) {
      if (reqs.length < 2) continue
      const sys0 = reqs[0]!.messages[0]?.content ?? ''
      const kick0 = reqs[0]!.messages[1]?.content ?? ''
      for (const r of reqs.slice(1)) {
        assert.equal(r.messages[0]?.content, sys0, `messages[0] drifted on ${branchId}`)
        assert.equal(r.messages[1]?.content, kick0, `messages[1] drifted on ${branchId}`)
      }
    }
  }))

const defaultOnCassettes = discoverCassettes().filter(c => c.profile === DEFAULT_ON_RECALL_PROFILE)

test('default-ON cassette inventory: at least one committed v10-default-on cassette', () => {
  assert.ok(
    defaultOnCassettes.length >= 1,
    "expected >=1 committed cassette with manifest recallProfile 'v10-default-on' under tests/sim/cassettes/",
  )
})

for (const cassette of defaultOnCassettes) {
  const { manifest, label } = cassette
  test(`default-ON cassette replay: ${label} (${manifest?.app ?? 'unknown'}) through real Execution with zero pipeline flags`, () =>
    withDefaultOnEnv(async () => {
      assert.ok(manifest, `missing manifest in ${label}`)
      const out = await replayCassetteThroughExecution(cassette.path, manifest, cassette.profile)

      const swarm = out.completed.swarm as
        | {
            workers?: number
            turnsUsed?: number
            durableTranscriptTurns?: number
            transcriptInvariantOk?: boolean
          }
        | undefined
      assert.ok(
        swarm && Number(swarm.workers ?? 0) >= 1,
        `v9.option7.completed must carry swarm telemetry: ${Object.keys(out.completed).join(',')}`,
      )
      assert.equal(
        swarm.transcriptInvariantOk,
        true,
        'swarm durable transcript invariant must hold',
      )
      const matrix = out.completed.matrixSweep as { slotsExecuted?: number } | undefined
      assert.ok(
        matrix && Number(matrix.slotsExecuted ?? 0) > 0,
        `matrix sweep must execute slots (default-ON): ${JSON.stringify(matrix)}`,
      )

      const tools = out.transcriptTools
      assert.ok(
        out.v9WorkerTurnsUsed > 0 && tools.length > 0,
        'turnsUsed > 0 => durable transcript turns > 0',
      )

      if ((manifest.expectedMinConfirmed ?? 0) > 0) {
        assert.ok(
          out.confirmedCount >= manifest.expectedMinConfirmed!,
          `expected >= ${manifest.expectedMinConfirmed} confirmed finding(s), got ${out.confirmedCount}`,
        )
        const verifies = tools
          .filter(t => t.name === 'verify_finding')
          .map(t => parseVerifyPreview(t.resultPreview))
        const confirmed = verifies.find(v => v.verified === true)
        assert.ok(confirmed, 'expected a kernel-confirmed verify_finding in the durable transcript')
      }
    }))
}
