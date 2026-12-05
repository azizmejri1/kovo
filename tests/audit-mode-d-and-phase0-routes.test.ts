/**
 * Hollow-seam audit guards (P0 #3, P1 #12/#13, credential-header unification):
 *   1. A Mode-D `verify_finding` script verdict is attributed to the endpoint the script proof actually confirmed,
 *      never to whichever exchange happened to be recorded last.
 *   2. Phase-0 endpoint metadata (`authRequirement`, ownership guard, sinks, code location) survives the v9 route
 *      bootstrap, and `runtime_spa_routes` API calls become live route candidates.
 *   3. One authoritative credential-header vocabulary is shared by the broker, wire provenance, and the
 *      non-AuthZ replay header builder.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { crossOriginSensitiveHeaders } from '../src/server/boundary/transport/broker-helpers.ts'
import {
  buildWireCredentialProvenance,
  computeWireCredentialFingerprint,
} from '../src/server/boundary/transport/broker-types.ts'
import {
  BROKER_OWNED_HEADERS,
  CREDENTIAL_HEADERS,
} from '../src/server/core/http/credential-headers.ts'
import { ConfirmedEndpointLedger } from '../src/server/engine/confirmed-endpoint-ledger.ts'
import type { CrownJewelAsset } from '../src/server/engine/engine-types.ts'
import {
  bootstrapV9Routes,
  loadPhase0RuntimeCatalogsFromStorage,
  mergePhase0CatalogRoutes,
} from '../src/server/engine/live-bootstrap.ts'
import {
  createScriptProofEndpointTracker,
  executeVerifyFindingAction,
} from '../src/server/engine/option7-tool-executors.ts'
import type { Option7ToolContext } from '../src/server/engine/option7-tools.ts'
import {
  executeVerifyFinding,
  type VerifyFindingArgs,
} from '../src/server/engine/tools/verify-finding.ts'
import { Store } from '../src/server/store.ts'
import { createHostFactLog } from '../src/server/verify/compiler/trace-to-kernel.ts'
import {
  buildReplayHeaders,
  CREDENTIAL_HEADERS as CHOREO_CREDENTIAL_HEADERS,
} from '../src/server/verify/compiler/non-authz-choreo-primitives.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ASSET = { assetId: 'asset_docs', origins: [ORIGIN] } as unknown as CrownJewelAsset

/** Minimal tool context: the last recorded exchange is an UNRELATED route (the pre-fix attribution source). */
function toolContext(
  verifyFinding: (args: VerifyFindingArgs) => ReturnType<typeof executeVerifyFinding>,
) {
  const ledger = new ConfirmedEndpointLedger()
  const published: Array<Record<string, unknown>> = []
  const ctx = {
    deps: { verifyFinding, principals: [], runId: 'run_audit' },
    factLog: createHostFactLog(),
    exchanges: [
      {
        exchangeId: 'ex_unrelated',
        seq: 1,
        origin: ORIGIN,
        method: 'GET',
        path: '/api/health',
        status: 200,
        personaId: 'member',
      },
    ],
    allowedOrigins: [ORIGIN],
    confirmed: [],
    confirmedEndpoints: ledger,
    scriptRunExchanges: new Map(),
    bus: { publish: (ev: Record<string, unknown>) => published.push(ev) },
  } as unknown as Option7ToolContext
  return { ctx, ledger, published }
}

/** Mode-D script verdict through the real `executeVerifyFinding` + the live adapter's endpoint tracker. */
function modeDVerifyFinding(proof: { origin?: string; method?: string; path?: string }) {
  const tracker = createScriptProofEndpointTracker()
  return async (args: VerifyFindingArgs) =>
    tracker.attach(
      await executeVerifyFinding(args, {
        factLog: createHostFactLog(),
        personas: new Map(),
        runId: 'run_audit',
        repoRoot: null,
        transport: async () => {
          throw new Error('Mode D never replays a cited trace')
        },
        runScriptProof: async () => {
          const res = {
            confirmed: true,
            reason: 'kernel confirmed',
            vulnClass: 'sqli',
            findingId: 'fnd_script_1',
            ...proof,
          }
          return { ...res, ...(tracker.note(res) ?? {}) }
        },
      }),
    )
}

describe('P0 #3: Mode-D script verdict endpoint attribution', () => {
  test('records the script-confirmed endpoint, not ctx.exchanges.at(-1)', async () => {
    const { ctx, ledger } = toolContext(
      modeDVerifyFinding({ origin: ORIGIN, method: 'post', path: '/api/reports/search' }),
    )
    const out = JSON.parse(
      await executeVerifyFindingAction(ctx, ASSET, {
        tool: 'verify_finding',
        callId: 'c1',
        script: 'export default async function (ctx) { return true }',
        title: 'report search differential',
      } as Parameters<typeof executeVerifyFindingAction>[2]),
    ) as Record<string, unknown>
    assert.equal(out.verified, true)
    assert.equal(out.mode, 'D')
    assert.deepEqual([out.origin, out.method, out.path], [ORIGIN, 'POST', '/api/reports/search'])
    assert.equal(ctx.confirmed.length, 1)
    assert.deepEqual(
      { ...ctx.confirmed[0]!.terminal, impactTier: undefined },
      { origin: ORIGIN, method: 'POST', path: '/api/reports/search', impactTier: undefined },
    )
    assert.notEqual(
      ctx.confirmed[0]!.principalId,
      'member',
      'the unrelated exchange actor is not attributed',
    )
    const recorded = ledger.list()
    assert.equal(recorded.length, 1)
    assert.equal(recorded[0]!.pathTemplate, '/api/reports/search')
    assert.equal(recorded[0]!.method, 'POST')
    assert.equal(
      ledger.match({ origin: ORIGIN, method: 'GET', path: '/api/health', vulnClass: 'sqli' }),
      undefined,
      'the unrelated last exchange is never suppressed as confirmed',
    )
  })

  test('a proof without a full endpoint keeps the legacy fallback (no fabricated attribution)', async () => {
    const { ctx } = toolContext(modeDVerifyFinding({ origin: ORIGIN, method: 'POST' }))
    const out = JSON.parse(
      await executeVerifyFindingAction(ctx, ASSET, {
        tool: 'verify_finding',
        callId: 'c2',
        script: 'export default async function (ctx) { return true }',
      } as Parameters<typeof executeVerifyFindingAction>[2]),
    ) as Record<string, unknown>
    assert.equal(out.verified, true)
    assert.deepEqual([out.method, out.path], ['GET', '/api/health'])
  })

  test('tracker never re-attaches an endpoint to a rejected or different finding', () => {
    const tracker = createScriptProofEndpointTracker()
    assert.equal(
      tracker.note({
        confirmed: false,
        findingId: 'f1',
        origin: ORIGIN,
        method: 'GET',
        path: '/a',
      }),
      null,
    )
    assert.ok(
      tracker.note({ confirmed: true, findingId: 'f2', origin: ORIGIN, method: 'GET', path: '/b' }),
    )
    const other = tracker.attach({ verified: true, findingId: 'f3' } as unknown as Awaited<
      ReturnType<typeof executeVerifyFinding>
    >)
    assert.equal('confirmedEndpoint' in other, false)
    const match = tracker.attach({ verified: true, findingId: 'f2' } as unknown as Awaited<
      ReturnType<typeof executeVerifyFinding>
    >)
    assert.deepEqual(match.confirmedEndpoint, { origin: ORIGIN, method: 'GET', path: '/b' })
  })
})

describe('P1 #12/#13: Phase-0 route metadata survives the v9 bootstrap', () => {
  test('projects authRequirement / ownershipGuard / sinkKinds / codeLocation from persisted endpoints', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-audit-bootstrap-'))
    const storage = new Store(dataDir)
    try {
      const { runId } = await setupApprovedRun(storage, {
        environment: 'local-lab',
        seeds: [ORIGIN],
        tier: 2,
      })
      storage.upsertEndpoint({
        runId,
        origin: ORIGIN,
        method: 'GET',
        pathTemplate: '/api/projects/:id',
        source: 'repo_ast',
        authRequirement: 'bearerAuth',
        ownershipGuard: 'tenantId',
        sinkKinds: ['db_query'],
        codeLocation: { repo: 'app', file: 'src/routes/projects.ts', startLine: 42, endLine: 60 },
      })
      storage.upsertEndpoint({
        runId,
        origin: ORIGIN,
        method: 'GET',
        pathTemplate: '/api/public',
        source: 'spa_crawl',
      })
      const routes = bootstrapV9Routes(storage, storage.run(runId))
      const guarded = routes.find(r => r.pathTemplate === '/api/projects/:id')
      assert.ok(guarded, 'persisted endpoint bootstrapped')
      assert.deepEqual(guarded.authSchemes, ['bearer'])
      assert.equal(guarded.ownershipGuard, 'tenantId')
      assert.deepEqual(guarded.sinkKinds, ['db_query'])
      assert.deepEqual(guarded.codeLocation, { file: 'src/routes/projects.ts', line: 42 })
      const open = routes.find(r => r.pathTemplate === '/api/public')
      assert.ok(open)
      assert.deepEqual(open.authSchemes, [], 'no persisted requirement -> no invented scheme')
      assert.equal(open.ownershipGuard, undefined)
    } finally {
      storage.close()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('loads runtime_spa_routes API calls and merges in-scope ones into bootstrap routes', () => {
    const facts = [
      {
        id: 'f1',
        kind: 'note',
        origin: ORIGIN,
        data: {
          subkind: 'runtime_spa_routes',
          origin: ORIGIN,
          spaRoutes: [
            {
              path: '/dashboard',
              apiCalls: [
                { method: 'get', path: '/api/dashboard/widgets' },
                { method: 'POST', path: '/api/dashboard/widgets' },
                { method: 'GET', path: '/api/dashboard/widgets' },
                { method: 'GET', path: '/api/billing', serviceOrigin: 'http://127.0.0.1:10' },
                { method: 'BOGUS', path: '/api/x' },
                { method: 'GET', path: 'relative' },
              ],
            },
            {
              path: '/settings',
              serviceOrigin: 'http://127.0.0.1:11',
              apiCalls: [{ method: 'GET', path: '/api/me' }],
            },
          ],
        },
      },
      {
        id: 'f2',
        kind: 'note',
        origin: ORIGIN,
        tainted: true,
        data: {
          subkind: 'runtime_spa_routes',
          spaRoutes: [{ path: '/', apiCalls: [{ method: 'GET', path: '/api/tainted' }] }],
        },
      },
    ]
    const catalogs = loadPhase0RuntimeCatalogsFromStorage({ listFacts: () => facts }, 'run_audit')
    assert.deepEqual(catalogs.spaApiCalls, [
      { origin: ORIGIN, method: 'GET', path: '/api/dashboard/widgets' },
      { origin: ORIGIN, method: 'POST', path: '/api/dashboard/widgets' },
      { origin: 'http://127.0.0.1:10', method: 'GET', path: '/api/billing' },
      { origin: 'http://127.0.0.1:11', method: 'GET', path: '/api/me' },
    ])
    const merged = mergePhase0CatalogRoutes([], catalogs, [ORIGIN, 'http://127.0.0.1:11'])
    assert.deepEqual(
      merged.map(r => r.routeKey).sort(),
      [
        'http://127.0.0.1:11 GET /api/me',
        `${ORIGIN} GET /api/dashboard/widgets`,
        `${ORIGIN} POST /api/dashboard/widgets`,
      ],
      'only approved origins become routes; the unapproved service origin is dropped',
    )
    assert.equal(merged.find(r => r.method === 'POST')?.isMutation, true)
  })
})

describe('Unified CREDENTIAL_HEADERS', () => {
  test('one vocabulary covers x-access-token and x-session-token', () => {
    for (const h of [
      'authorization',
      'proxy-authorization',
      'cookie',
      'x-api-key',
      'x-auth-token',
      'x-access-token',
      'x-session-token',
    ])
      assert.ok(CREDENTIAL_HEADERS.has(h), h)
    for (const h of CREDENTIAL_HEADERS) assert.ok(BROKER_OWNED_HEADERS.has(h), `broker owns ${h}`)
    assert.ok(BROKER_OWNED_HEADERS.has('host') && BROKER_OWNED_HEADERS.has('content-length'))
  })

  test('broker redirect stripping and the non-AuthZ choreography share the same set', () => {
    assert.equal(crossOriginSensitiveHeaders, CREDENTIAL_HEADERS)
    assert.equal(CHOREO_CREDENTIAL_HEADERS, CREDENTIAL_HEADERS)
    const replay = buildReplayHeaders(
      {
        'X-Access-Token': 'a',
        'x-session-token': 'b',
        authorization: 'c',
        Host: 'evil.example',
        'content-length': '3',
        connection: 'keep-alive',
        accept: 'application/json',
      },
      {},
    )
    assert.deepEqual(
      replay,
      { accept: 'application/json' },
      'credential headers never ride a replayed control',
    )
  })

  test('wire provenance and credential fingerprint honour every credential header', () => {
    const prov = (headers: Record<string, string>) =>
      buildWireCredentialProvenance({
        outboundHeaders: headers,
        vaultHeaderNames: [],
        vaultCookieNames: [],
        jarCookieNames: [],
        mergedCookieNames: [],
        personaHandle: null,
        session: null,
        authMutated: false,
      })
    for (const h of CREDENTIAL_HEADERS) {
      if (h === 'cookie') continue
      const p = prov({ [h]: 'v' })
      assert.equal(p.authenticated, true, h)
      assert.ok(p.headerNames.includes(h), h)
    }
    const a = { 'x-access-token': 'tok-a' },
      b = { 'x-access-token': 'tok-b' }
    assert.notEqual(
      computeWireCredentialFingerprint(a, null, prov(a)),
      computeWireCredentialFingerprint(b, null, prov(b)),
      'two distinct x-access-token principals never share a wire fingerprint',
    )
  })
})
