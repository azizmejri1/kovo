/**
 * Confirmed matrix-sweep (`mxs-*`) findings must bind to the run's endpoint inventory: a non-null `endpointId`, the
 * row's canonical `endpoint` template (never the concrete minted id), and `method`, so findings exports / SARIF never serialize `endpoint: null`.
 * Kernel input is the Formbricks survey read shape from the parity corpus, re-keyed to a cuid survey id.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import {
  evaluateMatrixTenancyCorroboration,
  matrixTenancyFindingId,
  persistMatrixTenancyFinding,
  type MatrixTenancyCorroborationOutcome,
} from '../src/server/verify/inline/matrix-tenancy-corroborator.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const SURVEY_ID = 'cmx9evm9u000gnx0175nj4i4s'
const PROBE_PATH = `/api/v1/management/surveys/${SURVEY_ID}`

interface CorpusEx {
  id: string; method: string; pathAndQuery: string; persona: string | null; status: number; body: string
  responseHeaders: Record<string, string>; requestJson?: unknown
}
const CASE = JSON.parse(readFileSync(join(import.meta.dirname, 'parity/corpus/fp-visibility-hidden-resource-public.json'), 'utf8')) as {
  personas: Array<{ handle: string; tenant: string; role: string; headerName: string; headerValue: string }>; exchanges: CorpusEx[]
}
const CORPUS_ID = /^\/api\/v1\/management\/surveys\/([^/?#]+)$/.exec(CASE.exchanges[1]!.pathAndQuery)![1]!
// Drop the resource-level visibility flag so the kernel confirms (true-positive twin of the corpus FP).
const rekey = (s: string): string => s.split(CORPUS_ID).join(SURVEY_ID).replace('"isHidden":false,', '')

function confirmedOutcome(): MatrixTenancyCorroborationOutcome {
  const [setup, probe, anon] = CASE.exchanges.map((ex, i): TenancyCanaryExchange => {
    const p = CASE.personas.find(x => x.handle === ex.persona)
    const body = rekey(ex.body)
    return {
      exchangeId: ex.id, seq: i + 1, origin: ORIGIN, method: ex.method, path: rekey(ex.pathAndQuery),
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {}, ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
      status: ex.status, responseHeaders: ex.responseHeaders, responseBody: body, responseJson: JSON.parse(body),
      actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
    }
  }) as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
  assert.equal(probe.path, PROBE_PATH)
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(setup.responseBody ?? '')![0]
  const outcome = evaluateMatrixTenancyCorroboration({
    kind: 'tenancy_canary',
    input: {
      mode: 'read', victimCanary: canary,
      hostMintLedger: [{ canary, ownerPersona: 'owner_a', ownerTenant: 'tenant-a', purpose: 'victim_seed', mintedInExchangeId: 'setup' }],
      victimSetupExchange: setup, probeExchange: probe, anonExchanges: [anon], controlExchanges: [], transcript: [anon],
    },
  })
  assert.equal(outcome.confirmed, true, `kernel must confirm the fixture: ${outcome.rejectedBy ?? ''} ${outcome.reason}`)
  return outcome
}

async function approvedRun(t: TestContext) {
  const prevLocalLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1' // loopback fixture origin must pass the replay-spec origin schema
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-mxs-endpoint-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close(); rmSync(dataDir, { recursive: true, force: true })
    if (prevLocalLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLocalLab
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'matrix sweep', 'test')
  return { storage, run, assignment }
}

test('confirmed mxs-* finding registers its endpoint and never persists endpoint: null', async t => {
  const { storage, run, assignment } = await approvedRun(t)
  assert.equal(storage.listEndpoints(run.id).length, 0, 'fixture starts with an empty endpoint inventory')
  const outcome = confirmedOutcome()
  const persisted = persistMatrixTenancyFinding({ storage, run, assignment, outcome, secrets: [] })
  assert.equal(persisted.created, true)
  assert.equal(persisted.findingId, matrixTenancyFindingId(run.id, outcome))
  assert.match(persisted.findingId, /^mxs-/)

  const finding = storage.queryFindings(run.id).find(f => f.id === persisted.findingId) as
    (ReturnType<Store['queryFindings']>[number] & { endpointId?: string | null; endpoint?: string | null; method?: string | null }) | undefined
  assert.ok(finding, 'confirmed mxs-* finding persisted')
  assert.equal(finding.status, 'confirmed')
  assert.ok(finding.endpointId, 'endpointId must be non-null')
  assert.equal(finding.endpoint, '/api/v1/management/surveys/:id')
  assert.equal(finding.method, 'GET')

  const endpoints = storage.listEndpoints(run.id)
  assert.equal(endpoints.length, 1)
  const ep = endpoints[0]!
  assert.equal(ep.id, finding.endpointId)
  assert.equal(ep.origin, ORIGIN)
  assert.equal(ep.method, 'GET')
  assert.equal(ep.pathTemplate, '/api/v1/management/surveys/:id')
  assert.equal(ep.source, 'surface_probe')

  const sarifResult = exportReportSarif(storage, run.id).log.runs[0]!.results.find(r =>
    JSON.stringify(r).includes(persisted.findingId))
  assert.ok(sarifResult, 'mxs-* finding exported to SARIF')
  assert.equal(sarifResult.locations[0]!.logicalLocations![0]!.name, `${ORIGIN}/api/v1/management/surveys/:id`)

  const again = persistMatrixTenancyFinding({ storage, run, assignment, outcome, secrets: [] })
  assert.deepEqual(again, { findingId: persisted.findingId, created: false })
  assert.equal(storage.listEndpoints(run.id).length, 1, 'idempotent re-persist adds no endpoint rows')
})

test('confirmed mxs-* finding reuses an existing recon endpoint row with a named path parameter', async t => {
  const { storage, run, assignment } = await approvedRun(t)
  const recon = storage.upsertEndpoint({
    runId: run.id, origin: ORIGIN, method: 'GET', pathTemplate: '/api/v1/management/surveys/:surveyId', source: 'openapi',
  })
  storage.upsertEndpoint({ runId: run.id, origin: ORIGIN, method: 'DELETE', pathTemplate: '/api/v1/management/surveys/:surveyId', source: 'openapi' })
  storage.upsertEndpoint({ runId: run.id, origin: ORIGIN, method: 'GET', pathTemplate: '/api/v1/management/responses/:responseId', source: 'openapi' })

  const persisted = persistMatrixTenancyFinding({ storage, run, assignment, outcome: confirmedOutcome(), secrets: [] })
  const finding = storage.queryFindings(run.id).find(f => f.id === persisted.findingId) as
    (ReturnType<Store['queryFindings']>[number] & { endpointId?: string | null; endpoint?: string | null }) | undefined
  assert.ok(finding)
  assert.equal(finding.endpointId, recon.id, 'binds to the recon GET row, not the DELETE sibling or another collection')
  assert.equal(finding.endpoint, '/api/v1/management/surveys/:surveyId', 'reports the recon row template')
  assert.equal(storage.listEndpoints(run.id).length, 3, 'no duplicate endpoint row registered')
})
