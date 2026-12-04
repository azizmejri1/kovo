/**
 * Confirmed matrix-sweep (`mxs-*`) findings report the endpoint-inventory row's canonical parameterized `pathTemplate`
 * (never a concrete minted object id) and inherit the row's static source `codeLocation` as `codeLocations`.
 * Kernel input is the parity-corpus tenancy read shape re-keyed onto a generic `/api/v1/items/<cuid>` route.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import { Store } from '../src/server/store.ts'
import {
  evaluateMatrixTenancyCorroboration,
  persistMatrixTenancyFinding,
  type MatrixTenancyCorroborationOutcome,
} from '../src/server/verify/inline/matrix-tenancy-corroborator.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4401'
const ITEM_ID = 'cmx9evm9u000gnx0175nj4i4s'
const PROBE_PATH = `/api/v1/items/${ITEM_ID}`
const TEMPLATE = '/api/v1/items/:id'
const SOURCE_FILE = 'src/routes/items/[id]/route.ts'

interface CorpusEx {
  id: string; method: string; pathAndQuery: string; persona: string | null; status: number; body: string
  responseHeaders: Record<string, string>; requestJson?: unknown
}
const CASE = JSON.parse(readFileSync(join(import.meta.dirname, 'parity/corpus/fp-visibility-hidden-resource-public.json'), 'utf8')) as {
  personas: Array<{ handle: string; tenant: string; role: string; headerName: string; headerValue: string }>; exchanges: CorpusEx[]
}
const CORPUS_ID = /\/([^/?#]+)$/.exec(CASE.exchanges[1]!.pathAndQuery)![1]!
// Re-key onto the generic items route and drop the visibility flag so the kernel confirms (TP twin of the corpus FP).
const rekey = (s: string): string =>
  s.split(CORPUS_ID).join(ITEM_ID).split('/api/v1/management/surveys').join('/api/v1/items').replace('"isHidden":false,', '')

function confirmedItemsOutcome(): MatrixTenancyCorroborationOutcome {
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
  assert.equal(outcome.path, PROBE_PATH)
  return outcome
}

async function approvedRun(t: TestContext) {
  const prevLocalLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1' // loopback fixture origin must pass the replay-spec origin schema
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-mxs-template-'))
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

type StoredFinding = ReturnType<Store['queryFindings']>[number] & { endpointId?: string | null; endpoint?: string | null; method?: string | null }

test('confirmed mxs-* finding records the canonical endpoint template and propagates the endpoint source codeLocation', async t => {
  const { storage, run, assignment } = await approvedRun(t)
  const codeLocation = { repo: 'app', file: SOURCE_FILE, startLine: 12, endLine: 40 }
  const ep = storage.upsertEndpoint({ runId: run.id, origin: ORIGIN, method: 'GET', pathTemplate: TEMPLATE, source: 'repo_ast', codeLocation })

  const persisted = persistMatrixTenancyFinding({ storage, run, assignment, outcome: confirmedItemsOutcome(), secrets: [] })
  assert.match(persisted.findingId, /^mxs-/)
  const finding = storage.queryFindings(run.id).find(f => f.id === persisted.findingId) as StoredFinding | undefined
  assert.ok(finding)
  assert.equal(finding.status, 'confirmed')
  assert.equal(finding.endpointId, ep.id)
  assert.equal(finding.endpoint, TEMPLATE, 'endpoint is the parameterized template, not the concrete minted id')
  assert.equal(finding.method, 'GET')
  assert.deepEqual(finding.codeLocations, [codeLocation])
  assert.ok(finding.verification?.includes(PROBE_PATH), 'concrete probed path is preserved in the verification evidence')
  assert.equal(storage.listEndpoints(run.id).length, 1, 'no surface_probe duplicate row registered')
})

test('confirmed mxs-* finding without a recon row registers a normalized template and omits codeLocations', async t => {
  const { storage, run, assignment } = await approvedRun(t)
  const persisted = persistMatrixTenancyFinding({ storage, run, assignment, outcome: confirmedItemsOutcome(), secrets: [] })
  const finding = storage.queryFindings(run.id).find(f => f.id === persisted.findingId) as StoredFinding | undefined
  assert.ok(finding)
  assert.equal(finding.endpoint, TEMPLATE)
  assert.ok(!finding.codeLocations?.length, 'no source location is invented when the endpoint row has none')
  const [ep] = storage.listEndpoints(run.id)
  assert.equal(ep?.id, finding.endpointId)
  assert.equal(ep?.source, 'surface_probe')
})
