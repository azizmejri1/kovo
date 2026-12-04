/**
 * WorldState + persona wiring guards (pre-Phase-2 funnel gaps):
 *   1. server-first repo walk: a monorepo's backend is indexed before its frontend under a tight `maxFiles` budget;
 *   2. enum-safe verify rejection telemetry (`failedStage` / `rejectedBy`) that the dogfood scorecard accepts verbatim;
 *   3. the run's `WireTemplateCatalog` is registered BEFORE Phase 0, adopted + backfilled by the live v9 seam, and
 *      released instance-safely on every exit path (no cross-run / superseded-task leaks);
 *   4. every OSS dogfood target seeds a real `org_a_member` (non-owner member of Org A) in 4-persona mode while the
 *      legacy 2-persona seeder keeps its contract.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { buildRepoSourceIndex, orderRepoWalkEntries, repoWalkPriority } from '../src/server/discovery/audit/data-access-obligations.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { Execution } from '../src/server/execution.ts'
import { buildV9LiveSeam, type V9LiveSeamHost } from '../src/server/engine/live-adapters.ts'
import { hydrateWireCatalogFromStoredExchanges, openV9RunWorldState, releaseV9RunWorldState } from '../src/server/engine/run-world-state.ts'
import type { Option7RunResult } from '../src/server/engine/option7-coordinator.ts'
import { classifyV9VerifyRejection, toVerifyRejectCode, VERIFY_REJECT_CODE_RE, type V9VerifyGap } from '../src/server/engine/verify-reject-telemetry.ts'
import { getRunWireCatalog, WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROOT = new URL('..', import.meta.url).pathname
const tempDir = (prefix: string): string => mkdtempSync(join(tmpdir(), prefix))
const settle = (): Promise<void> => new Promise(resolve => setImmediate(resolve))
async function waitUntil(cond: () => boolean, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (!cond()) {
    if (Date.now() > deadline) throw new Error('timed out waiting for condition')
    await new Promise(resolve => setTimeout(resolve, 10))
  }
}
const inertProfile = (tag: string) => ({
  name: `${tag}-Inert`, endpoint: 'http://127.0.0.1:9/v1', model: `kovo-${tag.toLowerCase()}-inert`, protocol: 'responses' as const,
  key: `sk-${tag.toLowerCase()}-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096,
  thinkingLevel: 'medium' as const, roleAffinity: 'tactical' as const, inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
})

// ---- 1. server-first obligation walk ---------------------------------------------------------------------------

test('walk priority: server/backend/data-access dirs first, frontend/docs/test last, a server token always wins', () => {
  for (const name of ['twenty-server', 'app-server', 'backend', 'api', 'prisma', 'graphql', 'trpc', 'resolvers', 'controllers', 'models', 'handlers', 'routes', 'actions', 'appServer', 'web-server']) {
    assert.equal(repoWalkPriority(name), 0, name)
  }
  for (const name of ['twenty-front', 'app-front', 'frontend', 'ui', 'web', 'client', 'mobile', 'docs', 'storybook', 'tests', 'twenty-e2e-testing']) {
    assert.equal(repoWalkPriority(name), 2, name)
  }
  for (const name of ['shared', 'lib', 'packages', 'src', 'utils', 'index.ts']) assert.equal(repoWalkPriority(name), 1, name)
  // Deterministic: tiers first, then code-unit lexicographic inside each tier, independent of input order.
  const names = ['twenty-ui', 'shared', 'twenty-server', 'twenty-front', 'b-api', 'a-api', 'lib', 'docs']
  const expected = ['a-api', 'b-api', 'twenty-server', 'lib', 'shared', 'docs', 'twenty-front', 'twenty-ui']
  assert.deepEqual(orderRepoWalkEntries(names), expected)
  assert.deepEqual(orderRepoWalkEntries([...names].reverse()), expected)
})

test('monorepo walk indexes packages/app-server before a much larger packages/app-front under a tight maxFiles budget', () => {
  const repo = tempDir('kovo-walk-order-')
  try {
    const front = join(repo, 'packages', 'app-front', 'src')
    mkdirSync(front, { recursive: true })
    for (let i = 0; i < 40; i += 1) writeFileSync(join(front, `component-${String(i).padStart(2, '0')}.tsx`), `export const C${i} = () => null\n`)
    const server = join(repo, 'packages', 'app-server', 'src')
    mkdirSync(server, { recursive: true })
    writeFileSync(join(server, 'documents.service.ts'), 'export async function getDoc(id: string) { return prisma.document.findUnique({ where: { id } }) }\n')
    writeFileSync(join(server, 'folders.service.ts'), 'export async function getFolder(id: string) { return prisma.folder.findFirst({ where: { id } }) }\n')
    const budgets = { ...resolveDataAccessObligationScanBudgets({ env: {} }), maxFiles: 3 }
    const index = buildRepoSourceIndex(repo, budgets)
    assert.equal(index.truncated, true, 'the tight budget truncates the walk')
    assert.deepEqual(index.files.slice(0, 2).map(f => f.rel), [
      'packages/app-server/src/documents.service.ts', 'packages/app-server/src/folders.service.ts',
    ], 'every backend file is indexed before any frontend file')
    assert.equal(index.files.filter(f => f.rel.startsWith('packages/app-server/')).length, 2)
    // Same budget, same order on a re-walk (deterministic).
    assert.deepEqual(buildRepoSourceIndex(repo, budgets).files.map(f => f.rel), index.files.map(f => f.rel))
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})

// ---- 2. structured verify rejection telemetry -------------------------------------------------------------------

/** The dogfood scorecard's own acceptance shape (`enumCode` in scripts/oss-dogfood-vm.sh). */
function dogfoodEnumCode(v: unknown): string | null {
  if (typeof v !== 'string') return null
  const t = v.trim().toLowerCase()
  return t.length <= 64 && /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/.test(t) && !/[0-9a-f]{16,}/.test(t) ? t : null
}

test('verify reject codes match the dogfood scorecard CODE_RE exactly (no drift between emitter and tally)', () => {
  const script = readFileSync(join(ROOT, 'scripts', 'oss-dogfood-vm.sh'), 'utf8')
  const m = /const CODE_RE = (\/.+\/)\n/.exec(script)
  assert.ok(m, 'dogfood CODE_RE present')
  assert.equal(m[1], String(VERIFY_REJECT_CODE_RE))
})

test('every host verify gap classifies to a distinct, dogfood-accepted failedStage + rejectedBy', () => {
  const gaps: V9VerifyGap[] = ['v9_kernel_rejected', 'v9_kernel_compile_failed', 'v9_kernel_script_error', 'v9_no_verify_backend', 'v9_no_recorded_exchanges', 'v9_no_matched_host_exchanges']
  const stages = new Set<string>()
  for (const gap of gaps) {
    const codes = classifyV9VerifyRejection({ gap })
    assert.equal(dogfoodEnumCode(codes.failedStage), codes.failedStage, `${gap} failedStage`)
    assert.equal(dogfoodEnumCode(codes.rejectedBy), codes.rejectedBy, `${gap} rejectedBy`)
    stages.add(codes.failedStage)
  }
  assert.equal(stages.size, gaps.length, 'each gap tallies under its own stage')
  // Kernel rejections carry the kernel's own enum verdict and first rejecting validator.
  assert.deepEqual(classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: 'oracle_failed', kernelRejectedBy: 'execution' }), { failedStage: 'oracle_failed', rejectedBy: 'kernel_execution' })
  assert.deepEqual(classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: 'claims_missing', kernelRejectedBy: 'status_differential' }), { failedStage: 'claims_missing', rejectedBy: 'status_differential' })
  assert.equal(classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: 'confirmed' }).failedStage, 'receipt_unconfirmed')
  assert.equal(classifyV9VerifyRejection({ gap: 'v9_kernel_compile_failed', kernelReason: 'oracle_failed' }).failedStage, 'trace_compile_failed', 'host gaps never borrow kernel codes')
})

test('free-form or sensitive rejection inputs are refused, never rewritten into telemetry codes', () => {
  const hostile = [
    'https://victim.example.com/api/users/42', '/api/v1/orgs/7/members', 'Bearer eyJhbGciOiJIUzI1NiJ9', 'user@example.com',
    'deadbeefdeadbeefdeadbeef_stage', 'status 403 on GET /admin', 'a'.repeat(80), '', '   ', '127.0.0.1', 'Cookie: sid=abc',
  ]
  for (const raw of hostile) assert.equal(toVerifyRejectCode(raw, 'kernel'), null, raw)
  for (const raw of hostile) {
    const codes = classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: raw, kernelRejectedBy: raw })
    assert.deepEqual(codes, { failedStage: 'kernel_verdict_rejected', rejectedBy: 'confirmation_kernel' }, raw)
  }
  assert.equal(toVerifyRejectCode('Claims-Missing', 'kernel'), 'claims_missing')
  assert.equal(toVerifyRejectCode('checkpoint', 'kernel'), 'kernel_checkpoint')
})

// ---- 3. pre-Phase-0 WorldState registration ---------------------------------------------------------------------

test('openV9RunWorldState registers a fresh run catalog; release is instance-aware across superseded tasks and runs', async () => {
  const runA = `ws-${randomUUID()}`, runB = `ws-${randomUUID()}`
  const first = openV9RunWorldState(runA)
  assert.equal(getRunWireCatalog(runA), first)
  const other = openV9RunWorldState(runB)
  // A superseding task registers its own catalog; the stale task's release must not tear the new one down.
  const second = openV9RunWorldState(runA)
  assert.notEqual(second, first)
  releaseV9RunWorldState(runA, first)
  await settle()
  assert.equal(getRunWireCatalog(runA), second, 'stale release leaves the live catalog registered')
  assert.equal(first.disposed, true, 'the orphaned catalog is disposed')
  assert.equal(second.disposed, false)
  releaseV9RunWorldState(runA, second)
  releaseV9RunWorldState(runA, second) // idempotent
  await settle()
  assert.equal(getRunWireCatalog(runA), undefined)
  assert.equal(second.disposed, true)
  assert.equal(getRunWireCatalog(runB), other, 'a concurrent run is untouched')
  releaseV9RunWorldState(runB, other)
  await settle()
  assert.equal(getRunWireCatalog(runB), undefined)
})

test('stored-exchange backfill is approved-origin scoped, JSON-only for entity IDs, bounded, and never throws', () => {
  const catalog = new WireTemplateCatalog()
  const id = randomUUID()
  const rows = [
    { origin: 'http://app.test', method: 'GET', pathAndQuery: `/api/projects/${id}`, personaHandle: null, status: 200, mediaType: 'application/json', reqHeaders: {}, bodyPreview: JSON.stringify({ project: { id } }) },
    { origin: 'http://app.test', method: 'GET', pathAndQuery: '/', personaHandle: 'org_a_owner', status: 200, mediaType: 'text/html', reqHeaders: {}, bodyPreview: '<html></html>' },
    { origin: 'http://offscope.test', method: 'GET', pathAndQuery: '/api/x', personaHandle: null, status: 200, mediaType: 'application/json', reqHeaders: {}, bodyPreview: '{}' },
  ]
  let limit = 0
  const storage = { searchExchanges: (_runId: string, query: string, opts: { limit?: number } = {}) => { assert.equal(query, ''); limit = opts.limit ?? 0; return rows } } as never
  assert.equal(hydrateWireCatalogFromStoredExchanges(catalog, storage, 'r1', ['http://app.test'], []), 2)
  assert.equal(limit, 100)
  const list = catalog.list()
  assert.deepEqual(list.map(e => e.origin).sort(), ['http://app.test', 'http://app.test'])
  assert.equal(list.find(e => e.personaLabel === 'anon')?.extractedEntityIds.length ? true : false, true, 'JSON previews yield entity IDs')
  assert.ok(list.some(e => e.personaLabel === 'org_a_owner'))
  const throwing = { searchExchanges: () => { throw new Error('store closed') } } as never
  const warn = console.warn
  console.warn = () => undefined
  try { assert.equal(hydrateWireCatalogFromStoredExchanges(new WireTemplateCatalog(), throwing, 'r1', [], []), 0) } finally { console.warn = warn }
})

test('live v9 seam adopts the pre-Phase-0 catalog, backfills Phase-0 exchanges into WorldState, and releases it on completion', async () => {
  const dataDir = tempDir('kovo-worldstate-seam-')
  const storage = new Store(dataDir)
  const ac = new AbortController()
  try {
    await saveModelProfile(inertProfile('WS'), storage, { skipConnectionCheck: true })
    const ORIGIN = 'http://127.0.0.1:9'
    const { runId } = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [ORIGIN], tier: 2, budgetRequests: 50 })
    const run = storage.run(runId)
    const preCatalog = openV9RunWorldState(runId) // what Execution does before prepareRunForV9 (Phase 0)
    // A Phase-0 exchange recorded through the host store (the path Phase 0 persists every exchange through).
    const phase0 = storage.makeWorker(run, 'threat_model', run.candidates[0]!, 'Phase-0 Surface Discovery', 'phase0')
    const entityId = randomUUID()
    storage.recordExchange({
      runId, assignmentId: phase0.id, scopeRevision: run.scopeRevision, origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [],
      method: 'GET', pathAndQuery: `/api/documents/${entityId}`, personaHandle: null, status: 200, mediaType: 'application/json',
      reqHeaders: { accept: 'application/json' }, respHeaders: { 'content-type': 'application/json' }, body: JSON.stringify({ document: { id: entityId } }), durationMs: 3,
    })
    const host: V9LiveSeamHost = {
      storage, broker: new RequestBroker(), canaryBroker: {} as never, maxDurationMs: 600_000, profiles: privateModelProfiles(storage),
      signal: ac.signal, permitted: () => true,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
    }
    const seam = buildV9LiveSeam(host, storage.run(runId))
    assert.equal(seam.wireCatalog, preCatalog, 'the seam adopts the catalog registered before Phase 0')
    assert.equal(getRunWireCatalog(runId), preCatalog)
    const exemplar = preCatalog.list().find(e => e.path.startsWith('/api/documents/'))
    assert.ok(exemplar, 'the Phase-0 exchange is backfilled into the run catalog')
    assert.ok(exemplar.extractedEntityIds.some(e => e.resourceId === entityId))
    assert.ok((seam.personaLedger?.list() ?? []).some(e => e.resourceId === entityId), 'WorldState ledger is populated at engine start')
    // A rejected live verify_chain emits enum-safe failedStage / rejectedBy codes the dogfood scorecard tallies verbatim.
    const draft = {
      hops: [{ personaId: 'anon', origin: ORIGIN, method: 'GET', path: '/api/documents/x' }], causalEdges: [],
      terminal: { origin: ORIGIN, method: 'GET', path: '/api/documents/x', exchangeId: 'ex-missing', impactTier: 'read', readbacks: {} },
    }
    const verdict = await seam.v9Verifier!({ draft, asset: { assetId: 'asset-docs' }, invariant: { id: 'inv-1', kind: 'tenant_isolation' } } as never)
    assert.equal(verdict.verified, false)
    const rejected = storage.client.prepare("SELECT detail FROM events WHERE run_id = ? AND kind = 'v9.option7.verify_result'").all(runId) as Array<{ detail: string }>
    assert.equal(rejected.length, 1)
    const detail = JSON.parse(rejected[0]!.detail) as Record<string, unknown>
    assert.equal(detail.verified, false)
    assert.equal(dogfoodEnumCode(detail.failedStage), detail.failedStage, 'failedStage is a dogfood enum code')
    assert.equal(dogfoodEnumCode(detail.rejectedBy), detail.rejectedBy, 'rejectedBy is a dogfood enum code')
    assert.deepEqual([detail.failedStage, detail.rejectedBy], ['exchange_capture_missing', 'host_preflight'])
    seam.onComplete?.({ turnsExecuted: 0, confirmedFindings: [], notes: [], assets: [] } as unknown as Option7RunResult)
    await settle()
    assert.equal(getRunWireCatalog(runId), undefined, 'finalize releases the run catalog')
    assert.equal(preCatalog.disposed, true)
  } finally {
    ac.abort()
    try { storage.close() } catch { /* already closed */ }
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('Execution opens the run WorldState before Phase 0 and releases it on every exit path (a failing Phase 0 included)', async () => {
  const dataDir = tempDir('kovo-worldstate-exec-')
  const storage = new Store(dataDir)
  const runtime = getAppRuntime({ dataDir, store: storage })
  let execution: Execution | null = null
  try {
    await saveModelProfile(inertProfile('EX'), storage, { skipConnectionCheck: true })
    const { runId } = await setupApprovedRun(storage, { environment: 'local-lab', seeds: ['http://127.0.0.1:9'], tier: 2, budgetRequests: 50 })
    execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime })
    const internals = execution as unknown as {
      reconPlanner: { prepareRunForV9: (run: { id: string }) => Promise<unknown> }
      startThreatModel: (run: unknown, profiles: unknown) => void
    }
    let atPhase0: WireTemplateCatalog | undefined
    internals.reconPlanner.prepareRunForV9 = async run => {
      atPhase0 = getRunWireCatalog(run.id)
      throw new Error('phase-0 stub halt')
    }
    internals.startThreatModel(storage.run(runId), privateModelProfiles(storage))
    await waitUntil(() => atPhase0 !== undefined && getRunWireCatalog(runId) === undefined)
    assert.ok(atPhase0 instanceof WireTemplateCatalog, 'the run catalog is registered when Phase 0 starts')
    await settle()
    assert.equal(atPhase0.disposed, true, 'the failed task released (and disposed) its catalog')
    assert.equal(storage.run(runId).status, 'failed')
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try { storage.close() } catch { /* already closed */ }
    rmSync(dataDir, { recursive: true, force: true })
  }
})

// ---- 4. 4-persona (org_a_member) seeding in OSS dogfood targets ---------------------------------------------------

const TARGETS = ['documenso', 'formbricks', 'twenty'] as const
const pluginPath = (t: string): string => join(ROOT, 'scripts', 'oss-dogfood', 'targets', `${t}.sh`)

test('every dogfood target passes bash -n and defines seed_four_personas beside the legacy seeder', () => {
  for (const t of TARGETS) {
    assert.equal(spawnSync('bash', ['-n', pluginPath(t)]).status, 0, `${t}: bash -n`)
    const r = spawnSync('bash', ['-c', 'set -euo pipefail; source "$1"; declare -F seed_four_personas seed_two_org_personas >/dev/null && echo OK', 'p', pluginPath(t)], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), 'OK', t)
  }
})

/**
 * Run a plugin seeder hermetically: every network/DB helper is a bash stub that answers canned app responses and
 * records calls; `oss_write_persona` records `<handle>|<tenant>|<privilege>|<label>` plus whether a secret arrived via env.
 */
function runSeeder(target: string, seeder: 'seed_four_personas' | 'seed_two_org_personas', stubs: string): { status: number; personas: string[]; meta: string; stderr: string } {
  const dir = tempDir(`kovo-seed-${target}-`)
  try {
    const personaDir = join(dir, 'personas'); mkdirSync(personaDir)
    const script = [
      'set -euo pipefail', 'source "$1"',
      'export OSS_PERSONA_DIR="$2" OSS_TARGET_DIR="$2" OSS_TARGET_HOST=oss-target OSS_TARGET_PORT=3000 OSS_TARGET_ORIGIN=http://oss-target:3000',
      'oss_say() { printf "[say] %s\\n" "$*" >&2; }',
      'oss_rand_hex() { printf "%0$(( ${1:-16} * 2 ))d" 7; }',
      'sleep() { :; }', 'oss_cookie_header() { printf "sid=redacted"; }',
      'oss_write_persona() { [[ -n "${OSS_PERSONA_SECRET-}" ]] || return 1; printf "%s|%s|%s|%s\\n" "$1" "$3" "${6:-owner}" "$4" >> "$OSS_PERSONA_DIR/personas.log"; }',
      'oss_seed_meta() { printf "%s=%s\\n" "$1" "$2" >> "$OSS_PERSONA_DIR/meta.log"; }',
      stubs,
      seeder,
    ].join('\n')
    const r = spawnSync('bash', ['-c', script, 'p', pluginPath(target), personaDir], { encoding: 'utf8', timeout: 20_000 })
    const read = (f: string): string => { try { return readFileSync(join(personaDir, f), 'utf8') } catch { return '' } }
    return { status: r.status ?? -1, personas: read('personas.log').trim().split('\n').filter(Boolean), meta: read('meta.log'), stderr: r.stderr }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

// Canned in-VM app behaviour per target (no Docker, no network). `curl` stubs answer by URL and write the jar/resp
// files the plugin expects; `oss_psql` answers the SQL lookups each seeder performs.
const DOCUMENSO_STUBS = `
curl() {
  local url="" out="" jar="" a prev=""
  for a in "$@"; do
    case "$prev" in -o) out="$a" ;; -c) jar="$a" ;; esac
    prev="$a"; [[ "$a" == http* ]] && url="$a"
  done
  cat >/dev/null 2>&1 || true
  [[ -n "$jar" ]] && printf 'oss-target\\tFALSE\\t/\\tFALSE\\t0\\tsessionId\\tsess-x\\n' >> "$jar"
  [[ -n "$out" ]] && printf '{}' > "$out"
  case "$url" in
    *api/v1/search*) printf '{"messages":[]}' ;;
    */api/auth/csrf) printf '{"csrfToken":"csrf-x"}' ;;
    *) [[ " $* " == *" -w "* ]] && printf '200' ;;
  esac
}
oss_psql() {
  case "$4" in
    *'FROM "Organisation"'*) printf 'org_a_id_1\\n' ;;
    *'count(*) FROM "OrganisationMemberInvite"'*) printf '1\\n' ;;
    *'SELECT token FROM "OrganisationMemberInvite"'*) printf 'tok_ABCDEFGH12345678\\n' ;;
    *'FROM "OrganisationMember"'*) printf '1\\n' ;;
    *'FROM "Team"'*) printf '7\\n' ;;
    *) : ;;
  esac
}`

const FORMBRICKS_STUBS = `
oss_compose() { cat >> "$OSS_PERSONA_DIR/sql.log"; }
curl() {
  local url="" jar="" a prev="" email=""
  for a in "$@"; do
    case "$prev" in -c) jar="$a" ;; --data-urlencode) [[ "$a" == email=* ]] && printf '%s' "\${a#email=}" > "$OSS_PERSONA_DIR/.last-email" ;; esac
    prev="$a"; [[ "$a" == http* ]] && url="$a"
  done
  [[ -n "$jar" ]] && printf 'oss-target\\tFALSE\\t/\\tFALSE\\t0\\tnext-auth.session-token\\tsess-x\\n' >> "$jar"
  case "$url" in
    */api/auth/csrf) printf '{"csrfToken":"csrf-x"}' ;;
    */api/auth/session) printf '{"user":{"email":"%s"}}' "$(cat "$OSS_PERSONA_DIR/.last-email")" ;;
    *) printf '200' ;;
  esac
}`

const TWENTY_STUBS = `
WS_A=00000000-0000-4000-8000-00000000000a
curl() {
  local body
  body="$(cat)"
  case "$body" in
    *'signUpInNewWorkspace'*) printf '{"data":{"signUpInNewWorkspace":{"loginToken":{"token":"lt"},"workspace":{"id":"%s","workspaceUrls":{"subdomainUrl":"http://oss-target:3000"}}}}}' "$WS_A" ;;
    *'signUpInWorkspace'*) printf '{"data":{"signUpInWorkspace":{"loginToken":{"token":"lt-m"},"workspace":{"id":"%s","workspaceUrls":{"subdomainUrl":"http://oss-target:3000"}}}}}' "$WS_A" ;;
    *'SignUp'*) printf '{"data":{"signUp":{"tokens":{"accessOrWorkspaceAgnosticToken":{"token":"agn"}}}}}' ;;
    *'getAuthTokensFromLoginToken'*) printf '{"data":{"getAuthTokensFromLoginToken":{"tokens":{"accessOrWorkspaceAgnosticToken":{"token":"acc"}}}}}' ;;
    *'activateWorkspace'*) printf '{"data":{"activateWorkspace":{"id":"%s"}}}' "$WS_A" ;;
    *'inviteHash'*) printf '{"data":{"currentWorkspace":{"id":"%s","inviteHash":"invite-hash-a","isPublicInviteLinkEnabled":true}}}' "$WS_A" ;;
    *'currentWorkspace'*) printf '{"data":{"currentWorkspace":{"id":"%s"}}}' "$WS_A" ;;
    *'createCompany'*) printf '{"data":{"createCompany":{"id":"c1"}}}' ;;
    *) printf '201' ;;
  esac
}
oss_psql() { :; }`

const STUBS: Record<(typeof TARGETS)[number], string> = { documenso: DOCUMENSO_STUBS, formbricks: FORMBRICKS_STUBS, twenty: TWENTY_STUBS }

for (const target of TARGETS) {
  test(`${target}: 4-persona mode seeds org_a_owner + org_b_owner + a real org_a_member (member privilege inside Org A)`, () => {
    const r = runSeeder(target, 'seed_four_personas', STUBS[target])
    assert.equal(r.status, 0, r.stderr)
    const byHandle = new Map(r.personas.map(line => { const [h, tenant, privilege, label] = line.split('|'); return [h!, { tenant, privilege, label }] }))
    assert.deepEqual([...byHandle.keys()].sort(), ['org_a_member', 'org_a_owner', 'org_b_owner'], r.stderr)
    assert.equal(byHandle.get('org_a_owner')?.tenant, 'org-a')
    assert.equal(byHandle.get('org_a_owner')?.privilege, 'owner')
    assert.equal(byHandle.get('org_b_owner')?.tenant, 'org-b')
    assert.equal(byHandle.get('org_b_owner')?.privilege, 'owner')
    assert.equal(byHandle.get('org_a_member')?.tenant, 'org-a', 'the member lives inside Tenant A')
    assert.equal(byHandle.get('org_a_member')?.privilege, 'member', 'non-owner / non-admin member privilege')
    assert.match(byHandle.get('org_a_member')?.label ?? '', /member/)
    assert.match(r.meta, /^org_a_member=.*"org":"org-a"/m)
    assert.doesNotMatch(r.stderr, /sess-x|csrf-x|tok_ABCDEFGH|invite-hash-a|"acc"|Kv1!/, 'no credential reaches the log')
  })

  test(`${target}: legacy 2-persona seeder keeps writing the user-a / user-b owner pair (no member)`, () => {
    const r = runSeeder(target, 'seed_two_org_personas', STUBS[target])
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(r.personas.map(l => l.split('|').slice(0, 3).join('|')).sort(), ['user-a|org-a|owner', 'user-b|org-b|owner'])
  })
}

test('formbricks member fixture joins Org A with the plain member role on a read-only team (never owner/manager)', () => {
  const dir = tempDir('kovo-seed-fb-sql-')
  try {
    const personaDir = join(dir, 'personas'); mkdirSync(personaDir)
    const script = [
      'set -euo pipefail', 'source "$1"',
      'export OSS_PERSONA_DIR="$2" OSS_TARGET_ORIGIN=http://oss-target:3000',
      'oss_say() { :; }', 'oss_rand_hex() { printf "%0$(( ${1:-16} * 2 ))d" 3; }', 'oss_seed_meta() { :; }',
      'oss_write_persona() { :; }', 'oss_cookie_header() { printf "sid=redacted"; }',
      FORMBRICKS_STUBS,
      'seed_four_personas',
    ].join('\n')
    const r = spawnSync('bash', ['-c', script, 'p', pluginPath('formbricks'), personaDir], { encoding: 'utf8', timeout: 20_000 })
    assert.equal(r.status, 0, r.stderr)
    const sql = readFileSync(join(personaDir, 'sql.log'), 'utf8')
    const memberTx = sql.split('COMMIT;').find(tx => tx.includes("'org_a_member'"))
    assert.ok(memberTx, 'member transaction present')
    assert.match(memberTx, /INSERT INTO "Membership" [^\n]*'member'\);/)
    assert.doesNotMatch(memberTx, /'owner'|'manager'|INSERT INTO "Organization"/)
    assert.match(memberTx, /INSERT INTO "ProjectTeam" [^\n]*'read'\);/)
    assert.match(memberTx, /INSERT INTO "TeamUser" [^\n]*'contributor'\);/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
