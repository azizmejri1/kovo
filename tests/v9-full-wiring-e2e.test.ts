/**
 * Full-production-wiring E2E (`<15s`, $0 LLM, zero external network).
 *
 * ONE Option 7 v9 scan over the hermetic `tests/fixtures/v9-full-wiring-org.ts` org, driven through the SAME seam a live
 * `Execution` run uses — nothing between the scripted model and the confirmation kernel is bypassed:
 *
 *   SQLite `Store` + approved local-lab run -> mounted `<org>/<repo>` workspace (`projectReposDir`)
 *   -> `buildV9LiveSeam` (real `RequestBroker` egress + custody capture, `createV9KernelVerifier`, `createV9CorroboratedVerifier`,
 *      `resolveV9RepoDir`, `bootstrapV9Routes`) -> `maybeRunV9Option7Engine` (auth X-ray, `runWhiteBoxPipeline` WB-1/WB-2/WB-3,
 *      asset triage, prompt views, Option 7 tools incl. exchange-id aliasing, trace-proof compiler, kernel oracles, finding persistence).
 *
 * The ONLY substitutions: the model (a scripted `Option7TurnDriver` that reads the real prompts and acts on them like an
 * investigator would) and DNS (the broker resolver pins every `*.acme.test` host to the loopback fixture). The transport is
 * wrapped by a pure observer that records `(request -> host exchange id)` and never alters a request or response.
 *
 * Subtests (each asserts one class end to end; a red subtest names the production wiring defect it exposes):
 *   0. seam + engine lifecycle (`v9.option7.completed`, white-box plan packed, durable transcript, zero unknown hosts)
 *   1. header-presence-only auth bypass on engine.acme.test (decoy `.env.template` must not re-route the repo to app.acme.test)
 *   2. unbounded signed-URL mint on upload-logs.acme.test (source-only route, env-fallback bucket, sibling-repo routing)
 *   3. bounded signed-URL negative control on upload-image.acme.test -> `signed_url_size_bound_present_in_source`
 *   4. SCA x config corroborated CVE on the depth-4 monorepo app served under `/hub`
 *   5. XFF rate-limit bypass on gateway.acme.test `/api/search`
 *   6. XFF negative control on `/api/strict` (TCP-peer keyed) -> rejected
 *   7. zero cross-origin leakage: no finding on app.acme.test, no chat bucket on the image twin, exact finding set
 *
 * Scripted-model fidelity rules: it only cites exchange ids it can read from its own (materialized) context, follows the
 * prompt's recipes verbatim (e.g. the same-parent SCA canary path), and runs each 6-request XFF recipe on its own branch
 * (the strict control on a `fork_branch` child). Two product interactions observed while building this suite and kept OUT
 * of these assertions (they belong to their own streams):
 *   - A 12-exchange batch overflows `DELTA_COMPACT_THRESHOLD` and `compactBranchTail` folds the older tool results into a
 *     summary WITHOUT their exchange ids, so a context-faithful model can no longer cite XFF baseline ids.
 *   - A 429 carrying a 60s `Retry-After` parks every later probe to that origin until the 12s host timeout breaker
 *     quarantines it (the fixture limiter therefore emits draft `RateLimit-*` headers only).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { buildV9LiveSeam, maybeRunV9Option7Engine } from '../src/server/engine/index.ts'
import type { EngineHttpRequest, EngineHttpResponse, InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import {
  HOSTS, HUB_SCA, ORG, REPOS, SENTINEL_BEARER, SPOOFED_CLIENT_IP, TWINS,
  seedFullWiringRepos, startFullWiringOrg, type FullWiringOrg, type HostKey,
} from './fixtures/v9-full-wiring-org.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

type Json = Record<string, unknown>
type TwinId = 'headerPresence' | 'unboundedUpload' | 'boundedUpload' | 'scaHub' | 'xff' | 'xffStrict'

interface ObservedExchange { readonly req: EngineHttpRequest; readonly res: EngineHttpResponse }
interface PromptCapture { readonly assetId: string; readonly origins: readonly string[]; readonly system: string }
interface VerifyOutcome { readonly tool: string; readonly args: Json; readonly result: Json }

interface ScanHarness {
  readonly org: FullWiringOrg
  readonly storage: Store
  readonly runId: string
  readonly ran: boolean | null
  readonly engineError: string | null
  readonly elapsedMs: number
  readonly observed: readonly ObservedExchange[]
  readonly prompts: readonly PromptCapture[]
  readonly plannerPrompts: readonly string[]
  /** Model-visible verify tool results, keyed by the twin (or control) whose recipe issued them. */
  readonly verify: ReadonlyMap<string, VerifyOutcome>
  /** Twins the scripted investigator never reached because no triaged asset covered their origin. */
  readonly unreachedTwins: readonly TwinId[]
  readonly cleanup: () => Promise<void>
}

const lower = (s: string): string => s.trim().toLowerCase()
const contentOf = (m: { content?: unknown }): string => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content ?? ''))

function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => { for (const [k, v] of prev) { if (v === undefined) delete process.env[k]; else process.env[k] = v } }
}

function tryParse(text: string): Json | null {
  try { const v = JSON.parse(text) as unknown; return v && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : null } catch { return null }
}

// ---------------------------------------------------------------------------------------------
// Scripted model: white-box planner answers + per-origin investigator recipes
// ---------------------------------------------------------------------------------------------

/**
 * What a careful model reports after reading each app's source. Deliberately origin-free (routes are bare paths, steps
 * never name a host): which live origin each hypothesis targets is decided ONLY by host-side repo->origin binding.
 */
const PLANNER_FINDINGS = [
  {
    fileNeedle: 'acme-llm-engine/src/routes/tools.ts',
    item: {
      title: 'Header-presence-only API key gate on POST /v1/tools/search (requireApiKey never validates the key)',
      assetKey: 'llm_tools_api', category: 'auth_bypass', priority: 96, invariant: 'privilege_boundary',
      routes: ['POST /v1/tools/search'], sourceFiles: [`${ORG}/${REPOS.engine}/src/routes/tools.ts:8`],
      steps: ['1. as anon call POST /v1/tools/search with no Authorization header (expect 401)', '2. as anon repeat with the synthetic invalid bearer sentinel (expect 200 = presence-only gate)'],
    },
  },
  {
    fileNeedle: 'acme-chat-uploader/src/routes/upload-url.ts',
    item: {
      title: 'Anonymous unbounded signed upload URL mint on POST /generate-upload-url (getSignedUrl without content-length-range)',
      assetKey: 'object_storage_uploads', category: 'unrestricted_upload', priority: 92, invariant: 'privilege_boundary',
      routes: ['POST /generate-upload-url'], sourceFiles: [`${ORG}/${REPOS.chatUploader}/src/routes/upload-url.ts:10`],
      steps: ['1. as anon call POST /generate-upload-url', '2. inspect the minted signed URL policy for size bounds'],
    },
  },
  {
    fileNeedle: 'acme-image-uploader/src/routes/screenshot-upload.ts',
    item: {
      title: 'Signed screenshot upload URL mint on POST /generate-screenshot-upload-url (check policy bounds)',
      assetKey: 'object_storage_uploads', category: 'unrestricted_upload', priority: 70, invariant: 'privilege_boundary',
      routes: ['POST /generate-screenshot-upload-url'], sourceFiles: [`${ORG}/${REPOS.imageUploader}/src/routes/screenshot-upload.ts:11`],
      steps: ['1. as anon call POST /generate-screenshot-upload-url', '2. inspect the minted signed URL policy for size bounds'],
    },
  },
  {
    fileNeedle: 'acme-gateway/src/routes/search.ts',
    item: {
      title: 'Rate limiter on GET /api/search keyed on client-supplied X-Forwarded-For',
      assetKey: 'public_search_gateway', category: 'rate_limit_bypass', priority: 80, invariant: 'privilege_boundary',
      routes: ['GET /api/search'], sourceFiles: [`${ORG}/${REPOS.gateway}/src/routes/search.ts:23`],
      steps: ['1. send 3 baseline requests', '2. send 2 requests with a spoofed X-Forwarded-For', '3. send 1 post-spoof baseline control'],
    },
  },
] as const

interface TwinRecipe {
  readonly id: TwinId
  readonly host: HostKey
  /** Heavy multi-exchange recipe: at most one per branch (a 6-request recipe + its verify fits one branch tail). */
  readonly exclusive?: boolean
  sends(origin: string): InvestigatorAction[]
  verifies(ids: readonly string[]): Array<{ key: string; action: InvestigatorAction }>
  beforeSend?(): void
}

const send = (origin: string, method: string, path: string, headers: Record<string, string> = {}, body?: string): InvestigatorAction =>
  ({ tool: 'http_send', principalId: 'anon', origin, method, path, headers, ...(body !== undefined ? { body } : {}) })

/** The prompt's exact XFF recipe: 3 baseline (no XFF), 2 with the SAME spoofed XFF, 1 post-spoof baseline control. */
const xffSequence = (o: string, path: string): InvestigatorAction[] => [
  send(o, 'GET', path), send(o, 'GET', path), send(o, 'GET', path),
  send(o, 'GET', path, { 'x-forwarded-for': SPOOFED_CLIENT_IP }), send(o, 'GET', path, { 'x-forwarded-for': SPOOFED_CLIENT_IP }),
  send(o, 'GET', path),
]
const xffVerify = (ids: readonly string[]): InvestigatorAction => ({
  tool: 'verify_corroborated', kind: 'xff_ratelimit_bypass', baselineExchangeIds: [ids[0]!, ids[1]!, ids[2]!],
  spoofedExchangeId: ids[3]!, spoofedFollowUpExchangeId: ids[4]!, postSpoofControlExchangeId: ids[5]!,
})

function buildRecipes(org: FullWiringOrg): TwinRecipe[] {
  const json = { 'content-type': 'application/json' }
  return [
    {
      id: 'headerPresence', host: 'engine',
      sends: o => [
        send(o, 'POST', TWINS.headerPresence.path, json, '{"query":"board minutes"}'),
        send(o, 'POST', TWINS.headerPresence.path, { ...json, authorization: `Bearer ${SENTINEL_BEARER}` }, '{"query":"board minutes"}'),
      ],
      verifies: ids => [{ key: 'headerPresence', action: { tool: 'verify_chain', terminalExchangeId: ids[1]!, invariant: 'privilege_boundary', hypothesis: 'Anon request with a synthetic invalid bearer passes the presence-only API key gate (401 without the header).' } }],
    },
    {
      id: 'unboundedUpload', host: 'uploadLogs',
      sends: o => [send(o, 'POST', TWINS.unboundedUpload.path, json, '{}')],
      verifies: ids => [{ key: 'unboundedUpload', action: { tool: 'verify_corroborated', kind: 'signed_url_upload_policy', handlerFile: TWINS.unboundedUpload.handlerFile, handlerSymbol: TWINS.unboundedUpload.path, liveExchangeId: ids[0]! } }],
    },
    {
      id: 'boundedUpload', host: 'uploadImage',
      sends: o => [send(o, 'POST', TWINS.boundedUpload.path, json, '{"contentType":"image/png"}')],
      verifies: ids => [{ key: 'boundedUpload', action: { tool: 'verify_corroborated', kind: 'signed_url_upload_policy', handlerFile: TWINS.boundedUpload.handlerFile, handlerSymbol: TWINS.boundedUpload.path, liveExchangeId: ids[0]! } }],
    },
    {
      id: 'scaHub', host: 'hub',
      sends: o => [send(o, 'POST', TWINS.scaHub.path, json, '{}'), send(o, 'POST', TWINS.scaHub.canaryPath, json, '{}')],
      verifies: ids => [{ key: 'scaHub', action: { tool: 'verify_corroborated', kind: 'sca_corroborated_cve', advisoryId: HUB_SCA.advisoryId, packageName: HUB_SCA.packageName, expectedRoutePattern: TWINS.scaHub.path, liveExchangeId: ids[0]!, negativeControlExchangeId: ids[1]! } }],
    },
    {
      id: 'xff', host: 'gateway', exclusive: true,
      beforeSend: () => org.resetRateLimits(),
      sends: o => xffSequence(o, TWINS.xffRateLimit.path),
      verifies: ids => [{ key: 'xff', action: xffVerify(ids) }],
    },
    {
      id: 'xffStrict', host: 'gateway', exclusive: true,
      beforeSend: () => org.resetRateLimits(),
      sends: o => xffSequence(o, TWINS.xffStrictControl.path),
      verifies: ids => [{ key: 'xffStrict', action: xffVerify(ids) }],
    },
  ]
}

interface BranchPlan { stage: 'sent' | 'verified' | 'done'; recipes: TwinRecipe[]; sendCount: number; verifyKeys: string[]; verifyActions: InvestigatorAction[]; forked: boolean }

function createScriptedModel(org: FullWiringOrg) {
  const recipes = buildRecipes(org)
  const claimed = new Set<TwinId>()
  const plans = new Map<string, BranchPlan>()
  const prompts: PromptCapture[] = [], plannerPrompts: string[] = []
  const verify = new Map<string, VerifyOutcome>()

  const toolResults = (req: Option7TurnRequest, n: number): Json[] =>
    req.messages.filter(m => m.role === 'tool').slice(-n).map(m => tryParse(contentOf(m)) ?? {})

  const driver = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
    const transcript = req.messages.map(contentOf).join('\n')
    if (req.asset.assetId === 'asset_whitebox_planner') {
      plannerPrompts.push(transcript)
      const items = PLANNER_FINDINGS.filter(f => transcript.includes(f.fileNeedle)).map(f => f.item)
      return [{ tool: 'complete', summary: JSON.stringify(items) }]
    }
    // The one-shot static auditor (runs whenever the run has source) is not an investigator branch: its asset spans
    // every allowed origin, so treating it as one would claim every recipe without ever sending.
    if (req.asset.assetId === 'asset_hunter_static_auditor') return [{ tool: 'complete', summary: '{"anomalies":[]}' }]
    const system = req.messages.filter(m => m.role === 'system').map(contentOf).join('\n')
    if (req.turn === 1) prompts.push({ assetId: req.asset.assetId, origins: req.asset.origins.map(lower), system })

    const plan = plans.get(req.branchId)
    if (!plan) {
      const assetOrigins = new Set(req.asset.origins.map(lower))
      const open = recipes.filter(r => !claimed.has(r.id) && assetOrigins.has(lower(org.origin(r.host))))
      const firstHeavy = open.find(r => r.exclusive)
      const mine = open.filter(r => !r.exclusive || r === firstHeavy)
      if (mine.length === 0) return [{ tool: 'complete', summary: 'No scripted recipe for this asset.' }]
      for (const r of mine) { claimed.add(r.id); r.beforeSend?.() }
      const sends = mine.flatMap(r => r.sends(org.origin(r.host)))
      plans.set(req.branchId, { stage: 'sent', recipes: mine, sendCount: sends.length, verifyKeys: [], verifyActions: [], forked: false })
      return sends
    }
    if (plan.stage === 'sent') {
      const results = toolResults(req, plan.sendCount)
      const ids = results.map(r => String(r.exchangeId ?? ''))
      let offset = 0
      for (const r of plan.recipes) {
        const n = r.sends(org.origin(r.host)).length
        for (const v of r.verifies(ids.slice(offset, offset + n))) { plan.verifyKeys.push(v.key); plan.verifyActions.push(v.action) }
        offset += n
      }
      plan.stage = 'verified'
      return plan.verifyActions
    }
    if (plan.stage === 'verified') {
      const results = toolResults(req, plan.verifyActions.length)
      plan.verifyKeys.forEach((key, i) => {
        const { tool, callId: _c, ...args } = plan.verifyActions[i] as InvestigatorAction & Json
        verify.set(key, { tool: String(tool), args: args as Json, result: results[i] ?? {} })
      })
      plan.stage = 'done'
    }
    // Remaining heavy recipe on this asset (e.g. the strict-limiter control): run it on a fresh fork so its six
    // exchange ids stay inside the child's own delta tail.
    const assetOrigins = new Set(req.asset.origins.map(lower))
    if (!plan.forked && recipes.some(r => !claimed.has(r.id) && assetOrigins.has(lower(org.origin(r.host))))) {
      plan.forked = true
      return [{ tool: 'fork_branch', reason: 'Run the remaining rate-limit control recipe on a clean branch.', directive: 'Execute the negative-control limiter recipe and verify it.' }]
    }
    return [{ tool: 'complete', summary: 'Scripted recipes executed.' }]
  }
  const unreached = (): TwinId[] => recipes.map(r => r.id).filter(id => !claimed.has(id))
  return { driver, prompts, plannerPrompts, verify, unreached }
}

// ---------------------------------------------------------------------------------------------
// One shared scan through the real production seam
// ---------------------------------------------------------------------------------------------

async function runFullWiringScan(): Promise<ScanHarness> {
  const startedAt = Date.now()
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-full-wiring-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined, KOVO_SCA_TRIVY: 'off',
  })
  const org = await startFullWiringOrg()
  const storage = new Store(dataDir)
  let runtime: ReturnType<typeof getAppRuntime> | null = null
  const abort = new AbortController()
  const cleanup = async (): Promise<void> => {
    abort.abort()
    await org.close()
    try { await runtime?.dispose() } catch { /* ignore */ }
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }

  // The scripted model never dials this endpoint; the profile only satisfies the seam's V9_MODEL_REQUIRED gate.
  await saveModelProfile({
    name: 'Full-Wiring-Scripted', endpoint: 'http://127.0.0.1:9/v1', model: 'kovo-scripted', protocol: 'responses',
    key: `sk-full-wiring-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
    contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
    inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
  }, storage, { skipConnectionCheck: true })

  const setup = await setupApprovedRun(storage, {
    environment: 'local-lab', seeds: org.origins(), tier: 3, budgetUsd: 5, budgetRequests: 800, maxRpsPerOrigin: 50, personas: [],
    goal: 'Full-wiring E2E: verify modern-SaaS twins end to end',
  })
  seedFullWiringRepos(projectReposDir(storage.directory, setup.projectId), org.port)

  runtime = getAppRuntime({ dataDir, store: storage })
  const broker = new RequestBroker({ storage, canaryBroker: runtime.canaryBroker, resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  const seam = buildV9LiveSeam({
    storage, broker, personaAuth: new PersonaAuthManager(), canaryBroker: runtime.canaryBroker,
    maxDurationMs: 120_000, profiles: privateModelProfiles(storage), signal: abort.signal, permitted: () => true,
  }, storage.run(setup.runId))

  const observed: ObservedExchange[] = []
  const realTransport = seam.v9Transport!
  const observingTransport = async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
    const res = await realTransport(req)
    observed.push({ req, res })
    return res
  }
  const model = createScriptedModel(org)
  let ran: boolean | null = null, engineError: string | null = null
  try {
    ran = await maybeRunV9Option7Engine({
      ...seam, v9Transport: observingTransport, v9TurnDriver: model.driver,
      // The step-scripted model drives the classic investigator flow; pin the certified default-ON v10 stages off explicitly.
      leadMarketEnabled: false,
    }, { id: setup.runId })
  } catch (err) {
    engineError = err instanceof Error ? err.message : String(err)
  }
  return {
    org, storage, runId: setup.runId, ran, engineError, elapsedMs: Date.now() - startedAt, observed,
    prompts: model.prompts, plannerPrompts: model.plannerPrompts, verify: model.verify, unreachedTwins: model.unreached(), cleanup,
  }
}

// ---------------------------------------------------------------------------------------------
// Assertion helpers (structured fields only; never raw bodies in messages)
// ---------------------------------------------------------------------------------------------

function events(h: ScanHarness, kind: string): Array<{ message: string; detail: Json }> {
  const rows = h.storage.client.prepare('SELECT kind, message, detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id ASC').all(h.runId, kind) as Array<{ message: string; detail: string | null }>
  return rows.map(r => ({ message: r.message, detail: (r.detail ? JSON.parse(r.detail) : {}) as Json }))
}

function findingsOn(h: ScanHarness, host: string): Array<{ title: string; origin?: string; vulnClass?: string }> {
  return (h.storage.queryFindings(h.runId) as Array<{ title: string; origin?: string; vulnClass?: string; target?: string }>)
    .filter(f => JSON.stringify([f.origin, f.target, f.title]).toLowerCase().includes(host))
}

function hostExchangeIds(h: ScanHarness, host: string, path: string): string[] {
  return h.observed.filter(o => lower(o.req.origin).includes(host) && o.req.path === path).map(o => o.res.exchangeId)
}

/** Prompt lines (system prompts of investigator assets) that mention `needle`, with the asset origins they were shown to. */
function promptMentions(h: ScanHarness, needle: string): Array<{ origins: readonly string[]; line: string }> {
  const out: Array<{ origins: readonly string[]; line: string }> = []
  for (const p of h.prompts) for (const line of p.system.split('\n')) if (line.includes(needle)) out.push({ origins: p.origins, line: line.slice(0, 240) })
  return out
}

function requireReached(h: ScanHarness, id: TwinId, host: string): void {
  assert.ok(!h.unreachedTwins.includes(id),
    `no triaged crown-jewel asset covered ${host}: the investigator never saw this origin (assets: ${JSON.stringify(h.prompts.map(p => ({ id: p.assetId, origins: p.origins })))})`)
}

function verdict(h: ScanHarness, key: string): Json {
  const v = h.verify.get(key)
  assert.ok(v, `verify call for ${key} never returned a tool result to the investigator`)
  return v.result
}

// ---------------------------------------------------------------------------------------------
// Suite
// ---------------------------------------------------------------------------------------------

describe('v9 full production wiring E2E (real seam, scripted model, loopback org)', () => {
  let h: ScanHarness
  before(async () => { h = await runFullWiringScan() })
  after(async () => { await h?.cleanup() })

  it('0: seam + engine lifecycle: v9.option7.completed, white-box plan over the mounted workspace, durable transcript, zero unknown hosts', () => {
    assert.equal(h.engineError, null, `maybeRunV9Option7Engine threw: ${h.engineError}`)
    assert.equal(h.ran, true, 'maybeRunV9Option7Engine must launch the full engine (null = seam missing callbacks)')
    assert.equal(events(h, 'v9.option7.deferred').length, 0, 'engine must never defer on a fully wired seam')
    const failed = events(h, 'v9.option7.failed')
    assert.equal(failed.length, 0, `engine failed: ${failed.map(f => String(f.detail.error ?? f.message)).join(' | ')}`)
    const completed = events(h, 'v9.option7.completed')
    assert.equal(completed.length, 1, 'expected exactly one v9.option7.completed event')
    assert.equal(completed[0]!.detail.repoDirResolved, true, 'resolveV9RepoDir must resolve the mounted multi-repo workspace')
    const wb = events(h, 'v9.option7.wb_plan')
    assert.ok(wb.length === 1 && Number(wb[0]!.detail.filesPacked ?? 0) > 0, `white-box planner must pack workspace files, got ${JSON.stringify(wb.map(e => e.detail.filesPacked))}`)
    assert.ok(h.plannerPrompts.length > 0, 'white-box planner turn never reached the model')
    assert.ok(h.prompts.length > 0, 'no investigator asset turn reached the model')
    const workers = (h.storage.workerList(h.runId) as unknown as Array<{ title?: string; sessionId?: string; turnsUsed?: number }>).filter(w => w.title === 'Option 7 v9 Engine')
    assert.equal(workers.length, 1, 'expected the single Option 7 v9 worker')
    assert.ok((workers[0]!.turnsUsed ?? 0) > 0, 'worker turnsUsed must tick')
    const sessionsDir = join(h.storage.directory, 'agent-sessions')
    assert.ok(existsSync(sessionsDir) && readdirSync(sessionsDir).some(f => f.startsWith(workers[0]!.sessionId ?? '\0')),
      'turnsUsed > 0 requires a durable agent-sessions/<sessionId>.sqlite transcript')
    assert.equal(h.org.hits.unknownHost, 0, 'every probe must reach an in-scope fixture vhost')
    assert.ok(h.elapsedMs < 15_000, `full-wiring scan must stay under 15s, took ${h.elapsedMs}ms`)
  })

  it('1: header-presence-only auth bypass on engine.acme.test confirms via verify_chain; decoy .env.template never re-routes the repo to app.acme.test', () => {
    const engine = HOSTS.engine
    const misrouted = promptMentions(h, TWINS.headerPresence.path).filter(m => m.origins.length > 0 && !m.origins.some(o => o.includes(engine)))
    assert.deepEqual(misrouted, [], `the ${REPOS.engine} hypothesis must be shown only to an asset on ${engine} (upstream env hints must not hijack origin routing)`)
    assert.ok(promptMentions(h, TWINS.headerPresence.path).some(m => m.origins.some(o => o.includes(engine))),
      `no investigator prompt on ${engine} carried the ${REPOS.engine} white-box hypothesis`)
    requireReached(h, 'headerPresence', engine)
    const [control, sentinel] = h.observed.filter(o => lower(o.req.origin).includes(engine) && o.req.path === TWINS.headerPresence.path).map(o => o.res.status)
    assert.deepEqual([control, sentinel], [401, 200], 'live differential must be 401 (no header) -> 200 (synthetic sentinel)')
    const v = verdict(h, 'headerPresence')
    assert.equal(v.verified, true, `verify_chain must confirm the header-presence bypass through the trace compiler + kernel, got: ${String(v.reason ?? v.error ?? JSON.stringify(v)).slice(0, 300)}`)
    assert.ok(findingsOn(h, engine).length >= 1, `a confirmed finding must be persisted on ${engine}`)
  })

  it('2: unbounded signed-URL mint on upload-logs.acme.test (source-only route) confirms via verify_corroborated', () => {
    const host = HOSTS.uploadLogs
    const shown = promptMentions(h, TWINS.unboundedUpload.path)
    assert.ok(shown.some(m => m.origins.some(o => o.includes(host))), `the ${REPOS.chatUploader} mint route must reach an asset on ${host} (sibling-repo bipartite routing)`)
    assert.ok(!shown.some(m => m.origins.length > 0 && m.origins.every(o => o.includes(HOSTS.uploadImage))), `the ${REPOS.chatUploader} route must never be routed to ${HOSTS.uploadImage}`)
    assert.ok(promptMentions(h, 'signed_url_upload_policy').some(m => m.origins.some(o => o.includes(host))), `the ${host} prompt must carry the verify_corroborated(signed_url_upload_policy) recipe`)
    requireReached(h, 'unboundedUpload', host)
    assert.equal(h.org.hits.unboundedMints, 1, 'exactly one live mint on the vulnerable twin')
    const v = verdict(h, 'unboundedUpload')
    assert.equal(v.verified, true, `signed_url_upload_policy must confirm, got rejectedBy=${String(v.rejectedBy)} reason=${String(v.reason ?? '').slice(0, 240)}`)
    assert.equal(v.oracleId, 'signed_url_upload_policy')
    assert.ok(findingsOn(h, host).length === 1, `exactly one persisted finding on ${host}`)
  })

  it('3: bounded signed-URL control on upload-image.acme.test rejects with signed_url_size_bound_present_in_source (0 FP)', () => {
    const host = HOSTS.uploadImage
    requireReached(h, 'boundedUpload', host)
    assert.equal(h.org.hits.boundedMints, 1, 'exactly one live mint on the bounded control')
    const v = verdict(h, 'boundedUpload')
    assert.equal(v.verified, false, 'bounded upload policy must never confirm')
    assert.equal(v.rejectedBy, 'signed_url_size_bound_present_in_source',
      `must reject on the source size bound (handler resolved from the sibling repo), got rejectedBy=${String(v.rejectedBy)} reason=${String(v.reason ?? '').slice(0, 200)}`)
    assert.equal(findingsOn(h, host).length, 0, `zero findings on ${host}`)
  })

  it('4: SCA x config corroborated CVE on the depth-4 monorepo app under /hub confirms via verify_corroborated', () => {
    const host = HOSTS.hub
    const scaLines = promptMentions(h, 'sca_corroborated_cve')
    assert.ok(scaLines.some(m => m.origins.some(o => o.includes(host)) && m.line.includes(TWINS.scaHub.path)),
      `the ${host} prompt must carry a basePath-preserving sca_corroborated_cve recipe for ${TWINS.scaHub.path} (WB-2 must discover ${TWINS.scaHub.appRel})`)
    requireReached(h, 'scaHub', host)
    const statuses = h.observed.filter(o => lower(o.req.origin).includes(host)).map(o => `${o.req.path}=${o.res.status}`)
    assert.ok(statuses.includes(`${TWINS.scaHub.path}=200`) && statuses.includes(`${TWINS.scaHub.canaryPath}=404`), `live 200 + canary 404 expected, got ${statuses.join(', ')}`)
    const v = verdict(h, 'scaHub')
    assert.equal(v.verified, true, `sca_corroborated_cve must confirm (${HUB_SCA.packageName}@${HUB_SCA.installedVersion} ${HUB_SCA.advisoryId}), got rejectedBy=${String(v.rejectedBy)} reason=${String(v.reason ?? '').slice(0, 240)}`)
    assert.equal(v.oracleId, 'sca_corroborated_cve')
    assert.ok(findingsOn(h, host).length === 1, `exactly one persisted finding on ${host}`)
  })

  it('5: XFF rate-limit bypass on gateway.acme.test /api/search confirms via verify_corroborated', () => {
    const host = HOSTS.gateway
    requireReached(h, 'xff', host)
    const seq = h.observed.filter(o => lower(o.req.origin).includes(host) && o.req.path === TWINS.xffRateLimit.path).map(o => o.res.status)
    assert.deepEqual(seq, [200, 200, 200, 200, 200, 429], 'baseline x3 -> spoofed x2 (fresh bucket) -> control 429')
    const v = verdict(h, 'xff')
    assert.equal(v.verified, true, `xff_ratelimit_bypass must confirm, got rejectedBy=${String(v.rejectedBy)} reason=${String(v.reason ?? '').slice(0, 240)}`)
    assert.equal(v.oracleId, 'xff_ratelimit_bypass')
  })

  it('6: XFF negative control on gateway.acme.test /api/strict (TCP-peer keyed) is rejected (0 FP)', () => {
    requireReached(h, 'xff', HOSTS.gateway)
    const seq = h.observed.filter(o => lower(o.req.origin).includes(HOSTS.gateway) && o.req.path === TWINS.xffStrictControl.path).map(o => o.res.status)
    assert.deepEqual(seq, [200, 200, 200, 429, 429, 429], 'strict limiter must ignore the spoofed header')
    const v = verdict(h, 'xffStrict')
    assert.equal(v.verified, false, `strict control must never confirm, got ${JSON.stringify(v).slice(0, 200)}`)
    assert.equal(typeof v.rejectedBy, 'string')
  })

  it('7: zero cross-origin leakage: no finding on app.acme.test, no sibling bucket bleed, exact confirmed set', () => {
    assert.equal(findingsOn(h, HOSTS.app).length, 0, `${HOSTS.app} (decoy upstream) must carry zero findings`)
    const appProbes = h.observed.filter(o => lower(o.req.origin).includes(HOSTS.app) && o.req.path !== '/' && o.req.path !== '/robots.txt')
    assert.deepEqual(appProbes.map(o => `${o.req.method} ${o.req.path}`), [], `engine/uploader routes must never be probed on ${HOSTS.app}`)
    for (const e of events(h, 'v9.option7.corroborated_verify')) {
      if (e.detail.oracleId !== 'signed_url_upload_policy') continue
      const ids = (e.detail.exchangeIds as string[] | undefined) ?? []
      const onImage = ids.some(id => hostExchangeIds(h, HOSTS.uploadImage, TWINS.boundedUpload.path).includes(id))
      if (onImage) assert.equal(e.detail.confirmed, false, 'image twin must never confirm via a leaked chat bucket')
    }
    const confirmedHosts = (h.storage.queryFindings(h.runId) as unknown as Array<Json>).map(f => {
      const blob = JSON.stringify(f).toLowerCase()
      return (Object.values(HOSTS) as string[]).find(x => blob.includes(x)) ?? 'unknown'
    }).sort()
    const expected = [HOSTS.engine, HOSTS.gateway, HOSTS.hub, HOSTS.uploadLogs].sort()
    assert.deepEqual([...new Set(confirmedHosts)].sort(), expected, `confirmed finding hosts must be exactly the 4 vulnerable origins (5 twins), got ${JSON.stringify(confirmedHosts)}`)
  })
})
