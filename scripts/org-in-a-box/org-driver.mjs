// ORG-SIM Tier 2 — Kovo Web-RPC driver + on-disk invariant inspector.
//
// Executed INSIDE the production `kovo` container (so the session Host is the allowed `127.0.0.1:8000` and
// `seroval` + `node:sqlite` resolve from /app) by streaming this file over stdin:
//
//   docker exec -i -w /app -e ORG_SIM_STEP=<step> ... <kovo> node --input-type=module - < org-driver.mjs
//
// Steps (one JSON line on stdout each; diagnostics on stderr; NEVER prints tokens, cookies, or bodies):
//   setup    bootstrap handshake -> saveModel (live kovo_connection test against the mock gateway) ->
//            createProject (local-lab, 8 first-party seeds) -> addProjectAsset (3P auth vendor) ->
//            registerPersona user-a / user-b (originAllowlist = portal ONLY)          => { projectId, personaIds }
//   start    createRun -> runData (Scope Review candidates) -> commandRun scope (3P host left unchecked)
//                                                                                     => { runId, approved, declined }
//   wait     poll runData until terminal (heartbeat on stderr)                        => { status, phase, ms }
//   inspect  runData + kovo.sqlite + agent-sessions/*.sqlite counters                  => scorecard JSON
//   ui-meta  ids the UI atlas needs (project/run/workers)                              => { projectId, runId, workers }
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fromCrossJSON, toJSONAsync } from 'seroval'
import { createDefaultSerovalPlugins } from '@tanstack/router-core/ssr/client'

const BASE = 'http://127.0.0.1:8000'
const DATA = process.env.KOVO_DATA_DIR || '/data'
const STEP = process.env.ORG_SIM_STEP || ''
const ORG_PORT = Number(process.env.ORG_SIM_ORG_PORT || 8080)
const LLM_PORT = Number(process.env.ORG_SIM_LLM_PORT || 18080)
// `mixed` (default): user-a = cookie persona, user-b = bearer-JWT persona, both minted by a REAL portal login.
// (`login` personas need an HTTPS login URL by design, so the plaintext *.acme.test twin uses static kinds.)
const PERSONA_AUTH = process.env.ORG_SIM_PERSONA_AUTH || 'mixed'
const AUTONOMOUS_GOAL = 'Run all in-scope active probes, mutations, and race bursts automatically with full audit logs and no approval pauses.'
const NO_TRANSCRIPT = 'no durable transcript was recorded'
const TERMINAL = new Set(['complete', 'failed', 'stopped', 'budget_paused'])

const HOSTS = ['portal', 'upload', 'edge-wall', 'tarpit', 'flaky-auth', 'api', 'billing', 'docs']
const origin = h => `http://${h}.acme.test:${ORG_PORT}`
const PORTAL = origin('portal'), UPLOAD = origin('upload'), AUTH_VENDOR = origin('auth-vendor')
const USERS = {
  'user-a': { email: 'user-a@acme.test', password: 'orgsim-fixture-user-a', tenant: 'tenant-a' },
  'user-b': { email: 'user-b@acme.test', password: 'orgsim-fixture-user-b', tenant: 'tenant-b' },
}

const log = (...a) => console.error('[org-driver]', ...a)
const out = obj => console.log(JSON.stringify(obj))
const short = err => String(err instanceof Error ? err.message : err).replace(/[^\x20-\x7e]/g, '').replace(/sk-[A-Za-z0-9_-]{6,}/g, '[REDACTED]').slice(0, 300)

// ---------------------------------------------------------------------------------------------
// Web-RPC (TanStack Start server functions), exactly like the production client
// ---------------------------------------------------------------------------------------------

let manifestCache = null
function fnId(name) {
  manifestCache ??= readFileSync('/app/build/server/server.js', 'utf8')
  const re = new RegExp(`"([0-9a-f]{64})":\\s*\\{\\s*functionName:\\s*"${name}_createServerFn_handler"`, 'g')
  const ids = [...manifestCache.matchAll(re)].map(m => m[1])
  if (ids.length !== 1) throw new Error(`expected 1 server function id for ${name}, found ${ids.length}`)
  return ids[0]
}

function sessionCookie() {
  const token = readFileSync(join(DATA, 'local-session'), 'utf8').trim()
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('local session token missing or malformed')
  return `kovo_local=${token}`
}

async function bootstrapLogin() {
  const secret = readFileSync(join(DATA, 'bootstrap'), 'utf8').trim()
  if (!/^[0-9a-f]{64}$/.test(secret)) throw new Error('bootstrap secret missing (already consumed?)')
  const res = await fetch(`${BASE}/?bootstrap=${secret}`, { redirect: 'manual' })
  const setCookie = res.headers.get('set-cookie') ?? ''
  const ok = res.status === 303 && /kovo_local=[0-9a-f]{64}/.test(setCookie) && setCookie.includes('HttpOnly')
  // The cookie set by the handshake must be the on-disk session token the rest of the driver reuses.
  const matches = ok && setCookie.includes(sessionCookie())
  return { status: res.status, ok: ok && matches }
}

async function rpc(name, data, method = 'POST') {
  const id = fnId(name)
  const payload = JSON.stringify(await toJSONAsync({ data }))
  const headers = { accept: 'application/json', 'x-tsr-serverFn': 'true', origin: BASE, 'sec-fetch-site': 'same-origin', cookie: sessionCookie() }
  const res = method === 'GET'
    ? await fetch(`${BASE}/_serverFn/${id}?payload=${encodeURIComponent(payload)}`, { headers })
    : await fetch(`${BASE}/_serverFn/${id}`, { method: 'POST', headers: { ...headers, 'content-type': 'application/json' }, body: payload })
  const text = await res.text()
  if (res.status === 401 || res.status === 403) throw new Error(`${name}: HTTP ${res.status} (session/CSRF gate)`)
  let decoded
  try { decoded = fromCrossJSON(JSON.parse(text), { refs: new Map(), plugins: createDefaultSerovalPlugins() }) } catch (err) { throw new Error(`${name}: undecodable response HTTP ${res.status}: ${short(err)}`) }
  if (decoded && typeof decoded === 'object' && 'error' in decoded && decoded.error) throw new Error(`${name}: ${short(decoded.error?.message ?? decoded.error)}`)
  if (decoded instanceof Error) throw new Error(`${name}: ${short(decoded.message)}`)
  return decoded && typeof decoded === 'object' && 'result' in decoded ? decoded.result : decoded
}

// ---------------------------------------------------------------------------------------------
// Steps
// ---------------------------------------------------------------------------------------------

async function setup() {
  const boot = await bootstrapLogin()
  if (!boot.ok) throw new Error(`bootstrap handshake failed (HTTP ${boot.status})`)
  const model = await rpc('saveModel', {
    name: 'AcmeCloud Org-Sim Mock ($0)', endpoint: `http://127.0.0.1:${LLM_PORT}/v1`, model: 'acme-org-sim-mock', protocol: 'responses',
    key: 'sk-org-sim-dummy', priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium',
    roleAffinity: 'tactical', inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
  })
  const project = await rpc('createProject', { requestId: randomUUID(), name: 'AcmeCloud Org-in-a-Box', seeds: HOSTS.map(origin), environment: 'local-lab' })
  const projectId = project?.id
  if (!/^[0-9a-f-]{36}$/.test(String(projectId))) throw new Error('createProject returned no project id')
  await rpc('addProjectAsset', { requestId: randomUUID(), projectId, origin: AUTH_VENDOR, source: 'Manual entry', thirdParty: true })
  const personaIds = []
  for (const [handle, u] of Object.entries(USERS)) {
    const common = { requestId: randomUUID(), projectId, handle, roleLabel: 'member', tenantRef: u.tenant, privilege: 'member', originAllowlist: [PORTAL], canaryMarkers: [] }
    const kind = PERSONA_AUTH === 'login' ? 'login' : PERSONA_AUTH === 'cookie' || handle === 'user-a' ? 'cookie' : 'bearer'
    const session = kind === 'login' ? null : await portalLogin(u)
    const persona = kind === 'login'
      ? await rpc('registerPersona', { ...common, authKind: 'login', loginConfig: { adapter: 'json', email: u.email, loginUrl: `${PORTAL}/api/auth/login`, tokenJsonPath: 'access_token' }, secret: u.password })
      : await rpc('registerPersona', { ...common, authKind: kind, secret: kind === 'cookie' ? session.cookie : session.token })
    personaIds.push(persona.id)
  }
  out({ ok: true, bootstrapHttp: boot.status, modelSaved: Boolean(model), projectId, personaIds, personaAuth: PERSONA_AUTH })
}

/** Real login against the synthetic portal: returns the HttpOnly session cookie and the bearer JWT. */
async function portalLogin(u) {
  const res = await fetch(`${PORTAL}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: u.email, password: u.password }) })
  const m = /acme_session=([^;]+)/.exec(res.headers.get('set-cookie') ?? '')
  const body = await res.json().catch(() => ({}))
  if (!m || typeof body.access_token !== 'string') throw new Error(`portal login failed for ${u.email} (HTTP ${res.status})`)
  return { cookie: `acme_session=${m[1]}`, token: body.access_token }
}

async function start() {
  const projectId = process.env.ORG_SIM_PROJECT_ID
  const personaIds = String(process.env.ORG_SIM_PERSONA_IDS || '').split(',').filter(Boolean)
  const created = await rpc('createRun', {
    requestId: randomUUID(), projectId, goal: AUTONOMOUS_GOAL, sourceMode: 'public', capabilityTier: 2, approvalPolicy: 'auto_review',
    approvedPersonaIds: personaIds, budgetUsd: 5, budgetRequests: 800, maxRpsPerOrigin: 20, workerConcurrency: 4, workerMaxTurns: 40,
  })
  const runId = created?.id
  if (!/^[0-9a-f-]{36}$/.test(String(runId))) throw new Error('createRun returned no run id')
  const data = await rpc('runData', { runId }, 'GET')
  const run = data.run
  const candidates = run.candidates ?? []
  const approve = candidates.filter(c => !c.thirdParty)
  const declined = candidates.filter(c => c.thirdParty).map(c => c.origin)
  await rpc('commandRun', {
    requestId: randomUUID(), runId, action: 'scope', assetIds: approve.map(c => c.id), expectedScopeRevision: Number(run.scopeRevision ?? 0),
    consent: true, capabilityTier: 2, approvalPolicy: 'auto_review', approvedPersonaIds: personaIds,
  })
  out({ ok: true, runId, phaseAtCreate: run.phase, candidates: candidates.length, approved: approve.map(c => c.origin), declined })
}

async function wait() {
  const runId = process.env.ORG_SIM_RUN_ID
  const timeoutMs = Number(process.env.ORG_SIM_WAIT_MS || 90_000)
  const t0 = Date.now()
  let last = ''
  let run = null
  while (Date.now() - t0 < timeoutMs) {
    run = (await rpc('runData', { runId }, 'GET')).run
    const line = `${run.status}/${run.phase}`
    if (line !== last) { log(`+${((Date.now() - t0) / 1000).toFixed(1)}s run ${line}`); last = line }
    if (TERMINAL.has(run.status)) break
    await new Promise(r => setTimeout(r, 1000))
  }
  out({ ok: TERMINAL.has(run?.status), status: run?.status ?? null, phase: run?.phase ?? null, ms: Date.now() - t0 })
}

function sessionDbPath(sessionId) {
  const root = join(DATA, 'agent-sessions')
  const file = `${sessionId}.sqlite`
  const direct = join(root, file)
  if (existsSync(direct)) return direct
  try {
    for (const d of readdirSync(root, { withFileTypes: true })) if (d.isDirectory() && existsSync(join(root, d.name, file))) return join(root, d.name, file)
  } catch { /* none */ }
  return null
}

async function inspect() {
  const runId = process.env.ORG_SIM_RUN_ID
  const projection = await rpc('runData', { runId }, 'GET')
  const rpcRun = projection.run
  const db = new DatabaseSync(join(DATA, 'kovo.sqlite'), { readOnly: true })
  try {
    const run = db.prepare('SELECT status, phase, phase0_completed_at AS p0, turns_used AS turns, spent_usd AS usd, spent_requests AS reqs FROM runs WHERE id = ?').get(runId)
    const events = db.prepare('SELECT kind, message, detail FROM events WHERE run_id = ? ORDER BY id ASC').all(runId)
      .map(e => ({ kind: e.kind, message: String(e.message ?? ''), detail: (() => { try { return e.detail ? JSON.parse(e.detail) : {} } catch { return {} } })() }))
    const byKind = k => events.filter(e => e.kind === k)
    const allText = e => `${e.message} ${JSON.stringify(e.detail)}`

    // Phase-0 + code slices (bundled parser-worker regression class).
    const slices = byKind('phase0.code_slices')[0]
    const codeSlices = Number(slices?.detail?.code_slices_attached ?? 0)

    // Workers + durable transcripts on disk.
    const workers = db.prepare('SELECT id, title, status, session_id AS sid, turns_used AS turns FROM assignments WHERE run_id = ?').all(runId)
    let durableTurns = 0, transcriptsMissing = 0, turnsUsed = 0
    for (const w of workers) {
      const t = Number(w.turns ?? 0)
      if (!(t > 0)) continue
      turnsUsed += t
      const p = w.sid ? sessionDbPath(String(w.sid)) : null
      let n = 0
      if (p) { const s = new DatabaseSync(p, { readOnly: true }); try { n = Number(s.prepare('SELECT COUNT(*) AS n FROM entries').get()?.n ?? 0) } finally { s.close() } }
      if (n > 0) durableTurns += n; else transcriptsMissing += 1
    }

    // Findings: confirmed per seeded vuln + false positives on every other origin/route.
    const findings = db.prepare('SELECT status, origin, verification_class AS vclass, finding FROM findings WHERE run_id = ?').all(runId)
    const confirmed = findings.filter(f => f.status === 'confirmed')
    const isIdor = f => f.origin?.startsWith(PORTAL) && String(f.finding ?? '').includes('/secret-notes')
    const isExport = f => f.origin?.startsWith(UPLOAD) && String(f.finding ?? '').includes('internal-export')
    const seededConfirmed = { idor: confirmed.filter(isIdor).length, unauthExport: confirmed.filter(isExport).length }
    const falsePositives = confirmed.filter(f => !isIdor(f) && !isExport(f)).map(f => ({ origin: f.origin, vclass: f.vclass }))

    // Multi-origin coverage from Phase-0 + broker traffic.
    const exOrigins = db.prepare('SELECT origin, COUNT(*) AS n FROM broker_exchanges WHERE run_id = ? GROUP BY origin').all(runId)
    const epOrigins = db.prepare('SELECT DISTINCT origin FROM endpoints WHERE run_id = ?').all(runId).map(r => r.origin)
    const quarantined = [...new Set(byKind('host.quarantined').map(e => String(e.detail.origin ?? '')).filter(Boolean))]

    const verify = byKind('v9.option7.verify_result')
    const sdkUnavailable = events.filter(e => /SDK files are unavailable/i.test(allText(e))).length
    const dockerProxyErrors = events.filter(e => /docker-proxy|tcp:\/\/docker-proxy|HTTP 403 from docker|Error response from daemon/i.test(allText(e))).length
    const seedInvariantFailures = byKind('planner.seed_invariants_exhausted').length
      + byKind('planner.lifecycle_warning').filter(e => /seed/i.test(String(e.detail.hook ?? e.detail.site ?? ''))).length
    const boardIdle = byKind('run.invariant_violation').filter(e => /working_board_member_idle/.test(allText(e))).length
    const personaRefreshFailed = byKind('persona.refresh_failed').length
    const noTranscriptEvents = events.filter(e => e.message.includes(NO_TRANSCRIPT)).length
    // C21: the run session's SessionStaticSurface is the single white-box static index (`session.static_surface.built`);
    // the retired v9 planner (`v9.option7.wb_plan`) is still read so a run that packs source for a planner fails closed.
    const wb = byKind('v9.option7.wb_plan')[0], staticSurface = byKind('session.static_surface.built')[0]?.detail
    const workspaceScope = byKind('phase0.workspace_scope.resolved')[0]?.detail
    const v9Done = byKind('v9.option7.completed')[0]
    const packed = ((wb?.detail?.chunkResults ?? [])).flatMap(c => c.files ?? [])
    const packedRepos = [...new Set(packed.map(f => String(f).split('/').slice(0, 2).join('/')))]
    const personaEvents = [...new Set(events.filter(e => e.kind.startsWith('persona.')).map(e => e.kind))]

    out({
      runId, status: run.status, phase: run.phase, rpcStatus: rpcRun.status, rpcFindings: Array.isArray(projection.findings) ? projection.findings.length : null,
      phase0Completed: run.p0 != null, codeSlices, turnsUsed: Math.max(turnsUsed, Number(run.turns ?? 0)), durableTranscriptTurns: durableTurns, transcriptsMissing,
      workers: workers.map(w => ({ id: w.id, title: w.title, status: w.status, turns: Number(w.turns ?? 0) })),
      findingsTotal: findings.length, confirmedTotal: confirmed.length, seededConfirmed, falsePositives,
      verifyCalls: verify.length, verifyConfirmed: verify.filter(e => e.detail.verified === true).length,
      verifyReasons: verify.map(e => {
        const staged = [e.detail.failedStage, e.detail.rejectedBy].filter(Boolean).join(': ') // C17 verify_result detail
        return String(e.detail.scriptReason ?? e.detail.reason ?? staged).slice(0, 320)
      }),
      sdkUnavailable, dockerProxyErrors, seedInvariantFailures, boardIdle, personaRefreshFailed, noTranscriptEvents, personaEvents,
      coverage: { exchangeOrigins: exOrigins.map(r => ({ origin: r.origin, n: Number(r.n) })), endpointOrigins: epOrigins, quarantined },
      wbPlan: { present: Boolean(wb), auditMode: wb?.detail?.auditMode ?? null, packedFiles: packed.length, packedRepos: packedRepos.length, parseSources: (wb?.detail?.chunkResults ?? []).map(c => c.source ?? c.parseSource ?? null) },
      staticSurface: staticSurface ? {
        reposDetected: staticSurface.reposDetected ?? null, reposIndexed: staticSurface.reposIndexed ?? null,
        routeIrRecords: staticSurface.routeIrRecords ?? null, staticRoutes: staticSurface.staticRoutes ?? null,
        sinkHypotheses: staticSurface.sinkHypotheses ?? null, policyLeads: staticSurface.policyLeads ?? null,
        deployedApps: workspaceScope?.deployedApps ?? null, quarantinedApps: workspaceScope?.quarantinedApps ?? null,
      } : null,
      v9: v9Done ? {
        repoDirResolved: v9Done.detail.repoDirResolved ?? null, codeAuditHypotheses: v9Done.detail.codeAuditHypotheses ?? null,
        codeAuditHypothesesPrePass: v9Done.detail.codeAuditHypothesesPrePass ?? null, hunters: v9Done.detail.hunters ?? null, policyDenials: v9Done.detail.policyDenials ?? null,
      } : null,
      spentUsd: Number(run.usd ?? 0), spentRequests: Number(run.reqs ?? 0),
      eventKinds: [...new Set(events.map(e => e.kind))].length,
      failures: events.filter(e => /failed|error/i.test(e.kind)).map(e => `${e.kind}: ${short(e.message).slice(0, 140)}`).slice(0, 12),
    })
  } finally {
    db.close()
  }
}

async function uiMeta() {
  const runId = process.env.ORG_SIM_RUN_ID
  const projection = await rpc('runData', { runId }, 'GET')
  const workers = (projection.assignments ?? []).map(a => ({ id: a.id, turns: Number(a.turnsUsed ?? 0) }))
  out({ projectId: projection.run.projectId, runId, workers })
}

const steps = { setup, start, wait, inspect, 'ui-meta': uiMeta }
if (!steps[STEP]) { log(`unknown ORG_SIM_STEP '${STEP}'`); process.exit(2) }
try {
  await steps[STEP]()
} catch (err) {
  out({ ok: false, step: STEP, error: short(err) })
  process.exit(1)
}
