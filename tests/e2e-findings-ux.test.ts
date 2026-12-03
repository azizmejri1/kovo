// Stream 5B — Findings UX: oracle-aware proof cards, zero placeholder Control | Variant cells,
// zero jargon / truncation on legacy rows, inline Reproduce (cURL), and visual / geometry QA.
//
// 1. Fast unit tests over the pure parsers in `finding-proof-cards.tsx`: legacy reason-only rows,
//    double-encoded and 600-char-truncated `verification.observed`, the genuine-pair gate, and the
//    presentation formatter that rewrites corroborator boilerplate.
// 2. Playwright (seeded isolated server, 1280×720 + 1440×900, light + dark) over three LEGACY
//    finding families exactly as historical runs persisted them: `signed_url_upload_policy`,
//    `xff_ratelimit_bypass` (6 exchanges, baseline-vs-baseline trap), and a 1-hop
//    `CompositeProofReceipt` BOLA. `KOVO_UI_SHOTS_DIR=<dir>` captures `fux-after-*.png`.
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Browser, BrowserContext, Page } from '@playwright/test'
import {
  classifyProofFamily, decideControlVariant, displayTitle, extractRateLimitProof, extractUploadPolicyProof, fmtTtl,
  humanActor, humanizeCategory, parseLooseJson, presentFinding,
} from '../src/components/run/views/finding-proof-cards.tsx'
import { normalizeReceiptComparison, wordTruncate } from '../src/components/run/views/proof-viewers.tsx'
import { HARDENED_NODE_FLAGS } from './app.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const CI_MULT = process.env.CI ? 2 : 1
const HOOK_TIMEOUT_MS = 90_000 * CI_MULT
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''

const UP = 'https://upload-logs.dyad.sh'
const XF = 'https://api.ratelimit-fux.example'
const BO = 'https://tools.bola-fux.example'
/** Exchange ids are validated as UUIDs by `readExchange`. */
const exId = (prefix: string, i: number) => `${prefix}-0000-4000-8000-00000000000${i}`
const EX_UP = [exId('fa11fa11', 0), exId('fa11fa11', 1)]
const EX_XF = Array.from({ length: 6 }, (_, i) => exId('fb22fb22', i))
const EX_BO = [exId('fc33fc33', 0)]
const CHAIN_ID = 'trace_v9_8f3a2c1d9e'
const MINT_TTL_MS = 15 * 60_000

const GENERIC_REMEDIATION = 'Enforce server-side version/config hardening, strict size bounds, or trusted-proxy client-IP resolution.'
const GENERIC_RECHECK = 'Re-run the corroborated confirmation-kernel oracle against the patched deployment.'
const COMPOSITE_REASON = 'CompositeProofReceipt confirmed (1 hop(s), 0 verified causal edge(s), mode=fresh_clean_replay).'
const UPLOAD_REASON = `Confirmed unbounded gcs_v4 upload URL on storage.googleapis.com/dyad-chat-upload minted for "anon" (${EX_UP[1]}) matching dyad-sh/dyad-chat-uploader/index.js:<anonymous>.`
const XFF_REASON = `Confirmed X-Forwarded-For rate-limit bypass on POST ${XF}/v1/auth/login: baseline 903->902->901 (step 1), spoofed 198.51.100.77 986->985, control 900.`

function uploadEvidence(mintedAt: number) {
  return {
    handlerFile: 'dyad-sh/dyad-chat-uploader/index.js', handlerSymbol: '<anonymous>', unauthenticatedMint: true, signedExchangeId: EX_UP[1],
    status: 200, persona: 'anon', personaPrivilege: null, provider: 'gcs', authScheme: 'gcs_v4', host: 'storage.googleapis.com',
    bucket: 'dyad-chat-upload', objectKey: 'uploads/2026/12/chat-log.zip', signatureParam: 'X-Goog-Signature', expiresAtMs: mintedAt + MINT_TTL_MS, policyInspectedCount: 0,
  }
}
const XFF_EVIDENCE = {
  origin: XF, method: 'POST', normalizedPath: '/v1/auth/login', limitPolicy: '1000;w=3600', egressIp: '203.0.113.9',
  baselineExchangeIds: EX_XF.slice(0, 3), spoofedExchangeId: EX_XF[3], spoofedFollowUpExchangeId: EX_XF[4], postSpoofControlExchangeId: EX_XF[5],
  baselineClientIp: null, spoofedClientIp: '198.51.100.77', step: 1, baselineRemaining: [903, 902, 901], spoofedRemaining: 986,
  spoofedFollowUpRemaining: 985, postSpoofControlRemaining: 900, spoofDeltaMs: 14, totalSpanMs: 2210,
}

// ---------------------------------------------------------------------------
// 1. Unit tests
// ---------------------------------------------------------------------------

describe('[5B] oracle evidence parsing (legacy + structured payloads)', () => {
  it('parses objects, JSON strings, double-encoded strings and 600-char-truncated JSON without throwing', () => {
    const ev = { a: 1, b: 'x', c: [1, 2] }
    assert.deepEqual(parseLooseJson(ev)?.value, ev)
    assert.deepEqual(parseLooseJson(JSON.stringify(ev))?.value, ev)
    assert.deepEqual(parseLooseJson(JSON.stringify(JSON.stringify(ev)))?.value, ev)
    const full = JSON.stringify(XFF_EVIDENCE)
    const cut = parseLooseJson(full.slice(0, full.indexOf('"spoofedExchangeId"') + 24))
    assert.equal(cut?.truncated, true)
    assert.equal(cut?.value.origin, XF)
    assert.deepEqual(cut?.value.baselineExchangeIds, EX_XF.slice(0, 3))
    for (const junk of [null, undefined, 7, '', 'plain text', '[1,2]', '{', '{"a":', [1], true]) assert.doesNotThrow(() => parseLooseJson(junk))
  })

  it('XFF: the three bucket phases come from evidence, and from the reason when observed JSON was truncated', () => {
    const receipt = (observed: unknown) => ({ receipt: { exchangeIds: EX_XF, target: { origin: XF, method: 'POST', pathAndQuery: '/v1/auth/login' } }, verification: { rule: 'xff_ratelimit_bypass', observed } })
    for (const observed of [XFF_EVIDENCE, JSON.stringify(XFF_EVIDENCE), JSON.stringify(XFF_EVIDENCE).slice(0, 600), null]) {
      const p = extractRateLimitProof({ reason: XFF_REASON, category: 'rate_limit_bypass' }, receipt(observed))
      assert.deepEqual([p.baseline, p.spoofed, p.control, p.spoofedIp, p.method, p.endpointPath], [[903, 902, 901], [986, 985], 900, '198.51.100.77', 'POST', '/v1/auth/login'])
    }
    const bare = extractRateLimitProof({ reason: XFF_REASON }, null)
    assert.equal(bare.endpointHost, 'api.ratelimit-fux.example', 'legacy reason-only rows still name the endpoint')
    const none = extractRateLimitProof({ reason: 'unrelated' }, 'junk')
    assert.deepEqual([none.baseline, none.spoofed, none.control], [[], [], null])
  })

  it('upload policy: handler, bucket and caller come from evidence or the legacy reason (codeLocations null)', () => {
    const fromReason = extractUploadPolicyProof({ reason: UPLOAD_REASON }, null)
    assert.equal(fromReason.handlerFile, 'dyad-sh/dyad-chat-uploader/index.js')
    assert.equal(fromReason.handlerSymbol, null, '<anonymous> symbols are not shown')
    assert.deepEqual([fromReason.storageHost, fromReason.bucket, fromReason.scheme, fromReason.unauthenticated], ['storage.googleapis.com', 'dyad-chat-upload', 'gcs_v4', true])
    const ev = uploadEvidence(1_000)
    const fromDouble = extractUploadPolicyProof({ reason: '' }, { verification: { rule: 'signed_url_upload_policy', observed: JSON.stringify(JSON.stringify(ev)) }, receipt: { target: { origin: UP, method: 'post', pathAndQuery: '/generate-upload-url?x=1' } } })
    assert.deepEqual([fromDouble.expiresAtMs, fromDouble.policiesChecked, fromDouble.endpointHost, fromDouble.endpointPath, fromDouble.method], [1_000 + MINT_TTL_MS, 0, 'upload-logs.dyad.sh', '/generate-upload-url', 'POST'])
    assert.equal(fmtTtl(MINT_TTL_MS), '15 min')
  })

  it('classifies families and only pairs genuine two-exchange differentials', () => {
    assert.equal(classifyProofFamily({ category: 'unrestricted_upload' }, null, false), 'upload_policy')
    assert.equal(classifyProofFamily({ reason: XFF_REASON }, null, false), 'xff_ratelimit')
    assert.equal(classifyProofFamily({}, { verification: { rule: 'signed_url_upload_policy' } }, false), 'upload_policy')
    assert.equal(classifyProofFamily({ reason: COMPOSITE_REASON }, null, false), 'access_chain')
    assert.equal(classifyProofFamily({ category: 'broken-access-control' }, null, true), 'access_chain')
    assert.equal(classifyProofFamily({ category: 'broken-access-control', reason: 'Variant differed.' }, null, false), 'differential')
    const statusOf = () => 200
    const steps = { stepStatuses: [{ role: 'control', status: 200 }, { role: 'probe', status: 200 }] }
    // XFF: even with step roles and six resolvable exchanges, never a Control | Variant pair.
    assert.deepEqual(decideControlVariant({ family: 'xff_ratelimit', diff: steps, proofReceipt: null, exchangeIds: EX_XF, statusOf }), { show: false, pair: null })
    assert.deepEqual(decideControlVariant({ family: 'differential', diff: null, proofReceipt: { receipt: { exchangeIds: EX_XF } }, exchangeIds: [], statusOf }), { show: false, pair: null }, 'a 6-exchange burst is not baseline-vs-baseline paired')
    assert.deepEqual(decideControlVariant({ family: 'differential', diff: null, proofReceipt: null, exchangeIds: EX_UP, statusOf }).pair, EX_UP)
    assert.equal(decideControlVariant({ family: 'differential', diff: null, proofReceipt: null, exchangeIds: EX_UP, statusOf: () => undefined }).show, false, 'unresolved exchanges never render placeholder cells')
    assert.equal(decideControlVariant({ family: 'access_chain', diff: steps, proofReceipt: null, exchangeIds: EX_BO, statusOf }).show, true)
    assert.equal(decideControlVariant({ family: 'access_chain', diff: null, proofReceipt: null, exchangeIds: EX_UP, statusOf }).show, false)
    const cmp = normalizeReceiptComparison({ diff: steps, proofReceipt: { verification: { rule: 'xff_ratelimit_bypass' } } })
    assert.equal(cmp.paired, false, 'policy / multi-phase oracles never pair in the receipt view either')
    assert.equal(normalizeReceiptComparison({ control: {}, variant: {} }).paired, false, 'two unresolved exchanges are not a pair')
  })

  it('presentation formatter rewrites legacy boilerplate into plain English (never null/undefined copy)', () => {
    const up = presentFinding({ title: 'unbounded gcs_v4 upload URL minted by POST /generate-upload-url', impact: 'unbounded gcs_v4 upload URL minted by POST /generate-upload-url', remediation: GENERIC_REMEDIATION, recheck: GENERIC_RECHECK, reason: UPLOAD_REASON }, 'upload_policy', { upload: extractUploadPolicyProof({ reason: UPLOAD_REASON }, null) })
    assert.ok(up.title.startsWith('Unbounded'))
    assert.match(up.summary, /^An unauthenticated caller can mint a GCS v4 signed URL for storage\.googleapis\.com\/dyad-chat-upload with no file-size limit/)
    assert.ok(up.impact && up.impact !== up.title && /file-size limit/.test(up.impact))
    assert.match(up.remediation ?? '', /content-length-range/)
    assert.doesNotMatch(up.recheck ?? '', /confirmation-kernel/)
    const xf = presentFinding({ title: 'x', reason: XFF_REASON }, 'xff_ratelimit', { rateLimit: extractRateLimitProof({ reason: XFF_REASON }, null) })
    assert.match(xf.summary, /quota 986 instead of 900/)
    const bo = presentFinding({ title: 'broken object-level authorization', impact: 'broken object-level authorization', reason: COMPOSITE_REASON }, 'access_chain', { steps: 1, claimedImpact: 'User B received User A’s private search results.' })
    assert.equal(bo.reasonIsMachine, true)
    assert.doesNotMatch(bo.summary, /CompositeProofReceipt/)
    const plain = presentFinding({ title: 'Reflected XSS', reason: 'Variant reflected the canary. Control did not.', impact: 'Session theft.' }, 'differential')
    assert.deepEqual([plain.summary, plain.impact, plain.reasonIsMachine], ['Variant reflected the canary.', 'Session theft.', false])
    for (const v of [up, xf, bo, plain, presentFinding({}, 'differential')]) {
      for (const s of Object.values(v)) if (typeof s === 'string') assert.ok(!/\bundefined\b|\bnull\b/.test(s), s)
    }
  })

  it('titles, categories and actors are humanized; word-aware truncation never exceeds the budget', () => {
    assert.equal(displayTitle('broken object-level authorization on /v1'), 'Broken object-level authorization on /v1')
    assert.equal(displayTitle('Already Capitalized'), 'Already Capitalized')
    assert.equal(displayTitle(null), '')
    assert.deepEqual(['unrestricted_upload', 'rate_limit_bypass', 'broken-access-control', 'Transport security', 'some_new_class', null].map(humanizeCategory),
      ['Unrestricted upload', 'Rate-limit bypass', 'Access control', 'Transport security', 'Some new class', '—'])
    assert.deepEqual(['anon', 'user_b', 'tenant_a_member', '', null].map(humanActor), ['Unauthenticated', 'User B', 'Tenant A member', null, null])
    for (const s of ['Variant response carried sibling-tenant invoice line items while the control response was denied', 'z'.repeat(200), 'a b '.repeat(40)]) {
      const t = wordTruncate(s, 64)
      assert.ok(t.length <= 64 && t.includes('…'), t)
    }
  })
})

// ---------------------------------------------------------------------------
// 2. Playwright
// ---------------------------------------------------------------------------

const SYSTEM_CHROMIUM = ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable']

interface PlaywrightModule {
  chromium: {
    executablePath(): string
    launch(options?: { headless?: boolean; executablePath?: string; args?: string[] }): Promise<Browser>
  }
}

async function loadPlaywright(): Promise<{ pw: PlaywrightModule; executablePath: string } | null> {
  let pw: PlaywrightModule | null = null
  for (const modName of ['@playwright/test', 'playwright-core', 'playwright'] as const) {
    try {
      const loaded = (await import(modName)) as Partial<PlaywrightModule>
      if (loaded.chromium && typeof loaded.chromium.launch === 'function') { pw = loaded as PlaywrightModule; break }
    } catch {
      // try next package
    }
  }
  if (!pw) return null
  let bundled = ''
  try { bundled = pw.chromium.executablePath() } catch { bundled = '' }
  if (bundled && existsSync(bundled)) return { pw, executablePath: bundled }
  const sys = SYSTEM_CHROMIUM.find(p => existsSync(p))
  return sys ? { pw, executablePath: sys } : null
}

async function freePort(): Promise<number> {
  const srv = createNetServer().listen(0, '127.0.0.1')
  await once(srv, 'listening')
  const addr = srv.address()
  if (!addr || typeof addr === 'string') throw new Error('Could not allocate a port.')
  await new Promise<void>(done => srv.close(() => done()))
  return addr.port
}

function ensureBuilt(): void {
  if (existsSync(resolve(REPO_ROOT, 'build/server/server.js')) && existsSync(resolve(REPO_ROOT, 'build/client'))) return
  execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' })
}

interface Kovo { origin: string; dataDir: string; bootstrapSecret: string; stop(): Promise<void> }

async function startKovo(): Promise<Kovo> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-fux-'))
  await seedEnabledModelProfile(dataDir)
  const port = await freePort()
  const origin = `http://127.0.0.1:${port}`
  let output = ''
  const child: ChildProcess = spawn(process.execPath, [...HARDENED_NODE_FLAGS, 'scripts/serve.ts'], {
    cwd: REPO_ROOT,
    env: { ...process.env, PORT: String(port), KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  child.stdout?.on('data', c => { output += String(c) })
  child.stderr?.on('data', c => { output += String(c) })
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit')
      child.kill('SIGTERM')
      const timedOut = await Promise.race([exited.then(() => false), delay(3_000).then(() => true)])
      if (timedOut && child.exitCode === null) { child.kill('SIGKILL'); await once(child, 'exit') }
    }
    await rm(dataDir, { recursive: true, force: true })
  }
  let healthy = false
  for (let i = 0; i < 200 && child.exitCode === null; i += 1) {
    try {
      const res = await fetch(`${origin}/health`, { signal: AbortSignal.timeout(500) })
      if (res.ok) { healthy = true; break }
    } catch {
      // not bound yet
    }
    await delay(70)
  }
  if (!healthy) { await stop(); throw new Error(`serve.ts failed to start.\n${output}`) }
  let bootstrapSecret = ''
  for (let i = 0; i < 40 && !bootstrapSecret; i += 1) {
    try { bootstrapSecret = (await readFile(join(dataDir, 'bootstrap'), 'utf8')).trim() } catch { await delay(50) }
  }
  if (!bootstrapSecret) { await stop(); throw new Error('bootstrap secret missing') }
  return { origin, dataDir, bootstrapSecret, stop }
}

function withDb<T>(dataDir: string, fn: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try { db.exec('PRAGMA busy_timeout = 5000;'); return fn(db) } finally { db.close() }
}

interface Seeded { runId: string }

/** Seeds the three legacy finding families exactly as historical corroborator / composite rows persisted them. */
function seedRun(dataDir: string, runId: string): Seeded {
  const now = Date.now()
  const started = now - 2 * 3_600_000
  const origins = [UP, XF, BO]
  const candidates = origins.map((origin, i) => ({ id: `cand-${i + 1}`, origin, source: 'Project seed', thirdParty: false }))
  return withDb(dataDir, db => {
    const meta = db.prepare('SELECT project_id, goal_revision FROM runs WHERE id = ?').get(runId) as { project_id: string; goal_revision: number }
    const g = meta.goal_revision
    db.prepare(`UPDATE runs SET phase = 'investigation', status = 'paused', scope_revision = 1, candidates = ?, approved = ?, created_at = ? WHERE id = ?`)
      .run(JSON.stringify(candidates), JSON.stringify(candidates.map(c => c.id)), started, runId)
    db.prepare('DELETE FROM assignments WHERE run_id = ?').run(runId)
    db.prepare(
      `INSERT INTO assignments (id, run_id, asset_id, step_id, input_assignment_id, phase, status, scope_revision, goal_revision,
         session_id, attempt, max_turns, turns_used, requests_used, parent_fact_ids, source_origins, title, objective, outcome, created_at)
       VALUES ('w-1', ?, 'cand-1', NULL, NULL, 'investigation', 'complete', 1, ?, 's-1', 0, 40, 12, 30, '[]', ?, 'Kernel corroboration worker', 'Benign canary verification on the approved surface.', 'Done.', ?)`,
    ).run(runId, g, JSON.stringify(origins), started)

    const insX = db.prepare(
      `INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin, redirect_origins, method, path_and_query,
         persona_handle, status, media_type, req_headers, resp_headers, body_preview, body_artifact_id, body_sha256, secret_matches, duration_ms, created_at)
       VALUES (?, ?, 'w-1', 1, ?, ?, '[]', ?, ?, ?, ?, 'application/json', ?, ?, ?, NULL, ?, '[]', ?, ?)`,
    )
    const ex = (id: string, origin: string, method: string, path: string, persona: string | null, status: number, req: Record<string, string>, resp: Record<string, string>, body: unknown, ms: number, at: number) =>
      insX.run(id, runId, origin, origin, method, path, persona, status, JSON.stringify(req), JSON.stringify(resp), JSON.stringify(body), `sha256-${id.slice(0, 8)}${'0'.repeat(8)}`, ms, at)
    const mintedAt = started + 5 * 60_000
    ex(EX_UP[0]!, UP, 'GET', '/health', null, 200, { accept: 'application/json' }, { 'content-type': 'application/json' }, { ok: true }, 41, mintedAt - 60_000)
    ex(EX_UP[1]!, UP, 'POST', '/generate-upload-url', null, 200, { 'content-type': 'application/json' }, { 'content-type': 'application/json', 'content-length': '512' }, { uploadUrl: 'https://storage.googleapis.com/dyad-chat-upload/uploads/2026/12/chat-log.zip?X-Goog-Signature=[redacted]' }, 87, mintedAt)
    const xffQuota = [903, 902, 901, 986, 985, 900]
    const xffDur = [399, 383, 391, 402, 377, 388]
    for (let i = 0; i < 6; i += 1) {
      const req: Record<string, string> = { 'content-type': 'application/json', authorization: 'Bearer canary-token-0123456789abcdef' }
      if (i === 3 || i === 4) req['x-forwarded-for'] = '198.51.100.77'
      ex(EX_XF[i]!, XF, 'POST', '/v1/auth/login', 'user_a', 200, req, { 'content-type': 'application/json', 'ratelimit-remaining': String(xffQuota[i]), 'content-length': '64' }, { ok: false, error: 'invalid_credentials' }, xffDur[i]!, started + (10 + i) * 60_000)
    }
    ex(EX_BO[0]!, BO, 'POST', '/v1/tools/web-search', 'user_b', 200, { 'content-type': 'application/json', cookie: 'sid=canary-session-cookie-value' }, { 'content-type': 'application/json', 'content-length': '2048' }, { results: [{ owner: 'user_a', q: 'quarterly plan' }] }, 233, started + 20 * 60_000)

    const insRs = db.prepare(
      `INSERT INTO replay_specs (id, run_id, finding_id, assignment_id, scope_revision, goal_revision, spec, spec_sha256, source_origins, last_verification_diff, proof_verdict, proof_receipt, created_at)
       VALUES (?, ?, ?, 'w-1', 1, ?, ?, ?, ?, ?, 'confirmed', ?, ?)`,
    )
    const spec = (origin: string, title: string, category: string) => JSON.stringify({
      version: 1, kind: 'http_chain', origin, title, category, cwe: 'CWE-400', severity: 'high', severityRationale: 'Kernel corroborated.',
      impact: title, remediation: GENERIC_REMEDIATION, recheckInstructions: GENERIC_RECHECK,
      steps: [{ id: 'corroborated_control', role: 'control', description: 'Control', request: { origin, method: 'GET', pathAndQuery: '/', followRedirects: false } }],
    })
    const insF = db.prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, replay_spec_id, provenance, verification_class,
         source_origins, status, severity, cwe, origin, triage_status, finding)
       VALUES (?, ?, ?, ?, 'chain', ?, 'multi_step_chain', ?, 'agent_only', 'runtime_confirmed', ?, 'confirmed', ?, ?, ?, 'open', ?)`,
    )

    const upTitle = 'unbounded gcs_v4 upload URL minted by unauthenticated POST /generate-upload-url'
    const xfTitle = 'x-Forwarded-For spoofing resets the login rate limit on POST /v1/auth/login'
    const boTitle = 'broken object-level authorization on POST /v1/tools/web-search'
    const defs = [
      {
        id: 'f-upload', asset: 'cand-1', origin: UP, title: upTitle, category: 'unrestricted_upload', cwe: 'CWE-400', severity: 'high', reason: UPLOAD_REASON,
        impact: upTitle, remediation: GENERIC_REMEDIATION, recheck: GENERIC_RECHECK, exchangeIds: EX_UP,
        receipt: {
          receipt: { vulnClass: 'signed_url_upload_policy', target: { origin: UP, method: 'POST', pathAndQuery: '/generate-upload-url' }, exchangeIds: EX_UP, oobEventIds: [], browserTraceIds: [], claimedDelta: upTitle },
          // Double-encoded on purpose: some historical rows stored the observed JSON string twice.
          verification: { confirmed: true, vulnClass: 'signed_url_upload_policy', rule: 'signed_url_upload_policy', reason: UPLOAD_REASON, observed: JSON.stringify(JSON.stringify(uploadEvidence(mintedAt))), expected: 'Kernel signed_url_upload_policy confirmation invariant satisfied' },
        },
        diff: null,
      },
      {
        id: 'f-xff', asset: 'cand-2', origin: XF, title: xfTitle, category: 'rate_limit_bypass', cwe: 'CWE-307', severity: 'medium', reason: XFF_REASON,
        impact: xfTitle, remediation: GENERIC_REMEDIATION, recheck: GENERIC_RECHECK, exchangeIds: EX_XF,
        receipt: {
          receipt: { vulnClass: 'xff_ratelimit_bypass', target: { origin: XF, method: 'POST', pathAndQuery: '/v1/auth/login' }, exchangeIds: EX_XF, oobEventIds: [], browserTraceIds: [], claimedDelta: xfTitle },
          // Truncated at 600 chars exactly like the corroborator persists it (cuts before the quota counters).
          verification: { confirmed: true, vulnClass: 'xff_ratelimit_bypass', rule: 'xff_ratelimit_bypass', reason: XFF_REASON, observed: JSON.stringify(XFF_EVIDENCE).slice(0, 600), expected: 'Kernel xff_ratelimit_bypass confirmation invariant satisfied' },
        },
        // A Verify Fix diff with control/probe roles must still NOT render as a Control | Variant pair.
        diff: { verdict: 'confirmed', controlPassed: true, stepStatuses: [{ id: 'corroborated_control', role: 'control', status: 200, bodyLen: 64 }, { id: 'corroborated_terminal', role: 'probe', status: 200, bodyLen: 64 }] },
      },
      {
        id: 'f-bola', asset: 'cand-3', origin: BO, title: boTitle, category: 'broken-access-control', cwe: 'CWE-639', severity: 'high', reason: COMPOSITE_REASON,
        impact: boTitle, remediation: 'Scope `/v1/tools/web-search` history lookups by the authenticated user id before returning results.', recheck: GENERIC_RECHECK, exchangeIds: EX_BO,
        receipt: {
          compositeReceipt: {
            chainId: CHAIN_ID, terminalVulnClass: 'bola', replayMode: 'fresh_clean_replay',
            hops: [{ hopId: 'step_1', surface: 'http', target: { origin: BO, method: 'POST', pathAndQuery: '/v1/tools/web-search' }, exchangeIds: EX_BO, oobEventIds: [], browserTraceIds: [], claimedDelta: 'User B reads User A’s saved searches', producedCapabilities: [], consumedCapabilities: [] }],
            causalEdges: [],
            terminalImpact: { terminalHopId: 'step_1', terminalExchangeId: EX_BO[0], claimedImpact: 'User B received User A’s private search results.', oracleFamily: 'bola' },
          },
          compositeVerification: { confirmed: true, terminalOracleFamily: 'bola', reason: COMPOSITE_REASON, verifiedEdges: [] },
          hopActors: { step_1: 'user_b' },
        },
        diff: null,
      },
    ]
    for (const [i, d] of defs.entries()) {
      const rsId = `rs-${d.id}`
      const finding = {
        id: d.id, origin: d.origin, title: d.title, cwe: d.cwe, category: d.category, severity: d.severity, status: 'confirmed', reason: d.reason,
        impact: d.impact, remediation: d.remediation, recheck: d.recheck, confidence: 'high',
        verification: `ProofReceipt verified by confirmation kernel · ${d.reason.slice(0, 120)}`, verificationTier: 'runtime_confirmed',
        evidenceIds: [], exchangeIds: d.exchangeIds, scopeRevision: 1, findingKind: 'multi_step_chain', replaySpecId: rsId, codeLocations: null,
      }
      insRs.run(rsId, runId, d.id, g, spec(d.origin, d.title, d.category), `sha-fux-${i}`, JSON.stringify([d.origin]), d.diff ? JSON.stringify(d.diff) : null, JSON.stringify(d.receipt), started)
      insF.run(d.id, runId, d.asset, g, `fux-case-${i}`, rsId, JSON.stringify([d.origin]), d.severity, d.cwe, d.origin, JSON.stringify(finding))
    }
    return { runId }
  })
}

type Theme = 'light' | 'dark'
interface Combo { width: number; height: number; theme: Theme }
const COMBOS: Combo[] = [
  { width: 1280, height: 720, theme: 'light' },
  { width: 1280, height: 720, theme: 'dark' },
  { width: 1440, height: 900, theme: 'light' },
  { width: 1440, height: 900, theme: 'dark' },
]
const size = (c: Combo) => `${c.width}x${c.height}`

/** Horizontal overflow and clipped controls inside the run shell and inspector (empty = clean). */
async function geometryOffenders(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = []
    const visible = (el: Element) => { const r = el.getBoundingClientRect(); return r.width > 1 && r.height > 1 }
    const doc = document.documentElement
    if (doc.scrollWidth > doc.clientWidth + 1) out.push(`document ${doc.scrollWidth}>${doc.clientWidth}`)
    // `proof-beat` itself is not listed: shared exchange-link rows bleed their hover surface 8px past it
    // by design (`-mx-2`); the inspector scroll container below still catches any real overflow.
    const sel = [
      'main', 'aside[aria-label="Inspector"]', 'aside[aria-label="Inspector"] .overflow-auto', '[data-slot="verdict-card"]',
      '[data-slot="upload-policy-card"]', '[data-slot="ratelimit-card"]', '[data-slot="access-sequence-card"]', '[data-slot="dag-rail"]',
      '[data-slot="repro-block"]', '[data-slot="repro-curl"]', '[data-slot="receipt-tree"]', '[data-slot="json-tree"]', '[data-slot="proof-internals"]',
    ].join(', ')
    for (const el of document.querySelectorAll(sel)) {
      if (visible(el) && el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).overflowX !== 'auto') {
        // Name the descendant that spills past the container's right edge (diagnostics only).
        const edge = el.getBoundingClientRect().right
        let worst: Element | null = null, worstRight = edge
        for (const d of el.querySelectorAll('*')) { const r = d.getBoundingClientRect().right; if (r > worstRight + 1) { worst = d; worstRight = r } }
        const culprit = worst ? ` via ${worst.tagName.toLowerCase()}.${worst.className.toString().slice(0, 60)} "${(worst.textContent ?? '').trim().slice(0, 30)}"` : ''
        out.push(`${el.tagName.toLowerCase()}[${el.getAttribute('data-slot') ?? el.className.toString().slice(0, 40)}] ${el.scrollWidth}>${el.clientWidth}${culprit}`)
      }
    }
    for (const b of document.querySelectorAll<HTMLElement>('main button, aside button')) {
      if (!visible(b)) continue
      if (b.scrollWidth > b.clientWidth + 2 && getComputedStyle(b).overflowX !== 'visible') out.push(`button clipped-x "${(b.textContent ?? '').trim().slice(0, 40)}"`)
      if (b.scrollHeight > b.clientHeight + 2) out.push(`button clipped-y "${(b.textContent ?? '').trim().slice(0, 40)}" ${b.scrollHeight}>${b.clientHeight}`)
    }
    for (const c of document.querySelectorAll<HTMLElement>('[data-slot="verdict-summary"], [data-slot="upload-policy-card"] [role="cell"], [data-slot="ratelimit-card"] [role="cell"]')) {
      if (visible(c) && c.scrollHeight > c.clientHeight + 2) out.push(`clipped text "${(c.textContent ?? '').trim().slice(0, 40)}"`)
    }
    return out
  })
}

async function settle(page: Page): Promise<void> {
  await page.evaluate(async () => {
    try { await document.fonts?.ready } catch { /* offline */ }
    await new Promise<void>(r => requestAnimationFrame(() => requestAnimationFrame(() => r())))
  })
  await delay(300)
}

async function waitHydrated(page: Page): Promise<void> {
  await page.waitForFunction(() => {
    if (document.readyState !== 'complete') return false
    const el = document.querySelector('main button, nav button')
    return !!el && Object.keys(el).some(k => k.startsWith('__reactProps$') || k.startsWith('__reactFiber$'))
  }, undefined, { timeout: 20_000 * CI_MULT })
}

async function shot(page: Page, name: string): Promise<void> {
  if (!SHOTS_DIR) return
  mkdirSync(SHOTS_DIR, { recursive: true })
  await page.screenshot({ path: join(SHOTS_DIR, `${name}.png`) })
}

describe('5B findings UX rendered DOM + geometry (Playwright)', () => {
  let skip: string | null = null
  let kovo: Kovo | undefined
  let browser: Browser | undefined
  let storageState: Awaited<ReturnType<BrowserContext['storageState']>> | undefined
  let seeded: Seeded | undefined
  const pageErrors: string[] = []

  before(async () => {
    const env = await loadPlaywright()
    if (!env) { skip = 'Playwright or Chromium unavailable'; return }
    ensureBuilt()
    kovo = await startKovo()
    browser = await env.pw.chromium.launch({ headless: true, executablePath: env.executablePath, args: ['--no-sandbox'] })
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 } })
    const page = await ctx.newPage()
    await page.goto(`${kovo.origin}/?bootstrap=${encodeURIComponent(kovo.bootstrapSecret)}`, { waitUntil: 'load' })
    await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor({ state: 'visible', timeout: 20_000 * CI_MULT })
    await waitHydrated(page).catch(() => undefined)
    await page.getByLabel('Project name').fill('Findings UX 5B')
    await page.getByLabel('Sites').fill([UP, XF, BO].join('\n'))
    await page.getByRole('button', { name: 'Create project', exact: true }).click()
    await page.waitForURL(/\/projects\/[a-f0-9-]+/, { timeout: 20_000 * CI_MULT })
    await page.getByRole('button', { name: 'New run', exact: true }).click()
    const dialog = page.getByRole('dialog')
    await dialog.waitFor({ state: 'visible' })
    await dialog.getByRole('button', { name: 'Start run', exact: true }).click()
    await page.waitForURL(/\/runs\/[a-f0-9-]+/, { timeout: 20_000 * CI_MULT })
    const runId = /\/runs\/([a-f0-9-]+)/.exec(page.url())?.[1]
    assert.ok(runId)
    await delay(500)
    seeded = seedRun(kovo.dataDir, runId)
    storageState = await ctx.storageState()
    await ctx.close()
  }, { timeout: HOOK_TIMEOUT_MS })

  after(async () => {
    await browser?.close().catch(() => undefined)
    await kovo?.stop().catch(() => undefined)
  })

  async function open(combo: Combo, path: string, opts: { clipboard?: boolean } = {}): Promise<{ page: Page; ctx: BrowserContext }> {
    const ctx = await browser!.newContext({ viewport: { width: combo.width, height: combo.height }, colorScheme: combo.theme, storageState })
    if (opts.clipboard) await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: kovo!.origin })
    await ctx.addInitScript({ content: 'globalThis.__name = globalThis.__name || (f => f)' })
    await ctx.addInitScript((theme: string) => { try { localStorage.setItem('kovo-appearance', theme) } catch { /* noop */ } }, combo.theme)
    const page = await ctx.newPage()
    page.setDefaultTimeout(20_000 * CI_MULT)
    page.on('pageerror', err => { pageErrors.push(`${path}: ${err instanceof Error ? err.message : String(err)}`) })
    await page.goto(`${kovo!.origin}${path}`, { waitUntil: 'load' })
    await page.locator('main').first().waitFor({ state: 'attached' })
    await waitHydrated(page)
    await settle(page)
    return { page, ctx }
  }
  const findingPath = (id: string) => `/runs/${seeded!.runId}?view=findings&sel=finding:${id}`
  const inspector = (page: Page) => page.locator('aside[aria-label="Inspector"]')

  /** Shared per-finding invariants: no placeholder cells, no line clamp, Verify Fix above the fold, clean geometry. */
  async function commonInvariants(page: Page, combo: Combo, label: string): Promise<string[]> {
    const aside = inspector(page)
    const offenders: string[] = []
    const text = await aside.innerText()
    assert.ok(!text.includes('— · — · —'), `${label}: no placeholder control/variant cells`)
    assert.equal(await aside.locator('[data-slot="control-variant"]').count(), 0, `${label}: no Control | Variant cells for a non-differential proof`)
    assert.ok(!text.includes('No control vs. variant pair'), `${label}: no empty-pair apology`)
    assert.ok(!/\bundefined\b|\bnull\b/.test(text), `${label}: no raw null/undefined copy`)
    const summary = aside.locator('[data-slot="verdict-summary"]')
    assert.ok(!(await summary.getAttribute('class'))?.includes('line-clamp'), `${label}: verdict summary is never line-clamped`)
    const title = await aside.locator('[data-slot="verdict-card"] h2').innerText()
    assert.match(title, /^[A-Z]/, `${label}: title is capitalized (${title})`)
    const verify = await aside.getByTestId('verify-fix').boundingBox()
    assert.ok(verify && verify.y >= 0 && verify.y + verify.height <= combo.height, `${label}: Verify Fix above the fold: ${JSON.stringify(verify)}`)
    for (const o of await geometryOffenders(page)) offenders.push(`${label}: ${o}`)
    return offenders
  }

  for (const combo of COMBOS) {
    it(`upload policy, XFF and BOLA proof cards render cleanly at ${size(combo)} ${combo.theme}`, { timeout: 150_000 * CI_MULT }, async t => {
      if (skip || !seeded) { t.skip(skip ?? 'not seeded'); return }
      const offenders: string[] = []
      {
        const { page, ctx } = await open(combo, findingPath('f-upload'))
        try {
          const aside = inspector(page)
          const card = aside.locator('[data-slot="upload-policy-card"]')
          await card.waitFor({ state: 'visible' })
          const txt = await card.innerText()
          for (const want of ['storage.googleapis.com/dyad-chat-upload', 'Unauthenticated', 'dyad-sh/dyad-chat-uploader/index.js', 'POST /generate-upload-url', 'upload-logs.dyad.sh', 'GCS v4', 'content-length-range', 'Policies checked: 0', '15 min']) {
            assert.ok(txt.includes(want), `upload card shows "${want}":\n${txt}`)
          }
          assert.ok(!txt.includes('<anonymous>'))
          assert.match(await aside.locator('[data-slot="verdict-summary"]').innerText(), /unauthenticated caller can mint a GCS v4 signed URL/i)
          const why = await aside.innerText()
          assert.ok(!why.includes('Enforce server-side version/config hardening'), 'generic corroborator remediation is rewritten')
          assert.ok(why.includes('Unrestricted upload'), 'category pill is humanized')
          offenders.push(...await commonInvariants(page, combo, 'upload'))
          await shot(page, `fux-after-upload-${combo.theme}-${combo.width}`)
        } finally { await ctx.close() }
      }
      {
        const { page, ctx } = await open(combo, findingPath('f-xff'))
        try {
          const aside = inspector(page)
          const card = aside.locator('[data-slot="ratelimit-card"]')
          await card.waitFor({ state: 'visible' })
          const quotas = await card.locator('[data-slot="quota"]').allInnerTexts()
          assert.deepEqual(quotas, ['903 → 902 → 901', '986 → 985', '900'])
          const txt = await card.innerText()
          for (const want of ['Baseline', 'X-Forwarded-For: 198.51.100.77', 'New bucket allocated', 'Follow-up control', 'Original bucket unaffected']) assert.ok(txt.includes(want), `XFF card shows "${want}"`)
          assert.equal(await aside.locator('[data-slot="receipt-table"]').count(), 0, 'no baseline-vs-baseline diff table')
          const all = await aside.innerText()
          assert.ok(!/399 ms|383 ms/.test(all), 'no baseline-vs-baseline timing diff')
          assert.ok(all.includes('Rate-limit bypass'))
          offenders.push(...await commonInvariants(page, combo, 'xff'))
          await shot(page, `fux-after-xff-${combo.theme}-${combo.width}`)
        } finally { await ctx.close() }
      }
      {
        const { page, ctx } = await open(combo, findingPath('f-bola'))
        try {
          const aside = inspector(page)
          const card = aside.locator('[data-slot="access-sequence-card"]')
          await card.waitFor({ state: 'visible' })
          await card.locator('[data-slot="dag-hop"]').first().waitFor({ state: 'visible' })
          const hop = await card.locator('[data-slot="dag-hop"]').first().innerText()
          assert.match(hop, /Step 1 · User B/)
          assert.match(hop, /POST .*\/v1\/tools\/web-search/)
          assert.match(await card.locator('[data-slot="dag-hop-status"]').innerText(), /^200 OK$/)
          const visible = await aside.innerText()
          for (const raw of ['CompositeProofReceipt confirmed', 'trace_v9_', 'Mode-A', 'step_1', 'Structured receipt']) {
            assert.ok(!visible.includes(raw), `"${raw}" stays inside collapsed Technical details`)
          }
          assert.match(await aside.locator('[data-slot="verdict-card"] h2').innerText(), /^Broken object-level authorization/)
          offenders.push(...await commonInvariants(page, combo, 'bola'))
          await shot(page, `fux-after-bola-${combo.theme}-${combo.width}`)
        } finally { await ctx.close() }
      }
      assert.deepEqual(offenders, [], `${size(combo)} ${combo.theme}`)
    })
  }

  it('Technical details hold the raw identifiers; Reproduce (cURL) expands, copies and stays redacted', { timeout: 90_000 * CI_MULT }, async t => {
    if (skip || !seeded) { t.skip(skip ?? 'not seeded'); return }
    const { page, ctx } = await open(COMBOS[2]!, findingPath('f-bola'), { clipboard: true })
    try {
      const aside = inspector(page)
      await aside.locator('[data-slot="access-sequence-card"]').waitFor({ state: 'visible' })
      await aside.getByRole('button', { name: /Technical details & raw evidence/ }).click()
      const internals = aside.locator('[data-slot="proof-internals"]')
      await internals.waitFor({ state: 'visible' })
      const itxt = await internals.innerText()
      for (const raw of [CHAIN_ID, 'Mode-A · fresh replay', 'step_1', 'CompositeProofReceipt confirmed']) assert.ok(itxt.includes(raw), `internals show "${raw}"`)
      const tree = aside.locator('[data-slot="receipt-tree"] [data-slot="json-tree"]')
      await tree.waitFor({ state: 'visible' })
      assert.deepEqual(await geometryOffenders(page), [])

      const repro = aside.locator('[data-slot="repro-block"]')
      await repro.getByTestId('repro-toggle').click()
      const curl = repro.locator('[data-slot="repro-curl"]')
      await curl.waitFor({ state: 'visible' })
      const cmd = await curl.innerText()
      assert.match(cmd, /^curl -i -X 'POST' 'https:\/\/tools\.bola-fux\.example\/v1\/tools\/web-search'/)
      assert.ok(!cmd.includes('canary-session-cookie-value'), 'inline cURL is redacted')
      await repro.getByTestId('repro-copy').click()
      await page.waitForFunction(async () => (await navigator.clipboard.readText()).startsWith('curl'))
      assert.ok(!(await page.evaluate(() => navigator.clipboard.readText())).includes('canary-session-cookie-value'))
      const toggleBox = await repro.getByTestId('repro-toggle').evaluate(el => ({ sh: el.scrollHeight, ch: el.clientHeight, ws: getComputedStyle(el).whiteSpace }))
      assert.ok(toggleBox.sh <= toggleBox.ch + 2 && toggleBox.ws === 'normal', `repro toggle is a multi-line-safe button: ${JSON.stringify(toggleBox)}`)
      await shot(page, 'fux-after-bola-details-light-1440')
    } finally { await ctx.close() }
  })

  it('upload proof: observed JSON string renders as nested keys in the structured receipt tree; XFF repro uses the spoofed request', { timeout: 90_000 * CI_MULT }, async t => {
    if (skip || !seeded) { t.skip(skip ?? 'not seeded'); return }
    {
      const { page, ctx } = await open(COMBOS[2]!, findingPath('f-upload'))
      try {
        const aside = inspector(page)
        await aside.locator('[data-slot="upload-policy-card"]').waitFor({ state: 'visible' })
        await aside.getByRole('button', { name: /Technical details & raw evidence/ }).click()
        const tree = aside.locator('[data-slot="receipt-tree"] [data-slot="json-tree"]')
        await tree.waitFor({ state: 'visible' })
        await tree.locator('> button').click()
        const parsed = tree.locator('[data-slot="json-parsed"]').first()
        await parsed.waitFor({ state: 'visible' })
        const ttxt = await tree.innerText()
        assert.ok(ttxt.includes('bucket:') && ttxt.includes('"dyad-chat-upload"'), 'observed JSON is shown as readable nested keys')
        assert.ok(ttxt.includes('unauthenticatedMint:'))
        assert.deepEqual(await geometryOffenders(page), [])
        await shot(page, 'fux-after-upload-tree-light-1440')
      } finally { await ctx.close() }
    }
    {
      const { page, ctx } = await open(COMBOS[2]!, findingPath('f-xff'))
      try {
        const aside = inspector(page)
        const repro = aside.locator('[data-slot="repro-block"]')
        await repro.getByTestId('repro-toggle').click()
        const curl = repro.locator('[data-slot="repro-curl"]')
        await curl.waitFor({ state: 'visible' })
        const cmd = await curl.innerText()
        assert.match(cmd, /x-forwarded-for: 198\.51\.100\.77/i, 'XFF repro is the spoofed request, not a baseline one')
        assert.ok(!cmd.includes('canary-token'), 'authorization stays redacted')
      } finally { await ctx.close() }
    }
  })

  it('findings list: capitalized titles and humanized category labels', { timeout: 60_000 * CI_MULT }, async t => {
    if (skip || !seeded) { t.skip(skip ?? 'not seeded'); return }
    const { page, ctx } = await open(COMBOS[2]!, `/runs/${seeded.runId}?view=findings`)
    try {
      for (const [id, prefix] of [['f-upload', 'Unbounded gcs_v4'], ['f-xff', 'X-Forwarded-For'], ['f-bola', 'Broken object-level']] as const) {
        const title = await page.locator(`main [data-id="${id}"] [data-slot="finding-title"]`).innerText()
        assert.ok(title.startsWith(prefix), `${id} title: ${title}`)
      }
      const main = await page.locator('main').innerText()
      assert.ok(!/unrestricted_upload|rate_limit_bypass/.test(main), 'no raw snake_case categories in the list')
      assert.deepEqual(await geometryOffenders(page), [])
    } finally { await ctx.close() }
  })

  it('no page errors across 5B views', t => {
    if (skip || !seeded) { t.skip(skip ?? 'not seeded'); return }
    assert.deepEqual(pageErrors, [])
  })
})
