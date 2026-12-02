/**
 * C4-A: verify_chain persona originAllowlist scoping + wb_plan 15/15 multi-repo floor + chunk JSON resilience.
 * Behavioral only: compiled verify scripts are EXECUTED against a recording fake `ctx` (no source-text regexes).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { CompiledReplayDraft } from '../src/server/v9/causal-autocompiler.ts'
import { compileV9TraceScript } from '../src/server/v9/live-adapters.ts'
import { interleaveFairShare } from '../src/server/v9/multirepo-layout.ts'
import type { InvestigatorAction, Option7TurnDriver } from '../src/server/v9/option7-coordinator.ts'
import { scopeV9ScriptPersonas, V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST, v9PersonaOriginScopesFromGrant } from '../src/server/v9/verify-persona-scope.ts'
import { extractHypothesesFromActions } from '../src/server/v9/whitebox-plan-json.ts'
import { planWhiteBoxHypothesesDetailed } from '../src/server/v9/whitebox-planner.ts'

const ACADEMY = 'https://academy.example.test'
const UPLOAD = 'https://upload.example.test'
const FILE_ID = 'img_7f3a91c2'

interface SentRequest { readonly origin: string; readonly path: string; readonly persona?: string }

/** Execute a compiled `kovo_verify` script against a recording fake ctx; returns every request it would send. */
async function runScript(script: string, runOrigin: string): Promise<SentRequest[]> {
  const sent: SentRequest[] = []
  const send = async (target: unknown, opts?: Record<string, unknown>) => {
    const t = (typeof target === 'string' ? { path: target } : target ?? {}) as { origin?: string; path?: string; url?: string }
    const rawPath = t.url ?? t.path ?? '/'
    const absolute = /^https?:\/\//.test(rawPath)
    const persona = typeof opts?.as === 'string' ? opts.as : typeof opts?.persona === 'string' ? opts.persona : undefined
    sent.push({ origin: absolute ? new URL(rawPath).origin : (t.origin ?? runOrigin), path: absolute ? new URL(rawPath).pathname : rawPath, ...(persona ? { persona } : {}) })
    return { status: 200, json: { id: FILE_ID, fileId: FILE_ID }, headers: {}, body: '', exchangeId: `ex_${sent.length}` }
  }
  const known: Record<string, unknown> = {
    control: send, step: send, readback: send, seal: async () => FILE_ID, prove: async () => ({ reason: 'ok' }),
    race: async (opts: { requests?: Array<Record<string, unknown>> }) => Promise.all((opts.requests ?? []).map(r => send(r, r))),
  }
  const ch = new Proxy(known, { get: (o, k) => (typeof k === 'string' && k in o ? o[k] : () => ({})) })
  const ctx = new Proxy({ chain: () => ch, http_send: send, http: send, result: (r: unknown) => r } as Record<string, unknown>,
    { get: (o, k) => (typeof k === 'string' && k in o ? o[k] : async () => ({})) })
  const mod = await import(`data:text/javascript,${encodeURIComponent(script)}`) as { default: (c: unknown) => Promise<unknown> }
  await mod.default(ctx)
  return sent
}

const hop = (hopId: string, exchangeId: string, seq: number, origin: string, path: string, personaId?: string) => ({
  hopId, exchangeId, seq, origin, method: 'GET', path, status: 200, ...(personaId ? { personaId } : {}),
  consumedCapabilities: [], mintedCapabilities: [], derivations: [],
})

/** Cross-origin trace: user-a reads its profile on academy, then the hypothesis reads a file on upload. */
function crossOriginTrace(terminalStatus: number) {
  const draft = {
    hops: [hop('hop_1', 'r_me', 1, ACADEMY, '/api/me', 'user-a'), hop('hop_2', 'r_file', 2, UPLOAD, `/files/${FILE_ID}`, 'user-a')],
    terminal: { exchangeId: 'r_file', origin: UPLOAD, method: 'GET', path: `/files/${FILE_ID}`, status: terminalStatus, resourceFamily: 'files', impactTier: 'read_disclosure', forced: false, candidateRanking: [], readbacks: {} },
    control: { source: 'synthesized', request: { origin: UPLOAD, method: 'GET', path: `/files/${FILE_ID}`, personaId: 'user-a' }, expectedStatus: [401, 403] },
  } as unknown as CompiledReplayDraft
  const exchanges: RecordedRequestExchange[] = [
    { exchangeId: 'r_me', origin: ACADEMY, method: 'GET', pathAndQuery: '/api/me', persona: 'user-a', status: 200, responseJson: { id: 'usr_51c0de77', fileId: FILE_ID }, timestampMs: 1 },
    { exchangeId: 'r_file', origin: UPLOAD, method: 'GET', pathAndQuery: `/files/${FILE_ID}`, status: terminalStatus, responseJson: { id: FILE_ID }, timestampMs: 2 },
  ]
  return { draft, exchanges, matched: { exchangeIds: ['r_me', 'r_file'], terminalExchangeId: 'r_file' } }
}

const grant = { personas: new Map([['user-a', { originAllowlist: [ACADEMY] }]]) } as unknown as Parameters<typeof v9PersonaOriginScopesFromGrant>[0]

test('verify_chain: user-a (academy-only allowlist) is never bound to upload requests, but still runs on academy', async () => {
  const { draft, exchanges, matched } = crossOriginTrace(200)
  const base = { draft, matched, vulnClass: 'broken_access_control', compileExchanges: exchanges, allowedPersonas: ['user-a'], personaMetadata: [{ handle: 'user-a' }] }

  // Unscoped (pre-fix) compile reproduces the failure mode: an upload request bound to user-a (broker-guaranteed denial).
  const unscoped = compileV9TraceScript(base)
  assert.ok(unscoped.script, unscoped.reason ?? "compile failed")
  const before = await runScript(unscoped.script, UPLOAD)
  assert.ok(before.some(r => r.origin === UPLOAD && r.persona === 'user-a'), 'fixture must reproduce the disallowed binding')

  const scoped = compileV9TraceScript({ ...base, personaOriginScopes: v9PersonaOriginScopesFromGrant(grant) })
  assert.ok(scoped.script, scoped.reason ?? "compile failed")
  const sent = await runScript(scoped.script, UPLOAD)
  assert.ok(sent.some(r => r.origin === UPLOAD), 'the upload terminal is still exercised')
  assert.deepEqual(sent.filter(r => r.origin === UPLOAD && r.persona === 'user-a'), [], 'user-a must never be emitted on upload')
  assert.ok(sent.some(r => r.origin === ACADEMY && r.persona === 'user-a'), 'user-a must still be emitted on academy')
})

test('verify_chain: a principal outside its allowlist on a step that needs auth fails fast pre-compile', () => {
  const { draft, exchanges, matched } = crossOriginTrace(401)
  const res = compileV9TraceScript({
    draft, matched, vulnClass: 'broken_access_control', compileExchanges: exchanges, allowedPersonas: ['user-a'],
    personaMetadata: [{ handle: 'user-a' }], personaOriginScopes: v9PersonaOriginScopesFromGrant(grant),
  })
  assert.equal(res.script, undefined, 'no script => no Docker container boot that is guaranteed to exit 1')
  assert.ok(res.reason?.startsWith(V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST), res.reason ?? "no reason")
  assert.ok(res.reason?.includes(UPLOAD) && res.reason.includes(ACADEMY), res.reason ?? "no reason")
})

test('verify_chain: script guard scopes absolute-URL, keyed-origin and race-object requests per origin', async () => {
  const scopes = new Map<string, readonly string[] | undefined>([['user-a', [ACADEMY]], ['user-b', undefined]])
  const script = [
    'export default async function (ctx) {',
    '  const ch = ctx.chain("c", "broken_access_control")',
    `  const ctrl = await ch.control("${UPLOAD}/files/${FILE_ID}", { method: "GET", as: "user-a", session: "ctrl_clean" })`,
    `  await ctx.http_send("${ACADEMY}/api/me", { method: "GET", as: "user-a", role: "setup" })`,
    `  await ctx.http_send({ origin: "${ACADEMY}", path: "/api/me" }, { method: "GET", as: "user-a" })`,
    `  await ctx.http_send("/files/${FILE_ID}", { as: "user-a", method: "GET" })`,
    `  await ch.step("/files/${FILE_ID}", { method: "GET", as: "user-b" })`,
    `  await ch.race({ requests: [{ origin: "${ACADEMY}", path: "/api/me", method: "POST", as: "user-a" }, { path: "/files/${FILE_ID}", method: "POST", as: "user-a" }] })`,
    '  return ctx.result({ title: "t" })',
    '}',
  ].join('\n')
  const guarded = scopeV9ScriptPersonas(script, UPLOAD, scopes)
  assert.deepEqual(guarded.stripped, [{ persona: 'user-a', origin: UPLOAD }])
  const sent = await runScript(guarded.script, UPLOAD)
  assert.equal(sent.length, 7)
  assert.deepEqual(sent.filter(r => r.persona === 'user-a').map(r => r.origin), [ACADEMY, ACADEMY, ACADEMY])
  assert.deepEqual(sent.filter(r => r.origin === UPLOAD && r.persona === 'user-a'), [])
  assert.ok(sent.some(r => r.origin === UPLOAD && r.persona === 'user-b'), 'unrestricted personas are untouched')
  assert.equal(scopeV9ScriptPersonas(script, UPLOAD, undefined).script, script, 'no scopes => byte-identical script')
})

// ---- wb_plan multi-repo floor ------------------------------------------------------------------------------------

const ORG = 'acme-org'
function put(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content, 'utf8')
}
const routeModule = (name: string): string => [
  `import express from 'express'`, `const router = express.Router()`,
  `router.get('/api/${name}/:id', (req, res) => res.json({ id: req.params.id }))`,
  `router.post('/api/${name}', (req, res) => res.json({ ok: true }))`, `export default router`, '',
].join('\n')

test('wb_plan packing: 15/15 repos packed even when 2 repos have zero route-scored files', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c4-floor-'))
  try {
    const routeRepos = Array.from({ length: 13 }, (_, i) => `svc-${String(i).padStart(2, '0')}`)
    for (const repo of routeRepos) {
      put(root, `${ORG}/${repo}/package.json`, JSON.stringify({ name: repo }))
      for (let f = 0; f < 6; f += 1) put(root, `${ORG}/${repo}/src/routes/${repo}-r${f}.ts`, routeModule(`${repo}-r${f}`))
    }
    // Code-only repos: no route patterns, zero/negative path signal.
    put(root, `${ORG}/zz-batch/package.json`, JSON.stringify({ name: 'zz-batch' }))
    put(root, `${ORG}/zz-batch/src/index.ts`, 'export function run(n: number) { return n * 2 }\n')
    put(root, `${ORG}/zz-batch/src/helpers.ts`, 'export const twice = (n: number) => n * 2\n')
    put(root, `${ORG}/zz-cron/package.json`, JSON.stringify({ name: 'zz-cron' }))
    put(root, `${ORG}/zz-cron/src/index.ts`, 'export const tick = () => Date.now()\n')

    let calls = 0
    const turnDriver: Option7TurnDriver = async () => { calls += 1; return [{ tool: 'submit_whitebox_hypotheses', hypotheses: [] } as unknown as InvestigatorAction] }
    const res = await planWhiteBoxHypothesesDetailed({ repoDir: root, allowedOrigins: [ACADEMY], allowedPersonas: ['user-a'], turnDriver, maxParallelChunks: 6 })
    assert.equal(res.reposDetected, 15)
    assert.equal(res.reposPacked, 15, `every repo must get >=1 packed file (packed ${res.filesPacked})`)
    const packed = res.chunkResults.flatMap(c => c.files)
    for (const repo of [...routeRepos, 'zz-batch', 'zz-cron']) assert.ok(packed.some(f => f.startsWith(`${ORG}/${repo}/`)), `starved ${repo}`)
    assert.ok(packed.includes(`${ORG}/zz-batch/src/index.ts`), 'floor prefers the entry file on score ties')
    assert.ok(calls >= 1)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('interleaveFairShare: round-1 floor deals every group its best item before any positive tail', () => {
  const items = [
    ...Array.from({ length: 5 }, (_, i) => ({ g: 'a', s: 40 - i, p: `a/r${i}.ts` })),
    { g: 'b', s: 0, p: 'b/src/helpers.ts' }, { g: 'b', s: 0, p: 'b/src/index.ts' },
  ]
  const out = interleaveFairShare(items, x => x.g, x => x.s, undefined, x => (x.p.endsWith('/index.ts') ? 1 : 0))
  assert.deepEqual(out.slice(0, 2).map(x => x.p), ['a/r0.ts', 'b/src/index.ts'])
  assert.equal(out.length, items.length)
  assert.equal(new Set(out).size, items.length)
})

// ---- wb_plan chunk JSON resilience -------------------------------------------------------------------------------

const HYP = { title: 'Academy profile cross-tenant read', priority: 90, invariant: 'tenant_isolation', routes: ['GET /api/me'], steps: [`1. as user-a call GET ${ACADEMY}/api/me`] }

test('wb_plan chunk parser: fenced, prose-wrapped and trailing-text JSON all parse as complete payloads', () => {
  const payload = JSON.stringify({ hypotheses: [HYP] })
  const variants = [
    `Here is the plan:\n\`\`\`json\n${payload}\n\`\`\`\nThanks!`,
    `\`\`\`json ${payload}\`\`\``,
    `Sure! ${payload} Notes: see [appendix] {end}`,
    `[note] preface ${JSON.stringify([HYP])} trailing } ] text`,
  ]
  for (const text of variants) {
    const res = extractHypothesesFromActions([{ summary: text } as unknown as InvestigatorAction])
    assert.equal(res.source, 'json_text', `${text.slice(0, 40)} -> ${res.source}: ${res.parseFailure ?? ''}`)
    assert.equal(res.items.length, 1)
  }
  const bad = extractHypothesesFromActions([{ summary: 'I could not find anything noteworthy in this chunk.' } as unknown as InvestigatorAction])
  assert.equal(bad.source, 'parse_error')
  assert.ok(bad.rawText && bad.rawText.length > 0, 'parse_error keeps the raw text for the one repair turn')
})

test('wb_plan chunk: one compact repair turn recovers a malformed chunk; a failed repair never loops', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c4-repair-'))
  try {
    put(root, 'package.json', JSON.stringify({ name: 'academy' }))
    put(root, 'src/routes/me.ts', routeModule('me'))
    const branches: string[] = []
    const recovering: Option7TurnDriver = async req => {
      branches.push(req.branchId)
      if (!req.branchId.endsWith('_repair')) return [{ summary: 'Hypotheses: title Academy profile read, route GET /api/me (malformed, not JSON' } as unknown as InvestigatorAction]
      return [{ tool: 'submit_whitebox_hypotheses', hypotheses: [HYP] } as unknown as InvestigatorAction]
    }
    const ok = await planWhiteBoxHypothesesDetailed({ repoDir: root, allowedOrigins: [ACADEMY], allowedPersonas: ['user-a'], turnDriver: recovering })
    assert.equal(ok.chunksTotal, 1)
    assert.equal(ok.chunkResults[0]?.status, 'ok')
    assert.equal(ok.chunkResults[0]?.repairAttempted, true)
    assert.equal(ok.parseFailures, 0)
    assert.equal(ok.hypothesesCount, 1)
    assert.deepEqual(branches, ['wb_plan_root', 'wb_plan_root_repair'])

    let calls = 0
    const broken: Option7TurnDriver = async () => { calls += 1; return [{ summary: 'still not JSON' } as unknown as InvestigatorAction] }
    const failed = await planWhiteBoxHypothesesDetailed({ repoDir: root, allowedOrigins: [ACADEMY], allowedPersonas: ['user-a'], turnDriver: broken })
    assert.equal(calls, 2, 'at most ONE repair turn per chunk')
    assert.equal(failed.chunkResults[0]?.status, 'parse_error')
    assert.match(failed.chunkResults[0]?.error ?? '', /repair turn failed/)
    assert.equal(failed.parseFailures, 1)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
