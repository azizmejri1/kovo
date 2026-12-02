/**
 * C15-A — fast hermetic guards for three generic non-kernel fixes:
 *   1. `redactHeaders` + the `verify`-layer trace compiler keep ONLY the exact anon synthetic invalid-Bearer sentinel
 *      (1-hop anon differential compiles with no `as:` override and a clean no-header control), every real credential stripped;
 *   2. `resolveSignedUrlHandlerFromRepo` resolves in-file `const` / env-fallback bucket bindings, strictly handler-scoped;
 *   3. SCA metadata survives parsing/promotion (concrete routes over `{placeholder}` routes) and live hints / the turn-10
 *      nudge mention `verify_corroborated` when the card carries corroborated leads.
 * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { isAnonSentinelOnlyRequest, keepReplayHeader as coreKeepReplayHeader } from '../src/server/core/auth/replay-sentinel-header.ts'
import { redactHeaders } from '../src/server/redact.ts'
import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/v9/broker-policy.ts'
import { resolveSignedUrlHandlerFromRepo } from '../src/server/v9/corroborated-verify.ts'
import type { CodeAuditHypothesis } from '../src/server/v9/asset-triage.ts'
import { runOption7V9Engine, type InvestigatorAction } from '../src/server/v9/index.ts'
import { renderVerifyCorroboratedReminder } from '../src/server/v9/probing-helpers.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import { keepReplayHeader } from '../src/server/v9/replay-header-policy.ts'
import { parseCodeGuidedFields, promoteDeterministicHypotheses } from '../src/server/v9/whitebox-app-auditor.ts'

const ORIGIN = 'https://app.example.com'
const SENTINEL = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`
const REAL_TOKEN = 'Bearer real-secret-token'

describe('C15-A 1a: redactHeaders keeps only the exact synthetic sentinel', () => {
  test('sentinel preserved verbatim; real, suffixed, cookie, and proxy credentials redacted', () => {
    assert.equal(redactHeaders({ Authorization: SENTINEL }).Authorization, SENTINEL)
    assert.equal(redactHeaders({ authorization: `bearer\t${SYNTHETIC_INVALID_BEARER_SENTINEL}` }).authorization, `bearer\t${SYNTHETIC_INVALID_BEARER_SENTINEL}`)
    const out = redactHeaders({
      Authorization: REAL_TOKEN, 'X-Alt': 'ok', Cookie: `sid=${SYNTHETIC_INVALID_BEARER_SENTINEL}`, 'Proxy-Authorization': SENTINEL,
    })
    assert.equal(out.Authorization, '[redacted]')
    assert.equal(out.Cookie, '[redacted]')
    assert.equal(out['Proxy-Authorization'], '[redacted]', 'sentinel is admitted only on Authorization')
    assert.equal(out['X-Alt'], 'ok')
    for (const v of [`${SENTINEL}-extra`, `${SENTINEL}extra`, `${SENTINEL} other`, `Basic ${SYNTHETIC_INVALID_BEARER_SENTINEL}`, SYNTHETIC_INVALID_BEARER_SENTINEL, `${SENTINEL}\r\nX: y`]) {
      assert.equal(redactHeaders({ Authorization: v }).Authorization, '[redacted]', JSON.stringify(v))
    }
  })
})

describe('C15-A 1b: trace compiler keeps the anon sentinel and stays anon', () => {
  const exchange = (headers: Record<string, string>, persona?: string): RecordedRequestExchange => ({
    exchangeId: 'ex_variant', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/reports/summary', status: 200, timestampMs: 2,
    requestHeaders: { 'X-Request-Id': 'r1', ...headers }, ...(persona ? { persona } : {}),
  })
  const compile = (ex: RecordedRequestExchange) => {
    const res = compileTraceToKovoVerifyScript({
      submission: { title: 'header presence guard', vulnClass: 'broken_access_control', exchangeIds: [ex.exchangeId], terminalExchangeId: ex.exchangeId },
      exchanges: [ex], allowedPersonas: ['alice', 'bob'],
    })
    assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
    const lines = res.script!.split('\n')
    return { res, step: lines.find(l => l.includes('ch.step('))!, ctrl: lines.find(l => l.includes('ch.control('))! }
  }

  test('1-hop anon sentinel differential: sentinel on the variant, no `as:` anywhere, clean no-header control', () => {
    for (const persona of [undefined, 'anon']) {
      const { res, step, ctrl } = compile(exchange({ Authorization: SENTINEL }, persona))
      assert.ok(step.includes(`"Authorization": ${JSON.stringify(SENTINEL)}`), step)
      assert.equal(step.includes('as:'), false, step)
      assert.equal(ctrl.includes('as:'), false, ctrl)
      assert.equal(/authorization/i.test(ctrl), false, ctrl)
      assert.equal(res.controlSynthesized, true)
      assert.equal(res.warnings.some(w => w.includes('stripped for hygiene')), false)
    }
  })

  test('real/suffixed bearer, cookie, mixed credentials, and authenticated hops are all stripped', () => {
    const stripped: Array<[Record<string, string>, string | undefined]> = [
      [{ Authorization: REAL_TOKEN }, undefined],
      [{ Authorization: `${SENTINEL}-extra` }, undefined],
      [{ Authorization: ` ${SENTINEL}` }, undefined],
      [{ Authorization: SENTINEL, Cookie: 'sid=abcdef0123456789' }, undefined],
      [{ Cookie: 'sid=abcdef0123456789' }, undefined],
      [{ Authorization: SENTINEL }, 'alice'],
    ]
    for (const [headers, persona] of stripped) {
      const { step, ctrl } = compile(exchange(headers, persona))
      assert.equal(/authorization|cookie/i.test(step), false, `${JSON.stringify(headers)} as ${persona}: ${step}`)
      assert.equal(/authorization|cookie/i.test(ctrl), false, ctrl)
      assert.equal(step.includes(SYNTHETIC_INVALID_BEARER_SENTINEL), false)
    }
  })

  test('core predicate is the single source shared by the v9 policy', () => {
    assert.equal(keepReplayHeader, coreKeepReplayHeader)
    assert.equal(isAnonSentinelOnlyRequest({ Authorization: SENTINEL }, undefined), true)
    assert.equal(isAnonSentinelOnlyRequest({ Authorization: SENTINEL, Cookie: 'a=b' }, 'anon'), false)
    assert.equal(isAnonSentinelOnlyRequest({ Authorization: SENTINEL }, 'alice'), false)
    assert.equal(isAnonSentinelOnlyRequest({ 'X-Request-Id': 'r1' }, undefined), false)
  })
})

describe('C15-A 2: signed-URL handler resolves in-file / env-fallback bucket bindings', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c15-bucket-'))
  after(() => rmSync(root, { recursive: true, force: true }))
  const header = ["const { Storage } = require('@google-cloud/storage')", 'const storage = new Storage()', 'const app = require("express")()']
  const sign = "file(req.body.name).getSignedUrl({ version: 'v4', action: 'write', expires: Date.now() + 60000 })"
  const unrelated = [
    "const avatarBucket = 'avatar-bucket'",
    "app.post('/mint-avatar-url', async (req, res) => {",
    `  const bucket = storage.bucket(avatarBucket); const [url] = await bucket.${sign}; res.json({ url })`,
    '})',
  ]
  const variants: Record<string, string[]> = {
    const_literal: ['const bucketName = "acme-upload-bucket"', "app.post('/generate-upload-url', async (req, res) => {", `  const bucket = storage.bucket(bucketName); const [url] = await bucket.${sign}; res.json({ url })`, '})'],
    env_or: ['const bucketName = process.env.BUCKET || "acme-upload-bucket"', "app.post('/generate-upload-url', async (req, res) => {", `  const bucket = storage.bucket(bucketName); const [url] = await bucket.${sign}; res.json({ url })`, '})'],
    inline_nullish: ["app.post('/generate-upload-url', async (req, res) => {", `  const [url] = await storage.bucket(process.env.BUCKET ?? "acme-upload-bucket").${sign}; res.json({ url })`, '})'],
    s3_param: ["const UPLOAD_BUCKET = process.env.BUCKET ?? 'acme-upload-bucket'", "app.post('/generate-upload-url', async (req, res) => {", "  const url = await getSignedUrl(s3, new PutObjectCommand({ Bucket: UPLOAD_BUCKET, Key: req.body.name }), { expiresIn: 60 }); res.json({ url })", '})'],
  }
  for (const [name, body] of Object.entries(variants)) {
    test(`${name}: allowedBuckets = the handler's resolved bucket only`, () => {
      const file = `${name}.js`
      writeFileSync(join(root, file), [...header, ...unrelated, ...body].join('\n'))
      const rec = resolveSignedUrlHandlerFromRepo(root, file, '/generate-upload-url', 'POST', '/generate-upload-url')
      assert.ok(rec, name)
      assert.deepEqual(rec.allowedBuckets, ['acme-upload-bucket'])
      const sibling = resolveSignedUrlHandlerFromRepo(root, file, '/mint-avatar-url', 'POST', '/mint-avatar-url')
      assert.deepEqual(sibling?.allowedBuckets, ['avatar-bucket'], 'unrelated handler keeps its own bucket only')
    })
  }

  test('same local name bound to different buckets in two handlers never leaks across handlers', () => {
    mkdirSync(join(root, 'shared'), { recursive: true })
    writeFileSync(join(root, 'shared', 'dup.js'), [
      ...header,
      "app.post('/a-url', async (req, res) => { const name = 'bucket-a'; const bucket = storage.bucket(name); res.json(await bucket." + sign + ') })',
      "app.post('/b-url', async (req, res) => { const name = 'bucket-b'; const bucket = storage.bucket(name); res.json(await bucket." + sign + ') })',
    ].join('\n'))
    assert.deepEqual(resolveSignedUrlHandlerFromRepo(root, 'shared/dup.js', '/a-url', 'POST', '/a-url')?.allowedBuckets, ['bucket-a'])
    assert.deepEqual(resolveSignedUrlHandlerFromRepo(root, 'shared/dup.js', '/b-url', 'POST', '/b-url')?.allowedBuckets, ['bucket-b'])
  })
})

describe('C15-A 3: SCA metadata, concrete SCA routes, and verify_corroborated reminders', () => {
  test('parseCodeGuidedFields preserves packageName / advisoryId', () => {
    const f = parseCodeGuidedFields({ evidenceSource: 'sca_config', packageName: ' example-auth-lib ', advisoryId: 'GHSA-xxxx-yyyy-zzzz' }, ['svc/package.json'], 'svc/package.json')
    assert.equal(f.packageName, 'example-auth-lib')
    assert.equal(f.advisoryId, 'GHSA-xxxx-yyyy-zzzz')
    const none = parseCodeGuidedFields({}, ['svc/a.ts'], 'svc/a.ts')
    assert.equal('packageName' in none || 'advisoryId' in none, false)
  })

  test('promoteDeterministicHypotheses skips `{placeholder}` routes in favor of concrete routes', () => {
    const lead = { packageName: 'example-auth-lib', advisoryId: 'GHSA-xxxx-yyyy-zzzz', severity: 'high', matchKind: 'confirmed_config_match', file: 'svc/package.json', summary: 'config match' } as const
    const [h] = promoteDeterministicHypotheses({ units: [], allowedOrigins: [ORIGIN], scaLeads: [{ ...lead, routes: ['POST /api/collections/{authCollection}/request-password-reset', 'POST /api/collections/users/request-password-reset'] }] })
    assert.equal(h?.pathTemplate, '/api/collections/users/request-password-reset')
    assert.equal(h?.packageName, 'example-auth-lib')
    assert.equal(h?.advisoryId, 'GHSA-xxxx-yyyy-zzzz')
    const [fallback] = promoteDeterministicHypotheses({ units: [], allowedOrigins: [ORIGIN], scaLeads: [{ ...lead, routes: ['POST /api/collections/{authCollection}/auth'] }] })
    assert.equal(fallback?.routeOrAction?.includes('{authCollection}'), true, 'falls back to the first route when all are templated')
  })

  test('reminder fires only for corroborated leads on the live origin and eligible statuses', () => {
    const sca = { id: 'h1', summary: 's', origin: ORIGIN, evidenceSource: 'sca_config' } as const
    const signed = { id: 'h2', summary: 's', origin: ORIGIN, anomalyKind: 'unbounded_upload', authCheck: 'missing:content_length_range' } as const
    const plain = { id: 'h3', summary: 's', origin: ORIGIN, sinkKind: 'sql' } as const
    for (const status of [200, 201, 400, 422]) {
      const hint = renderVerifyCorroboratedReminder([sca, signed], { origin: `${ORIGIN}/`, status })
      assert.ok(hint?.includes('verify_corroborated'), String(status))
      assert.ok(hint?.includes('sca_corroborated_cve') && hint.includes('signed_url_upload_policy'))
    }
    assert.equal(renderVerifyCorroboratedReminder([sca], { origin: ORIGIN, status: 500 }), undefined)
    assert.equal(renderVerifyCorroboratedReminder([sca], { origin: 'https://other.example.com', status: 200 }), undefined)
    assert.equal(renderVerifyCorroboratedReminder([plain], { origin: ORIGIN, status: 200 }), undefined)
    assert.equal(renderVerifyCorroboratedReminder(undefined), undefined)
    assert.ok(renderVerifyCorroboratedReminder([{ ...sca, origin: undefined }])?.includes('verify_corroborated'), 'nudge form (no origin/status)')
  })

  test('live http_send verifyHint and the turn-10 nudge mention verify_corroborated on a corroborated-lead card', async () => {
    const origin = 'http://127.0.0.1:43011'
    const routes: GridRoute[] = [{ routeKey: `${origin} POST /api/users/forgot-password`, origin, method: 'POST', pathTemplate: '/api/users/forgot-password', authSchemes: [], isMutation: true, isAuthInfra: true, authoritative: true }]
    const principals: GridPrincipal[] = [{ id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false } as GridPrincipal]
    const lead = { id: 'wb_det_sca_1', origin, method: 'GET', pathTemplate: '/api/users/profile', routeOrAction: 'GET /api/users/profile', assetKey: 'identity_access', category: 'identity_access', priority: 94, summary: 'confirmed config match', evidenceSource: 'sca_config', packageName: 'example-auth-lib', advisoryId: 'GHSA-xxxx-yyyy-zzzz', file: 'svc/package.json' }
    const hints: string[] = [], nudges: string[] = []
    const prev = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    try {
      await runOption7V9Engine({
        runId: 'run_c15_corroborated_nudge', routes, principals, maxTurnsPerBranch: 12, assetConcurrency: 1,
        codeAuditHypotheses: [lead as unknown as CodeAuditHypothesis],
        transport: async () => ({ status: 200, exchangeId: 'wire_ok', bodyText: '{"ok":true}' }),
        verifier: async () => ({ verified: false, reason: 'not used' }),
        turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
          const last = req.messages[req.messages.length - 1]
          if (last?.role === 'tool') { try { const r = JSON.parse(last.content) as { verifyHint?: unknown }; if (typeof r.verifyHint === 'string') hints.push(r.verifyHint) } catch { /* non-JSON summary */ } }
          for (const m of req.messages) if (m.role === 'user' && m.content.startsWith('Action nudge:') && !nudges.includes(m.content)) nudges.push(m.content)
          return req.turn <= 11 ? [{ tool: 'http_send', principalId: 'anon', origin, method: 'GET', path: `/api/users/profile?n=${req.turn}` }] : [{ tool: 'complete', summary: 'done' }]
        },
      })
    } finally {
      if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prev
    }
    assert.ok(hints.some(h => h.includes('verify_corroborated') && h.includes('sca_corroborated_cve')), JSON.stringify(hints.slice(0, 3)))
    assert.ok(nudges.length > 0 && nudges.every(n => n.includes('verify_corroborated') && n.includes('sca_corroborated_cve')), JSON.stringify(nudges))
  })
})
