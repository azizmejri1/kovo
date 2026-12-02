/**
 * C14-A — fast hermetic guards for three generic non-kernel fixes:
 *   1. causal auto-compiler keeps ONLY the exact anon synthetic invalid-Bearer sentinel in compiled `kovo_verify` replays
 *      (header-presence differential compiles as a clean 1-hop anon control-vs-variant), while every real credential is stripped;
 *   2. `resolveSignedUrlHandlerFromRepo` tolerates multi-repo `<org>/<repo>/<file>` layouts and anonymous route-handler symbols
 *      while staying jailed, unique, and bound to the live `(method, path)`;
 *   3. `verify_corroborated` recipes render ONLY for matching modern-SaaS leads.
 * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { httpChainReplaySpecSchema } from '../src/replay-spec.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/v9/broker-policy.ts'
import { compileCausalReplayDraft, type BrokerExchangeRecord } from '../src/server/v9/causal-autocompiler.ts'
import { resolveSignedUrlHandlerFromRepo } from '../src/server/v9/corroborated-verify.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/v9/prompt-views.ts'
import { CANONICAL_SYNTHETIC_SENTINEL_AUTHORIZATION, keepReplayHeader } from '../src/server/v9/replay-header-policy.ts'
import type { CrownJewelAsset } from '../src/server/v9/asset-triage.ts'
import type { CodeGuidedHypothesis } from '../src/server/v9/whitebox-app-auditor.ts'

const ORIGIN = 'https://app.example.com'
const SENTINEL = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`

function sentinelRun(terminal: Partial<BrokerExchangeRecord>): BrokerExchangeRecord[] {
  return [
    // Unrelated earlier same-collection mutation: must NOT be pulled in as a stateful prerequisite of a sentinel-only differential.
    { exchangeId: 'ex_setup', seq: 1, origin: ORIGIN, method: 'POST', path: '/api/reports', status: 201, personaId: 'alice', body: { title: 'x' } },
    { exchangeId: 'ex_control', seq: 2, origin: ORIGIN, method: 'GET', path: '/api/reports/summary', status: 401, personaId: 'anon' },
    { exchangeId: 'ex_variant', seq: 3, origin: ORIGIN, method: 'GET', path: '/api/reports/summary', status: 200, personaId: 'anon', ...terminal },
  ]
}
const compile = (exchanges: BrokerExchangeRecord[]) =>
  compileCausalReplayDraft({ brokerExchanges: exchanges, capabilityNodes: [], terminalExchangeId: 'ex_variant', basePersonaId: 'alice' })

describe('C14-A 1: compiled replay keeps only the exact anon synthetic sentinel', () => {
  test('header policy is strict: exact sentinel on anon only', () => {
    assert.equal(CANONICAL_SYNTHETIC_SENTINEL_AUTHORIZATION, SENTINEL)
    for (const persona of [undefined, 'anon', 'anonymous', ' ANON ']) {
      assert.equal(keepReplayHeader('Authorization', SENTINEL, persona), true)
      assert.equal(keepReplayHeader('authorization', `bearer\t${SYNTHETIC_INVALID_BEARER_SENTINEL}`, persona), true)
    }
    const stripped: Array<[string, string, string | undefined]> = [
      ['Authorization', SENTINEL, 'alice'],
      ['Authorization', SENTINEL, 'guest_admin'],
      ['Authorization', `${SENTINEL}-extra`, 'anon'],
      ['Authorization', ` ${SENTINEL}`, 'anon'],
      ['Authorization', `${SENTINEL} `, 'anon'],
      ['Authorization', `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`, 'anon'],
      ['Authorization', 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl', 'anon'],
      ['Authorization', SYNTHETIC_INVALID_BEARER_SENTINEL, 'anon'],
      ['Proxy-Authorization', SENTINEL, 'anon'],
      ['Cookie', 'sid=abcdef0123456789', 'anon'],
    ]
    for (const [name, value, persona] of stripped) assert.equal(keepReplayHeader(name, value, persona), false, `${name}=${value} as ${persona}`)
    assert.equal(keepReplayHeader('X-Request-Id', 'r1', 'alice'), true)
  })

  test('anon sentinel variant compiles as a clean 1-hop header-presence differential', () => {
    const draft = compile(sentinelRun({ headers: { Authorization: SENTINEL, Accept: 'application/json' } }))
    assert.equal(draft.hops.length, 1, 'sentinel-only terminal must not pull stateful prerequisites')
    assert.equal(draft.control.source, 'observed')
    assert.equal(draft.control.exchangeId, 'ex_control')
    assert.equal(Object.keys(draft.control.request.headers ?? {}).some(n => /^authorization$/i.test(n)), false, 'control is the no-header anon arm')
    // The executable kovo_verify replay transmits the exact sentinel on the variant with NO persona handle (broker anon rule).
    const snippet = draft.kovoVerifySnippet
    assert.ok(snippet.includes(`"Authorization": "${SENTINEL}"`), snippet)
    const variantLine = snippet.split('\n').find(l => l.includes('Authorization'))!
    assert.equal(/\bas: /.test(variantLine), false, variantLine)
    assert.equal(snippet.split('\n').filter(l => l.includes(SYNTHETIC_INVALID_BEARER_SENTINEL)).length, 1, 'sentinel appears only on the variant')
    // The declarative http_chain spec never embeds a literal Authorization (schema invariant) and stays schema-valid.
    assert.equal(JSON.stringify(draft.replaySpec).includes(SYNTHETIC_INVALID_BEARER_SENTINEL), false)
    assert.equal(httpChainReplaySpecSchema.safeParse(draft.replaySpec).success, true)
  })

  test('control never reuses a sentinel-bearing denial; a synthesized control drops the sentinel', () => {
    const exchanges = sentinelRun({ headers: { Authorization: SENTINEL } })
    exchanges[1] = { ...exchanges[1]!, headers: { Authorization: SENTINEL } }
    const draft = compile(exchanges)
    assert.equal(draft.control.source, 'synthesized')
    assert.equal(Object.keys(draft.control.request.headers ?? {}).some(n => /^authorization$/i.test(n)), false)
    assert.equal(draft.kovoVerifySnippet.split('\n').filter(l => l.includes(SYNTHETIC_INVALID_BEARER_SENTINEL)).length, 1)
  })

  test('real credentials, near-miss sentinels, and sentinel on persona hops are stripped', () => {
    const cases: Array<Partial<BrokerExchangeRecord>> = [
      { headers: { Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl' } },
      { headers: { Authorization: `${SENTINEL}-extra` } },
      { headers: { Authorization: SENTINEL }, personaId: 'alice' },
      { headers: { Cookie: 'sid=abcdef0123456789', 'Proxy-Authorization': SENTINEL } },
    ]
    for (const terminal of cases) {
      const draft = compile(sentinelRun(terminal))
      const text = `${draft.kovoVerifySnippet}\n${JSON.stringify(draft.replaySpec)}\n${JSON.stringify(draft.hops)}\n${JSON.stringify(draft.control)}`
      assert.equal(/authorization|cookie/i.test(draft.kovoVerifySnippet.replace(/capability|target: 'bearer'/g, '')), false, draft.kovoVerifySnippet)
      for (const secret of ['eyJhbGci', 'kovo-invalid-probe', 'sid=']) assert.equal(text.includes(secret), false, `${secret} leaked for ${JSON.stringify(terminal)}`)
      assert.ok(draft.diagnostics.droppedCredentialHeaders.some(d => d.startsWith('ex_variant:')))
    }
  })
})

describe('C14-A 2: tolerant jailed signed-URL handler resolution', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c14a-'))
  const outside = mkdtempSync(join(tmpdir(), 'kovo-c14a-out-'))
  after(() => { rmSync(root, { recursive: true, force: true }); rmSync(outside, { recursive: true, force: true }) })
  const handlerSrc = [
    "const express = require('express')",
    "const { Storage } = require('@google-cloud/storage')",
    'const app = express()',
    'const storage = new Storage()',
    "app.post('/mint-upload-url', async (req, res) => {",
    "  const [url] = await storage.bucket('tenant-uploads').file(req.body.name).getSignedUrl({ version: 'v4', action: 'write', expires: Date.now() + 60000 })",
    '  res.json({ url })',
    '})',
    "app.post('/mint-avatar-url', async (req, res) => {",
    "  const [url] = await storage.bucket('avatar-bucket').file(req.body.name).getSignedUrl({ version: 'v4', action: 'write', expires: Date.now() + 60000, extensionHeaders: { 'x-goog-content-length-range': '0,1048576' } })",
    '  res.json({ url })',
    '})',
    "app.get('/healthz', (req, res) => res.send('ok'))",
  ].join('\n')
  mkdirSync(join(root, 'example-org', 'upload-svc'), { recursive: true })
  writeFileSync(join(root, 'example-org', 'upload-svc', 'index.js'), handlerSrc)
  mkdirSync(join(root, 'example-org', 'billing-svc', 'src'), { recursive: true })
  writeFileSync(join(root, 'example-org', 'billing-svc', 'src', 'server.js'), "app.get('/invoices', (req, res) => res.json([]))\n")
  mkdirSync(join(root, 'example-org', 'billing-svc', 'lib'), { recursive: true })
  writeFileSync(join(root, 'example-org', 'billing-svc', 'lib', 'server.js'), "app.get('/invoices', (req, res) => res.json([]))\n")
  mkdirSync(join(outside, 'escape-svc'), { recursive: true })
  writeFileSync(join(outside, 'escape-svc', 'handler.js'), handlerSrc)
  symlinkSync(outside, join(root, 'example-org', 'linked'))

  const resolve = (file: string, sym: string, method = 'POST', path = '/mint-upload-url') => resolveSignedUrlHandlerFromRepo(root, file, sym, method, path)

  test('resolves <repo>/<file> and <file> inside an <org>/<repo>/<file> layout to the canonical file', () => {
    for (const file of ['example-org/upload-svc/index.js', 'upload-svc/index.js', './upload-svc/index.js']) {
      const rec = resolve(file, '/mint-upload-url')
      assert.ok(rec, file)
      assert.equal(rec.handlerFile, 'example-org/upload-svc/index.js')
    }
  })

  test('anonymous route-handler symbols normalize to the unique live-bound route', () => {
    for (const sym of ['mint-upload-url', '/mint-upload-url', 'app.post', 'router.post', 'POST', '', 'app.post("/mint-upload-url")', "app.post('/mint-upload-url', handler)"]) {
      const rec = resolve('upload-svc/index.js', sym)
      assert.ok(rec, `symbol ${JSON.stringify(sym)}`)
      assert.equal(rec.handlerSymbol, '/mint-upload-url')
      assert.deepEqual(rec.allowedBuckets, ['tenant-uploads'], 'buckets come strictly from the matched handler')
      assert.equal(rec.missingSizeBoundInSource, true)
    }
    const mounted = resolveSignedUrlHandlerFromRepo(root, 'upload-svc/index.js', '/api/mint-upload-url', 'POST', '/api/mint-upload-url')
    assert.equal(mounted?.handlerSymbol, '/mint-upload-url')
    const sibling = resolve('upload-svc/index.js', 'app.post', 'POST', '/mint-avatar-url')
    assert.deepEqual(sibling?.allowedBuckets, ['avatar-bucket'])
    assert.equal(sibling?.missingSizeBoundInSource, false)
  })

  test('still rejects wrong routes, wrong methods, traversal, symlink escapes, and ambiguous files', () => {
    assert.equal(resolve('upload-svc/index.js', '/healthz'), null, 'route not bound to the live path')
    assert.equal(resolve('upload-svc/index.js', '/mint-upload-url', 'GET'), null, 'method mismatch')
    assert.equal(resolve('upload-svc/index.js', 'app.get'), null, 'generic verb mismatch')
    assert.equal(resolve('upload-svc/index.js', 'app.post', 'POST', '/unknown-route'), null)
    assert.equal(resolveSignedUrlHandlerFromRepo(root, 'upload-svc/index.js', 'app.post', 'POST'), null, 'generic symbol needs the live path')
    assert.equal(resolve('upload-svc/index.js', 'notDeclaredAnywhere'), null)
    for (const file of ['../upload-svc/index.js', 'example-org/../example-org/upload-svc/index.js', '/etc/passwd', 'upload-svc\\index.js', 'escape-svc/handler.js', 'linked/escape-svc/handler.js']) {
      assert.equal(resolve(file, 'app.post'), null, file)
    }
    assert.equal(resolveSignedUrlHandlerFromRepo(root, 'server.js', 'app.get', 'GET', '/invoices'), null, 'ambiguous across lib/src')
    assert.equal(resolveSignedUrlHandlerFromRepo(root, 'billing-svc/server.js', 'app.get', 'GET', '/invoices'), null, 'non-segment-aligned suffix')
    assert.ok(resolveSignedUrlHandlerFromRepo(root, 'src/server.js', 'app.get', 'GET', '/invoices'), 'unique suffix resolves')
  })
})

describe('C14-A 3: verify_corroborated recipes render only for matching leads', () => {
  const asset = {
    assetId: 'asset_1', category: 'identity_access', title: 'Accounts', origins: [ORIGIN], routes: [], principals: [], invariants: [],
    crossServiceSecretFlows: [], asymmetryCount: 0, score: 1,
  } as unknown as CrownJewelAsset
  const principals = [{ id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }] as const
  const render = (hyps: CodeGuidedHypothesis[]) => renderAssetOwnerSystemPrompt({ asset, principals: [...principals] as never, allowedOrigins: [ORIGIN], hasSourceTools: true, codeAuditHypotheses: hyps })
  const base = { origin: ORIGIN, category: 'identity_access' } as const

  test('sca_config lead renders exact advisory/package + same-parent sibling 404 negative control', () => {
    const out = render([{ ...base, id: 'h1', summary: 'pkg match', evidenceSource: 'sca_config', method: 'POST', pathTemplate: '/prefix/api/users/forgot-password', file: 'svc/package.json', packageName: 'example-auth-lib', advisoryId: 'GHSA-xxxx-yyyy-zzzz' }])
    assert.ok(out.includes('POST /prefix/api/users/nonexistent-canary-404'), out)
    assert.ok(out.includes('"kind":"sca_corroborated_cve","advisoryId":"GHSA-xxxx-yyyy-zzzz","packageName":"example-auth-lib"'))
    assert.ok(out.includes('negativeControlExchangeId'))
    assert.ok(out.includes('confirmed ONLY by verify_corroborated'))
  })

  test('signed-URL / unbounded_upload lead renders exact handlerFile + route handlerSymbol', () => {
    const out = render([{ ...base, id: 'h2', summary: 'unbounded signed upload', evidenceSource: 'sibling_diff', anomalyKind: 'unbounded_upload', authCheck: 'missing:content_length_range', method: 'POST', pathTemplate: '/mint-upload-url', file: 'example-org/upload-svc/index.js' }])
    assert.ok(out.includes('"kind":"signed_url_upload_policy","handlerFile":"example-org/upload-svc/index.js","handlerSymbol":"/mint-upload-url"'), out)
    const multer = render([{ ...base, id: 'h2b', summary: 'multer without limits', evidenceSource: 'sibling_diff', anomalyKind: 'unbounded_upload', authCheck: 'missing:upload_limits', method: 'POST', pathTemplate: '/files' }])
    assert.equal(multer.includes('verify_corroborated'), false, 'non-signed-URL upload limits are not a signed_url_upload_policy lead')
  })

  test('rate-limit / XFF lead renders 3 baseline + 2 spoofed TEST-NET + 1 post-spoof control', () => {
    const out = render([{ ...base, id: 'h3', summary: 'trust proxy + IP-keyed limiter', evidenceSource: 'sibling_diff', anomalyKind: 'trust_proxy_rate_limit_bypass', method: 'POST', pathTemplate: '/api/login' }])
    assert.ok(out.includes('3 baseline requests'), out)
    assert.ok(out.includes('X-Forwarded-For: 198.51.100.77'))
    assert.ok(out.includes('1 post-spoof baseline control'))
    assert.ok(out.includes('"kind":"xff_ratelimit_bypass"'))
  })

  test('no corroborated guidance without matching leads', () => {
    const out = render([{ ...base, id: 'h4', summary: 'generic ownership check', evidenceSource: 'llm_audit', method: 'GET', pathTemplate: '/api/notes/:id' }])
    for (const s of ['verify_corroborated', 'nonexistent-canary-404', 'X-Forwarded-For', 'corroborate (REQUIRED)']) assert.equal(out.includes(s), false, s)
    const none = renderAssetOwnerSystemPrompt({ asset, principals: [...principals] as never, allowedOrigins: [ORIGIN] })
    assert.equal(none.includes('verify_corroborated'), false)
  })
})
