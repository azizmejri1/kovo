// Stream 5B — Findings UX: fast unit tests over the pure (zero-JSX) proof-card model and the
// "Copy fix prompt" builder in `src/components/run/views/finding-proof-model.ts`.
//
// Imports ONLY `.ts` files so plain `node --test tests/finding-proof-cards.test.ts` runs inside
// `scripts/run-fast-tests.sh` (<200ms). Browser rendering / geometry lives in the Playwright suite
// `tests/e2e-findings-ux.test.ts` (registered under `playwright-e2e`).
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  buildFindingFixPrompt, classifyProofFamily, decideControlVariant, displayTitle, extractRateLimitProof, extractUploadPolicyProof, fmtTtl,
  humanActor, humanizeCategory, KOVO_MCP_CONFIG_SNIPPET, parseLooseJson, presentFinding, redactPromptText,
} from '../src/components/run/views/finding-proof-model.ts'

const UP = 'https://upload-logs.dyad.sh'
const XF = 'https://api.ratelimit-fux.example'
const BO = 'https://tools.bola-fux.example'
const exId = (prefix: string, i: number) => `${prefix}-0000-4000-8000-00000000000${i}`
const EX_UP = [exId('fa11fa11', 0), exId('fa11fa11', 1)]
const EX_XF = Array.from({ length: 6 }, (_, i) => exId('fb22fb22', i))
const EX_BO = [exId('fc33fc33', 0)]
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

  it('titles, categories and actors are humanized', () => {
    assert.equal(displayTitle('broken object-level authorization on /v1'), 'Broken object-level authorization on /v1')
    assert.equal(displayTitle('Already Capitalized'), 'Already Capitalized')
    assert.equal(displayTitle(null), '')
    assert.deepEqual(['unrestricted_upload', 'rate_limit_bypass', 'broken-access-control', 'Transport security', 'some_new_class', null].map(humanizeCategory),
      ['Unrestricted upload', 'Rate-limit bypass', 'Access control', 'Transport security', 'Some new class', '—'])
    assert.deepEqual(['anon', 'user_b', 'tenant_a_member', '', null].map(humanActor), ['Unauthenticated', 'User B', 'Tenant A member', null, null])
  })
})

// Benign canary credentials: none of these may survive into a prompt that leaves Kovo.
const CANARY = {
  bearer: 'canary-token-0123456789abcdef',
  cookie: 'canary-session-cookie-value',
  apiKey: 'canary-api-key-7f3e9a',
  authToken: 'canary-auth-token-5c1d',
  jwt: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.c2lnbmF0dXJlY2FuYXJ5',
  sig: 'canarysig0a1b2c3d4e5f',
  qtoken: 'canary-query-token-99',
  qkey: 'canary-query-key-42',
  setCookie: 'canary-set-cookie-77',
  password: 'canary-password-11',
}
const LEAKY_CURL = [
  `curl -i -X 'POST' 'https://storage.googleapis.com/dyad-chat-upload/x.zip?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${CANARY.sig}&token=${CANARY.qtoken}&key=${CANARY.qkey}&signature=${CANARY.sig}'`,
  `  -H 'Authorization: Bearer ${CANARY.bearer}'`,
  `  -H 'Cookie: sid=${CANARY.cookie}'`,
  `  -H 'Set-Cookie: sid=${CANARY.setCookie}; HttpOnly'`,
  `  -H 'X-Api-Key: ${CANARY.apiKey}'`,
  `  -H 'x-auth-token: ${CANARY.authToken}'`,
  `  -H 'X-Debug: ${CANARY.jwt}'`,
  `  -H 'content-type: application/json'`,
  `  --data-raw '{"user":"a","password":"${CANARY.password}"}'`,
].join(' \\\n')
const assertNoCanary = (text: string) => {
  for (const [k, v] of Object.entries(CANARY)) assert.ok(!text.includes(v), `${k} leaked into:\n${text}`)
}

describe('[5B] Copy fix prompt (redacted Markdown for coding agents)', () => {
  it('redactPromptText strips auth headers, cookies, API keys, bearer/JWT tokens and signed-URL query secrets', () => {
    const out = redactPromptText(LEAKY_CURL)
    assertNoCanary(out)
    assert.match(out, /X-Goog-Algorithm=GOOG4-RSA-SHA256/, 'non-secret query params survive')
    assert.match(out, /X-Goog-Signature=\[redacted\]/)
    assert.match(out, /'Authorization: \[redacted\]'/)
    assert.match(out, /'content-type: application\/json'/, 'non-sensitive headers survive')
    assert.match(out, /"password":"\[redacted\]"/)
    assert.equal(redactPromptText("-H 'Cookie: [persona:user_a:secret]'"), "-H 'Cookie: [persona:user_a:secret]'", 'persona placeholders stay runnable')
    assert.equal(redactPromptText('Enforce object-level authorization: load the record by owner.'), 'Enforce object-level authorization: load the record by owner.', 'prose is untouched')
    for (const junk of ['', null, undefined] as unknown[]) assert.equal(redactPromptText(junk as string), '')
  })

  it('upload policy (legacy row, codeLocations null): header, handler fallback, proof facts, fix and acceptance criteria', () => {
    const f = {
      id: 'f-upload', origin: UP, title: 'unbounded gcs_v4 upload URL minted by unauthenticated POST /generate-upload-url', category: 'unrestricted_upload',
      cwe: 'CWE-400', severity: 'high', reason: UPLOAD_REASON, impact: 'unbounded gcs_v4 upload URL minted by unauthenticated POST /generate-upload-url',
      remediation: GENERIC_REMEDIATION, recheck: GENERIC_RECHECK, codeLocations: null,
    }
    const receipt = {
      receipt: { target: { origin: UP, method: 'POST', pathAndQuery: '/generate-upload-url' } },
      verification: { rule: 'signed_url_upload_policy', observed: JSON.stringify(JSON.stringify(uploadEvidence(1_000))) },
    }
    const md = buildFindingFixPrompt(f, { proofReceipt: receipt, curl: LEAKY_CURL, statusLabel: 'Confirmed', link: 'http://127.0.0.1/runs/r1?view=findings&sel=finding:f-upload' })
    assertNoCanary(md)
    assert.match(md, /^# Fix: Unbounded gcs_v4 upload URL/)
    for (const want of [
      '| Severity | High |', '| Weakness | CWE-400 |', '| Category | Unrestricted upload |', '| Affected endpoint | `POST /generate-upload-url` |', '| Origin | https://upload-logs.dyad.sh |',
      '## Source location', '`dyad-sh/dyad-chat-uploader/index.js`', '## What Kovo confirmed', 'An unauthenticated caller can mint a GCS v4 signed URL',
      '`storage.googleapis.com/dyad-chat-upload`', 'content-length-range', '## Why it matters', '## Reproduction (redacted cURL)', '```bash',
      '## Required fix', '## Acceptance criteria', '- [ ] ', 'Verify Fix', 'kovo_verify_fix', '`f-upload`',
    ]) assert.ok(md.includes(want), `prompt includes ${JSON.stringify(want)}:\n${md}`)
    assert.ok(!md.includes('<anonymous>'), 'anonymous handler symbols are dropped')
    assert.ok(!md.includes('Enforce server-side version/config hardening'), 'generic corroborator remediation is humanized')
    assert.ok(!md.includes('confirmation-kernel'), 'generic recheck copy is dropped')
    assert.ok(!/\bundefined\b|\bnull\b/.test(md), 'no raw null/undefined copy')
  })

  it('XFF rate-limit: three-phase bucket facts; codeLocations win over the handler fallback', () => {
    const md = buildFindingFixPrompt(
      { id: 'f-xff', origin: XF, title: 'x-Forwarded-For spoofing resets the login rate limit', category: 'rate_limit_bypass', cwe: 'CWE-307', severity: 'medium', reason: XFF_REASON, remediation: GENERIC_REMEDIATION,
        codeLocations: [{ repo: 'acme/api', file: 'src/middleware/rate-limit.ts', startLine: 12, endLine: 40, label: 'clientIp()' }] },
      { proofReceipt: { verification: { rule: 'xff_ratelimit_bypass', observed: JSON.stringify(XFF_EVIDENCE).slice(0, 600) } } },
    )
    assert.ok(md.includes('`acme/api/src/middleware/rate-limit.ts:12-40` — clientIp()'))
    assert.ok(md.includes('903 → 902 → 901') && md.includes('986 → 985') && md.includes('without the header: 900'), md)
    assert.ok(md.includes('| Affected endpoint | `POST /v1/auth/login` |'))
    assert.match(md, /trusted proxies/)
    assert.match(md, /The raw request was not recorded|Send `POST \/v1\/auth\/login`/, 'no cURL → plain-English reproduction')
  })

  it('access-control sequence: ordered steps with actor, request and status', () => {
    const md = buildFindingFixPrompt(
      { id: 'f-bola', origin: BO, title: 'broken object-level authorization on POST /v1/tools/web-search', category: 'broken-access-control', severity: 'high', reason: COMPOSITE_REASON,
        impact: 'broken object-level authorization on POST /v1/tools/web-search', remediation: 'Scope history lookups by the authenticated user id.' },
      { steps: [
        { actor: 'user_a', method: 'POST', origin: BO, path: '/v1/tools/web-search?q=1', status: 200, claim: 'User A saves a private search' },
        { actor: 'user_b', method: 'GET', origin: BO, path: '/v1/tools/history', status: 200, claim: 'User B reads User A’s saved searches' },
      ], claimedImpact: 'User B received User A’s private search results.', curl: `curl -i -X 'GET' '${BO}/v1/tools/history' \\\n  -H 'Cookie: sid=${CANARY.cookie}'` },
    )
    assertNoCanary(md)
    assert.ok(md.includes('Step 1 · User A: `POST /v1/tools/web-search` → 200 OK — User A saves a private search.'), md)
    assert.ok(md.includes('Step 2 · User B: `GET /v1/tools/history` → 200 OK'))
    assert.ok(md.includes('| Affected endpoint | `GET /v1/tools/history` |'), 'terminal hop is the affected endpoint')
    assert.ok(!md.includes('CompositeProofReceipt'), 'machine verdict copy stays out of the prompt')
    assert.match(md, /refused \(403\/404\)/)
    assert.match(md, /request sequence above/)
  })

  it('minimal / malformed findings still produce a complete prompt without null/undefined copy', () => {
    for (const f of [{}, { title: '', severity: null, cwe: null, codeLocations: [] }, { title: 'Reflected XSS', reason: 'Variant reflected the canary.', category: 'xss' }]) {
      const md = buildFindingFixPrompt(f, { proofReceipt: 'junk' })
      for (const h of ['# Fix: ', '## Source location', '## What Kovo confirmed', '## Reproduction (redacted cURL)', '## Required fix', '## Acceptance criteria']) assert.ok(md.includes(h), h)
      assert.ok(!/\bundefined\b|\bnull\b|\[object Object\]/.test(md), md)
    }
  })

  it('MCP config snippet is valid JSON pointing at the published CLI', () => {
    assert.deepEqual(JSON.parse(KOVO_MCP_CONFIG_SNIPPET), { mcpServers: { kovo: { command: 'npx', args: ['-y', '@kovo-sh/cli', 'mcp'] } } })
  })
})
