/**
 * Cross-surface secret redaction parity (stream 16).
 *
 * One synthetic adversarial secret vector is pushed through EVERY user-facing surface that can carry finding / proof /
 * exchange text out of Kovo:
 *   1. server redactor (`redactForExport`, `redactHeaders`, `redactJsonValueForExport`) + the browser-safe shared module;
 *   2. SARIF 2.1.0 export (`buildSarifLog`);
 *   3. v9 kernel narratives (`composeKernelFindingNarrative`, `brokerExchangeRowInput`) and corroborated copy
 *      (`corroboratedFindingCopy`, `corroboratedProofFields`);
 *   4. UI proof model (`redactSecretText`, `redactPromptText`, `redactHeaders`, `buildFindingFixPrompt`) and the
 *      cURL clipboard pipeline (`formatExchangeAsCurl` over a server-stored exchange + UI-redacted headers);
 *   5. report summary (`reportHighlights().priority.label`);
 *   6. CLI / MCP (`packages/cli/src/fix-prompt.mjs`: `redactText`, `findingDetail`, `formatFixPrompt`).
 * Each surface must emit ZERO raw secret substrings while benign values stay readable.
 *
 * Write-time contract (0. below): `redact()` — which `recordExchange()` applies to `broker_exchanges` — must KEEP
 * signed-URL query parameters (`X-Amz-Signature`, `X-Goog-Signature`, `X-Amz-Credential`, `sig`, `key`, …) verbatim,
 * because the `signed_url_mint` confirmation oracle reads the minted signature from the stored response body. Those
 * params are scrubbed only on the way OUT (`redactForExport*`, shared module, SARIF, narratives, UI, cURL, CLI).
 *
 * Every fake credential below is assembled at runtime from obviously synthetic `kovoTEST…` parts so repository
 * secret scanners never see a credential-shaped literal.
 */
import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import type { Finding, ReportBody } from '../src/domain.ts'
import { formatExchangeAsCurl } from '../src/components/curl-parser.ts'
import {
  buildFindingFixPrompt,
  redactHeaders as uiRedactHeaders,
  redactPromptText,
  redactSecretText,
} from '../src/components/run/views/finding-proof-model.ts'
import { reportHighlights } from '../src/report-summary.ts'
import { redactCredentialHeaders, redactCredentialText } from '../src/secret-redaction.ts'
import {
  redact, redactForExport, redactHeaders, redactJsonValue, redactJsonValueForExport, redactProofReceiptDisplayText, redactSignedUrlQueryParams,
} from '../src/server/redact.ts'
import { buildSarifLog } from '../src/server/sarif-export.ts'
import { corroboratedFindingCopy, corroboratedProofFields } from '../src/server/engine/corroborated-finding-copy.ts'
import { brokerExchangeRowInput, composeKernelFindingNarrative } from '../src/server/engine/finding-narrative.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

interface CliFixPrompt {
  redactText: (value: unknown, opts?: { max?: number }) => string
  redactHeaders: (headers: unknown) => Record<string, string>
  findingDetail: (finding: unknown, runData: unknown, runId: string) => Record<string, unknown>
  formatFixPrompt: (detail: unknown) => string
}
// Dynamic file-URL import: the zero-dependency .mjs CLI package ships no type declarations.
const cli = await import(pathToFileURL(join(ROOT, 'packages/cli/src/fix-prompt.mjs')).href) as CliFixPrompt

// ---------------------------------------------------------------- synthetic adversarial vector

const T = 'kovoTEST'
const S = {
  bearer: `${T}bearer0a1b2c3d4e5f6g7h8`,
  basic: Buffer.from(`${T}user:${T}pass91`).toString('base64'),
  cookie: `${T}cookieSess0a1b2c3d4e5`,
  setCookie: `${T}setCookie0a1b2c3d4e5`,
  apiKeyHeader: `${T}apiKeyHdr0a1b2c3d4e5`,
  amzSigHeader: `${T}amzSigHdr0a1b2c3d4e5`,
  googSigHeader: `${T}googSigHdr0a1b2c3d4e5`,
  amzCred: `${T}AMZCRED0a1b2c3d4e5`,
  amzSigQuery: `${T}amzSigQry0a1b2c3d4e5`,
  googSigQuery: `${T}googSigQry0a1b2c3d4e5`,
  sigQuery: `${T}sigQry0a1b2c3d4e5`,
  keyQuery: `${T}keyQry0a1b2c3d4e5`,
  accessToken: `${T}accessTok0a1b2c3d4e5`,
  stripe: ['sk', 'live', `${T}0a1b2c3d4e5f6g7h8`].join('_'),
  githubPat: ['github', 'pat', `11${T}0a1b2c3d4e5f6g7h8_i9j0k1l2m3n4`].join('_'),
  ghp: ['ghp', `${T}0a1b2c3d4e5f6g7h8i9j0k1`].join('_'),
  aws: `AKIA${'KOVOTEST01234567'}`,
  google: `AIza${`Sy${T}0a1b2c3d4e5f6g7h8i9j0k1l2m3n4`.slice(0, 35)}`,
  jwt: ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJrb3ZvLXRlc3QifQ', `${T}jwtSig0a1b2c3`].join('.'),
  pemBody: `MIIE${T}pemBody0a1b2c3d4e5f6g7h8`,
} as const
assert.equal(S.google.length, 39, 'synthetic Google key keeps the real 39-char shape')

const PEM = [`-----BEGIN RSA PRIVATE KEY-----`, S.pemBody, `-----END RSA PRIVATE KEY-----`].join('\n')
const SIGNED_PATH = `/upload/report.zip?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=${S.amzCred}&X-Amz-Signature=${S.amzSigQuery}`
  + `&X-Goog-Signature=${S.googSigQuery}&Signature=${S.sigQuery}&key=${S.keyQuery}&access_token=${S.accessToken}&page=2&limit=20`
const HEADERS: Record<string, string> = {
  Authorization: `Bearer ${S.bearer}`,
  'Proxy-Authorization': `Basic ${S.basic}`,
  Cookie: `session=${S.cookie}`,
  'Set-Cookie': `sid=${S.setCookie}; HttpOnly`,
  'X-Api-Key': S.apiKeyHeader,
  'X-Amz-Signature': S.amzSigHeader,
  'X-Goog-Signature': S.googSigHeader,
  'Content-Type': 'application/json',
}
const VECTOR = [
  `POST https://storage.example.test${SIGNED_PATH}`,
  ...Object.entries(HEADERS).map(([k, v]) => `${k}: ${v}`),
  `Stripe ${S.stripe} · PAT ${S.githubPat} · GitHub ${S.ghp} · AWS ${S.aws} · Google ${S.google}`,
  `Leaked JWT ${S.jwt} in the response.`,
  `{"password":"${T}pw0a1b2c3","client_secret":"${T}cs0a1b2c3","note":"ok"}`,
  PEM,
  'Benign: GET /api/v1/items/42?page=2&limit=20&key_count=5&signature_algorithm=RS256 (primary_key, monkey)',
].join('\n')

const RAW_SECRETS: readonly string[] = [...Object.values(S), `${T}pw0a1b2c3`, `${T}cs0a1b2c3`]
const BENIGN: readonly string[] = ['/api/v1/items/42', 'page=2', 'limit=20', 'key_count=5', 'signature_algorithm=RS256', 'primary_key', 'monkey']

/** Signed-URL query values that write-time `redact()` must preserve for the `signed_url_mint` oracle. */
const SIGNED_URL_QUERY_SECRETS: readonly string[] = [S.amzCred, S.amzSigQuery, S.googSigQuery, S.sigQuery, S.keyQuery]

function assertNoSecrets(surface: string, value: unknown, allowed: readonly string[] = []): string {
  const text = typeof value === 'string' ? value : JSON.stringify(value)
  for (const secret of RAW_SECRETS) {
    if (allowed.includes(secret)) continue
    assert.equal(text.includes(secret), false, `${surface} leaked a raw secret (${secret.slice(0, 12)}…)`)
  }
  // The `kovoTEST` marker is embedded in every fake secret: any survivor is a partial leak.
  const residue = allowed.reduce((t, a) => t.replaceAll(a, ''), text)
  assert.equal(/kovoTEST|KOVOTEST/.test(residue), false, `${surface} leaked a partial secret: ${residue.match(/.{0,40}(?:kovoTEST|KOVOTEST).{0,20}/)?.[0]}`)
  return text
}

function assertBenignIntact(surface: string, text: string, benign: readonly string[] = BENIGN): void {
  for (const b of benign) assert.ok(text.includes(b), `${surface} must keep benign value ${b}`)
}

// ---------------------------------------------------------------- surfaces

describe('redaction parity: one adversarial vector, every surface', () => {
  it('0. write-time redact() keeps signed-URL query params for the signed_url_mint oracle; everything else is scrubbed', () => {
    const stored = redact(VECTOR)
    for (const sig of SIGNED_URL_QUERY_SECRETS) assert.ok(stored.includes(sig), `write-time redact must preserve signed-URL param (${sig.slice(0, 12)}…)`)
    assertBenignIntact('redact', assertNoSecrets('redact', stored, SIGNED_URL_QUERY_SECRETS))
    assert.equal(redact(redact(VECTOR)), stored, 'write-time redaction is idempotent')
    // A minted presigned URL inside a stored JSON response body survives byte-for-byte.
    const minted = JSON.stringify({ uploadUrl: `https://bucket.s3.example.test${SIGNED_PATH.replace(/&access_token=[^&]+/, '')}`, expiresIn: 900 })
    assert.equal(redact(minted), minted)
    const row = brokerExchangeRowInput({ exchangeId: 'gx-0', origin: 'https://storage.example.test', method: 'POST', pathAndQuery: '/presign', status: 200, body: minted })
    assert.equal(row.body, minted, 'recordExchange input keeps the minted signature for the oracle')
    // The same stored text is fully scrubbed on every way out.
    assertBenignIntact('redactSignedUrlQueryParams(redact)', assertNoSecrets('redactSignedUrlQueryParams(redact)', redactSignedUrlQueryParams(stored)))
    assert.equal(redactForExport(stored), redactForExport(VECTOR), 'export redaction of stored text equals export redaction of the raw text')
    // Opaque capability handles and the anon probe sentinel stay readable on export.
    assert.equal(redactSignedUrlQueryParams('/x?token=cap:cap7&sig=[redacted]&token=kovo-invalid-probe'), '/x?token=cap:cap7&sig=[redacted]&token=kovo-invalid-probe')
    assert.deepEqual(redactJsonValue({ url: SIGNED_PATH }).url.includes(S.amzSigQuery), true, 'write-time JSON redaction preserves signed-URL params')
  })

  it('1. shared browser-safe module + server redactForExport / redactHeaders / redactJsonValueForExport', () => {
    assertBenignIntact('redactCredentialText', assertNoSecrets('redactCredentialText', redactCredentialText(VECTOR)))
    assertBenignIntact('redactForExport', assertNoSecrets('redactForExport', redactForExport(VECTOR)))
    assertNoSecrets('redactCredentialHeaders', redactCredentialHeaders(HEADERS))
    const headers = assertNoSecrets('redactHeaders', redactHeaders(HEADERS))
    assert.ok(headers.includes('application/json'), 'non-sensitive header values survive')
    const json = assertNoSecrets('redactJsonValueForExport', redactJsonValueForExport({ url: `https://storage.example.test${SIGNED_PATH}`, headers: HEADERS, note: VECTOR, items: '/api/v1/items/42' }))
    assertBenignIntact('redactJsonValueForExport', json, ['/api/v1/items/42', 'page=2', 'limit=20'])
    // Idempotent: a second pass is a no-op.
    assert.equal(redactForExport(redactForExport(VECTOR)), redactForExport(VECTOR))
    assert.equal(redactCredentialText(redactCredentialText(VECTOR)), redactCredentialText(VECTOR))
  })

  it('1b. stored proof receipts: display text scrubbed, replay-critical fields untouched', () => {
    const proof = {
      verdict: 'confirmed',
      receipt: {
        receipt: { claimedDelta: `token leak ${S.jwt}`, target: { origin: 'https://api.example.test', pathAndQuery: '/api/v1/items/42' }, exchangeIds: ['ex-1'] },
        verification: { confirmed: true, rule: 'r', reason: VECTOR, observed: `{"access_token":"${S.accessToken}"}`, expected: 'denied' },
        compiledPredicate: { steps: [{ id: 'ex-1', headers: { Authorization: '[persona:user_a:secret]' } }] },
      },
    }
    const out = redactProofReceiptDisplayText(proof)
    assertNoSecrets('redactProofReceiptDisplayText', out)
    assert.deepEqual(out.receipt.compiledPredicate, proof.receipt.compiledPredicate, 'compiled Verify Fix predicate is replayed verbatim')
    assert.deepEqual(out.receipt.receipt.target, proof.receipt.receipt.target)
    assert.equal(redactProofReceiptDisplayText(null), null)
  })

  it('2. SARIF 2.1.0 export (message, endpoint, logical locations, snippets)', () => {
    const finding = {
      id: 'f-1', origin: 'https://api.example.test', title: `Signed URL leak ${S.stripe}`, status: 'confirmed', severity: 'high',
      reason: VECTOR, impact: `Attacker replays Authorization: Bearer ${S.bearer}`, remediation: `Rotate ${S.githubPat} and ${S.aws}.`,
      evidenceIds: [], scopeRevision: 1, verificationTier: 'runtime_confirmed', endpoint: SIGNED_PATH,
      codeLocations: [{ repo: 'acme/api', file: 'src/upload.ts', startLine: 3, endLine: 4, snippet: `const key = '${S.google}'\n${PEM}` }],
    }
    const sarif = buildSarifLog({
      runId: 'run-1', reportVersion: 1, goal: 'parity', capabilityTier: 2, scopeRevision: 1, goalRevision: 1,
      approvedOrigins: ['https://api.example.test'], findings: [finding as never],
    })
    const text = assertNoSecrets('buildSarifLog', sarif)
    assert.ok(text.includes('page=2') && text.includes('limit=20'), 'benign query params survive SARIF export')
  })

  it('3. v9 kernel narrative, replayed exchange rows, and corroborated copy / proof fields', () => {
    const story = composeKernelFindingNarrative({
      vulnClass: 'bola',
      attribution: { label: `object access via ${S.stripe}`, impact: `Impact: Cookie: session=${S.cookie}`, remediation: `Revoke ${S.ghp}; Authorization: Bearer ${S.bearer}` },
      method: 'GET', path: `/api/v1/items/${S.jwt}?access_token=${S.accessToken}`,
      hopActors: ['user_a', 'user_b'], hopCount: 2,
    })
    assertNoSecrets('composeKernelFindingNarrative', story)

    const row = brokerExchangeRowInput({
      exchangeId: 'gx-1', origin: 'https://storage.example.test', method: 'post', pathAndQuery: SIGNED_PATH, status: 200,
      requestHeaders: HEADERS, responseHeaders: { 'Set-Cookie': `sid=${S.setCookie}`, 'X-Debug': S.jwt }, body: VECTOR,
    })
    // Write-time row (`recordExchange` input): signed-URL params kept for the oracle, every other credential scrubbed.
    const rowText = assertNoSecrets('brokerExchangeRowInput', row, SIGNED_URL_QUERY_SECRETS)
    assert.ok(row.pathAndQuery.startsWith('/upload/report.zip?') && rowText.includes('page=2'), 'route and benign params survive')
    assert.ok(row.pathAndQuery.includes(`X-Amz-Signature=${S.amzSigQuery}`), 'stored path keeps the signature for the oracle')

    const evidence = { provider: 's3', bucket: `uploads-${S.stripe}`, objectKey: `u/1.zip?X-Amz-Signature=${S.amzSigQuery}`, handlerFile: 'src/upload.ts', status: 200 }
    assertNoSecrets('corroboratedFindingCopy', corroboratedFindingCopy({ oracleId: 'signed_url_upload_policy', title: 't', method: 'POST', path: SIGNED_PATH, evidence }))
    const fields = corroboratedProofFields('signed_url_upload_policy', evidence)
    assertNoSecrets('corroboratedProofFields', fields)
    assert.equal(fields.handlerFile, 'src/upload.ts')
    assertNoSecrets('corroboratedProofFields(fallback)', corroboratedProofFields('unknown_oracle', { note: VECTOR, token: S.accessToken }))
  })

  it('4. UI proof model: free text, prompt text, header maps, fix prompt, cURL clipboard pipeline', () => {
    assertBenignIntact('redactSecretText', assertNoSecrets('redactSecretText', redactSecretText(VECTOR)))
    assertNoSecrets('redactPromptText', redactPromptText(VECTOR))
    assert.equal(redactPromptText(redactPromptText(VECTOR)), redactPromptText(VECTOR), 'prompt redaction is idempotent')
    assert.equal(redactSecretText('Use Bearer authentication; Basic Authentication is disabled. Token expiry.'), 'Use Bearer authentication; Basic Authentication is disabled. Token expiry.', 'prose survives')
    assertNoSecrets('ui redactHeaders', uiRedactHeaders(HEADERS))
    assert.equal(uiRedactHeaders({ 'X-Amz-Signature': S.amzSigHeader }, true)['X-Amz-Signature'], S.amzSigHeader, 'explicit reveal is honored')

    const curl = [`curl -i -X POST 'https://storage.example.test${SIGNED_PATH}'`, ...Object.entries(HEADERS).map(([k, v]) => `  -H '${k}: ${v}'`), `  --data-raw '${VECTOR.split('\n').find(l => l.startsWith('{"password"'))}'`].join(' \\\n')
    const prompt = buildFindingFixPrompt(
      { id: 'f-1', title: `Signed URL leak ${S.stripe}`, reason: VECTOR, impact: `Bearer ${S.bearer}`, remediation: `Rotate ${S.githubPat}`, origin: 'https://storage.example.test', severity: 'high', cwe: 'CWE-284', status: 'confirmed' },
      { curl, claimedImpact: `token ${S.jwt}` },
    )
    assertNoSecrets('buildFindingFixPrompt', prompt)

    // `redactedCurlFor`: server-stored exchange (signed-URL params kept at write) + UI-redacted request headers;
    // `formatExchangeAsCurl` scrubs the signed-URL params on the way to the clipboard.
    const stored = brokerExchangeRowInput({ exchangeId: 'gx-2', origin: 'https://storage.example.test', method: 'POST', pathAndQuery: redact(SIGNED_PATH), status: 200, requestHeaders: HEADERS })
    assert.ok(stored.pathAndQuery.includes(S.amzSigQuery), 'stored exchange keeps the signature')
    const clip = formatExchangeAsCurl({ method: stored.method, origin: stored.origin, pathAndQuery: stored.pathAndQuery, reqHeaders: uiRedactHeaders(HEADERS), personaHandle: 'user_a' })
    assert.ok(assertNoSecrets('redactedCurlFor pipeline', clip).includes('page=2'))
  })

  it('5. report summary priority label', () => {
    const base: Omit<Finding, 'id' | 'title'> = { origin: 'https://api.example.test', status: 'confirmed', severity: 'critical', reason: 'r', remediation: 'fix', evidenceIds: [], scopeRevision: 1, verificationTier: 'runtime_confirmed' }
    const body = (findings: Finding[]) => ({ goal: 'g', capabilityTier: 2, scopeRevision: 1, goalRevision: 1, scope: [{ id: 'a', origin: base.origin, source: 'seed', thirdParty: false }], findings, coverage: [], gaps: [] }) as unknown as ReportBody
    const one = reportHighlights(body([{ ...base, id: 'f-1', title: `Token ${S.jwt} accepted via ?access_token=${S.accessToken}` }]))
    assert.ok(one.priority)
    assertNoSecrets('reportHighlights.priority.label (single)', one.priority.label)
    const many = reportHighlights(body([
      { ...base, id: 'f-1', title: `Key ${S.stripe} exposed` },
      { ...base, id: 'f-2', title: 'Second critical' },
    ]))
    assertNoSecrets('reportHighlights.priority.label (shared)', many.priority!.label)
    assert.equal(reportHighlights(body([{ ...base, id: 'f-3', title: 'Missing authentication on GET /api/v1/items/42' }])).priority!.label, 'Missing authentication on GET /api/v1/items/42')
  })

  it('6. CLI / MCP fix prompt (zero-dependency fix-prompt.mjs)', () => {
    assertBenignIntact('cli redactText', assertNoSecrets('cli redactText', cli.redactText(VECTOR, { max: 1e6 })), ['/api/v1/items/42', 'page=2', 'limit=20'])
    assertNoSecrets('cli redactHeaders', cli.redactHeaders(HEADERS))
    // Idempotent: the final whole-document pass must not mangle existing placeholders (`[redacted]]`).
    const once = cli.redactText(VECTOR, { max: 1e6 })
    assert.equal(cli.redactText(once, { max: 1e6 }), once)
    assert.equal(cli.redactText("-H 'Cookie: [persona:user_a:secret]' ?token=[redacted]"), "-H 'Cookie: [persona:user_a:secret]' ?token=[redacted]")
    const finding = {
      id: 'f-1', title: `Signed URL leak ${S.stripe}`, status: 'confirmed', severity: 'high', origin: 'https://storage.example.test',
      reason: VECTOR, impact: `Bearer ${S.bearer}`, remediation: `Rotate ${S.githubPat}.`, verification: `Replayed with ${S.jwt}`,
      category: 'upload-storage', exchangeIds: ['ex-1'], replaySpecId: 'rs-1',
      codeLocations: [{ repo: 'acme/api', file: 'src/upload.ts', startLine: 3, endLine: 3, snippet: `const k = '${S.google}'` }],
    }
    const spec = {
      id: 'rs-1', findingId: 'f-1',
      spec: { steps: [{ id: 'probe', role: 'probe', request: { origin: 'https://storage.example.test', method: 'POST', pathAndQuery: `/reset/${S.jwt}?X-Amz-Signature=${S.amzSigQuery}`, headers: HEADERS, jsonBody: { password: `${T}pw0a1b2c3`, note: S.ghp } } }] },
      proofReceipt: {
        receipt: { target: { method: 'POST', origin: 'https://storage.example.test', pathAndQuery: `/t/${S.jwt}` } },
        verification: { confirmed: true, rule: 'r', reason: `observed ${S.aws}`, observed: JSON.stringify({ bucket: S.stripe }) },
        compositeReceipt: { chainId: 'c', hops: [{ hopId: 'h1', target: { method: 'GET', origin: 'https://storage.example.test', pathAndQuery: `/hop/${S.jwt}?sig=${S.sigQuery}` } }] },
        compositeVerification: { confirmed: true, terminalEndpoint: { method: 'GET', origin: 'https://storage.example.test', pathAndQuery: `/end/${S.jwt}` } },
      },
      lastVerificationDiff: { verdict: 'confirmed', assertionSummary: { expected: 'denied', observed: `Cookie: session=${S.cookie}` } },
    }
    const runData = { replaySpecs: [spec], exchangesSummary: [{ id: 'ex-1', method: 'POST', origin: 'https://storage.example.test', pathAndQuery: SIGNED_PATH }] }
    const detail = cli.findingDetail(finding, runData, 'run-1')
    assertNoSecrets('cli findingDetail', detail)
    const md = cli.formatFixPrompt(detail)
    assertNoSecrets('cli formatFixPrompt', md)
    assert.ok(md.includes('# Fix: ') && md.includes('## Reproduce (secrets redacted)'), 'fix prompt structure intact')
  })
})
