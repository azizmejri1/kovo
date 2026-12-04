/**
 * @kernel
 * C8-S1 (R3-05) — pure `TypedOutcome` ADT (`src/server/kernel/support/typed-outcome.ts`).
 *
 * Pins (1) the wire fold table, (2) exhaustive legacy-equivalence of every rebound kernel predicate against the raw
 * status sets it replaced over every integer / absent / non-finite status (so zero parity verdicts can flip; fractional
 * non-HTTP statuses fold fail-closed), (3) envelope refinement of 2xx contradictions and its
 * status-equivalent view, (4) the trust boundary: the kernel re-folds from raw wire fields and ignores any
 * caller-supplied outcome tag, and (5) structured (token, not prose) unauthenticated-vs-forbidden classification.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { scanStatusLiterals } from '../scripts/check-status-literals.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { isHttp2xx, isHttpAuthDenied, isHttpDeniedOrNotFound, isNotFoundOutcome } from '../src/server/kernel/fact-graph/predicates.ts'
import { isSuccessStatus } from '../src/server/kernel/floor/recipe-verdicts.ts'
import {
  foldOutcome, foldStatus, isUnauthenticatedDenialReason, outcomeHttpStatus, outcomeIsAblationDenial, outcomeIsAuthDenial,
  outcomeIsClientRejection, outcomeIsDeniedOrNotFound, outcomeIsMalformedRefusal, outcomeIsOk, outcomeIsRedirect, outcomeIsRefusalControl,
  type TypedOutcome,
} from '../src/server/kernel/support/typed-outcome.ts'
import { isDeniedControlStatus } from '../src/server/oracle-invariants.ts'
import { DENIAL_CODES } from '../src/server/protocol/codecs/rest.ts'

const GQL = { method: 'POST', pathAndQuery: '/graphql', requestHeaders: { 'content-type': 'application/json' }, requestJson: { query: '{ report { id } }' } }
const gqlDenial = (code: string) => ({ data: { report: null }, errors: [{ message: 'denied', path: ['report'], extensions: { code } }] })

/** Every status shape the kernel can see: integers across and beyond the HTTP range, fractions, non-finite, absent. */
const STATUS_SWEEP: Array<number | null | undefined> = [
  ...Array.from({ length: 700 }, (_, i) => i), -1, -200, 1_000, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, null, undefined,
]
/** Fractional "statuses" are not HTTP statuses (the retired predicates even disagreed on them: `<= 299` vs `< 300`). */
const FRACTIONAL = [199.5, 200.5, 299.5, 300.5, 399.5, 400.5, 401.5, 403.5, 404.5, 499.5, 599.5]

describe('TypedOutcome wire fold', () => {
  test('exact wire kinds', () => {
    const k = (s: number | null) => foldStatus(s)
    assert.deepEqual(k(200), { kind: 'ok', substantive: false, status: 200, source: 'wire' })
    assert.equal(k(204).kind, 'ok')
    assert.equal(k(401).kind, 'unauthenticated')
    assert.equal(k(403).kind, 'forbidden')
    assert.deepEqual(k(404), { kind: 'not_found', gone: false, status: 404, source: 'wire' })
    assert.deepEqual(k(410), { kind: 'not_found', gone: true, status: 410, source: 'wire' })
    assert.deepEqual(k(409), { kind: 'refused', refusal: 'conflict', wellFormed: true, status: 409, source: 'wire' })
    assert.deepEqual(k(412), { kind: 'refused', refusal: 'precondition', wellFormed: true, status: 412, source: 'wire' })
    assert.deepEqual(k(422), { kind: 'refused', refusal: 'validation', wellFormed: true, status: 422, source: 'wire' })
    assert.deepEqual(k(400), { kind: 'refused', refusal: 'validation', wellFormed: false, status: 400, source: 'wire' })
    assert.equal(k(429).kind, 'throttled')
    assert.deepEqual(k(302), { kind: 'redirect', redirect: 'other', status: 302, source: 'wire' })
    assert.equal(k(500).kind, 'error')
    assert.equal(k(503).kind, 'error')
    assert.deepEqual(k(418), { kind: 'ambiguous', band: 'client', status: 418, source: 'wire' })
    assert.deepEqual(k(101), { kind: 'ambiguous', band: 'informational', status: 101, source: 'wire' })
    assert.deepEqual(k(null), { kind: 'ambiguous', band: 'unknown', status: null, source: 'wire' })
    assert.deepEqual(foldStatus(Number.NaN), { kind: 'ambiguous', band: 'unknown', status: null, source: 'wire' })
    assert.equal(k(700).kind, 'ambiguous')
  })

  test('3xx redirect kinds classify by Location: auth sink, canonical same-path, other', () => {
    const r = (location: string, pathAndQuery = '/app/items') =>
      foldOutcome({ status: 302, method: 'GET', pathAndQuery, responseHeaders: { Location: location } }) as Extract<TypedOutcome, { kind: 'redirect' }>
    assert.equal(r('/login?next=/app/items').redirect, 'auth_sink')
    assert.equal(r('https://idp.example.test/oauth2/authorize').redirect, 'auth_sink')
    assert.equal(r('/app/items/').redirect, 'canonical')
    assert.equal(r('https://app.example.test/app/items').redirect, 'canonical')
    assert.equal(r('/app/other').redirect, 'other')
    assert.equal(r('').redirect, 'other')
    assert.equal(foldOutcome({ status: 301, responseHeaders: { location: '/x/' } }).kind, 'redirect')
  })
})

describe('legacy-equivalence: rebound kernel predicates preserve the exact retired status sets', () => {
  const num = (s: number | null | undefined): s is number => typeof s === 'number'
  const legacy = {
    is2xx: (s: number | null | undefined) => num(s) && s >= 200 && s <= 299,
    authDenied: (s: number | null | undefined) => s === 401 || s === 403,
    deniedOrNotFound: (s: number | null | undefined) => s === 401 || s === 403 || s === 404,
    notFound: (s: number | null | undefined) => s === 404 || s === 410,
    refusalControl: (s: number | null | undefined) => num(s) && new Set([403, 409, 422, 429]).has(s),
    malformed: (s: number | null | undefined) => s === 400,
    ablation: (s: number | null | undefined) => num(s) && new Set([401, 403, 404, 409, 412, 422]).has(s),
    finishing: (s: number | null | undefined) => s !== null && s !== undefined && s >= 400 && s < 500,
    bounced: (s: number | null | undefined) => s !== null && s !== undefined && s >= 300 && s < 400,
    stateDeltaGate: (s: number | null | undefined) => s !== null && s !== undefined && s < 500 && s >= 400,
  }
  for (const s of STATUS_SWEEP) {
    test(`status ${String(s)}`, () => {
      const o = foldStatus(s)
      assert.equal(isHttp2xx(s), legacy.is2xx(s), 'isHttp2xx')
      assert.equal(outcomeIsOk(o), legacy.is2xx(s), 'outcomeIsOk')
      assert.equal(isSuccessStatus(s ?? null), legacy.is2xx(s), 'recipe isSuccessStatus')
      assert.equal(isHttpAuthDenied(s), legacy.authDenied(s), 'isHttpAuthDenied')
      assert.equal(outcomeIsAuthDenial(o), legacy.authDenied(s), 'outcomeIsAuthDenial')
      assert.equal(isHttpDeniedOrNotFound(s), legacy.deniedOrNotFound(s), 'isHttpDeniedOrNotFound')
      assert.equal(isDeniedControlStatus(s ?? null), legacy.deniedOrNotFound(s), 'isDeniedControlStatus')
      assert.equal(outcomeIsDeniedOrNotFound(o), legacy.deniedOrNotFound(s), 'outcomeIsDeniedOrNotFound')
      assert.equal(o.kind === 'not_found', legacy.notFound(s), 'not_found kind')
      assert.equal(outcomeIsRefusalControl(o), legacy.refusalControl(s), 'REFUSAL_CONTROL_STATUSES')
      assert.equal(outcomeIsMalformedRefusal(o), legacy.malformed(s), 'identical-body 400 refusal')
      assert.equal(outcomeIsAblationDenial(o), legacy.ablation(s), 'ABL_DENIED')
      assert.equal(outcomeIsClientRejection(o), legacy.finishing(s), 'statusDifferential finishing / 4xx band')
      assert.equal(outcomeIsClientRejection(o), legacy.stateDeltaGate(s), 'detectHttpChainDifferential state_delta 4xx gate')
      assert.equal(outcomeIsRedirect(o), legacy.bounced(s), 'detectHttpChainDifferential bounced')
      assert.equal(outcomeHttpStatus(o), typeof s === 'number' && Number.isFinite(s) ? s : null, 'wire outcomes keep their wire status')
    })
  }
  test('fractional statuses fold fail-closed to ambiguous (no success, denial, refusal or redirect predicate holds)', () => {
    for (const s of FRACTIONAL) {
      const o = foldStatus(s)
      assert.deepEqual(o, { kind: 'ambiguous', band: 'unknown', status: null, source: 'wire' }, String(s))
      const preds = [outcomeIsOk, outcomeIsAuthDenial, outcomeIsDeniedOrNotFound, outcomeIsRefusalControl, outcomeIsMalformedRefusal,
        outcomeIsAblationDenial, outcomeIsClientRejection, outcomeIsRedirect]
      assert.deepEqual(preds.filter(p => p(o)).map(p => p.name), [], String(s))
    }
  })
  test('fact-graph isNotFoundOutcome keeps 404/410 on the wire', () => {
    const g = buildEvidenceFactGraph({ exchanges: [404, 410, 403].map((status, i) => ({ exchangeId: `e${i}`, seq: i, method: 'GET', pathAndQuery: '/x', status })) })
    assert.deepEqual(g.exchanges.map(isNotFoundOutcome), [true, true, false])
  })
})

describe('envelope refinement (2xx contradictions only)', () => {
  test('GraphQL 200 typed denial folds to unauthenticated / forbidden with 401/403 equivalents', () => {
    const unauth = foldOutcome({ ...GQL, status: 200, responseJson: gqlDenial('UNAUTHENTICATED') })
    assert.deepEqual(unauth, { kind: 'unauthenticated', status: 200, source: 'envelope' })
    assert.equal(outcomeHttpStatus(unauth), 401)
    const forb = foldOutcome({ ...GQL, status: 200, responseJson: gqlDenial('FORBIDDEN') })
    assert.deepEqual(forb, { kind: 'forbidden', status: 200, source: 'envelope' })
    assert.equal(outcomeHttpStatus(forb), 403)
    assert.equal(outcomeIsOk(forb), false)
  })

  test('envelope not_found / invalid / error map to 404 / 400 / 500 equivalents', () => {
    const nf = foldOutcome({ ...GQL, status: 200, responseJson: gqlDenial('NOT_FOUND') })
    assert.equal(nf.kind, 'not_found'); assert.equal(outcomeHttpStatus(nf), 404)
    const inv = foldOutcome({ ...GQL, status: 200, responseJson: gqlDenial('BAD_USER_INPUT') })
    assert.equal(inv.kind, 'refused'); assert.equal(outcomeHttpStatus(inv), 400)
    const err = foldOutcome({ ...GQL, status: 200, responseBody: 'not json' })
    assert.equal(err.kind, 'error'); assert.equal(outcomeHttpStatus(err), 500)
  })

  test('non-2xx never re-labelled by the envelope; envelope:false folds the wire only', () => {
    assert.deepEqual(foldOutcome({ ...GQL, status: 500, responseJson: gqlDenial('FORBIDDEN') }), { kind: 'error', status: 500, source: 'wire' })
    assert.equal(foldOutcome({ ...GQL, status: 200, responseJson: gqlDenial('FORBIDDEN') }, { envelope: false }).kind, 'ok')
  })

  test('substantive ok and REST error envelopes', () => {
    const ok = foldOutcome({ ...GQL, status: 200, responseJson: { data: { report: { id: 'r1' } } } })
    assert.deepEqual(ok, { kind: 'ok', substantive: true, status: 200, source: 'wire' })
    const rest = foldOutcome({ method: 'GET', pathAndQuery: '/api/me', status: 200, responseJson: { ok: false, error: { code: 'FORBIDDEN' } } })
    assert.equal(rest.kind, 'forbidden')
  })
})

describe('trust boundary: re-fold from raw, never a caller-supplied tag', () => {
  test('a forged ok/denied tag on the input is ignored', () => {
    const forgedOk = { ...GQL, status: 200, responseJson: gqlDenial('FORBIDDEN'), semanticOutcome: 'ok', outcome: 'ok', kind: 'ok' }
    assert.equal(foldOutcome(forgedOk).kind, 'forbidden')
    const forgedDenied = { method: 'GET', pathAndQuery: '/api/items/1', status: 200, responseJson: { id: 1, name: 'n' }, semanticOutcome: 'denied' }
    assert.equal(foldOutcome(forgedDenied).kind, 'ok')
  })

  test('FactExchange folds from its raw fields (semanticOutcome is not consulted)', () => {
    const g = buildEvidenceFactGraph({ exchanges: [{ exchangeId: 'g1', seq: 1, ...GQL, status: 200, responseJson: gqlDenial('FORBIDDEN') }] })
    const ex = g.exchanges[0]!
    assert.equal(foldOutcome(ex).kind, 'forbidden')
    const forged: typeof ex = { ...ex, semanticOutcome: 'ok' }
    assert.equal(foldOutcome(forged).kind, 'forbidden')
  })

  test('fold is pure and total over junk input', () => {
    for (const status of STATUS_SWEEP) {
      const a = foldOutcome({ status, method: 'POST', pathAndQuery: '%zz', responseBody: '{"', responseHeaders: { location: 'http://[' } })
      const b = foldOutcome({ status, method: 'POST', pathAndQuery: '%zz', responseBody: '{"', responseHeaders: { location: 'http://[' } })
      assert.deepEqual(a, b)
    }
  })
})

describe('structured unauthenticated-vs-forbidden denial reasons', () => {
  /** The retired prose heuristic, kept here ONLY as a parity oracle over codec-producible reasons. */
  const RETIRED = /UNAUTHENTICATED|UNAUTHORI[SZ]ED|LOGIN|AUTH_REQUIRED|_401|auth_redirect/i
  const CODEC_REASONS = [
    'UNAUTHENTICATED', 'UNAUTHORIZED', 'UNAUTHORISED', 'FORBIDDEN', 'ACCESS_DENIED', 'PERMISSION_DENIED', 'NOT_AUTHORIZED', 'NOT_AUTHENTICATED',
    'AUTH_REQUIRED', 'AUTHENTICATION_REQUIRED', 'LOGIN_REQUIRED', 'INSUFFICIENT_PERMISSIONS', 'SESSION_EXPIRED',
    'http_401', 'http_403', 'code_401', 'code_403', 'status_401', 'status_403', 'trpc_-32001', 'trpc_-32003', 'auth_redirect', 'rsc_auth_denial',
    'message', 'graphql_error', 'rpc_error', 'ws_error', 'envelope', 'unauthorized', 'auth.login', 'error:forbidden', '',
  ]
  /**
   * R3-05 review (c8-s1-kernel-outcome-20261204): codec denial codes that mean "not authenticated" which the retired regex
   * mis-read as `forbidden` (403). A dead/absent-session control is no authorization boundary — these fold `unauthenticated`.
   */
  const HARDENED_UNAUTH = new Set(['NOT_AUTHENTICATED', 'AUTHENTICATION_REQUIRED', 'SESSION_EXPIRED'])
  for (const reason of CODEC_REASONS) {
    test(`reason ${reason || '(empty)'} matches the retired 401/403 split (hardened authN codes read 401)`, () => {
      assert.equal(isUnauthenticatedDenialReason(reason), HARDENED_UNAUTH.has(reason) || RETIRED.test(reason))
    })
  }
  /** Explicit partition of EVERY codec denial code: a new code must be classified here deliberately (no silent 403 drift). */
  const UNAUTH_CODES = ['UNAUTHENTICATED', 'UNAUTHORIZED', 'UNAUTHORISED', 'NOT_AUTHENTICATED', 'AUTH_REQUIRED', 'AUTHENTICATION_REQUIRED', 'LOGIN_REQUIRED', 'SESSION_EXPIRED']
  const FORBIDDEN_CODES = ['FORBIDDEN', 'ACCESS_DENIED', 'PERMISSION_DENIED', 'NOT_AUTHORIZED', 'INSUFFICIENT_PERMISSIONS']
  test('every codec DENIAL_CODES entry is partitioned unauthenticated|forbidden, in every spelling and through the envelope fold', () => {
    assert.deepEqual([...DENIAL_CODES].sort(), [...UNAUTH_CODES, ...FORBIDDEN_CODES].sort(), 'codec DENIAL_CODES drifted: partition the new code here')
    for (const code of DENIAL_CODES) {
      const unauth = UNAUTH_CODES.includes(code)
      for (const spelling of [code, code.replace(/_/g, ' '), code.replace(/_/g, '-'), code.toLowerCase()]) {
        assert.equal(isUnauthenticatedDenialReason(spelling.toUpperCase()), unauth, `reason ${spelling}`)
        const o = foldOutcome({ status: 200, ...GQL, responseJson: gqlDenial(spelling) })
        assert.equal(o.kind, unauth ? 'unauthenticated' : 'forbidden', `envelope code ${spelling}`)
        assert.equal(outcomeHttpStatus(o), unauth ? 401 : 403, `envelope code ${spelling} status view`)
      }
    }
  })
  test('null / undefined reasons are forbidden, not unauthenticated', () => {
    assert.equal(isUnauthenticatedDenialReason(undefined), false)
    assert.equal(isUnauthenticatedDenialReason(null), false)
  })
})

describe('static guards', () => {
  test('no confirmation-kernel file calls the caller-trusting semanticHttpStatus status view (one authoritative fold)', () => {
    const manifest = JSON.parse(readFileSync('scripts/kernel-manifest.json', 'utf8')) as { files: Array<string | { file: string }> }
    const files = manifest.files.map(f => (typeof f === 'string' ? f : f.file))
    assert.ok(files.includes('src/server/kernel/support/typed-outcome.ts'), 'typed-outcome.ts must be a kernel-manifest file')
    const offenders = files.filter(f => f !== 'src/server/protocol/operation-ir.ts' && f.endsWith('.ts'))
      .filter(f => readFileSync(f, 'utf8').includes('semanticHttpStatus'))
    assert.deepEqual(offenders, [])
  })

  test('check-status-literals counts raw status compares / sets / cases and ignores non-status literals', () => {
    const src = [
      'const a = step.status === 404', 'const b = rawSt >= 200', 'const c = new Set([401, 403])', 'switch (status) { case 409: break }',
      'const d = count === 404', 'const e = [1, 2]', 'const f = foldStatus(st)', 'const g = [200]',
    ].join('\n')
    assert.deepEqual(scanStatusLiterals('x.ts', src).map(h => `${h.line}:${h.rule}`), ['1:status-compare', '2:status-compare', '3:status-set', '4:status-case'])
  })
})
