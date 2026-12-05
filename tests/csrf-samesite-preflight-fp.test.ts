/**
 * Clean-twin FP guards for the host CSRF choreography's browser-reachability gates:
 *   - a victim session cookie that is `SameSite=Lax` / `Strict` / unspecified (browser default `Lax`) is withheld on
 *     a cross-site write, so a cookie-auth state change never confirms (fails closed before any write);
 *   - `PUT` / `PATCH` / `DELETE` always trigger a CORS preflight, so without an explicit credentialed grant they never
 *     confirm as simple-request CSRF (and the mutating probe is never sent);
 *   - kernel token tags come from what each arm carried on the wire, never constants;
 *   - a genuine `SameSite=None` tokenless `POST` still confirms (TP).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import {
  observeCsrfTokenTags,
  preflightGrantsCredentialedWrite,
} from '../src/server/verify/compiler/non-authz-choreo-primitives.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const SESSION = 'sid=victim-session-42'
const ATTACKER = 'https://attacker.example.invalid'

describe('csrf choreography: SameSite and CORS preflight browser-reachability (0 FP clean twins)', () => {
  let server: ReturnType<typeof createServer>
  let origin = ''
  let seq = 0
  let sent = 0
  const bios = new Map<string, string>()
  const crossOriginWrites: string[] = []

  const sendJson = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const readBio = async (req: IncomingMessage): Promise<string | null> => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const raw = Buffer.concat(chunks).toString('utf8')
    if (String(req.headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded'))
      return new URLSearchParams(raw).get('bio')
    const parsed = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
    return typeof parsed.bio === 'string' ? parsed.bio : null
  }

  // Grants keyed by family: what the server answers to a cross-origin `OPTIONS` preflight.
  const preflightHeaders = (fam: string, reqOrigin: string): Record<string, string> => {
    if (fam === 'cors-patch')
      return {
        'access-control-allow-origin': reqOrigin,
        'access-control-allow-credentials': 'true',
        'access-control-allow-methods': 'PATCH',
        'access-control-allow-headers': 'content-type',
      }
    if (fam === 'cors-post-only')
      return {
        'access-control-allow-origin': reqOrigin,
        'access-control-allow-credentials': 'true',
        'access-control-allow-methods': 'POST',
        'access-control-allow-headers': 'content-type',
      }
    if (fam === 'cors-no-creds')
      return {
        'access-control-allow-origin': reqOrigin,
        'access-control-allow-methods': 'PUT, PATCH, DELETE',
        'access-control-allow-headers': 'content-type',
      }
    if (fam === 'cors-wildcard')
      return {
        'access-control-allow-origin': '*',
        'access-control-allow-credentials': 'true',
        'access-control-allow-methods': '*',
        'access-control-allow-headers': '*',
      }
    return {}
  }

  before(async () => {
    server = createServer(async (req, res) => {
      const url = new URL(req.url ?? '/', origin)
      const [, fam] = url.pathname.split('/')
      if (req.method === 'OPTIONS') {
        res.writeHead(204, preflightHeaders(fam!, String(req.headers.origin ?? '')))
        return res.end()
      }
      if (req.headers.cookie !== SESSION) return sendJson(res, 401, { error: 'unauthenticated' })
      if (req.method === 'GET') return sendJson(res, 200, { name: 'Victim', bio: bios.get(fam!) })
      // Deliberately unprotected: no token, no Origin check — only the browser's own policy can stop the write.
      if (req.headers.origin && req.headers.origin !== origin)
        crossOriginWrites.push(`${fam}:${req.method}`)
      const bio = await readBio(req)
      if (bio !== null) bios.set(fam!, bio)
      return sendJson(res, 200, { name: 'Victim', bio: bios.get(fam!) })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(() => new Promise<void>(resolve => server.close(() => resolve())))

  const transport: LiveChoreographTransport = async req => {
    sent += 1
    const headers: Record<string, string> = { ...req.headers }
    if (req.principalId && req.principalId !== 'anon') headers.cookie = SESSION
    const resp = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const resHeaders: Record<string, string> = {}
    resp.headers.forEach((v, k) => {
      resHeaders[k] = v
    })
    seq += 1
    return {
      exchangeId: `samesite-ex-${seq}`,
      status: resp.status,
      headers: resHeaders,
      bodyText: await resp.text(),
    }
  }

  const verdictFor = async (opts: {
    readonly fam: string
    readonly method: string
    readonly setCookie: string | null
    readonly form?: boolean
  }) => {
    bios.set(opts.fam, 'initial')
    crossOriginWrites.length = 0
    sent = 0
    const log = new HostFactLog()
    const exchangeId = `ex-${opts.fam}-${opts.method}`
    log.recordExchange({
      exchangeId,
      origin,
      method: opts.method,
      pathAndQuery: `/${opts.fam}/account`,
      status: 200,
      requestHeaders: {
        'content-type': opts.form ? 'application/x-www-form-urlencoded' : 'application/json',
        cookie: SESSION,
      },
      responseHeaders: {
        'content-type': 'application/json',
        ...(opts.setCookie ? { 'set-cookie': opts.setCookie } : {}),
      },
      rawRequestBody: opts.form ? 'bio=hi' : JSON.stringify({ bio: 'hi' }),
      rawResponseBody: JSON.stringify({ name: 'Victim', bio: 'hi' }),
      actor: 'victim',
      ambientAuth: 'cookie',
    })
    return verifyNonAuthzFinding({
      oracle: 'csrf',
      factLog: log,
      exchangeIds: [exchangeId],
      transport,
    })
  }

  test('SameSite=Lax / Strict / unspecified / unrecorded session cookie never confirms and sends nothing', async () => {
    const cookies = [
      `${SESSION}; Path=/; SameSite=Lax`,
      `${SESSION}; Path=/; SameSite=Strict; Secure`,
      `${SESSION}; Path=/; HttpOnly`,
      null,
    ]
    for (const setCookie of cookies) {
      for (const form of [false, true]) {
        const v = await verdictFor({ fam: 'lax', method: 'POST', setCookie, form })
        assert.ok(!v.verified, JSON.stringify(v))
        if (v.verified) continue
        assert.equal(v.failureCode, 'csrf_choreography_unavailable')
        assert.match(v.reason ?? '', /csrf_samesite_blocked/)
        assert.equal(sent, 0, 'blocked before any choreography write')
        assert.equal(bios.get('lax'), 'initial')
      }
    }
  })

  test('PUT / PATCH / DELETE without a credentialed preflight grant never confirm and are never sent', async () => {
    const none = `${SESSION}; Path=/; SameSite=None; Secure`
    for (const fam of ['plain', 'cors-post-only', 'cors-no-creds', 'cors-wildcard']) {
      for (const method of ['PUT', 'PATCH', 'DELETE']) {
        for (const form of [false, true]) {
          const v = await verdictFor({ fam, method, setCookie: none, form })
          assert.ok(!v.verified, `${fam} ${method} ${JSON.stringify(v)}`)
          if (v.verified) continue
          assert.equal(v.failureCode, 'csrf_choreography_unavailable')
          assert.match(v.reason ?? '', /csrf_preflight_required/)
          assert.deepEqual(
            crossOriginWrites,
            [],
            `${fam} ${method}: mutating probe must not be sent`,
          )
        }
      }
    }
  })

  test('PATCH with an explicit credentialed preflight grant is browser-reachable (TP); PUT on the same grant is not', async () => {
    const none = `${SESSION}; Path=/; SameSite=None; Secure`
    const patch = await verdictFor({ fam: 'cors-patch', method: 'PATCH', setCookie: none })
    assert.ok(patch.verified && patch.oracleId === 'csrf_bypass', JSON.stringify(patch))
    assert.deepEqual(crossOriginWrites, ['cors-patch:PATCH'])
    const put = await verdictFor({ fam: 'cors-patch', method: 'PUT', setCookie: none })
    assert.ok(
      !put.verified && /csrf_preflight_required/.test(put.reason ?? ''),
      JSON.stringify(put),
    )
  })

  test('genuine SameSite=None tokenless POST still confirms (JSON via text/plain and form)', async () => {
    for (const form of [false, true]) {
      const v = await verdictFor({
        fam: 'vuln',
        method: 'POST',
        setCookie: `${SESSION}; Path=/; SameSite=None; Secure`,
        form,
      })
      assert.ok(v.verified && v.oracleId === 'csrf_bypass', JSON.stringify(v))
      assert.match(bios.get('vuln') ?? '', /^kovo_csrf_[0-9a-f]{16,}$/)
    }
  })

  test('preflight grant requires exact origin, credentials, requested headers, and non-simple method', () => {
    const pf = (headers: Record<string, string>, status = 204) =>
      ({ status, responseHeaders: headers }) as unknown as HostExchangeFact
    const full = {
      'access-control-allow-origin': ATTACKER,
      'access-control-allow-credentials': 'true',
      'access-control-allow-methods': 'PATCH',
      'access-control-allow-headers': 'content-type',
    }
    assert.equal(
      preflightGrantsCredentialedWrite(pf(full), ATTACKER, 'PATCH', ['content-type']),
      true,
    )
    assert.equal(preflightGrantsCredentialedWrite(pf(full), ATTACKER, 'DELETE', []), false)
    assert.equal(
      preflightGrantsCredentialedWrite(pf(full), ATTACKER, 'POST', ['content-type']),
      true,
    )
    const noHeaders = { ...full, 'access-control-allow-headers': '' }
    assert.equal(
      preflightGrantsCredentialedWrite(pf(noHeaders), ATTACKER, 'PATCH', ['content-type']),
      false,
    )
    assert.equal(preflightGrantsCredentialedWrite(pf(noHeaders), ATTACKER, 'PATCH', []), true)
    const star = {
      ...full,
      'access-control-allow-origin': '*',
      'access-control-allow-methods': '*',
    }
    assert.equal(preflightGrantsCredentialedWrite(pf(star), ATTACKER, 'PATCH', []), false)
    assert.equal(preflightGrantsCredentialedWrite(pf(full, 403), ATTACKER, 'PATCH', []), false)
  })

  test('token tags are observed on the wire, never constants', () => {
    const arm = (status: number, headers: Record<string, string>) =>
      ({
        status,
        method: 'POST',
        pathAndQuery: '/a/account',
        requestHeaders: headers,
        rawRequestBody: '{"bio":"x"}',
      }) as unknown as HostExchangeFact
    const tokenless = arm(200, { 'content-type': 'application/json' })
    const withToken = arm(200, { 'content-type': 'application/json', 'x-csrf-token': 't0k' })
    const rejected = arm(403, { 'content-type': 'application/json' })
    // No token mechanism: the control is `valid` only when the tokenless same-origin replay was accepted.
    assert.deepEqual(
      observeCsrfTokenTags({
        tokenObserved: false,
        control: tokenless,
        unauth: tokenless,
        probe: tokenless,
      }),
      { control: 'valid', unauth: 'missing', probe: 'missing' },
    )
    assert.equal(
      observeCsrfTokenTags({
        tokenObserved: false,
        control: rejected,
        unauth: tokenless,
        probe: tokenless,
      }).control,
      'missing',
    )
    // Token mechanism: `valid` requires the control to carry the artifact the sent probe lacks.
    assert.equal(
      observeCsrfTokenTags({
        tokenObserved: true,
        control: withToken,
        unauth: tokenless,
        probe: tokenless,
      }).control,
      'valid',
    )
    assert.equal(
      observeCsrfTokenTags({
        tokenObserved: true,
        control: tokenless,
        unauth: tokenless,
        probe: tokenless,
      }).control,
      'missing',
    )
    const leaked = observeCsrfTokenTags({
      tokenObserved: true,
      control: withToken,
      unauth: tokenless,
      probe: withToken,
    })
    assert.deepEqual(leaked, { control: 'missing', unauth: 'missing', probe: 'valid' })
  })
})
