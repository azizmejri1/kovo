/**
 * CLI persona files may declare extra request headers (`headers: { "x-api-key": "..." }`) next to
 * the primary credential, so a cookie persona can also reach API-key management routes. Proves:
 *   - the CLI reader keeps `headers` (strict validation, value-free errors, legacy files unchanged);
 *   - the vault persists them in an owner-only sidecar and the broker sends BOTH Cookie + extras;
 *   - every extra header value is scrubbed from broker evidence (body preview, request/response headers);
 *   - personas without `headers` produce byte-identical injected headers.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { loadPersonaFile } from '../scripts/cli.ts'
import { normalizePersonaExtraHeaders } from '../src/server/boundary/custody/persona-extra-headers.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  deleteProjectPersona,
  personaSecrets,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app.extra-headers.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const COOKIE = 'session_token=kovo-test-cookie-5a1e9c77d2b4'
const API_KEY = 'kovo-test-key-3f8d61b2c90e4a75'
const ORG_HEADER = 'kovo-test-org-8b2c41d7'

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writePersonaJson(dir: string, name: string, body: Record<string, unknown>): string {
  const path = join(dir, name)
  writeFileSync(path, JSON.stringify(body), { mode: 0o600 })
  return path
}

function openProject(t: TestContext): { storage: Store; projectId: string; dir: string } {
  const dir = tempDir(t, 'kovo-persona-extra-headers-')
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(), name: 'Extra headers', seeds: [ORIGIN], environment: 'public',
  })
  return { storage, projectId, dir }
}

test('CLI persona reader keeps extra headers and rejects malformed ones without echoing values', t => {
  const dir = tempDir(t, 'kovo-cli-persona-headers-')
  const withHeaders = writePersonaJson(dir, 'owner.json', {
    authKind: 'cookie', secret: COOKIE, headers: { 'x-api-key': API_KEY, 'X-Org-Id': ORG_HEADER },
  })
  const parsed = loadPersonaFile(`owner_a:${withHeaders}`, [ORIGIN], false)
  assert.equal(parsed.authKind, 'cookie')
  assert.equal(parsed.secret, COOKIE)
  assert.deepEqual(parsed.headers, { 'x-api-key': API_KEY, 'X-Org-Id': ORG_HEADER })

  // Backwards compatible: JSON without `headers` and raw-string files carry no `headers` key at all.
  const legacyJson = writePersonaJson(dir, 'legacy.json', { authKind: 'header', headerName: 'X-Api-Key', secret: API_KEY })
  assert.equal('headers' in loadPersonaFile(`member_b:${legacyJson}`, [ORIGIN], false), false)
  const rawPath = join(dir, 'raw.txt')
  writeFileSync(rawPath, 'kovo-test-raw-bearer-0011223344', { mode: 0o600 })
  assert.equal('headers' in loadPersonaFile(`viewer_c:${rawPath}`, [ORIGIN], false), false)

  const badCases: Array<[string, Record<string, unknown>, RegExp]> = [
    ['dup-primary.json', { authKind: 'cookie', secret: COOKIE, headers: { Cookie: API_KEY } }, /primary credential header/],
    ['dup-header.json', { authKind: 'header', headerName: 'X-Api-Key', secret: API_KEY, headers: { 'x-api-key': ORG_HEADER } }, /primary credential header/],
    ['hop.json', { authKind: 'cookie', secret: COOKIE, headers: { Host: ORG_HEADER } }, /not allowed/],
    ['crlf.json', { authKind: 'cookie', secret: COOKIE, headers: { 'x-api-key': `${API_KEY}\r\nx-evil: 1` } }, /invalid value/],
    ['empty.json', { authKind: 'cookie', secret: COOKIE, headers: { 'x-api-key': '  ' } }, /non-empty string/],
    ['nonstring.json', { authKind: 'cookie', secret: COOKIE, headers: { 'x-api-key': 42 } }, /non-empty string/],
    ['array.json', { authKind: 'cookie', secret: COOKIE, headers: [API_KEY] }, /must be an object/],
    ['badname.json', { authKind: 'cookie', secret: COOKIE, headers: { 'x api key': API_KEY } }, /valid HTTP header name/],
  ]
  for (const [name, body, pattern] of badCases) {
    const path = writePersonaJson(dir, name, body)
    assert.throws(
      () => loadPersonaFile(`owner_a:${path}`, [ORIGIN], false),
      (err: Error) => pattern.test(err.message) && !err.message.includes(API_KEY) && !err.message.includes(ORG_HEADER),
      name,
    )
  }
  assert.throws(
    () => normalizePersonaExtraHeaders({ 'X-A': 'kovo-1', 'x-a': 'kovo-2' }, { authKind: 'bearer' }),
    /declared more than once/,
  )
})

test('broker sends BOTH Cookie and extra headers for a cookie persona and scrubs every value from evidence', async t => {
  const { storage, projectId, dir } = openProject(t)
  const parsed = loadPersonaFile(
    `owner_a:${writePersonaJson(tempDir(t, 'kovo-cli-src-'), 'p.json', {
      authKind: 'cookie', secret: COOKIE, headers: { 'x-api-key': API_KEY, 'x-org-id': ORG_HEADER },
    })}`,
    [ORIGIN],
    false,
  )
  const created = createProjectPersona(storage, {
    requestId: randomUUID(), projectId, handle: parsed.handle, roleLabel: parsed.roleLabel,
    originAllowlist: parsed.originAllowlist, authKind: parsed.authKind, secret: parsed.secret, canaryMarkers: [],
  }, parsed.headers)

  // Sidecar is owner-only and never lands in SQLite.
  const resolved = resolveRunPersonas(storage, projectId, [created.id])
  const persona = resolved.get('owner_a')!
  assert.ok(persona.secretPath)
  assert.equal(statSync(persona.secretPath + '.headers').mode & 0o777, 0o600)
  assert.deepEqual(persona.extraHeaders, { 'x-api-key': API_KEY, 'x-org-id': ORG_HEADER })

  const sent: Array<Record<string, string>> = []
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: async (_url, _addr, _sig, opts) => {
      sent.push({ ...(opts?.headers ?? {}) })
      // A hostile target echoes every credential back; the broker must scrub all of them.
      return {
        status: 200,
        headers: { 'content-type': 'application/json', 'x-echo-key': API_KEY, 'x-echo-org': ORG_HEADER },
        body: JSON.stringify({ key: API_KEY, org: ORG_HEADER, cookie: COOKIE }),
      }
    },
  })
  const grant: Grant = {
    origin: ORIGIN, tier: 2, maxRpsPerOrigin: 20, audit: () => {},
    canRead: o => o === ORIGIN, personas: resolved, secrets: personaSecrets(resolved),
  }
  const ex = await broker.executeHttp(
    { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/management/me', persona: 'owner_a' },
    grant,
    AbortSignal.timeout(5_000),
  )

  assert.equal(sent.length, 1)
  const wire = Object.fromEntries(Object.entries(sent[0]!).map(([k, v]) => [k.toLowerCase(), v]))
  assert.equal(wire.cookie, COOKIE, 'Cookie header must be sent')
  assert.equal(wire['x-api-key'], API_KEY, 'x-api-key must be sent alongside the cookie')
  assert.equal(wire['x-org-id'], ORG_HEADER, 'every extra header must be sent')

  const serialized = JSON.stringify(ex)
  for (const value of [API_KEY, ORG_HEADER, 'kovo-test-cookie-5a1e9c77d2b4']) {
    assert.ok(!serialized.includes(value), 'persona credential value leaked into broker evidence')
  }
  assert.ok(ex.bodyPreview.includes('[persona:owner_a:secret]'), 'echoed extra header value must be replaced by the persona placeholder')

  // Lifecycle: deleting the persona removes the sidecar too.
  const sidecar = persona.secretPath + '.headers'
  assert.ok(sidecar.startsWith(join(dir, 'credentials')))
  deleteProjectPersona(storage, { requestId: randomUUID(), projectId, personaId: created.id })
  assert.equal(existsSync(sidecar), false)
})

test('personas without extra headers inject exactly the legacy single credential header', t => {
  const { storage, projectId } = openProject(t)
  const make = (handle: string, authKind: 'cookie' | 'bearer' | 'header', secret: string, headerName?: string) =>
    createProjectPersona(storage, {
      requestId: randomUUID(), projectId, handle, roleLabel: handle, originAllowlist: [ORIGIN],
      authKind, ...(headerName ? { headerName } : {}), secret, canaryMarkers: [],
    }).id
  const ids = [
    make('cookie_p', 'cookie', COOKIE),
    make('bearer_p', 'bearer', 'kovo-test-bearer-77aa88bb99cc'),
    make('header_p', 'header', API_KEY, 'X-Management-Key'),
    // An empty `headers` map is a no-op: no sidecar, same legacy behavior.
    createProjectPersona(storage, {
      requestId: randomUUID(), projectId, handle: 'empty_p', roleLabel: 'empty_p', originAllowlist: [ORIGIN],
      authKind: 'cookie', secret: COOKIE, canaryMarkers: [],
    }, {}).id,
  ]
  const resolved = resolveRunPersonas(storage, projectId, ids)
  assert.deepEqual(buildPersonaHeader(resolved.get('cookie_p')!, ORIGIN), { Cookie: COOKIE })
  assert.deepEqual(buildPersonaHeader(resolved.get('bearer_p')!, ORIGIN), { Authorization: 'Bearer kovo-test-bearer-77aa88bb99cc' })
  assert.deepEqual(buildPersonaHeader(resolved.get('header_p')!, ORIGIN), { 'X-Management-Key': API_KEY })
  assert.deepEqual(buildPersonaHeader(resolved.get('empty_p')!, ORIGIN), { Cookie: COOKIE })
  for (const persona of resolved.values()) {
    assert.equal('extraHeaders' in persona, false)
    assert.equal(existsSync(persona.secretPath + '.headers'), false)
  }
  // Out-of-allowlist origins still receive nothing.
  assert.equal(buildPersonaHeader(resolved.get('cookie_p')!, 'https://other.example'), null)
})

test('extra-header sidecar with loose permissions fails closed at resolve time', t => {
  const { storage, projectId } = openProject(t)
  const { id } = createProjectPersona(storage, {
    requestId: randomUUID(), projectId, handle: 'owner_a', roleLabel: 'owner', originAllowlist: [ORIGIN],
    authKind: 'cookie', secret: COOKIE, canaryMarkers: [],
  }, { 'x-api-key': API_KEY })
  const path = resolveRunPersonas(storage, projectId, [id]).get('owner_a')!.secretPath! + '.headers'
  writeFileSync(path, JSON.stringify({ v: 1, headers: { 'x-api-key': API_KEY } }), { mode: 0o644 })
  chmodSync(path, 0o644)
  assert.throws(() => resolveRunPersonas(storage, projectId, [id]), /owner-only permissions/)
})
