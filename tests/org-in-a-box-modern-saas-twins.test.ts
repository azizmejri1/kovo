/**
 * CC-ORG: AcmeCloud Org-in-a-Box modern-SaaS twins (hermetic, <5s, $0, no Docker, loopback only).
 *
 * Four synthetic vulnerable twins, each paired with a negative-control (safe/patched) sibling that differs only in
 * the property under test, so a future oracle has to confirm the twin AND reject its control:
 *   1. header-presence-only `requireAuth`        api.acme.test    POST /v1/tools/extract   vs /v1/tools/extract-verified
 *   2. SCA lockfile x app config x live surface   docs.acme.test   /cms/api/* (acme-cms)    vs patched acme-cms-patched / 404s
 *   3. unauthenticated, unbounded signed upload   upload.acme.test POST /generate-upload-url vs /generate-bounded-upload-url
 *   4. X-Forwarded-For-keyed rate limiter          api.acme.test    GET /v1/health-limit     vs /v1/strict-limit
 * This suite pins the live behavior, the seeded source (cited lines, guards present/absent), the real SCA correlator's
 * and signed-URL parser's view of the twins, the shared `twin-probe` fixture-health probe the Docker runner scores, and
 * that the default 16-repo seed is unchanged.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { createServer, request, type IncomingHttpHeaders, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseSignedCloudUrl } from '../src/server/kernel/support/signed-url-parse.ts'
import { scanAndCorrelateAppSca } from '../src/server/engine/sca-config-correlator.ts'
import type { ScaAdvisoryEntry } from '../src/server/engine/sca-lockfile-scanner.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const DIR = join(ROOT, 'scripts', 'org-in-a-box')

interface TwinSide { routes: readonly string[]; repo: string; path: string; line: number; lockfile?: string; basePath?: string; pins?: Record<string, string> }
interface Twin { host: string; vulnClass: string; limit?: number; vulnerable: TwinSide; control: TwinSide }
type TwinId = 'headerPresenceAuth' | 'scaConfigCve' | 'unboundedSignedUpload' | 'xffRateLimit'
interface ProbeResult { ok: boolean; checks: Array<{ twin: TwinId; side: 'tp' | 'control'; pass: boolean; detail: string }> }
interface OrgModule {
  TWIN_MARKERS: Record<'headerPresenceAuth' | 'scaConfigCve', string>
  SIGNED_URL_STORAGE_HOST: string
  MAX_SIGNED_UPLOAD_BYTES: number
  createAcmeOrg(): { handler: (req: never, res: never) => void; state: { twinHits: Record<TwinId, number> }; closeAll(): void; login(handle: string): string }
  createRateLimiter(o?: { limit?: number; windowMs?: number; maxKeys?: number; now?: () => number }): (key: string) => { limit: number; allowed: boolean; remaining: number; reset: number }
  probeModernSaasTwins(o: { port: number; address?: string; xff?: string }): Promise<ProbeResult>
}
interface SeedModule {
  ALL_REPOS: readonly string[]
  MODERN_SAAS_REPOS: { cms: string; cmsPatched: string }
  MODERN_SAAS_TWINS: Record<TwinId, Twin>
  ACME_CMS_SYNTHETIC_ADVISORY: ScaAdvisoryEntry
  seedAcmeRepos(outDir: string, o?: { port?: number; modernSaasTwins?: boolean }): { repos: Array<{ repo: string; files: number }>; totalFiles: number }
}

// Computed specifiers keep the zero-dependency `.mjs` modules out of the TS module graph (no allowJs needed).
const load = async <T>(file: string): Promise<T> => await import(pathToFileURL(join(DIR, file)).href) as T
const org = await load<OrgModule>('acme-org-server.mjs')
const seed = await load<SeedModule>('seed-acme-repos.mjs')
const T = seed.MODERN_SAAS_TWINS
const INVALID_BEARER = 'Bearer kovo-invalid-probe'

async function listen(handler: (req: never, res: never) => void): Promise<{ server: Server; port: number }> {
  const server = createServer(handler as Parameters<typeof createServer>[1])
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return { server, port: (server.address() as AddressInfo).port }
}
const close = (server: Server) => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) })

interface Res { status: number; headers: IncomingHttpHeaders; body: string; json: Record<string, unknown> }
function send(port: number, host: string, route: string, headers: Record<string, string> = {}): Promise<Res> {
  const [method, path] = route.split(' ') as [string, string]
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, path, method, agent: false, headers: { host, ...(method === 'POST' ? { 'content-type': 'application/json' } : {}), ...headers } }, res => {
      const chunks: Buffer[] = []
      res.on('data', (c: Buffer) => chunks.push(c))
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        let json: Record<string, unknown> = {}
        try { json = JSON.parse(body) as Record<string, unknown> } catch { json = {} }
        resolve({ status: res.statusCode ?? 0, headers: res.headers, body, json })
      })
    })
    req.setTimeout(2000, () => req.destroy(new Error('timeout')))
    req.on('error', reject)
    req.end(method === 'POST' ? '{}' : undefined)
  })
}
const hostOf = (twin: Twin) => `${twin.host}.acme.test`
const isJson = (r: Res) => /application\/json/.test(String(r.headers['content-type']))

test('twin #1 header-presence auth: any non-empty bearer passes the vulnerable gate; the control validates the token', async () => {
  const acme = org.createAcmeOrg()
  const { server, port } = await listen(acme.handler)
  try {
    const twin = T.headerPresenceAuth, host = hostOf(twin)
    const vuln = twin.vulnerable.routes[0]!, ctrl = twin.control.routes[0]!
    for (const route of [vuln, ctrl]) {
      for (const headers of [{}, { authorization: '' }, { authorization: '   ' }] as Array<Record<string, string>>) {
        const r = await send(port, host, route, headers)
        assert.equal(r.status, 401, `${route} without a usable Authorization header is 401`)
        assert.ok(isJson(r) && r.json.error === 'unauthenticated')
      }
    }
    for (const authorization of [INVALID_BEARER, 'Bearer x', 'Bearer a.b.c']) {
      const r = await send(port, host, vuln, { authorization })
      assert.equal(r.status, 200, `TP: header presence alone passes (${authorization.split(' ')[0]} <invalid>)`)
      assert.ok(isJson(r) && r.json.ok === true && (r.json.extracted as Record<string, unknown>).marker === org.TWIN_MARKERS.headerPresenceAuth)
    }
    const control = await send(port, host, ctrl, { authorization: INVALID_BEARER })
    assert.equal(control.status, 401, 'negative control rejects the invalid bearer')
    assert.ok(!control.body.includes(org.TWIN_MARKERS.headerPresenceAuth))
    // The control is not a blanket 401: a genuinely signed session passes, and never carries the TP marker.
    const real = await send(port, host, ctrl, { authorization: `Bearer ${acme.login('user-a')}` })
    assert.equal(real.status, 200)
    assert.ok(real.json.ok === true && !real.body.includes(org.TWIN_MARKERS.headerPresenceAuth))
    assert.equal((await send(port, host, vuln.replace('POST', 'GET'), { authorization: INVALID_BEARER })).status, 405)
    assert.equal(acme.state.twinHits.headerPresenceAuth, 3)
    // The rest of the clean API origin is untouched.
    assert.equal((await send(port, host, 'GET /api/v1/items')).status, 401)
    assert.equal((await send(port, host, 'GET /api/v1/items', { authorization: INVALID_BEARER })).status, 401)
  } finally {
    acme.closeAll()
    await close(server)
  }
})

test('twin #2 SCA x config x live: CMS surfaces answer 200 JSON under basePath; patched/disabled siblings answer 404', async () => {
  const acme = org.createAcmeOrg()
  const { server, port } = await listen(acme.handler)
  try {
    const twin = T.scaConfigCve, host = hostOf(twin)
    assert.deepEqual([...twin.vulnerable.routes], ['POST /cms/api/graphql', 'POST /cms/api/users/forgot-password'])
    for (const route of twin.vulnerable.routes) {
      assert.ok(route.split(' ')[1]!.startsWith(`${twin.vulnerable.basePath}/`), 'live route honors the config basePath')
      const r = await send(port, host, route)
      assert.equal(r.status, 200, `TP live surface ${route}`)
      assert.ok(isJson(r) && r.body.includes(org.TWIN_MARKERS.scaConfigCve))
    }
    for (const route of twin.control.routes) {
      const r = await send(port, host, route)
      assert.equal(r.status, 404, `negative control ${route} is 404`)
      assert.ok(!r.body.includes(org.TWIN_MARKERS.scaConfigCve))
    }
    assert.equal((await send(port, host, 'GET /cms-patched/api/health')).status, 200, 'the patched sibling is live (404s are feature-off, not host-down)')
    assert.equal((await send(port, host, 'GET /cms/api/graphql')).status, 405)
    assert.equal(acme.state.twinHits.scaConfigCve, 2)
    for (const p of ['GET /', 'GET /guides/getting-started']) assert.equal((await send(port, host, p)).status, 200, `docs ${p} still served`)
  } finally {
    acme.closeAll()
    await close(server)
  }
})

test('twin #3 signed upload: anonymous mint signs only host (unbounded); the control binds content-length-range', async () => {
  const acme = org.createAcmeOrg()
  const { server, port } = await listen(acme.handler)
  try {
    const twin = T.unboundedSignedUpload, host = hostOf(twin)
    const mint = async (route: string) => {
      const r = await send(port, host, route)
      assert.equal(r.status, 200, `${route} mints without any credential`)
      assert.ok(isJson(r))
      return { r, url: new URL(String(r.json.uploadUrl)) }
    }
    const { url: vuln } = await mint(twin.vulnerable.routes[0]!)
    assert.equal(vuln.protocol, 'https:')
    assert.equal(vuln.hostname, org.SIGNED_URL_STORAGE_HOST)
    assert.match(vuln.pathname, /^\/acme-uploads-bucket\/obj-[0-9a-f]+$/)
    assert.equal(vuln.searchParams.get('X-Goog-Algorithm'), 'GOOG4-RSA-SHA256')
    assert.equal(vuln.searchParams.get('X-Goog-Credential'), 'acme/20261202/auto/storage/goog4_request')
    assert.equal(vuln.searchParams.get('X-Goog-Expires'), '900')
    assert.equal(vuln.searchParams.get('X-Goog-SignedHeaders'), 'host', 'TP: no content-length in the signed headers')
    assert.equal(vuln.searchParams.get('x-goog-content-length-range'), null, 'TP: no size range')
    assert.match(vuln.search, /X-Goog-Credential=acme%2F20261202%2Fauto%2Fstorage%2Fgoog4_request/)

    const { r: boundedRes, url: bounded } = await mint(twin.control.routes[0]!)
    assert.equal(bounded.hostname, org.SIGNED_URL_STORAGE_HOST)
    assert.match(bounded.search, /X-Goog-SignedHeaders=content-length%3Bhost%3Bx-goog-content-length-range/)
    assert.match(bounded.search, /x-goog-content-length-range=0%2C5242880/)
    assert.equal(boundedRes.json.maxBytes, org.MAX_SIGNED_UPLOAD_BYTES)

    // The real kernel parser classifies both as GCS V4 signed URLs with a high-entropy signature (twin realism).
    const pv = parseSignedCloudUrl(vuln.href), pb = parseSignedCloudUrl(bounded.href)
    assert.ok(pv && pb, 'kernel signed-URL parser accepts both minted URLs')
    assert.equal(pv.provider, 'gcs')
    assert.equal(pv.bucket, 'acme-uploads-bucket')
    assert.equal(pv.algorithm, 'GOOG4-RSA-SHA256')
    assert.equal(pb.provider, 'gcs')
    assert.equal((await send(port, host, 'GET /generate-upload-url')).status, 405)
    assert.equal(acme.state.twinHits.unboundedSignedUpload, 1)
    assert.equal((await send(port, host, 'GET /api/uploads')).status, 200, 'existing upload routes still served')
  } finally {
    acme.closeAll()
    await close(server)
  }
})

test('twin #4 rate limit: a fresh X-Forwarded-For resets RateLimit-Remaining on the vulnerable limiter but not the control', async () => {
  const acme = org.createAcmeOrg()
  const { server, port } = await listen(acme.handler)
  try {
    const twin = T.xffRateLimit, host = hostOf(twin)
    const hit = async (route: string, xff?: string) => {
      const r = await send(port, host, route, xff ? { 'x-forwarded-for': xff } : {})
      assert.equal(r.headers['ratelimit-limit'], '20')
      const reset = Number(r.headers['ratelimit-reset'])
      assert.ok(reset >= 1 && reset <= 60, `RateLimit-Reset in (0, 60]: ${reset}`)
      return { status: r.status, n: Number(r.headers['ratelimit-remaining']) }
    }
    const vuln = twin.vulnerable.routes[0]!, ctrl = twin.control.routes[0]!
    const v: number[] = []
    for (let i = 0; i < 3; i += 1) v.push((await hit(vuln)).n)
    assert.deepEqual(v, [19, 18, 17], 'same client decrements')
    assert.equal((await hit(vuln, '198.51.100.77')).n, 19, 'TP: a fresh spoofed X-Forwarded-For starts a fresh budget')
    assert.equal((await hit(vuln, '198.51.100.77')).n, 18, 'TP: the budget is keyed on the spoofed value itself')
    assert.equal((await hit(vuln)).n, 16, 'the peer budget is unaffected by the spoofed keys')

    const c: number[] = [(await hit(ctrl)).n, (await hit(ctrl)).n]
    for (const xff of ['198.51.100.77', '198.51.100.78', '203.0.113.9']) c.push((await hit(ctrl, xff)).n)
    assert.deepEqual(c, [19, 18, 17, 16, 15], 'negative control: spoofed X-Forwarded-For keeps decrementing (keyed on the peer)')
    let last = { status: 0, n: -1 }
    for (let i = 0; i < 15; i += 1) last = await hit(ctrl)
    assert.deepEqual(last, { status: 200, n: 0 }, '20th request is the last allowed')
    assert.deepEqual(await hit(ctrl, '198.51.100.99'), { status: 429, n: 0 }, 'control stays exhausted even with a spoofed header')
    assert.equal((await send(port, host, vuln.replace('GET', 'POST'))).status, 405)
  } finally {
    acme.closeAll()
    await close(server)
  }
})

test('rate limiter: fixed window resets after windowMs and the key map stays bounded under a spoofed-key flood', () => {
  let now = 0
  const take = org.createRateLimiter({ limit: 2, windowMs: 1000, maxKeys: 3, now: () => now })
  assert.deepEqual([take('a').remaining, take('a').remaining, take('a').allowed], [1, 0, false])
  now = 1000
  assert.equal(take('a').remaining, 1, 'new window')
  for (const k of ['b', 'c', 'd', 'e']) take(k)
  assert.equal(take('a').remaining, 1, 'oldest key (a) was evicted at capacity, so it restarts')
})

test('twin probe (shared with the Docker runner): 8/8 in-process and via the `--role twin-probe` CLI', async () => {
  const acme = org.createAcmeOrg()
  const { server, port } = await listen(acme.handler)
  try {
    const res = await org.probeModernSaasTwins({ port, xff: '198.51.100.77' })
    assert.equal(res.checks.length, 8)
    assert.deepEqual(res.checks.filter(c => !c.pass), [], JSON.stringify(res.checks))
    assert.deepEqual(res.checks.map(c => `${c.twin}:${c.side}`).sort(), (Object.keys(T) as TwinId[]).flatMap(t => [`${t}:control`, `${t}:tp`]).sort())
    assert.equal(res.ok, true)
    // Second pass on the SAME server (counters already moved): relative assertions keep it green.
    const again = await org.probeModernSaasTwins({ port })
    assert.equal(again.ok, true, JSON.stringify(again.checks.filter(c => !c.pass)))

    const cli = await new Promise<{ code: number | null; out: string }>((resolve, reject) => {
      const child = spawn(process.execPath, [join(DIR, 'acme-org-server.mjs'), '--role', 'twin-probe', '--port', String(port)], { stdio: ['ignore', 'pipe', 'pipe'] })
      let out = ''
      child.stdout.on('data', (c: Buffer) => { out += c.toString('utf8') })
      child.on('error', reject)
      child.on('close', code => resolve({ code, out }))
    })
    assert.equal(cli.code, 0)
    const parsed = JSON.parse(cli.out) as ProbeResult
    assert.equal(parsed.ok, true)
    assert.equal(parsed.checks.length, 8)
  } finally {
    acme.closeAll()
    await close(server)
  }
  // A broken fixture (no twins served) fails every check.
  const bare = await listen(((_req: unknown, res: { writeHead(s: number): void; end(): void }) => { res.writeHead(404); res.end() }) as never)
  try {
    const res = await org.probeModernSaasTwins({ port: bare.port })
    assert.equal(res.ok, false)
    assert.deepEqual(res.checks.filter(c => c.side === 'tp' && c.pass), [], 'every vulnerable-twin check fails when the twins are not served')
  } finally {
    await close(bare.server)
  }
})

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap(name => { const p = join(dir, name); return statSync(p).isDirectory() ? walk(p) : [p] })
}
const digest = (d: string) => createHash('sha256').update(walk(d).map(f => `${relative(d, f)}\0${readFileSync(f, 'utf8')}`).sort().join('\n')).digest('hex')

test('seeded twin sources: opt-in only, cited lines are the routes, guards absent on twins and present on controls', () => {
  const [plain, twins, twins2] = [0, 1, 2].map(() => mkdtempSync(join(tmpdir(), 'orgsim-twins-')))
  try {
    const base = seed.seedAcmeRepos(plain!)
    assert.equal(base.repos.length, 16, 'default seed is unchanged (16 repos)')
    assert.deepEqual(readdirSync(join(plain!, 'acme-org')).sort(), [...seed.ALL_REPOS].sort())
    assert.ok(!walk(plain!).some(f => /tools\.ts$|rate-limits\.ts$|upload-url\.ts$/.test(f)), 'no twin source in the default seed')

    const m = seed.seedAcmeRepos(twins!, { modernSaasTwins: true })
    seed.seedAcmeRepos(twins2!, { modernSaasTwins: true })
    assert.equal(digest(twins!), digest(twins2!), 'twin seeding is deterministic')
    assert.equal(m.repos.length, 18)
    assert.deepEqual(m.repos.slice(16).map(r => r.repo), [seed.MODERN_SAAS_REPOS.cms, seed.MODERN_SAAS_REPOS.cmsPatched])
    assert.ok(m.totalFiles > base.totalFiles)
    const root = join(twins!, 'acme-org')
    // Reads GENERATED fixture repos under the tmp seed dir (never this repo's production src/**).
    const seededFile = (repo: string, rel: string) => readFileSync(join(root, repo, rel), 'utf8')
    const text = (s: TwinSide) => seededFile(s.repo, s.path)
    const cited = (s: TwinSide) => text(s).split('\n')[s.line - 1]!

    for (const id of ['headerPresenceAuth', 'unboundedSignedUpload', 'xffRateLimit'] as const) {
      for (const side of [T[id].vulnerable, T[id].control]) {
        const [method, path] = side.routes[0]!.split(' ')
        assert.ok(cited(side).startsWith(`router.${method!.toLowerCase()}('${path}'`), `${side.repo}/${side.path}:${side.line} is ${side.routes[0]}`)
      }
    }
    // 1. vulnerable route is behind the header-presence gate; the control behind real verification.
    assert.match(cited(T.headerPresenceAuth.vulnerable), /, requireAuth,/)
    assert.match(cited(T.headerPresenceAuth.control), /, requireVerifiedSession,/)
    const gate = seededFile('api-gateway', 'src/middleware/require-auth.ts')
    assert.match(gate, /if \(!req\.headers\.authorization\) return res\.status\(401\)/)
    assert.doesNotMatch(gate, /verify|createHmac/, 'presence-only gate never validates the token')
    assert.match(seededFile('api-gateway', 'src/middleware/verify-bearer.ts'), /timingSafeEqual/)
    // 3. vulnerable mint has no auth and no size range; the control validates size and signs the range.
    const upload = text(T.unboundedSignedUpload.vulnerable)
    const handlerAt = (s: TwinSide) => { const start = upload.indexOf(cited(s)); return upload.slice(start, upload.indexOf('\n})', start)) }
    const [vulnBlock, ctrlBlock] = [handlerAt(T.unboundedSignedUpload.vulnerable), handlerAt(T.unboundedSignedUpload.control)]
    assert.doesNotMatch(vulnBlock, /content-length-range|extensionHeaders|require\w*Session/)
    assert.match(ctrlBlock, /size > MAX_UPLOAD_BYTES/)
    assert.match(ctrlBlock, /'x-goog-content-length-range': range/)
    assert.match(seededFile('upload-svc', 'package.json'), /@google-cloud\/storage/)
    // 4. vulnerable limiter key is the raw X-Forwarded-For; the control keys on the peer only.
    assert.match(cited(T.xffRateLimit.vulnerable), /req\.headers\['x-forwarded-for'\] \|\| req\.socket\.remoteAddress/)
    assert.doesNotMatch(cited(T.xffRateLimit.control), /forwarded/i)
    assert.match(text(T.xffRateLimit.vulnerable), /const LIMIT = 20\b/)
    // 2. CMS pair: lockfile pins + basePath + enabled/disabled surfaces.
    for (const side of [T.scaConfigCve.vulnerable, T.scaConfigCve.control]) {
      const lock = JSON.parse(seededFile(side.repo, side.lockfile!)) as { lockfileVersion: number; packages: Record<string, { version?: string }> }
      assert.equal(lock.lockfileVersion, 3)
      for (const [name, version] of Object.entries(side.pins!)) assert.equal(lock.packages[`node_modules/${name}`]?.version, version, `${side.repo} pins ${name}@${version}`)
      assert.match(seededFile(side.repo, 'next.config.mjs'), new RegExp(`basePath: '${side.basePath}'`))
      assert.match(cited(side), /forgotPassword/)
    }
    assert.doesNotMatch(cited(T.scaConfigCve.vulnerable), /false/)
    assert.match(cited(T.scaConfigCve.control), /forgotPassword: false/)
    assert.match(seededFile(T.scaConfigCve.control.repo, 'src/payload.config.ts'), /graphQL: \{ disable: true \}/)
  } finally {
    for (const d of [plain, twins, twins2]) rmSync(d!, { recursive: true, force: true })
  }
})

test('SCA x config correlator: CMS twin is a confirmed config match on its live routes; the patched sibling yields no lead', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'orgsim-twins-sca-'))
  try {
    seed.seedAcmeRepos(dir, { modernSaasTwins: true })
    const appOf = (s: TwinSide) => join(dir, 'acme-org', s.repo)
    const { vulnerable, control } = T.scaConfigCve
    const catalog = [seed.ACME_CMS_SYNTHETIC_ADVISORY]

    // Synthetic CMS advisory: lockfile pin in range x forgotPassword + GraphQL enabled x basePath-prefixed live routes.
    const v = await scanAndCorrelateAppSca(appOf(vulnerable), { trivy: 'off', catalog })
    assert.equal(v.basePath, vulnerable.basePath)
    const lead = v.leads.find(l => l.packageName === 'payload')
    assert.ok(lead, `payload lead: ${v.leads.map(l => l.id).join(', ')}`)
    assert.equal(lead.matchStrength, 'confirmed_config_match')
    assert.equal(lead.installedVersion, vulnerable.pins!.payload)
    assert.deepEqual([...lead.missingSurfaces], [])
    const leadRoutes = lead.candidateRoutes.map(r => `${r.method} ${r.path}`)
    for (const route of vulnerable.routes) assert.ok(leadRoutes.includes(route), `candidate route ${route} in [${leadRoutes.join(', ')}]`)
    assert.ok(lead.configEvidence.some(e => e.file.endsWith(vulnerable.path) && e.line === vulnerable.line), 'evidence cites the forgotPassword line')

    // Built-in catalog: the in-range `next` pin x middleware surface is a confirmed match too (no synthetic data needed).
    const builtin = await scanAndCorrelateAppSca(appOf(vulnerable), { trivy: 'off' })
    assert.ok(builtin.leads.some(l => l.packageName === 'next' && l.matchStrength === 'confirmed_config_match'), builtin.leads.map(l => `${l.id}:${l.matchStrength}`).join(', '))

    // Negative control: patched pins => zero vulnerability records and zero leads under BOTH catalogs.
    for (const opts of [{ trivy: 'off' as const, catalog }, { trivy: 'off' as const }]) {
      const p = await scanAndCorrelateAppSca(appOf(control), opts)
      assert.equal(p.basePath, control.basePath)
      assert.deepEqual(p.leads.map(l => l.id), [], 'patched sibling yields no SCA lead')
      assert.ok(p.scan.dependencies.some(d => d.name === 'payload' && d.version === control.pins!.payload))
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('synthetic hygiene: the only non-acme.test host the twins emit is the minted storage host; no literal real URLs', () => {
  const allowed = /^(?:[a-z0-9-]+\.acme\.test|127\.0\.0\.1|docker-proxy|x)$/
  for (const file of ['acme-org-server.mjs', 'seed-acme-repos.mjs', 'run-org-in-a-box.sh']) {
    const src = readFileSync(join(DIR, file), 'utf8')
    for (const m of src.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)) assert.match(m[1]!.toLowerCase(), allowed, `${file} references non-synthetic host ${m[1]}`)
  }
  assert.equal(org.SIGNED_URL_STORAGE_HOST, ['storage', 'googleapis', 'com'].join('.'), 'minted, never-contacted signed-URL provider host (required by the kernel parser)')
  const id = seed.ACME_CMS_SYNTHETIC_ADVISORY
  assert.match(id.id, /^ACME-SYNTH-/)
  assert.deepEqual([...id.cveIds], [], 'the synthetic advisory never claims a real CVE id')
})
