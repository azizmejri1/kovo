/**
 * `@kovo-sh/cli` (packages/cli) contract suite. Hermetic: Docker is a mocked command runner, the Kovo
 * server is a loopback HTTP fake speaking the real TanStack Start / seroval Web-RPC wire format, and
 * every filesystem effect lands in a temp `--dir`. Runs under plain `node --test` (no npm deps) so
 * release.yml `publish-cli` can gate the npm publish on it before `npm ci`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const PKG_DIR = join(ROOT, 'packages', 'cli')
const BIN = join(PKG_DIR, 'bin', 'kovo.mjs')

// Dynamic imports keep the zero-dep `.mjs` package out of the TS type graph.
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const { runCli } = await load('src/cli.mjs')
const version = await load('src/version.mjs')
const wire = await load('src/wire.mjs')
const stack = await load('src/stack.mjs')
const runs = await load('src/runs.mjs')
const rpc = await load('src/rpc.mjs')

const pkg = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8'))
const TOKEN = 'a'.repeat(64)
const OTHER_TOKEN = 'b'.repeat(64)
const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const RUN_ID = '22222222-2222-4222-8222-222222222222'
const ASSET_ID = '33333333-3333-4333-8333-333333333333'
const REPORT_ID = '44444444-4444-4444-8444-444444444444'

type RunnerCall = { command: string; args: string[]; options: any }
type RunnerResult = { code: number; stdout?: string; stderr?: string }

function tempDir(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Run the CLI in-process with captured stdout/stderr and hermetic env/home. */
async function cli(argv: string[], overrides: Record<string, unknown> = {}) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: {},
    homedir: join(tmpdir(), 'kovo-cli-test-nonexistent-home'),
    sleep: async () => {},
    pollMs: 1,
    ...overrides,
    stdout: (s: string) => { stdout += s },
    stderr: (s: string) => { stderr += s },
  })
  return { code, stdout, stderr }
}

/** Mock Docker runner: routes on the docker subcommand (after `compose <global flags>`). */
function mockDocker(handler: (sub: string[], call: RunnerCall) => RunnerResult | undefined) {
  const calls: RunnerCall[] = []
  const runner = async (command: string, args: string[], options: any = {}) => {
    const call = { command, args, options }
    calls.push(call)
    assert.equal(command, 'docker', 'the CLI only ever shells out to docker')
    let sub = args
    if (args[0] === 'compose' && args[1] === '--project-name') {
      const i = args.lastIndexOf('-f')
      sub = args.slice(i + 2)
    }
    return { stdout: '', stderr: '', ...(handler(sub, call) ?? { code: 0 }) }
  }
  return { runner, calls }
}

// --- Fake Kovo server (loopback) -----------------------------------------------------------------

type FakeCall = { name: string; method: string; data: any; headers: IncomingMessage['headers'] }
type Handlers = Record<string, (data: any, call: FakeCall) => unknown>

async function fakeKovo(t: { after: (fn: () => void) => void }, handlers: Handlers, { token = TOKEN } = {}) {
  const byId = new Map(Object.keys(wire.SERVER_FN_MODULES).map((name: string) => [wire.serverFnId(name), name]))
  const calls: FakeCall[] = []
  const pairingCalls: IncomingMessage['headers'][] = []
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const send = (status: number, body: string, type = 'application/json') => {
        res.writeHead(status, { 'content-type': type })
        res.end(body)
      }
      if (url.pathname === '/health') return send(200, 'ok', 'text/plain')
      const authed = req.headers.cookie === `kovo_local=${token}`
      if (url.pathname === '/_kovo/auth/pairing-link') {
        pairingCalls.push(req.headers)
        if (req.method !== 'POST') return send(405, '{}')
        if (!authed) return send(401, '{}')
        return send(200, JSON.stringify({ url: `${req.headers.origin}/?pair=${'c'.repeat(64)}`, expiresAt: '2026-12-02T00:05:00Z', ttlSeconds: 300 }))
      }
      const m = /^\/_serverFn\/([0-9a-f]{64})$/.exec(url.pathname)
      if (!m || !byId.has(m[1]!)) return send(404, 'not found', 'text/plain')
      if (!authed) return send(401, '{}')
      const name = byId.get(m[1]!)!
      const raw = req.method === 'GET' ? url.searchParams.get('payload') : Buffer.concat(chunks).toString('utf8')
      const data = wire.decodePayload(JSON.parse(raw ?? 'null')).data
      const call = { name, method: req.method ?? '', data, headers: req.headers }
      calls.push(call)
      const handler = handlers[name]
      let payload: unknown
      try {
        if (!handler) throw new Error(`fake server: no handler for ${name}`)
        payload = { result: handler(data, call) }
      } catch (error) {
        payload = { error: { message: (error as Error).message } }
      }
      send(200, JSON.stringify(wire.encodePayload(payload).t))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const port = (server.address() as { port: number }).port
  return { url: `http://127.0.0.1:${port}`, port, calls, pairingCalls }
}

// --- Package hygiene ------------------------------------------------------------------------------

test('package.json: @kovo-sh/cli, ESM, Node >=20.11, zero deps, no lifecycle scripts, public provenance', () => {
  assert.equal(pkg.name, '@kovo-sh/cli')
  assert.equal(pkg.type, 'module')
  assert.equal(pkg.license, 'Apache-2.0')
  assert.match(readFileSync(join(ROOT, 'LICENSE'), 'utf8'), /Apache License\s+Version 2\.0/)
  // No leading `./`: npm 11 otherwise auto-corrects bin[kovo] and emits `npm warn publish`.
  assert.deepEqual(pkg.bin, { kovo: 'bin/kovo.mjs' })
  assert.equal(pkg.engines?.node, '>=20.11.0')
  assert.equal(version.compareVersions(pkg.engines.node.replace('>=', ''), '20.11.0'), 0)
  assert.deepEqual(pkg.dependencies, {})
  for (const key of ['optionalDependencies', 'peerDependencies', 'bundleDependencies', 'bundledDependencies', 'devDependencies']) {
    assert.equal(pkg[key], undefined, `${key} must be absent`)
  }
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'prepack', 'prepublishOnly']) {
    assert.equal(pkg.scripts?.[hook], undefined, `lifecycle script ${hook} must be absent`)
  }
  // release.yml enforces { access: public, provenance: true } before the OIDC publish.
  assert.deepEqual(pkg.publishConfig, { access: 'public', provenance: true })
  assert.deepEqual(pkg.files, ['bin/', 'src/', 'assets/', 'README.md', 'LICENSE'])
  assert.equal(pkg.repository?.directory, 'packages/cli')
  for (const f of pkg.files) assert.ok(existsSync(join(PKG_DIR, f)), `published path ${f} must exist`)
})

test('npm pkg fix: packages/cli/package.json has nothing for npm to auto-correct (hermetic, no registry auth)', t => {
  // `npm publish --dry-run` warns "requires you to be logged in" on unauthenticated CI runners, so run
  // npm's manifest fixer (the same normalizer publish uses) on a temp copy with an empty HOME/userconfig.
  const tmpHome = mkdtempSync(join(tmpdir(), 'kovo-cli-npm-home-'))
  const tmpPkg = mkdtempSync(join(tmpdir(), 'kovo-cli-npm-pkg-'))
  t.after(() => {
    rmSync(tmpHome, { recursive: true, force: true })
    rmSync(tmpPkg, { recursive: true, force: true })
  })
  const env = { ...process.env, HOME: tmpHome, NPM_CONFIG_USERCONFIG: '/dev/null' }
  const original = readFileSync(join(PKG_DIR, 'package.json'), 'utf8')
  mkdirSync(join(tmpPkg, 'bin'))
  writeFileSync(join(tmpPkg, 'bin', 'kovo.mjs'), readFileSync(BIN))
  const manifest = join(tmpPkg, 'package.json')
  const pkgFix = () => {
    const res = spawnSync('npm', ['pkg', 'fix', '--offline', '--ignore-scripts'], { cwd: tmpPkg, env, encoding: 'utf8', timeout: 60_000 })
    assert.equal(res.error, undefined, `npm pkg fix could not run: ${res.error?.message}`)
    assert.equal(res.status, 0, `npm pkg fix failed:\n${res.stdout ?? ''}\n${res.stderr ?? ''}`)
  }

  // 1+2. The real manifest survives `npm pkg fix` unchanged (byte-for-byte and structurally).
  writeFileSync(manifest, original)
  pkgFix()
  const fixed = readFileSync(manifest, 'utf8')
  assert.deepEqual(JSON.parse(fixed), pkg, 'npm pkg fix rewrote packages/cli/package.json fields')
  assert.equal(fixed, original, 'npm pkg fix changed packages/cli/package.json bytes')

  // Sensitivity check: a leading `./` on bin.kovo IS rewritten, so the assertion above is meaningful.
  writeFileSync(manifest, JSON.stringify({ ...pkg, bin: { kovo: './bin/kovo.mjs' } }, null, 2) + '\n')
  pkgFix()
  assert.deepEqual(JSON.parse(readFileSync(manifest, 'utf8')).bin, { kovo: 'bin/kovo.mjs' }, 'npm pkg fix must normalize ./bin/kovo.mjs')
})

test('bundled assets + LICENSE are byte-identical to the repo copies', () => {
  const same = (a: string, b: string) => assert.ok(readFileSync(a).equals(readFileSync(b)), `${a} must equal ${b}`)
  same(join(PKG_DIR, 'assets', 'docker-compose.yml'), join(ROOT, 'docker-compose.yml'))
  same(join(PKG_DIR, 'assets', 'chromium-seccomp.json'), join(ROOT, 'docker', 'chromium-seccomp.json'))
  same(join(PKG_DIR, 'LICENSE'), join(ROOT, 'LICENSE'))
})

test('sources import only node: built-ins or relative modules (zero runtime deps)', () => {
  const files = [join(PKG_DIR, 'bin', 'kovo.mjs'), ...readdirSync(join(PKG_DIR, 'src')).map(f => join(PKG_DIR, 'src', f))]
  for (const file of files) {
    const src = readFileSync(file, 'utf8')
    for (const m of src.matchAll(/\bfrom\s+['"]([^'"]+)['"]|\bimport\(\s*['"]([^'"]+)['"]\s*\)/g)) {
      const spec = m[1] ?? m[2]!
      assert.ok(spec.startsWith('node:') || spec.startsWith('./') || spec.startsWith('../'), `${file} imports non-builtin ${spec}`)
    }
    assert.doesNotMatch(src, /\brequire\(/, `${file} must be pure ESM`)
  }
  assert.ok(readFileSync(BIN, 'utf8').startsWith('#!/usr/bin/env node\n'))
  assert.ok((statSync(BIN).mode & 0o111) !== 0, 'bin/kovo.mjs must be executable')
})

test('version pins: DEFAULT_IMAGE_TAG = v<package version> for both kovo and kovo-worker', () => {
  assert.equal(version.CLI_VERSION, pkg.version)
  assert.equal(version.DEFAULT_IMAGE_TAG, `v${pkg.version}`)
  assert.equal(version.DEFAULT_KOVO_IMAGE, `ghcr.io/kovo-sh/kovo:v${pkg.version}`)
  assert.equal(version.DEFAULT_WORKER_IMAGE, `ghcr.io/kovo-sh/kovo-worker:v${pkg.version}`)
  assert.deepEqual(version.imagesForTag('v1.2.3-rc.1'), {
    tag: 'v1.2.3-rc.1', kovoImage: 'ghcr.io/kovo-sh/kovo:v1.2.3-rc.1', workerImage: 'ghcr.io/kovo-sh/kovo-worker:v1.2.3-rc.1',
  })
  assert.throws(() => version.imagesForTag('bad tag;rm'), /Invalid image tag/)
  assert.equal(version.compareVersions('v20.10.9', '20.11.0'), -1)
  assert.equal(version.compareVersions('24.0.0', '20.11.0'), 1)
})

// --- Wire format ----------------------------------------------------------------------------------

test('wire: seroval payload round-trips plain data and rejects cycles / class instances', () => {
  const value = { s: 'quote" back\\ nl\n lt< u2028 ', n: [1, -0, 2.5, null, undefined, true, false], nested: { k: [{ x: 'y' }] }, nan: Number.NaN }
  const decoded = wire.decodePayload(JSON.parse(JSON.stringify(wire.encodePayload(value))))
  assert.equal(decoded.s, value.s)
  assert.deepEqual(decoded.nested, value.nested)
  assert.ok(Object.is(decoded.n[1], -0))
  assert.ok(Number.isNaN(decoded.nan))
  const cyclic: Record<string, unknown> = {}
  cyclic.self = cyclic
  assert.throws(() => wire.encodePayload(cyclic), /cycles/)
  assert.throws(() => wire.encodePayload({ d: new Date() }), /plain objects/)
  assert.throws(() => wire.decodeNode({ t: 99 }), /Unsupported RPC response node type/)
  // Back-references, Map/Set/Date nodes decode.
  const tree = { t: 10, i: 0, p: { k: ['a', 'b', 'm'], v: [{ t: 9, i: 1, a: [{ t: 0, s: 1 }], o: 0 }, { t: 4, i: 1 }, { t: 5, i: 2, s: '2026-01-01T00:00:00.000Z' }] }, o: 0 }
  const out = wire.decodeNode(tree)
  assert.equal(out.a, out.b)
  assert.ok(out.m instanceof Date)
})

test('wire: server function ids are sha256("src/actions.ts--<name>_createServerFn_handler") with the right methods', () => {
  // Pinned against the production TanStack Start build (build/server/server.js) of src/actions.ts.
  assert.equal(wire.serverFnId('runData'), '8211890cb2ef70bcbdc8acd02eab08dd3b1c2125aca12899a2ec51d0bd1d696b')
  assert.deepEqual(wire.SERVER_FN_METHODS, {
    workspaceData: 'GET', projectData: 'GET', createProject: 'POST', addProjectAsset: 'POST', runData: 'GET',
    runShellData: 'GET', createRun: 'POST', commandRun: 'POST', downloadReportMarkdown: 'GET', exportSarifAction: 'GET',
  })
  for (const name of Object.keys(wire.SERVER_FN_METHODS)) assert.equal(wire.SERVER_FN_MODULES[name], 'src/actions.ts')
  assert.throws(() => wire.serverFnId('notAServerFn'), /Unknown Kovo server function/)
})

// --- Argument parsing, help, version --------------------------------------------------------------

test('cli: --version/-v, --help, subcommand help, and invalid args exit 1 with a hint', async () => {
  for (const flag of ['--version', '-v']) {
    const r = await cli([flag])
    assert.equal(r.code, 0)
    assert.equal(r.stdout.trim(), pkg.version)
  }
  const help = await cli(['--help'])
  assert.equal(help.code, 0)
  for (const cmd of ['up', 'down', 'status', 'logs', 'login', 'doctor', 'scan', 'runs']) assert.match(help.stdout, new RegExp(`\\n  ${cmd}\\s`))
  assert.equal((await cli([])).code, 1, 'bare `kovo` prints help but exits 1')
  for (const cmd of ['up', 'down', 'status', 'logs', 'login', 'doctor', 'scan']) {
    const r = await cli([cmd, '--help'])
    assert.equal(r.code, 0, `${cmd} --help`)
    assert.match(r.stdout, new RegExp(`Usage: kovo ${cmd}`))
  }
  assert.match((await cli(['runs', 'inspect', '--help'])).stdout, /kovo runs export <run-id>/)
  assert.match((await cli(['scan', '--help'])).stdout, /--fail-on <level>/)

  const unknown = await cli(['frobnicate'])
  assert.equal(unknown.code, 1)
  assert.match(unknown.stderr, /Unknown command "frobnicate"/)
  assert.match(unknown.stderr, /hint: /)
  const badFlag = await cli(['up', '--bogus'])
  assert.equal(badFlag.code, 1)
  assert.match(badFlag.stderr, /--bogus/)
  assert.equal((await cli(['runs', 'nope'])).code, 1)
  assert.equal((await cli(['runs', 'inspect', 'not-a-uuid', '--token', TOKEN])).code, 1)
  assert.equal((await cli(['down', 'extra-positional'])).code, 1)
})

test('bin/kovo.mjs runs directly under node (--version, --help)', () => {
  const v = spawnSync(process.execPath, [BIN, '--version'], { encoding: 'utf8', timeout: 10_000 })
  assert.equal(v.status, 0, v.stderr)
  assert.equal(v.stdout.trim(), pkg.version)
  const h = spawnSync(process.execPath, [BIN, '--help'], { encoding: 'utf8', timeout: 10_000 })
  assert.equal(h.status, 0, h.stderr)
  assert.match(h.stdout, /Usage: kovo <command>/)
  const bad = spawnSync(process.execPath, [BIN, 'nope'], { encoding: 'utf8', timeout: 10_000 })
  assert.equal(bad.status, 1)
})

// --- Stack lifecycle (mocked Docker) --------------------------------------------------------------

test('materializeStack: writes compose + seccomp, is idempotent, backs up user edits, never touches .env', t => {
  const home = join(tempDir(t), 'kovo-home')
  const first = stack.materializeStack(home)
  assert.deepEqual(first.created.sort(), ['docker-compose.yml', join('docker', 'chromium-seccomp.json')].sort())
  assert.ok(readFileSync(join(home, 'docker-compose.yml')).equals(readFileSync(join(ROOT, 'docker-compose.yml'))))
  assert.ok(readFileSync(join(home, 'docker', 'chromium-seccomp.json')).equals(readFileSync(join(ROOT, 'docker', 'chromium-seccomp.json'))))
  assert.equal(stack.materializeStack(home).unchanged.length, 2)

  writeFileSync(join(home, '.env'), 'KOVO_PORT=9000\nSECRET=keep-me\n')
  writeFileSync(join(home, 'docker-compose.yml'), '# user edit\n')
  const second = stack.materializeStack(home, { now: () => 0 })
  assert.deepEqual(second.updated, ['docker-compose.yml'])
  assert.equal(second.backups.length, 1)
  assert.equal(readFileSync(second.backups[0], 'utf8'), '# user edit\n')
  assert.ok(readFileSync(join(home, 'docker-compose.yml')).equals(readFileSync(join(ROOT, 'docker-compose.yml'))))
  assert.equal(readFileSync(join(home, '.env'), 'utf8'), 'KOVO_PORT=9000\nSECRET=keep-me\n')
  assert.equal(stack.readDotEnv(join(home, '.env')).KOVO_PORT, '9000')
})

test('kovo up: pulls pinned kovo + kovo-worker, starts compose with pinned env, waits for /health, mints pairing link', async t => {
  const dir = tempDir(t)
  const home = join(dir, 'stack')
  const fake = await fakeKovo(t, {})
  const { runner, calls } = mockDocker(sub => {
    if (sub[0] === 'compose' && sub[1] === 'version') return { code: 0, stdout: 'v2.29.1\n' }
    if (sub[0] === 'image' && sub[1] === 'inspect') return { code: 1, stderr: 'No such image' }
    if (sub[0] === 'exec') return { code: 0, stdout: `${TOKEN}\n` }
    return { code: 0 }
  })
  const r = await cli(['up', '--dir', home, '--port', String(fake.port), '--json'], { runner, homedir: dir })
  assert.equal(r.code, 0, r.stderr)
  const out = JSON.parse(r.stdout)
  assert.equal(out.tag, version.DEFAULT_IMAGE_TAG)
  assert.deepEqual(out.pulled, [version.DEFAULT_KOVO_IMAGE, version.DEFAULT_WORKER_IMAGE])
  assert.equal(out.healthy, true)
  assert.equal(out.url, fake.url)
  assert.match(out.pairingUrl, /\/\?pair=c{64}$/)

  // Files land only in --dir; the (temp) home dir's ~/.kovo is never created.
  assert.ok(existsSync(join(home, 'docker-compose.yml')))
  assert.ok(existsSync(join(home, 'docker', 'chromium-seccomp.json')))
  assert.ok(!existsSync(join(dir, '.kovo')))
  const pin = readFileSync(join(home, 'compose.kovo-cli.yml'), 'utf8')
  assert.ok(pin.includes(`image: "${version.DEFAULT_KOVO_IMAGE}"`))
  assert.ok(pin.includes(`KOVO_WORKER_IMAGE: "${version.DEFAULT_WORKER_IMAGE}"`))

  const up = calls.find(c => c.args.includes('up'))!
  assert.deepEqual(up.args.slice(-4), ['up', '-d', '--no-build', '--remove-orphans'])
  assert.ok(up.args.includes(join(home, 'compose.kovo-cli.yml')), 'compose must include the pin overlay')
  assert.equal(up.options.env.KOVO_IMAGE, version.DEFAULT_KOVO_IMAGE)
  assert.equal(up.options.env.KOVO_WORKER_IMAGE, version.DEFAULT_WORKER_IMAGE)
  assert.equal(up.options.env.KOVO_VERSION, version.DEFAULT_IMAGE_TAG)
  assert.equal(up.options.env.KOVO_PORT, String(fake.port))
  assert.equal(up.options.env.KOVO_BIND_HOST, '127.0.0.1')
  const pulls = calls.filter(c => c.args[0] === 'pull').map(c => c.args[1])
  assert.deepEqual(pulls, [version.DEFAULT_KOVO_IMAGE, version.DEFAULT_WORKER_IMAGE])
  assert.ok(calls.findIndex(c => c.args[0] === 'pull') < calls.indexOf(up), 'pull happens before compose up')

  // Pairing link minted with the container session cookie + exact origin; session saved 0600.
  assert.equal(fake.pairingCalls[0]?.cookie, `kovo_local=${TOKEN}`)
  assert.equal(fake.pairingCalls[0]?.origin, fake.url)
  const session = join(home, 'session.json')
  assert.equal(statSync(session).mode & 0o777, 0o600)
  assert.equal(JSON.parse(readFileSync(session, 'utf8')).token, TOKEN)
  assert.ok(!r.stdout.includes(TOKEN) && !r.stderr.includes(TOKEN), 'session secret never printed')
})

test('kovo up --tag pins both images to the tag; images already present are not re-pulled unless --pull', async t => {
  const home = join(tempDir(t), 'stack')
  const { runner, calls } = mockDocker(sub => (sub[0] === 'compose' && sub[1] === 'version' ? { code: 0, stdout: '2.30.0' } : { code: 0 }))
  const r = await cli(['up', '--dir', home, '--tag', 'v9.9.9-rc.1', '--no-wait', '--json'], { runner })
  assert.equal(r.code, 0, r.stderr)
  const out = JSON.parse(r.stdout)
  assert.equal(out.kovoImage, 'ghcr.io/kovo-sh/kovo:v9.9.9-rc.1')
  assert.equal(out.workerImage, 'ghcr.io/kovo-sh/kovo-worker:v9.9.9-rc.1')
  assert.deepEqual(out.pulled, [])
  assert.equal(out.healthy, null)
  assert.ok(!calls.some(c => c.args[0] === 'pull'))
  const inspected = calls.filter(c => c.args[0] === 'image').map(c => c.args.at(-1))
  assert.deepEqual(inspected, ['ghcr.io/kovo-sh/kovo:v9.9.9-rc.1', 'ghcr.io/kovo-sh/kovo-worker:v9.9.9-rc.1'])

  const again = mockDocker(sub => (sub[0] === 'compose' && sub[1] === 'version' ? { code: 0, stdout: '2.30.0' } : { code: 0 }))
  assert.equal((await cli(['up', '--dir', home, '--tag', 'v9.9.9-rc.1', '--no-wait', '--pull', '--json'], { runner: again.runner })).code, 0)
  assert.deepEqual(again.calls.filter(c => c.args[0] === 'pull').map(c => c.args[1]), ['ghcr.io/kovo-sh/kovo:v9.9.9-rc.1', 'ghcr.io/kovo-sh/kovo-worker:v9.9.9-rc.1'])

  assert.equal((await cli(['up', '--dir', home, '--tag', 'bad;tag'], { runner })).code, 1)
  assert.equal((await cli(['up', '--dir', home, '--port', '70000'], { runner })).code, 1)
  assert.equal((await cli(['up', '--dir', home, '--bind', 'evil.example'], { runner })).code, 1)
  const noCompose = mockDocker(() => ({ code: 1, stderr: 'docker: unknown command compose' }))
  const failed = await cli(['up', '--dir', home], { runner: noCompose.runner })
  assert.equal(failed.code, 1)
  assert.match(failed.stderr, /kovo doctor/)
})

test('kovo down keeps volumes unless --volumes; logs/status route to compose; missing stack fails clearly', async t => {
  const home = join(tempDir(t), 'stack')
  const { runner, calls } = mockDocker(sub => {
    if (sub[0] === 'ps') {
      return { code: 0, stdout: `${JSON.stringify({ Service: 'kovo', Name: 'kovo-kovo-1', State: 'running', Health: 'healthy', Status: 'Up 1m' })}\n${JSON.stringify({ Service: 'docker-proxy', Name: 'kovo-docker-proxy-1', State: 'running', Status: 'Up 1m' })}\n` }
    }
    return { code: 0 }
  })
  const missing = await cli(['down', '--dir', home], { runner })
  assert.equal(missing.code, 1)
  assert.match(missing.stderr, /No Kovo stack found/)

  stack.materializeStack(home)
  assert.equal((await cli(['down', '--dir', home], { runner })).code, 0)
  const down = calls.at(-1)!
  assert.ok(down.args.includes('down') && !down.args.includes('--volumes') && !down.args.includes('-v'), 'volumes are kept by default')
  const purge = await cli(['down', '--dir', home, '--volumes'], { runner })
  assert.equal(purge.code, 0)
  assert.ok(calls.at(-1)!.args.includes('--volumes'))
  assert.match(purge.stderr, /volumes removed/)

  assert.equal((await cli(['logs', '--dir', home, '--service', 'kovo', '-f', '--tail', '50'], { runner })).code, 0)
  assert.deepEqual(calls.at(-1)!.args.slice(-5), ['logs', '--follow', '--tail', '50', 'kovo'])
  assert.equal(calls.at(-1)!.options.stdio, 'inherit')
  assert.equal((await cli(['logs', '--dir', home, '--service', 'postgres'], { runner })).code, 1)

  const fake = await fakeKovo(t, {})
  const status = await cli(['status', '--dir', home, '--url', fake.url, '--json'], { runner })
  assert.equal(status.code, 0, status.stderr)
  const parsed = JSON.parse(status.stdout)
  assert.equal(parsed.health.ok, true)
  assert.deepEqual(parsed.services.map((s: { service: string }) => s.service), ['kovo', 'docker-proxy'])
  const down2 = await cli(['status', '--dir', home, '--url', 'http://127.0.0.1:1'], { runner })
  assert.equal(down2.code, 1, 'unhealthy stack exits 1')
  assert.deepEqual(stack.parseComposePs('[{"Service":"kovo","Name":"n","State":"exited"}]').map((s: { state: string }) => s.state), ['exited'])
})

// --- doctor ---------------------------------------------------------------------------------------

function doctorDocker({ sockMount = false, proxyEnv = ['EXEC=0', 'CONTAINERS=1'], composeExec = '0', infoCode = 0 } = {}) {
  return mockDocker(sub => {
    if (sub[0] === 'info') return infoCode === 0 ? { code: 0, stdout: '27.3.1\n' } : { code: infoCode, stderr: 'Cannot connect to the Docker daemon' }
    if (sub[0] === 'compose' && sub[1] === 'version') return { code: 0, stdout: 'v2.29.1\n' }
    if (sub[0] === 'ps' && sub[1] === '-q') return { code: 0, stdout: sub[2] === 'kovo' ? 'kovoid\n' : 'proxyid\n' }
    if (sub[0] === 'config') {
      return {
        code: 0,
        stdout: JSON.stringify({
          services: {
            kovo: {
              security_opt: ['no-new-privileges:true', 'seccomp=./docker/chromium-seccomp.json'],
              volumes: [{ type: 'volume', source: 'kovo_data', target: '/data' }, ...(sockMount ? [{ type: 'bind', source: '/var/run/docker.sock', target: '/var/run/docker.sock' }] : [])],
            },
            'docker-proxy': { environment: { EXEC: composeExec, CONTAINERS: '1' } },
          },
        }),
      }
    }
    if (sub[0] === 'inspect' && sub[1] === 'kovoid') {
      return { code: 0, stdout: JSON.stringify([{ Mounts: [{ Source: '/var/lib/docker/volumes/kovo_data/_data', Destination: '/data' }, ...(sockMount ? [{ Source: '/var/run/docker.sock', Destination: '/var/run/docker.sock' }] : [])], HostConfig: { Privileged: false } }]) }
    }
    if (sub[0] === 'inspect' && sub[1] === 'proxyid') return { code: 0, stdout: JSON.stringify([{ Config: { Env: proxyEnv } }]) }
    if (sub[0] === 'image') return { code: 0, stdout: 'sha256:abc\n' }
    return { code: 0 }
  })
}

const healthy = async () => ({ status: 200, headers: {}, text: 'ok' })

test('kovo doctor: all checks PASS on the bundled topology (table + --json)', async t => {
  const home = join(tempDir(t), 'stack')
  stack.materializeStack(home)
  const { runner } = doctorDocker()
  const json = await cli(['doctor', '--dir', home, '--json'], { runner, request: healthy, nodeVersion: '24.1.0' })
  assert.equal(json.code, 0, json.stdout)
  const report = JSON.parse(json.stdout)
  assert.equal(report.ok, true)
  assert.deepEqual(report.checks.map((c: { id: string }) => c.id), ['node', 'docker', 'compose', 'stack-files', 'health', 'isolation', 'worker-image'])
  assert.ok(report.checks.every((c: { status: string }) => c.status === 'PASS'), JSON.stringify(report.checks))
  const text = await cli(['doctor', '--dir', home], { runner, request: healthy, nodeVersion: '24.1.0' })
  assert.equal(text.code, 0)
  assert.match(text.stdout, /^STATUS\s+CHECK\s+DETAIL/)
  assert.match(text.stdout, /all required checks passed/)
})

test('kovo doctor FAILs on docker.sock in kovo, docker-proxy without EXEC=0, old Node, no daemon, or missing seccomp', async t => {
  const home = join(tempDir(t), 'stack')
  stack.materializeStack(home)
  const run = async (docker: ReturnType<typeof doctorDocker>, extra: Record<string, unknown> = {}) => {
    const r = await cli(['doctor', '--dir', home, '--json'], { runner: docker.runner, request: healthy, nodeVersion: '24.1.0', ...extra })
    const report = JSON.parse(r.stdout)
    return { code: r.code, byId: Object.fromEntries(report.checks.map((c: { id: string }) => [c.id, c])) as Record<string, any> }
  }

  const sock = await run(doctorDocker({ sockMount: true }))
  assert.equal(sock.code, 1)
  assert.equal(sock.byId.isolation.status, 'FAIL')
  assert.match(sock.byId.isolation.detail, /kovo mounts the Docker socket/)
  assert.match(sock.byId.isolation.detail, /running kovo container mounts \/var\/run\/docker\.sock/)
  assert.ok(sock.byId.isolation.hint)

  const exec = await run(doctorDocker({ proxyEnv: ['CONTAINERS=1', 'EXEC=1'], composeExec: '1' }))
  assert.equal(exec.code, 1)
  assert.match(exec.byId.isolation.detail, /docker-proxy does not set EXEC=0/)
  assert.match(exec.byId.isolation.detail, /running docker-proxy lacks EXEC=0/)

  const oldNode = await run(doctorDocker(), { nodeVersion: '18.19.0' })
  assert.equal(oldNode.code, 1)
  assert.equal(oldNode.byId.node.status, 'FAIL')

  const noDaemon = await run(doctorDocker({ infoCode: 1 }))
  assert.equal(noDaemon.code, 1)
  assert.equal(noDaemon.byId.docker.status, 'FAIL')
  assert.equal(noDaemon.byId.isolation.status, 'WARN', 'isolation is skipped (not falsely passed) without Docker')

  rmSync(join(home, 'docker', 'chromium-seccomp.json'))
  const noSeccomp = await run(doctorDocker())
  assert.equal(noSeccomp.code, 1)
  assert.equal(noSeccomp.byId['stack-files'].status, 'FAIL')
  assert.match(noSeccomp.byId['stack-files'].detail, /chromium-seccomp\.json/)

  assert.deepEqual(
    (await import(pathToFileURL(join(PKG_DIR, 'src', 'doctor.mjs')).href)).evaluateComposeIsolation({
      services: { kovo: { security_opt: ['seccomp=unconfined'], privileged: true, volumes: ['/var/run/docker.sock:/var/run/docker.sock'] }, 'docker-proxy': { environment: ['EXEC=0'] } },
    }),
    ['kovo mounts the Docker socket', 'kovo runs privileged', 'kovo has no Chromium seccomp profile (security_opt seccomp=...)'],
  )
})

// --- Web-RPC: session handling, runs, export, scan ------------------------------------------------

function runPayload({ status = 'complete', phase = 'report', findings = [] as unknown[] } = {}) {
  return {
    run: { id: RUN_ID, projectId: PROJECT_ID, goal: 'g', status, phase, capabilityTier: 1, budgetUsd: 5, scopeRevision: 2, candidates: [] },
    project: { name: 'Demo' },
    findings,
    reports: [{ id: REPORT_ID, version: 1 }],
    projection: { totals: { exchanges: 3 } },
  }
}

const HIGH_CONFIRMED = { id: 'f1', severity: 'high', status: 'confirmed', title: 'Verified issue', origin: 'http://target.test' }
const HIGH_CANDIDATE = { id: 'f2', severity: 'critical', status: 'candidate', title: 'Unverified lead', origin: 'http://target.test' }
const MEDIUM_CONFIRMED = { id: 'f3', severity: 'medium', status: 'confirmed', title: 'Medium issue', origin: 'http://target.test' }

test('rpc: session.json must be 0600; token precedence and secrets never leak into errors', async t => {
  const home = join(tempDir(t), 'home')
  const fake = await fakeKovo(t, {
    workspaceData: () => ({ recentRuns: [] }),
  })
  mkdirSync(home, { recursive: true })
  const file = join(home, 'session.json')
  writeFileSync(file, JSON.stringify({ url: fake.url, origin: fake.url, token: TOKEN }))
  chmodSync(file, 0o644)
  const insecure = await cli(['runs', 'list', '--dir', home])
  assert.equal(insecure.code, 1)
  assert.match(insecure.stderr, /insecure permissions \(0644\)/)
  assert.match(insecure.stderr, /hint: chmod 600/)
  assert.ok(!insecure.stderr.includes(TOKEN))

  chmodSync(file, 0o600)
  const ok = await cli(['runs', 'list', '--dir', home])
  assert.equal(ok.code, 0, ok.stderr)
  assert.match(ok.stdout, /No runs yet/)
  assert.equal(fake.calls.at(-1)?.headers.cookie, `kovo_local=${TOKEN}`)
  assert.equal(fake.calls.at(-1)?.headers['x-tsr-serverfn'], 'true')
  assert.equal(fake.calls.at(-1)?.headers.origin, fake.url)

  // --token beats KOVO_TOKEN beats session.json; a wrong token is a clean 401 without echoing it.
  const wrong = await cli(['runs', 'list', '--dir', home, '--token', OTHER_TOKEN], { env: { KOVO_TOKEN: TOKEN } })
  assert.equal(wrong.code, 1)
  assert.match(wrong.stderr, /HTTP 401/)
  assert.match(wrong.stderr, /kovo login/)
  assert.ok(!wrong.stderr.includes(OTHER_TOKEN) && !wrong.stderr.includes(TOKEN))
  const env = await cli(['runs', 'list', '--dir', home], { env: { KOVO_TOKEN: OTHER_TOKEN } })
  assert.equal(env.code, 1, 'KOVO_TOKEN overrides the saved session')

  assert.equal((await cli(['runs', 'list', '--dir', home, '--token', 'not-hex'])).code, 1)
  const unreachable = await cli(['runs', 'list', '--url', 'http://127.0.0.1:1', '--token', TOKEN, '--dir', home])
  assert.equal(unreachable.code, 1)
  assert.match(unreachable.stderr, /Cannot reach Kovo/)
  assert.equal((await cli(['runs', 'list', '--url', 'http://user:pw@127.0.0.1:1', '--token', TOKEN, '--dir', home])).code, 1)

  const written = rpc.writeSession(join(home, 'fresh'), { url: fake.url, token: TOKEN })
  assert.equal(statSync(written).mode & 0o777, 0o600)
  assert.equal(statSync(join(home, 'fresh')).mode & 0o777, 0o700)
})

test('kovo runs list / inspect / export over Web-RPC', async t => {
  const dir = tempDir(t)
  const fake = await fakeKovo(t, {
    workspaceData: () => ({ recentRuns: [{ id: RUN_ID, projectId: PROJECT_ID, status: 'complete', phase: 'report', startedAt: 0 }] }),
    runShellData: (data: { runId: string }) => {
      assert.equal(data.runId, RUN_ID)
      return { runs: [
        { id: RUN_ID, projectId: PROJECT_ID, projectName: 'Demo', status: 'complete', phase: 'report', findings: 2, createdAt: 1 },
        { id: '55555555-5555-4555-8555-555555555555', projectId: 'other', projectName: 'Other', status: 'running', phase: 'exploit', findings: 0, createdAt: 0 },
      ] }
    },
    runData: () => runPayload({ findings: [HIGH_CONFIRMED, HIGH_CANDIDATE, MEDIUM_CONFIRMED] }),
    exportSarifAction: (data: { runId: string; reportId?: string }) => {
      assert.deepEqual(data, { runId: RUN_ID, reportId: REPORT_ID })
      return { filename: 'kovo.sarif', content: '{"version":"2.1.0"}' }
    },
    downloadReportMarkdown: (data: { reportId: string }) => ({ filename: 'r.md', content: `# Report ${data.reportId}\n` }),
  })
  const conn = ['--url', fake.url, '--token', TOKEN, '--dir', join(dir, 'home')]

  const list = await cli(['runs', 'list', ...conn, '--project', PROJECT_ID, '--json'])
  assert.equal(list.code, 0, list.stderr)
  assert.deepEqual(JSON.parse(list.stdout).map((r: { id: string }) => r.id), [RUN_ID])
  const table = await cli(['runs', 'list', ...conn, '--limit', '1'])
  assert.match(table.stdout, /^RUN\s+STATUS\s+PHASE/)
  assert.equal(table.stdout.trim().split('\n').length, 2)

  const inspect = await cli(['runs', 'inspect', RUN_ID, ...conn, '--json'])
  assert.equal(inspect.code, 0, inspect.stderr)
  const summary = JSON.parse(inspect.stdout)
  assert.equal(summary.status, 'complete')
  assert.deepEqual(summary.findings.bySeverity, { critical: 0, high: 1, medium: 1, low: 0, informational: 0 })
  assert.equal(summary.findings.total, 3)
  assert.deepEqual(summary.verifiedFindings.map((f: { id: string }) => f.id), ['f1', 'f3'], 'candidates are not verified findings')
  assert.match((await cli(['runs', 'inspect', RUN_ID, ...conn])).stdout, /Findings  : 2 verified of 3/)

  const sarifPath = join(dir, 'out', 'kovo.sarif')
  const exp = await cli(['runs', 'export', RUN_ID, ...conn, '--out', sarifPath])
  assert.equal(exp.code, 0, exp.stderr)
  assert.equal(readFileSync(sarifPath, 'utf8'), '{"version":"2.1.0"}')
  assert.equal(statSync(sarifPath).mode & 0o777, 0o600)
  const md = await cli(['runs', 'export', RUN_ID, ...conn, '--format', 'markdown'])
  assert.equal(md.stdout, `# Report ${REPORT_ID}\n`)
  const json = await cli(['runs', 'export', RUN_ID, ...conn, '--format', 'json'])
  assert.equal(JSON.parse(json.stdout).id, RUN_ID)
  assert.equal((await cli(['runs', 'export', RUN_ID, ...conn, '--format', 'pdf'])).code, 1)

  // Server-side errors surface as clean CliErrors with redacted secrets.
  const failing = await fakeKovo(t, { runData: () => { throw new Error(`MODEL_REQUIRED token=${TOKEN}`) } })
  const err = await cli(['runs', 'inspect', RUN_ID, '--url', failing.url, '--token', TOKEN, '--dir', join(dir, 'home')])
  assert.equal(err.code, 1)
  assert.match(err.stderr, /runData: MODEL_REQUIRED/)
  assert.match(err.stderr, /Configure an AI model/)
  assert.ok(!err.stderr.includes(TOKEN))
})

/** Fake server SARIF: one Kovo result per verified finding (the CLI gates CI on exactly these results). */
function fakeSarif(findings: unknown[]) {
  const results = (findings as Array<{ id: string; severity: string; status: string }>)
    .filter(f => f.status === 'confirmed' || f.status === 'static_verified')
    .map(f => {
      const tierSection = f.status === 'confirmed' ? 'confirmed' : 'static_advisory'
      return { kind: 'fail', properties: { kovo: { findingId: f.id, effectiveSeverity: f.severity, tierSection } } }
    })
  return JSON.stringify({ version: '2.1.0', runs: [{ results }] })
}

function scanServer(t: { after: (fn: () => void) => void }, findings: unknown[], finalStatus = 'complete') {
  let scoped = false
  let polls = 0
  return fakeKovo(t, {
    createProject: (data: { name: string; seeds: string[]; environment: string; requestId: string }) => {
      assert.deepEqual(data.seeds, ['http://target.test'])
      assert.equal(data.environment, 'public')
      assert.match(data.requestId, /^[0-9a-f-]{36}$/)
      return { id: PROJECT_ID }
    },
    createRun: (data: Record<string, unknown>) => {
      assert.equal(data.projectId, PROJECT_ID)
      assert.equal(data.sourceMode, 'public')
      assert.equal(data.capabilityTier, 2)
      assert.equal(data.budgetUsd, 1.5)
      assert.equal(data.maxRpsPerOrigin, 3)
      assert.match(String(data.goal), /Source repository for context: https:\/\/github\.com\/acme\/app/)
      return { id: RUN_ID }
    },
    runData: () => {
      polls += 1
      if (!scoped) {
        if (polls === 1) return { ...runPayload({ status: 'running', phase: 'discovery' }), subdomainDiscoveryPending: true }
        const p = runPayload({ status: 'waiting', phase: 'review' })
        p.run.candidates = [
          { id: ASSET_ID, origin: 'http://target.test', thirdParty: false },
          { id: '66666666-6666-4666-8666-666666666666', origin: 'http://cdn.third.test', thirdParty: true },
        ] as never
        return p
      }
      return polls % 2 === 0 ? runPayload({ status: 'running', phase: 'exploit' }) : runPayload({ status: finalStatus, findings })
    },
    commandRun: (data: Record<string, unknown>) => {
      if (data.action === 'scope') {
        assert.deepEqual(data.assetIds, [ASSET_ID], 'only the requested first-party origin is approved')
        assert.equal(data.expectedScopeRevision, 2)
        assert.equal(data.consent, true)
        scoped = true
      }
      return { ok: true }
    },
    exportSarifAction: () => ({ filename: 'kovo.sarif', content: fakeSarif(findings) }),
    downloadReportMarkdown: () => ({ filename: 'r.md', content: '# r\n' }),
  })
}

const SCAN_ARGS = ['--origin', 'http://target.test/some/path', '--tier', '2', '--budget-usd', '1.5', '--max-rps', '3', '--repo', 'https://github.com/acme/app']

test('kovo scan: creates project + run, approves scope, waits, writes SARIF/Markdown, exit 2 on verified >= --fail-on', async t => {
  const dir = tempDir(t)
  const fake = await scanServer(t, [HIGH_CONFIRMED, HIGH_CANDIDATE])
  const sarif = join(dir, 'reports', 'kovo.sarif')
  const markdown = join(dir, 'reports', 'kovo.md')
  const r = await cli(['scan', ...SCAN_ARGS, '--url', fake.url, '--token', TOKEN, '--dir', join(dir, 'home'), '--sarif', sarif, '--markdown', markdown, '--json'])
  assert.equal(r.code, 2, r.stderr)
  const out = JSON.parse(r.stdout)
  assert.equal(out.exitCode, 2)
  assert.equal(out.failOn, 'high')
  assert.equal(out.url, `${fake.url}/runs/${RUN_ID}`)
  assert.equal(readFileSync(sarif, 'utf8'), fakeSarif([HIGH_CONFIRMED, HIGH_CANDIDATE]))
  assert.equal(readFileSync(markdown, 'utf8'), '# r\n')
  const names = fake.calls.map(c => c.name)
  assert.deepEqual(names.slice(0, 2), ['createProject', 'createRun'])
  assert.ok(names.indexOf('commandRun') > names.indexOf('createRun'))
  for (const c of fake.calls) {
    assert.equal(c.headers.cookie, `kovo_local=${TOKEN}`)
    assert.equal(c.method, wire.SERVER_FN_METHODS[c.name])
  }
})

test('kovo scan --fail-on: 0 when verified findings are below threshold; 2 when at/above; 1 when incomplete', async t => {
  const dir = tempDir(t)
  const base = (url: string) => ['scan', ...SCAN_ARGS, '--url', url, '--token', TOKEN, '--dir', join(dir, 'home')]
  const below = await scanServer(t, [MEDIUM_CONFIRMED, HIGH_CANDIDATE])
  const pass = await cli(base(below.url))
  assert.equal(pass.code, 0, pass.stderr)
  assert.match(pass.stdout, /Result    : PASS/)

  const atMedium = await scanServer(t, [MEDIUM_CONFIRMED])
  const fail = await cli([...base(atMedium.url), '--fail-on', 'medium'])
  assert.equal(fail.code, 2)
  assert.match(fail.stdout, /FAIL \(verified findings >= medium\)/)

  const stopped = await scanServer(t, [], 'failed')
  assert.equal((await cli(base(stopped.url))).code, 1, 'an incomplete run never reports a clean pass')

  assert.equal(runs.determineExitCode([{ severity: 'critical', status: 'static_verified' }], 'critical', 'complete'), 2)
  assert.equal(runs.determineExitCode([{ severity: 'low', status: 'confirmed' }], 'high', 'complete'), 0)
  assert.equal((await cli(['scan', '--origin', 'http://t.test', '--fail-on', 'severe', '--token', TOKEN])).code, 1)
  assert.equal((await cli(['scan', '--token', TOKEN])).code, 1, '--origin or --project is required')
  assert.equal((await cli(['scan', '--origin', 'ftp://t.test', '--token', TOKEN])).code, 1)
})

test('kovo scan --no-wait returns the run id right after scope approval', async t => {
  const dir = tempDir(t)
  const fake = await scanServer(t, [])
  const r = await cli(['scan', ...SCAN_ARGS, '--url', fake.url, '--token', TOKEN, '--dir', join(dir, 'home'), '--no-wait'])
  assert.equal(r.code, 0, r.stderr)
  assert.equal(r.stdout.trim(), RUN_ID)
  assert.ok(fake.calls.some(c => c.name === 'commandRun' && c.data.action === 'scope'))
  assert.ok(!fake.calls.some(c => c.name === 'exportSarifAction'))
})

test('kovo login: mints a pairing link from the local stack session and saves session.json 0600', async t => {
  const home = join(tempDir(t), 'stack')
  const fake = await fakeKovo(t, {})
  stack.materializeStack(home)
  const { runner, calls } = mockDocker(sub => (sub[0] === 'exec' ? { code: 0, stdout: `${TOKEN}\n` } : { code: 0 }))
  const r = await cli(['login', '--dir', home, '--json'], { runner, env: { KOVO_PORT: String(fake.port) } })
  assert.equal(r.code, 0, r.stderr)
  const out = JSON.parse(r.stdout)
  assert.match(out.pairingUrl, /\?pair=c{64}$/)
  assert.equal(out.sessionFile, join(home, 'session.json'))
  assert.equal(statSync(out.sessionFile).mode & 0o777, 0o600)
  assert.deepEqual(calls[0]!.args.slice(-5), ['exec', '-T', 'kovo', 'cat', '/data/local-session'])
  assert.ok(!r.stdout.includes(TOKEN))

  const remote = await cli(['login', '--dir', join(home, 'none'), '--url', fake.url])
  assert.equal(remote.code, 1)
  assert.match(remote.stderr, /Pass --token or set KOVO_TOKEN/)
  const noSave = await cli(['login', '--dir', join(home, 'remote'), '--url', fake.url, '--token', TOKEN, '--no-save', '--json'])
  assert.equal(noSave.code, 0, noSave.stderr)
  assert.equal(JSON.parse(noSave.stdout).sessionFile, null)
  assert.ok(!existsSync(join(home, 'remote', 'session.json')))
})
