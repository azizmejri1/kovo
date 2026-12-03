/**
 * `kovo upgrade` (packages/cli) + the passive "newer release" hint in `kovo doctor` / `kovo status`.
 * Hermetic, plain `node --test`: Docker is a mocked command runner, the Kovo server is a loopback
 * fake speaking the real seroval Web-RPC wire format, GitHub is an injected `latestRelease`, and every
 * filesystem effect lands in a temp `--dir`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const PKG_DIR = join(ROOT, 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const { runCli } = await load('src/cli.mjs')
const version = await load('src/version.mjs')
const wire = await load('src/wire.mjs')
const stack = await load('src/stack.mjs')

const pkg = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8'))
const TOKEN = 'a'.repeat(64)
const RUN_ID = '22222222-2222-4222-8222-222222222222'

type RunnerCall = { command: string; args: string[]; options: any }
type RunnerResult = { code: number; stdout?: string; stderr?: string }

function tempDir(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-upgrade-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function cli(argv: string[], overrides: Record<string, unknown> = {}) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: {},
    homedir: join(tmpdir(), 'kovo-upgrade-test-nonexistent-home'),
    sleep: async () => {},
    pollMs: 1,
    ...overrides,
    stdout: (s: string) => { stdout += s },
    stderr: (s: string) => { stderr += s },
  })
  return { code, stdout, stderr }
}

function mockDocker(handler: (sub: string[], call: RunnerCall) => RunnerResult | undefined = () => undefined) {
  const calls: RunnerCall[] = []
  const runner = async (command: string, args: string[], options: any = {}) => {
    const call = { command, args, options }
    calls.push(call)
    assert.equal(command, 'docker', 'the CLI only ever shells out to docker')
    let sub = args
    if (args[0] === 'compose' && args[1] === '--project-name') sub = args.slice(args.lastIndexOf('-f') + 2)
    if (sub[0] === 'compose' && sub[1] === 'version') return { code: 0, stdout: 'v2.29.1\n', stderr: '' }
    if (sub[0] === 'exec') return { code: 0, stdout: `${TOKEN}\n`, stderr: '' }
    return { stdout: '', stderr: '', ...(handler(sub, call) ?? { code: 0 }) }
  }
  return { runner, calls }
}

/** Loopback fake Kovo: /health plus `workspaceData` over the real server-fn wire format. */
async function fakeKovo(t: { after: (fn: () => void) => void }, workspace: () => unknown) {
  const byId = new Map(Object.keys(wire.SERVER_FN_MODULES).map((name: string) => [wire.serverFnId(name), name]))
  const rpcCalls: Array<{ name: string; cookie: string | undefined }> = []
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const send = (status: number, body: string, type = 'application/json') => {
        res.writeHead(status, { 'content-type': type })
        res.end(body)
      }
      if (url.pathname === '/health') return send(200, 'ok', 'text/plain')
      const m = /^\/_serverFn\/([0-9a-f]{64})$/.exec(url.pathname)
      if (!m || !byId.has(m[1]!)) return send(404, 'not found', 'text/plain')
      rpcCalls.push({ name: byId.get(m[1]!)!, cookie: req.headers.cookie })
      if (req.headers.cookie !== `kovo_local=${TOKEN}`) return send(401, '{}')
      send(200, JSON.stringify(wire.encodePayload({ result: workspace() }).t))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const port = (server.address() as { port: number }).port
  return { url: `http://127.0.0.1:${port}`, port, rpcCalls }
}

const idleWorkspace = () => ({
  workspace: { id: 'w', name: 'W' },
  projects: [{ id: 'p1', name: 'P', latestRun: { id: RUN_ID, status: 'complete' } }],
  recentRuns: [{ id: RUN_ID, status: 'complete' }],
})
const busyWorkspace = () => ({
  workspace: { id: 'w', name: 'W' },
  projects: [{ id: 'p1', name: 'P', latestRun: { id: RUN_ID, status: 'running' } }],
  recentRuns: [{ id: RUN_ID, status: 'running' }, { id: 'queued-run', status: 'queued' }],
})

/** An existing `kovo up` install whose compose file drifted from this CLI's bundled copy. */
function existingStack(home: string) {
  stack.materializeStack(home)
  writeFileSync(join(home, 'docker-compose.yml'), '# compose from an older CLI release\nservices: {}\n')
  writeFileSync(join(home, 'docker', 'chromium-seccomp.json'), '{"syscalls":[]}\n')
  writeFileSync(join(home, '.env'), 'OPENAI_API_KEY=keep-me\nKOVO_PORT_UNUSED=1\n')
  writeFileSync(join(home, 'compose.override.yml'), 'services: {}\n')
  const state = JSON.parse(readFileSync(join(home, 'kovo-cli.json'), 'utf8'))
  // Record the old files as CLI-managed so the refresh is a clean in-place update (no .bak).
  state.managedFiles = {
    'docker-compose.yml': createHash('sha256').update(readFileSync(join(home, 'docker-compose.yml'))).digest('hex'),
    [join('docker', 'chromium-seccomp.json')]: createHash('sha256').update(readFileSync(join(home, 'docker', 'chromium-seccomp.json'))).digest('hex'),
  }
  state.tag = 'v0.0.5'
  writeFileSync(join(home, 'kovo-cli.json'), JSON.stringify(state))
}

test('kovo upgrade: refreshes compose + seccomp, keeps .env, always pulls pinned kovo + kovo-worker, compose up -d, waits for /health', async t => {
  const home = join(tempDir(t), 'stack')
  existingStack(home)
  const fake = await fakeKovo(t, idleWorkspace)
  const { runner, calls } = mockDocker(sub => (sub[0] === 'image' ? { code: 0, stdout: 'sha256:present' } : undefined))
  const r = await cli(['upgrade', '--dir', home, '--port', String(fake.port), '--json'], { runner })
  assert.equal(r.code, 0, r.stderr)
  const out = JSON.parse(r.stdout)
  assert.equal(out.tag, version.DEFAULT_IMAGE_TAG)
  assert.equal(out.from, 'v0.0.5')
  assert.equal(out.healthy, true)
  assert.deepEqual(out.activeScans, { checked: true, count: 0 })
  assert.deepEqual(out.pulled, [version.DEFAULT_KOVO_IMAGE, version.DEFAULT_WORKER_IMAGE])
  assert.deepEqual(out.files.updated.sort(), ['docker-compose.yml', join('docker', 'chromium-seccomp.json')].sort())
  assert.deepEqual(out.files.backups, [])

  // Stack files now match the bundled assets; user files are untouched.
  assert.equal(readFileSync(join(home, 'docker-compose.yml'), 'utf8'), readFileSync(stack.BUNDLED_COMPOSE, 'utf8'))
  assert.equal(readFileSync(join(home, 'docker', 'chromium-seccomp.json'), 'utf8'), readFileSync(stack.BUNDLED_SECCOMP, 'utf8'))
  assert.equal(readFileSync(join(home, '.env'), 'utf8'), 'OPENAI_API_KEY=keep-me\nKOVO_PORT_UNUSED=1\n')
  assert.equal(readFileSync(join(home, 'compose.override.yml'), 'utf8'), 'services: {}\n')
  assert.ok(readFileSync(join(home, 'compose.kovo-cli.yml'), 'utf8').includes(`KOVO_WORKER_IMAGE: "${version.DEFAULT_WORKER_IMAGE}"`))
  assert.equal(JSON.parse(readFileSync(join(home, 'kovo-cli.json'), 'utf8')).tag, version.DEFAULT_IMAGE_TAG)

  // Images are always pulled (even when present locally), before compose recreates the containers.
  const pulls = calls.filter(c => c.args[0] === 'pull')
  assert.deepEqual(pulls.map(c => c.args[1]), [version.DEFAULT_KOVO_IMAGE, version.DEFAULT_WORKER_IMAGE])
  const up = calls.find(c => c.args.includes('up'))!
  assert.deepEqual(up.args.slice(-4), ['up', '-d', '--no-build', '--remove-orphans'])
  assert.ok(!up.args.includes('--volumes') && !calls.some(c => c.args.includes('down')), 'never tears down volumes')
  assert.ok(up.args.includes(join(home, 'compose.override.yml')), 'user override still included')
  assert.equal(up.options.env.KOVO_IMAGE, version.DEFAULT_KOVO_IMAGE)
  assert.equal(up.options.env.KOVO_WORKER_IMAGE, version.DEFAULT_WORKER_IMAGE)
  assert.ok(calls.indexOf(pulls.at(-1)!) < calls.indexOf(up))

  // Active-scan probe used the container's local session over Web-RPC; the secret never printed.
  assert.deepEqual(fake.rpcCalls.map(c => c.name), ['workspaceData'])
  assert.ok(!r.stdout.includes(TOKEN) && !r.stderr.includes(TOKEN))

  const text = await cli(['upgrade', '--dir', home, '--port', String(fake.port), '--tag', 'v9.9.9'], { runner })
  assert.equal(text.code, 0, text.stderr)
  assert.ok(text.stdout.includes(`Upgraded Kovo to v9.9.9 (from ${version.DEFAULT_IMAGE_TAG})`), text.stdout)
  assert.ok(text.stdout.includes(`URL        : ${fake.url}\n`), text.stdout)
  assert.deepEqual(calls.filter(c => c.args[0] === 'pull').slice(-2).map(c => c.args[1]),
    ['ghcr.io/kovo-sh/kovo:v9.9.9', 'ghcr.io/kovo-sh/kovo-worker:v9.9.9'])
})

test('kovo upgrade refuses (exit 1) while a scan is running or queued; --force proceeds', async t => {
  const home = join(tempDir(t), 'stack')
  existingStack(home)
  const fake = await fakeKovo(t, busyWorkspace)
  const { runner, calls } = mockDocker()
  const refused = await cli(['upgrade', '--dir', home, '--port', String(fake.port)], { runner })
  assert.equal(refused.code, 1)
  assert.ok(refused.stderr.includes('kovo: Active scan(s) in progress — wait until they finish or re-run with --force'), refused.stderr)
  assert.ok(refused.stderr.includes(`hint: 2 run(s) ${RUN_ID} (running), queued-run (queued).`), refused.stderr)
  assert.ok(!calls.some(c => c.args[0] === 'pull' || c.args.includes('up')), 'nothing pulled or restarted')
  assert.equal(readFileSync(join(home, 'docker-compose.yml'), 'utf8'), '# compose from an older CLI release\nservices: {}\n', 'stack files untouched on refusal')

  const forced = await cli(['upgrade', '--dir', home, '--port', String(fake.port), '--force', '--json'], { runner })
  assert.equal(forced.code, 0, forced.stderr)
  const out = JSON.parse(forced.stdout)
  assert.equal(out.forced, true)
  assert.deepEqual(out.activeScans, { checked: true, count: 2 })
  assert.equal(calls.filter(c => c.args[0] === 'pull').length, 2)
})

test('kovo upgrade: stopped stack skips the scan probe; --no-wait skips /health; missing stack fails clearly', async t => {
  const dir = tempDir(t)
  const home = join(dir, 'stack')
  existingStack(home)
  const { runner } = mockDocker()
  const down = async () => { throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }) }
  const r = await cli(['upgrade', '--dir', home, '--no-wait', '--json'], { runner, request: down })
  assert.equal(r.code, 0, r.stderr)
  const out = JSON.parse(r.stdout)
  assert.equal(out.healthy, null)
  assert.deepEqual(out.activeScans, { checked: true, count: 0 })

  const timeout = await cli(['upgrade', '--dir', home, '--timeout', '1'], { runner, request: down, now: (() => { let n = 0; return () => (n += 2_000) })() })
  assert.equal(timeout.code, 1)
  assert.ok(timeout.stderr.includes('did not become healthy within 1s'), timeout.stderr)
  assert.ok(timeout.stderr.includes('roll back with `kovo upgrade --tag <previous tag>`'), timeout.stderr)

  const none = await cli(['upgrade', '--dir', join(dir, 'nothing-here')], { runner })
  assert.equal(none.code, 1)
  assert.ok(none.stderr.includes('No Kovo stack found'), none.stderr)
  assert.ok(!existsSync(join(dir, 'nothing-here', 'docker-compose.yml')), 'upgrade never bootstraps a new stack')
  assert.equal((await cli(['upgrade', '--dir', home, '--tag', 'bad;tag'], { runner })).code, 1)
})

test('kovo upgrade --help exits 0 and documents the security-first flow', async () => {
  const r = await cli(['upgrade', '--help'])
  assert.equal(r.code, 0)
  for (const flag of ['--dir', '--port', '--bind', '--tag', '--url', '--force', '--no-wait', '--timeout', '--json']) {
    assert.ok(r.stdout.includes(flag), `help mentions ${flag}`)
  }
  assert.ok(r.stdout.includes('npx @kovo-sh/cli@latest upgrade'))
  assert.ok(r.stdout.includes('docker compose up -d --pull always'))
  const main = await cli(['--help'])
  assert.ok(main.stdout.includes("\n  upgrade   Upgrade Kovo to this CLI's release"), main.stdout)
  for (const text of [r.stdout, main.stdout, readFileSync(join(PKG_DIR, 'README.md'), 'utf8'), readFileSync(join(ROOT, 'README.md'), 'utf8')]) {
    assert.ok(!/curl[^\n|]*\|\s*(?:ba|z)?sh/.test(text), 'never suggests curl | sh')
  }
})

test('packages/cli stays zero-dependency with no install scripts', () => {
  assert.deepEqual(pkg.dependencies, {})
  assert.equal(pkg.devDependencies, undefined)
  assert.equal(pkg.optionalDependencies, undefined)
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish']) {
    assert.equal(pkg.scripts?.[hook], undefined, `no ${hook} script`)
  }
})

test('update hint: doctor/status print one non-blocking line when a newer release exists; silent for --json, opt-out, offline, or up-to-date', async t => {
  const home = join(tempDir(t), 'stack')
  existingStack(home)
  const { runner } = mockDocker()
  const healthy = async () => ({ status: 200, headers: {}, text: 'ok' })
  const newer = async () => 'v99.0.0'

  const status = await cli(['status', '--dir', home], { runner, request: healthy, latestRelease: newer })
  assert.equal(status.code, 0)
  assert.ok(status.stderr.includes('[kovo] Update available: Kovo v99.0.0 (you have v0.0.5) — run `npx @kovo-sh/cli@latest upgrade`'), status.stderr)

  const doctor = await cli(['doctor', '--dir', home], { runner, request: healthy, latestRelease: newer, nodeVersion: '24.1.0' })
  assert.ok(doctor.stderr.includes('Update available: Kovo v99.0.0'), doctor.stderr)

  let lookups = 0
  const counted = async () => { lookups += 1; return 'v99.0.0' }
  const json = await cli(['status', '--dir', home, '--json'], { runner, request: healthy, latestRelease: counted })
  assert.doesNotThrow(() => JSON.parse(json.stdout))
  assert.ok(!json.stderr.includes('Update available'))
  const optOut = await cli(['status', '--dir', home], { runner, request: healthy, latestRelease: counted, env: { KOVO_DISABLE_UPDATE_CHECK: '1' } })
  assert.ok(!optOut.stderr.includes('Update available'))
  assert.equal(lookups, 0, '--json and KOVO_DISABLE_UPDATE_CHECK=1 never look up releases')

  const offline = await cli(['doctor', '--dir', home], { runner, request: healthy, latestRelease: async () => { throw new Error('ENOTFOUND') }, nodeVersion: '24.1.0' })
  assert.ok(!offline.stderr.includes('Update available'))
  const offlineDoctorJson = await cli(['doctor', '--dir', home, '--json'], { runner, request: healthy, nodeVersion: '24.1.0' })
  const offlineTextDoctor = await cli(['doctor', '--dir', home], { runner, request: healthy, latestRelease: async () => { throw new Error('ENOTFOUND') }, nodeVersion: '24.1.0' })
  assert.equal(offlineTextDoctor.code, JSON.parse(offlineDoctorJson.stdout).ok ? 0 : 1, 'an offline lookup never changes the doctor exit code')
  const same = await cli(['status', '--dir', home], { runner, request: healthy, latestRelease: async () => 'v0.0.5' })
  assert.ok(!same.stderr.includes('Update available'))
  const rc = await cli(['status', '--dir', home], { runner, request: healthy, latestRelease: async () => 'v0.0.5-rc.1' })
  assert.ok(!rc.stderr.includes('Update available'), 'a prerelease is never newer than its final release')

  // Release lookup: anonymous GitHub GET, bounded by the deadline even if the transport hangs.
  const seen: Array<{ url: string; headers: Record<string, string> }> = []
  const gh = await stack.fetchLatestReleaseTag({
    request: async (url: string, opts: { headers: Record<string, string> }) => {
      seen.push({ url, headers: opts.headers })
      return { status: 200, headers: {}, text: JSON.stringify({ tag_name: 'v0.0.7', body: 'x' }) }
    },
  })
  assert.equal(gh, 'v0.0.7')
  assert.equal(seen[0]!.url, 'https://api.github.com/repos/kovo-sh/kovo/releases/latest')
  assert.deepEqual(Object.keys(seen[0]!.headers).sort(), ['accept', 'user-agent'])
  const started = Date.now()
  assert.equal(await stack.fetchLatestReleaseTag({ request: () => new Promise(() => {}) }, { timeoutMs: 50 }), null)
  assert.ok(Date.now() - started < 1_000)
  assert.equal(await stack.fetchLatestReleaseTag({ request: async () => ({ status: 403, text: '' }) }), null)
  assert.equal(await stack.fetchLatestReleaseTag({ request: async () => ({ status: 200, text: '{"tag_name":"v1.0.0; rm -rf"}' }) }), null)
  assert.equal(stack.compareReleaseTags('v0.0.7-rc.1', 'v0.0.7'), -1)
  assert.equal(stack.compareReleaseTags('v0.0.8', 'v0.0.7'), 1)
})
