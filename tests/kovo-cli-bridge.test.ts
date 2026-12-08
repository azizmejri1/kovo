/**
 * Hermetic tests for the opt-in Generic Read-Only Agent Bridge (`scripts/lib/cli-bridge-core.mjs` +
 * `scripts/kovo-cli-bridge.mjs`): bearer auth boundary, opaque snapshot jail, read-only CLI argv contract,
 * loopback + Unix-socket round trips, and graceful fallback classification.
 *
 * Every provider binary is a fake stub script; zero live LLM / real `claude` calls.
 */
import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { request } from 'node:http'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  CLAUDE_READ_ONLY_TOOLS,
  buildProviderSpawnSpec,
  createCliBridgeServer,
  listenCliBridge,
  type CliBridgeServer,
} from '../scripts/lib/cli-bridge-core.mjs'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const TOKEN = 'a'.repeat(64)
const WORK = mkdtempSync(join(resolveKovoTmpDir(), 'cli-bridge-test-'))
const SNAPSHOTS = join(WORK, 'snapshots')
const TMP_ROOT = join(WORK, 'missions')
const OUTSIDE = join(WORK, 'outside')
const STUB = join(WORK, 'fake-agent.cjs')

const STUB_SOURCE = `#!/usr/bin/env node
const fs = require('node:fs')
let input = ''
process.stdin.on('data', d => { input += d })
process.stdin.on('end', () => {
  const mode = (/MODE:(\\w+)/.exec(input) || [])[1] || 'ok'
  const pidFile = (/PIDFILE:(\\S+)/.exec(input) || [])[1]
  if (pidFile) fs.writeFileSync(pidFile, String(process.pid))
  const out = v => process.stdout.write(JSON.stringify(v))
  const ok = () => out({ type: 'result', subtype: 'success', is_error: false, result: 'done',
    structured_output: { cwd: process.cwd(), leakedEnv: Object.keys(process.env).filter(k => k.startsWith('KOVO_')) },
    usage: { input_tokens: 11, output_tokens: 7 }, total_cost_usd: 0.001 })
  if (mode === 'ok') ok()
  else if (mode === 'safety') process.exit(42)
  else if (mode === 'ratelimit') { out({ type: 'result', is_error: true, result: 'API Error: rate limit exceeded' }); process.exit(1) }
  else if (mode === 'badjson') process.stdout.write('this is not json')
  else if (mode === 'hang') setInterval(() => {}, 1000)
  else if (mode === 'slow') setTimeout(ok, 400)
})
`

type Reply = { status: number; body: Record<string, any> }

function call(
  target: { port?: number; socketPath?: string },
  method: string,
  path: string,
  body?: unknown,
  token: string | null = TOKEN,
): Promise<Reply> {
  const payload =
    body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body)
  return new Promise((resolvePromise, reject) => {
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (token !== null) headers.authorization = `Bearer ${token}`
    const req = request({ host: '127.0.0.1', ...target, method, path, headers }, res => {
      let text = ''
      res.on('data', c => (text += c))
      res.on('end', () =>
        resolvePromise({ status: res.statusCode ?? 0, body: text ? JSON.parse(text) : {} }),
      )
    })
    req.on('error', reject)
    req.end(payload)
  })
}

function mission(overrides: Record<string, unknown> = {}) {
  return {
    taskId: 't1',
    provider: 'claude',
    systemPrompt: 'You audit source read-only.',
    userPrompt: 'MODE:ok',
    ...overrides,
  }
}

const bridges: CliBridgeServer[] = []
async function startBridge(opts: Record<string, unknown> = {}) {
  const bridge = createCliBridgeServer({
    token: TOKEN,
    snapshotsRoot: SNAPSHOTS,
    tmpRoot: TMP_ROOT,
    bins: { claude: STUB, codex: STUB, gemini: join(WORK, 'missing-gemini') },
    env: { ...process.env, KOVO_INTERNAL_SECRET: 'never-forward' },
    minTimeoutMs: 50,
    killGraceMs: 200,
    ...opts,
  })
  bridges.push(bridge)
  const addr = await listenCliBridge(bridge, { port: 0 })
  return { bridge, target: { port: Number(new URL(addr).port) } }
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    if ((err as { code?: string }).code === 'ESRCH') return false
    throw err
  }
}

before(() => {
  mkdirSync(join(SNAPSHOTS, 'repo-1'), { recursive: true })
  mkdirSync(TMP_ROOT, { recursive: true })
  mkdirSync(OUTSIDE, { recursive: true })
  symlinkSync(OUTSIDE, join(SNAPSHOTS, 'escape'))
  writeFileSync(STUB, STUB_SOURCE)
  chmodSync(STUB, 0o755)
})

after(async () => {
  await Promise.all(bridges.map(b => b.close()))
  rmSync(WORK, { recursive: true, force: true })
})

describe('cli bridge auth boundary', () => {
  it('rejects missing and wrong bearer tokens with 401 and accepts the valid token', async () => {
    const { target } = await startBridge()
    assert.equal((await call(target, 'GET', '/v1/health', undefined, null)).status, 401)
    assert.equal((await call(target, 'GET', '/v1/health', undefined, 'b'.repeat(64))).status, 401)
    assert.equal(
      (await call(target, 'POST', '/v1/read-only-agent', mission(), 'short')).status,
      401,
    )
    const health = await call(target, 'GET', '/v1/health')
    assert.equal(health.status, 200)
    assert.deepEqual(health.body, {
      ok: true,
      protocolVersion: 1,
      providers: {
        claude: { available: true },
        codex: { available: true },
        gemini: { available: false },
      },
      activeMissions: 0,
      maxConcurrency: 4,
    })
    const ok = await call(target, 'POST', '/v1/read-only-agent', mission())
    assert.equal(ok.status, 200)
    assert.equal(ok.body.status, 'ok')
  })

  it('rejects oversized bodies (413) and malformed missions (400)', async () => {
    const { target } = await startBridge()
    const huge = mission({ userPrompt: 'x'.repeat(600 * 1024) })
    assert.equal((await call(target, 'POST', '/v1/read-only-agent', huge)).status, 413)
    assert.equal((await call(target, 'POST', '/v1/read-only-agent', '{nope')).status, 400)
    assert.equal(
      (await call(target, 'POST', '/v1/read-only-agent', mission({ provider: 'bash' }))).status,
      400,
    )
    assert.equal(
      (await call(target, 'POST', '/v1/read-only-agent', mission({ model: 'x; rm -rf' }))).status,
      400,
    )
    assert.equal(
      (await call(target, 'POST', '/v1/read-only-agent', mission({ taskId: '' }))).status,
      400,
    )
  })
})

describe('cli bridge snapshot jail', () => {
  it('rejects traversal, absolute, symlink-escaping, and unknown snapshot ids', async () => {
    const { target } = await startBridge()
    const post = (id: string) =>
      call(target, 'POST', '/v1/read-only-agent', mission({ repoSnapshotId: id }))
    for (const id of ['../etc', '/etc', 'a\\b', '..'])
      assert.equal((await post(id)).status, 400, id)
    const escape = await post('escape')
    assert.equal(escape.status, 400)
    assert.equal(escape.body.error, 'repo_snapshot_escapes_root')
    assert.equal((await post('does-not-exist')).status, 404)
  })

  it('runs inside the resolved snapshot dir, or a fresh temp dir that is removed afterwards', async () => {
    const { target } = await startBridge()
    const snap = await call(
      target,
      'POST',
      '/v1/read-only-agent',
      mission({ repoSnapshotId: 'repo-1' }),
    )
    assert.equal(snap.status, 200)
    assert.equal(snap.body.outputJson.cwd, realpathSync(join(SNAPSHOTS, 'repo-1')))
    assert.deepEqual(snap.body.outputJson.leakedEnv, [])
    const fresh = await call(
      target,
      'POST',
      '/v1/read-only-agent',
      mission({ repoSnapshotId: null }),
    )
    assert.equal(fresh.body.status, 'ok')
    assert.ok(String(fresh.body.outputJson.cwd).startsWith(realpathSync(TMP_ROOT)))
    assert.equal(existsSync(fresh.body.outputJson.cwd), false)
  })
})

describe('cli bridge read-only argv contract', () => {
  const FORBIDDEN =
    /\b(Bash|Edit|Write|WebFetch|MultiEdit|NotebookEdit)\b|dangerously|bypassPermissions|--yolo|full-auto/
  for (const provider of ['claude', 'codex', 'gemini']) {
    it(`${provider}: read-only flags, no exec/write tools, shell:false`, () => {
      const spec = buildProviderSpawnSpec({
        provider,
        model: 'some-model',
        systemPrompt: 'sys',
        userPrompt: 'user',
        outputJsonSchema: { type: 'object' },
        maxTurns: 99,
        cwd: WORK,
        env: {
          PATH: '/usr/bin',
          KOVO_TOKEN: 'x',
          OPENROUTER_API_KEY: 'y',
          ANTHROPIC_API_KEY: 'native',
        },
      })
      for (const arg of spec.args) assert.doesNotMatch(arg, FORBIDDEN)
      assert.equal(spec.options.shell, false)
      assert.equal(spec.options.cwd, WORK)
      assert.deepEqual(Object.keys(spec.options.env).sort(), ['ANTHROPIC_API_KEY', 'PATH'])
      const flag = (name: string) => spec.args[spec.args.indexOf(name) + 1]
      if (provider === 'claude') {
        assert.equal(flag('--tools'), CLAUDE_READ_ONLY_TOOLS)
        assert.equal(CLAUDE_READ_ONLY_TOOLS, 'Read,Grep,Glob')
        // Read-only is enforced by --restricted + the Read/Grep/Glob tool allowlist (plan mode was dropped).
        assert.ok(!spec.args.includes('--permission-mode'))
        assert.ok(spec.args.includes('--restricted'))
        assert.equal(flag('--mcp-config'), '{"mcpServers":{}}')
        assert.equal(flag('--max-turns'), '30')
        assert.ok(spec.args.includes('--strict-mcp-config') && spec.args.includes('--restricted'))
        assert.equal(spec.stdin, 'user')
      } else if (provider === 'codex') {
        assert.equal(flag('--sandbox'), 'read-only')
        assert.ok(spec.args.includes('--json'))
      } else {
        assert.ok(spec.args.includes('--sandbox'))
        assert.equal(flag('--output-format'), 'json')
      }
      if (provider !== 'claude')
        assert.ok(spec.stdin.includes('sys') && spec.stdin.includes('user'))
    })
  }
})

describe('cli bridge happy path', () => {
  it('loopback round-trip returns ok + outputJson + usage', async () => {
    const { target } = await startBridge()
    const res = await call(
      target,
      'POST',
      '/v1/read-only-agent',
      mission({ outputJsonSchema: { type: 'object' } }),
    )
    assert.equal(res.status, 200)
    assert.equal(res.body.status, 'ok')
    assert.equal(res.body.taskId, 't1')
    assert.equal(res.body.provider, 'claude')
    assert.equal(typeof res.body.outputJson.cwd, 'string')
    assert.deepEqual(res.body.usage, { inputTokens: 11, outputTokens: 7, costUsd: 0.001 })
    assert.equal(typeof res.body.durationMs, 'number')
  })

  it('unix socket is created mode 0600 and serves the same protocol', async () => {
    const socketPath = join(WORK, 'b.sock')
    const bridge = createCliBridgeServer({
      token: TOKEN,
      snapshotsRoot: SNAPSHOTS,
      tmpRoot: TMP_ROOT,
      bins: { claude: STUB },
    })
    bridges.push(bridge)
    assert.equal(await listenCliBridge(bridge, { socket: socketPath }), `unix:${socketPath}`)
    assert.equal(statSync(socketPath).mode & 0o777, 0o600)
    assert.equal((await call({ socketPath }, 'GET', '/v1/health', undefined, null)).status, 401)
    const res = await call({ socketPath }, 'POST', '/v1/read-only-agent', mission())
    assert.equal(res.body.status, 'ok')
  })
})

describe('cli bridge graceful fallbacks', () => {
  it('classifies ENOENT, exit 42, rate limit, and invalid JSON', async () => {
    const { target } = await startBridge()
    const post = (m: Record<string, unknown>) =>
      call(target, 'POST', '/v1/read-only-agent', mission(m))
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ provider: 'gemini' }, 'cli_unavailable'],
      [{ userPrompt: 'MODE:safety' }, 'safety_stop'],
      [{ userPrompt: 'MODE:ratelimit' }, 'rate_limited'],
      [{ userPrompt: 'MODE:badjson' }, 'invalid_json_output'],
    ]
    for (const [m, reason] of cases) {
      const res = await post(m)
      assert.equal(res.status, 200)
      assert.equal(res.body.status, 'fallback', reason)
      assert.equal(res.body.fallbackReason, reason)
    }
  })

  it('timeout kills the child process group', async () => {
    const { target } = await startBridge()
    const pidFile = join(WORK, 'hang.pid')
    const res = await call(
      target,
      'POST',
      '/v1/read-only-agent',
      mission({ userPrompt: `MODE:hang PIDFILE:${pidFile}`, timeoutMs: 600 }),
    )
    assert.equal(res.body.fallbackReason, 'timeout')
    assert.equal(isAlive(Number(readFileSync(pidFile, 'utf8'))), false)
  })

  it('saturated concurrency returns 429 bridge_busy', async () => {
    const { bridge, target } = await startBridge({ maxConcurrency: 1 })
    const first = call(target, 'POST', '/v1/read-only-agent', mission({ userPrompt: 'MODE:slow' }))
    while (bridge.activeMissions === 0) await new Promise(r => setTimeout(r, 5))
    const busy = await call(target, 'POST', '/v1/read-only-agent', mission({ taskId: 't2' }))
    assert.equal(busy.status, 429)
    assert.equal(busy.body.fallbackReason, 'bridge_busy')
    assert.equal((await first).body.status, 'ok')
  })
})

describe('kovo-cli-bridge CLI entrypoint', () => {
  it('prints a secret-free ready line and writes a mode-0600 token file', async () => {
    const tokenFile = join(WORK, 'cli', 'bridge.token')
    const child = spawn(
      process.execPath,
      [
        'scripts/kovo-cli-bridge.mjs',
        '--port',
        '0',
        '--token-file',
        tokenFile,
        '--snapshots-root',
        SNAPSHOTS,
      ],
      { cwd: REPO_ROOT, env: { ...process.env, KOVO_CLI_BRIDGE_TOKEN: '' } },
    )
    const line = await new Promise<string>((resolvePromise, reject) => {
      let out = ''
      child.stdout.on('data', c => {
        out += c
        if (out.includes('\n')) resolvePromise(out)
      })
      child.on('exit', code => reject(new Error(`bridge exited early: ${code}`)))
    })
    const token = readFileSync(tokenFile, 'utf8').trim()
    assert.match(token, /^[0-9a-f]{64}$/)
    assert.equal(statSync(tokenFile).mode & 0o777, 0o600)
    assert.match(line, /listening addr=http:\/\/127\.0\.0\.1:\d+ /)
    assert.ok(!line.includes(token))
    const port = Number(/127\.0\.0\.1:(\d+)/.exec(line)?.[1])
    assert.equal((await call({ port }, 'GET', '/v1/health', undefined, token)).status, 200)
    const exited = new Promise(r => child.once('exit', r))
    child.kill('SIGTERM')
    await exited
  })

  it('refuses to start without a token file or env token', async () => {
    const child = spawn(process.execPath, ['scripts/kovo-cli-bridge.mjs', '--port', '0'], {
      cwd: REPO_ROOT,
      env: { ...process.env, KOVO_CLI_BRIDGE_TOKEN: '' },
    })
    assert.equal(await new Promise(r => child.once('exit', r)), 2)
  })
})
