/**
 * Code Mode / PTC (Programmatic Tool Calling) worker-side runtime tests.
 *
 * Covers:
 *  1. `worker/ptc_client.ts` live Unix-socket round-trip (test-local RPC host stub) for `http` (both
 *     positional and object call forms), `batch`, `race`, `browser`, `oob`, `probe`, `analyze`,
 *     `searchRun`, `repo`, `recordFact`, `queryCves`, and error propagation.
 *  2. `runPtcScript` from `worker/bridge.ts` executing async TS snippets against the stub host,
 *     returning structured JSON separately from `console.log` stdout, masking secrets, capping result
 *     JSON at 32 KiB, and removing its temp dir in `finally`.
 *  3. `LinuxWorkerBackend` & `WarmWorkerPool` `/kovo-ptc` readonly mount lifecycle (cold session,
 *     Layer-3 `rpcMountDir` exclusion, warm-pool reuse preservation, and `session.ptcExec` NDJSON).
 */
import assert from 'node:assert/strict'
import { type ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'
import { PTC_CONTAINER_DIR, readPtcClientSource } from '../src/server/runtime/tools/ptc-rpc.ts'
import { LinuxWorkerBackend, type DockerRunner } from '../src/server/runtime/sandbox/worker-backend.ts'
import { runPtcScript } from '../worker/bridge.ts'
import { createKovoClient } from '../worker/ptc_client.ts'

function makeTempDir(t: { after(fn: () => void | Promise<void>): void }, prefix = 'kovo-ptc-test-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function extractMounts(args: string[]): string[] {
  const mounts: string[] = []
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--mount' && args[i + 1]) mounts.push(args[i + 1]!)
  }
  return mounts
}

function makeFakeSessionSpawner(onRequest: (msg: Record<string, unknown>) => Record<string, unknown>) {
  const children: Array<{ proc: ChildProcess; emitClose: (code: number) => void }> = []
  const spawner = (_name: string): ChildProcess => {
    const emitter = new EventEmitter() as ChildProcess
    const stdin = new PassThrough()
    const stdout = new PassThrough()
    const stderr = new PassThrough()
    ;(emitter as unknown as { stdin: PassThrough; stdout: PassThrough; stderr: PassThrough }).stdin = stdin
    ;(emitter as unknown as { stdout: PassThrough }).stdout = stdout
    ;(emitter as unknown as { stderr: PassThrough }).stderr = stderr
    let buf = ''
    let closed = false
    const emitClose = (code: number) => {
      if (closed) return
      closed = true
      emitter.emit('close', code, null)
    }
    ;(emitter as unknown as { kill: () => boolean }).kill = () => {
      emitClose(0)
      return true
    }
    stdin.on('data', (chunk: Buffer) => {
      buf += chunk.toString('utf8')
      let nl = buf.indexOf('\n')
      while (nl !== -1) {
        const line = buf.slice(0, nl).trim()
        buf = buf.slice(nl + 1)
        if (line) {
          const msg = JSON.parse(line) as Record<string, unknown>
          if (msg.op === 'shutdown') {
            stdout.write(JSON.stringify({ id: msg.id, ok: true }) + '\n')
            emitClose(0)
          } else {
            const reply = onRequest(msg)
            stdout.write(JSON.stringify({ id: msg.id, ok: true, result: reply }) + '\n')
          }
        }
        nl = buf.indexOf('\n')
      }
    })
    children.push({ proc: emitter, emitClose })
    return emitter
  }
  return { spawner, children }
}

/** Minimal test-local stand-in for the host PTC RPC endpoint the worker client talks to
 * (`POST /rpc` on `<hostDir>/ptc.sock`, `x-kovo-rpc-token` auth, `{ ok, result | error }` envelope). */
async function startPtcHostStub(
  t: { after(fn: () => void | Promise<void>): void },
  hostDir: string,
  dispatch: (op: string, args: Record<string, unknown>) => Promise<unknown>,
): Promise<{ socketPath: string; tokenPath: string }> {
  const socketPath = join(hostDir, 'ptc.sock')
  const tokenPath = join(hostDir, 'token')
  const token = randomUUID()
  writeFileSync(tokenPath, token, { mode: 0o600 })
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => {
      const reply = (status: number, body: Record<string, unknown>) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (req.method !== 'POST' || req.url !== '/rpc') return reply(404, { ok: false, error: 'Unknown PTC RPC endpoint.' })
      if (req.headers['x-kovo-rpc-token'] !== token) return reply(401, { ok: false, error: 'Unauthorized PTC RPC token.' })
      const { op, args } = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { op: string; args: Record<string, unknown> }
      dispatch(op, args ?? {}).then(
        result => reply(200, { ok: true, result }),
        (err: unknown) => reply(200, { ok: false, error: err instanceof Error ? err.message : String(err) }),
      )
    })
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(socketPath, () => resolve())
  })
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  return { socketPath, tokenPath }
}

describe('worker/ptc_client.ts end-to-end against the host RPC socket', () => {
  test('routes http (both overloads), batch, race, searchRun, all allowed ops, and propagates errors', async t => {
    const hostDir = makeTempDir(t)
    const received: Array<{ op: string; args: Record<string, unknown> }> = []
    const server = await startPtcHostStub(t, hostDir, async (op, args) => {
      received.push({ op, args })
      if (args.triggerError) throw new Error('upstream scope denied')
      return { op, args, status: 200 }
    })

    const kovo = createKovoClient({ socketPath: server.socketPath, tokenFile: server.tokenPath })

    // Positional http(method, pathAndQuery, opts)
    const r1 = await kovo.http('GET', '/api/test', { as: 'member_b' }) as { op: string; args: Record<string, unknown> }
    assert.equal(r1.op, 'http')
    assert.deepEqual(r1.args, { method: 'GET', pathAndQuery: '/api/test', as: 'member_b' })

    // Object http({ method, pathAndQuery, ... })
    const r2 = await kovo.http({ method: 'post', pathAndQuery: '/api/orders', body: { qty: 1 }, as: 'admin' }) as {
      op: string
      args: Record<string, unknown>
    }
    assert.equal(r2.op, 'http')
    assert.deepEqual(r2.args, { method: 'POST', pathAndQuery: '/api/orders', body: { qty: 1 }, as: 'admin' })

    // batch & race -> http with mode: 'batch' / 'race'
    const rBatch = await kovo.batch([{ method: 'GET', pathAndQuery: '/a' }, { method: 'GET', pathAndQuery: '/b' }]) as {
      op: string
      args: Record<string, unknown>
    }
    assert.equal(rBatch.op, 'http')
    assert.equal(rBatch.args.mode, 'batch')
    assert.equal((rBatch.args.requests as unknown[]).length, 2)

    const rRace = await kovo.race([{ method: 'POST', pathAndQuery: '/redeem' }, { method: 'POST', pathAndQuery: '/redeem' }]) as {
      op: string
      args: Record<string, unknown>
    }
    assert.equal(rRace.op, 'http')
    assert.equal(rRace.args.mode, 'race')
    assert.equal((rRace.args.requests as unknown[]).length, 2)

    // Remaining typed tool methods
    await kovo.browser({ url: '/dashboard' })
    await kovo.oob({ action: 'mint' })
    await kovo.probe({ family: 'authz' })
    await kovo.analyze({ tool: 'jwt-decode' })
    await kovo.searchRun({ query: 'tenant' })
    await kovo.repo({ action: 'list' })
    await kovo.recordFact({ key: 'role', value: 'member' })
    await kovo.queryCves({ package: 'express' })

    const seenOps = new Set(received.map(r => r.op))
    for (const op of ['http', 'browser', 'oob', 'probe', 'analyze', 'searchRun', 'repo', 'recordFact', 'queryCves']) {
      // kovo.race routes through http with mode: 'race'
      assert.equal(seenOps.has(op), true, `expected op ${op} to be dispatched`)
    }

    // Error propagation
    await assert.rejects(() => kovo.probe({ triggerError: true }), /upstream scope denied/)
  })
})

describe('worker/bridge.ts runPtcScript', () => {
  test('executes async TS snippet, separates JSON result from stdout, masks secrets, caps result size, and cleans temp dir', async t => {
    const hostDir = makeTempDir(t)
    const evidenceDir = makeTempDir(t, 'kovo-ptc-ev-')
    const server = await startPtcHostStub(t, hostDir, async (op, args) => ({ op, status: 200, path: args.pathAndQuery, actor: args.as }))

    const clientCode = readPtcClientSource()
    const beforeTmp = new Set(readdirSync(tmpdir()).filter(n => n.startsWith('kovo-ptc-')))

    const res = await runPtcScript(
      {
        code: `
          console.log('probing with Authorization: Bearer supersecret_token_value_123456')
          const first = await kovo.http('GET', '/api/invoices/42', { as: 'member_b' })
          const burst = await kovo.race([{ method: 'POST', pathAndQuery: '/api/redeem' }])
          return { first, burst, count: 2 }
        `,
        clientCode,
        timeoutMs: 15_000,
      },
      evidenceDir,
      { KOVO_PTC_SOCKET: server.socketPath, KOVO_PTC_TOKEN_FILE: server.tokenPath },
    )

    assert.equal(res.ok, true, `expected ok=true, got error=${res.error}, stderr=${res.stderr}`)
    assert.equal(res.exitCode, 0)
    assert.deepEqual(res.result, {
      first: { op: 'http', status: 200, path: '/api/invoices/42', actor: 'member_b' },
      burst: { op: 'http', status: 200 },
      count: 2,
    })
    assert.equal(res.stdout.includes('probing with'), true)
    assert.equal(res.stdout.includes('supersecret_token_value_123456'), false, 'stdout secrets must be masked')
    assert.equal(res.stdout.includes('[masked:'), true)

    // Result cap (> 32 KiB JSON) fails closed.
    const oversized = await runPtcScript(
      { code: `return { big: 'a'.repeat(40 * 1024) }`, clientCode, timeoutMs: 15_000 },
      evidenceDir,
      { KOVO_PTC_SOCKET: server.socketPath, KOVO_PTC_TOKEN_FILE: server.tokenPath },
    )
    assert.equal(oversized.ok, false)
    assert.equal(oversized.result, null)
    assert.match(oversized.error ?? '', /32768-byte limit/i)

    // No leaked kovo-ptc-* temp directories remain after executions. tmpdir() is shared with parallel
    // processes (other suites also call runPtcScript, and this file's own fixtures use kovo-ptc-test-/
    // kovo-ptc-ev-), so only the runner's mkdtemp shape counts, and a candidate is a leak only if it
    // persists: a dir leaked by these runs never goes away, a concurrent run's transient dir does.
    const runnerTmpShape = /^kovo-ptc-[A-Za-z0-9]{6}$/
    let afterTmp = readdirSync(tmpdir()).filter(n => runnerTmpShape.test(n) && !beforeTmp.has(n))
    for (const deadline = Date.now() + 5_000; afterTmp.length > 0 && Date.now() < deadline;) {
      await new Promise(resolve => setTimeout(resolve, 25))
      afterTmp = afterTmp.filter(n => existsSync(join(tmpdir(), n)))
    }
    assert.deepEqual(afterTmp, [], `leaked temp dirs: ${afterTmp.join(', ')}`)
  })
})

describe('LinuxWorkerBackend /kovo-ptc mount & session.ptcExec lifecycle', () => {
  test('cold session mounts /kovo-ptc readonly, executes ptcExec over NDJSON, and cleans up; Layer-3 rpcMountDir omits /kovo-ptc', async t => {
    const createCalls: string[][] = []
    const ndjsonRequests: Record<string, unknown>[] = []
    const dockerRunner: DockerRunner = async args => {
      if (args[0] === 'container' && args[1] === 'create') {
        createCalls.push(args)
        return 'created'
      }
      return ''
    }
    const { spawner } = makeFakeSessionSpawner(msg => {
      ndjsonRequests.push(msg)
      return {
        ok: true,
        result: { pong: true },
        stdout: 'hi\n',
        stderr: '',
        exitCode: 0,
        durationMs: 12,
      }
    })
    const backend = new LinuxWorkerBackend({ dockerRunner, sessionSpawner: spawner })
    const session = await backend.openSession(randomUUID(), AbortSignal.timeout(5_000))
    assert.ok(session.ptcHostDir, 'cold exploiter session must expose ptcHostDir')
    assert.equal(existsSync(session.ptcHostDir), true)
    const ptcHostDir = session.ptcHostDir
    const mounts = extractMounts(createCalls[0]!)
    assert.equal(mounts.some(m => m.includes(`target=${PTC_CONTAINER_DIR},readonly`)), true)

    assert.ok(session.ptcExec, 'session must expose ptcExec')
    const execRes = await session.ptcExec({ code: 'return { pong: true }', timeoutMs: 10_000 }, AbortSignal.timeout(5_000))
    assert.equal(execRes.ok, true)
    assert.deepEqual(execRes.result, { pong: true })
    assert.equal(ndjsonRequests[0]?.op, 'ptc')
    assert.equal(typeof ndjsonRequests[0]?.clientCode, 'string')
    assert.equal((ndjsonRequests[0]?.clientCode as string).includes('createKovoClient'), true)

    await session.close()
    assert.equal(existsSync(ptcHostDir), false, 'cold session ptcHostDir must be removed when container closes')

    // Layer-3 verify container (rpcMountDir set) must NOT mount /kovo-ptc.
    const rpcDir = makeTempDir(t, 'kovo-rpc-only-')
    const verifySession = await backend.openSession(randomUUID(), AbortSignal.timeout(5_000), { rpcMountDir: rpcDir })
    assert.equal(verifySession.ptcHostDir, undefined)
    const verifyMounts = extractMounts(createCalls[1]!)
    assert.equal(verifyMounts.some(m => m.includes(`target=${PTC_CONTAINER_DIR}`)), false)
    await verifySession.close()
  })

  test('warm-pool container preserves /kovo-ptc hostDir across reuse and removes it on pool close', async () => {
    const createCalls: string[][] = []
    const dockerRunner: DockerRunner = async args => {
      if (args[0] === 'container' && args[1] === 'create') {
        createCalls.push(args)
        return 'created'
      }
      if (args[0] === 'container' && args[1] === 'inspect') {
        return args.includes('{{.State.Status}}') ? 'exited' : 'exited\t<no value>'
      }
      return ''
    }
    const { spawner } = makeFakeSessionSpawner(() => ({
      ok: true,
      result: null,
      stdout: '',
      stderr: '',
      exitCode: 0,
      durationMs: 5,
    }))
    const backend = new LinuxWorkerBackend({
      runId: 'run-ptc-warm',
      cell: `ptc-warm-${randomUUID().slice(0, 8)}`,
      dockerRunner,
      sessionSpawner: spawner,
    })
    backend.setWarmPoolPolicy('run-ptc-warm:v1')

    const s1 = await backend.openSession(randomUUID(), AbortSignal.timeout(5_000), { warmPoolPolicy: 'run-ptc-warm:v1' })
    assert.ok(s1.ptcHostDir)
    const warmDir = s1.ptcHostDir
    assert.equal(existsSync(warmDir), true)
    assert.equal(extractMounts(createCalls[0]!).some(m => m.includes(`target=${PTC_CONTAINER_DIR},readonly`)), true)
    await s1.close()

    // Warm container returned to idle pool: ptcHostDir MUST remain intact for reuse!
    assert.equal(existsSync(warmDir), true, 'warm container ptcHostDir must survive release into pool')

    const s2 = await backend.openSession(randomUUID(), AbortSignal.timeout(5_000), { warmPoolPolicy: 'run-ptc-warm:v1' })
    assert.equal(s2.ptcHostDir, warmDir, 'reused warm container must keep the same ptcHostDir')
    assert.equal(createCalls.length, 1, 'second session must reuse the warm container without cold create')
    await s2.close()

    await backend.closeWarmPool()
    assert.equal(existsSync(warmDir), false, 'closing the warm pool must clean up container ptcHostDir')
  })
})
