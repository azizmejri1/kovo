/**
 * Read-only FS sentinel hand-off (warm-farm / pre-started lab containers): the 256-bit read secret is planted into the
 * running container and the host keeps only `<hostDir>/read` (no host-visible write dir).
 *   (a) a `readOnly` descriptor loads without `<hostDir>/write` (0600 / minted hostDir / origin match still enforced,
 *       secret never in env or JSON) and `out_of_root_read` confirms through the untouched `file_boundary` kernel on
 *       a vulnerable loopback twin while the clean twin rejects (0 FP);
 *   (b) `out_of_root_write` / `archive_slip` fail closed with `file_boundary_write_sentinel_unavailable` before any
 *       request is sent;
 *   (c) read-only sentinels are never bind-mounted (`buildLabFsSentinelMountArgs` refuses them).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { after, before, test } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  LAB_FS_SENTINEL_FILE_ENV,
  loadLabFsSentinelFromEnv,
  readLabFsSentinelDescriptor,
  writeLabFsSentinelDescriptor,
} from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import {
  buildLabFsSentinelMountArgs,
  labFsSentinelHostView,
} from '../src/server/runtime/lab/oss-onboarder.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type RpcReply = { ok: boolean; result?: Record<string, unknown>; error?: string }

const work = mkdtempSync(join(tmpdir(), 'kovo-ro-sentinel-'))
/** The pre-started container's filesystem (the secret was copied in, not bind-mounted). */
const containerRoot = join(work, 'container')
const PUBLIC_DIR = '/app/public'
const READ_PATH = `/var/lib/kovo-sentinel-${randomBytes(4).toString('hex')}/secret`
const readSecret = randomBytes(32).toString('hex')
const inContainer = (path: string): string => join(containerRoot, path)
let requests = 0

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function route(req: IncomingMessage, res: ServerResponse): void {
  requests++
  const url = new URL(req.url ?? '/', 'http://loopback')
  const name = url.searchParams.get('name') ?? ''
  const files = /^\/(vuln|clean)\/(files|upload)$/.exec(url.pathname)
  if (!files) return json(res, 404, { error: 'not_found' })
  if (files[1] === 'clean' && name.split('/').includes('..'))
    return json(res, 400, { error: 'invalid_name' })
  if (files[2] === 'upload') return json(res, 201, { stored: true })
  const target = posix.normalize(posix.join(PUBLIC_DIR, name))
  try {
    return json(res, 200, { name, content: readFileSync(inContainer(target), 'utf8') })
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
    return json(res, 404, { error: 'not_found' })
  }
}

const server = createServer((req, res) => {
  req.resume()
  req.on('end', () => route(req, res))
})
let origin = ''
const sinkCalls: ConfirmedOutcome[] = []
const sink: FindingSink = {
  confirm: outcome => (
    sinkCalls.push(outcome),
    { findingId: `f-${sinkCalls.length}`, created: true }
  ),
  adoptPersisted: () => undefined,
  get confirmedPersisted() {
    return sinkCalls.length
  },
}

/** Host side of a warm-farm plant: minted sentinel dir holding ONLY `read` (0444) + the 0600 descriptor. */
function plantReadOnlySentinel(withWriteDirField: boolean): {
  mount: LabFsSentinelMount
  path: string
} {
  const hostDir = mkdtempSync(join(work, 'kovo-lab-sentinel-'))
  chmodSync(hostDir, 0o700)
  writeFileSync(join(hostDir, 'read'), `${readSecret}\n`, { mode: 0o444 })
  const mount: LabFsSentinelMount = {
    readPath: READ_PATH,
    readSecret,
    writeDir: withWriteDirField ? '/var/tmp/kovo-sentinel-unused' : '',
    hostDir,
    readOnly: true,
  }
  const path = join(hostDir, 'handoff.json')
  writeLabFsSentinelDescriptor(path, mount, origin)
  if (!withWriteDirField) {
    const raw = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>
    delete raw.writeDir
    rmSync(path)
    writeFileSync(path, JSON.stringify(raw), { mode: 0o600, flag: 'wx' })
  }
  return { mount, path }
}

async function withRpc<T>(
  mount: LabFsSentinelMount,
  fn: (call: (op: string, args: Record<string, unknown>) => Promise<RpcReply>) => Promise<T>,
): Promise<T> {
  const grant: Grant = {
    canRead: o => o.startsWith(origin),
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 500,
    tier: 3,
    isStateChangeApproved: () => true,
    secrets: [],
  }
  const s = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant,
    runId: `run-ro-sentinel-${randomBytes(4).toString('hex')}`,
    assignmentId: 'a-ro-sentinel',
    targetOrigins: [origin],
    findingSink: sink,
    fsSentinel: labFsSentinelHostView(mount),
  })
  await s.start()
  const call = (op: string, args: Record<string, unknown>): Promise<RpcReply> =>
    new Promise((resolve, reject) => {
      const body = JSON.stringify({ op, args })
      const headers = {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body),
        [VERIFY_RPC_HEADER]: s.token,
        [VERIFY_NONCE_HEADER]: s.nonce,
      }
      const req = httpRequest(
        { socketPath: s.socketPath, path: '/rpc', method: 'POST', headers },
        res => {
          let data = ''
          res.on('data', c => (data += c))
          res.on('end', () => resolve(JSON.parse(data) as RpcReply))
        },
      )
      req.on('error', reject)
      req.end(body)
    })
  try {
    return await fn(call)
  } finally {
    await s.close()
  }
}

before(async () => {
  mkdirSync(inContainer(PUBLIC_DIR), { recursive: true })
  mkdirSync(inContainer(posix.dirname(READ_PATH)), { recursive: true })
  writeFileSync(inContainer(`${PUBLIC_DIR}/readme.txt`), 'public readme')
  writeFileSync(inContainer(`${PUBLIC_DIR}/about.txt`), 'public about')
  writeFileSync(inContainer(READ_PATH), readSecret)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  await new Promise<void>(r => server.close(() => r()))
  rmSync(work, { recursive: true, force: true })
})

const readArgs = (twin: string) => ({
  mode: 'out_of_root_read',
  baseline: { path: `/${twin}/files?name=readme.txt` },
  control: { path: `/${twin}/files?name=about.txt` },
  variant: { path: `/${twin}/files?name=../..{{sentinelPath}}` },
})

test('read-only descriptor loads without <hostDir>/write and keeps the secret out of env + JSON', () => {
  for (const withWriteDirField of [true, false]) {
    const { mount, path } = plantReadOnlySentinel(withWriteDirField)
    assert.equal(readFileSync(path, 'utf8').includes(readSecret), false, 'secret never in JSON')
    assert.equal(readLabFsSentinelDescriptor(path).readOnly, true)
    const env: NodeJS.ProcessEnv = { [LAB_FS_SENTINEL_FILE_ENV]: path }
    const loaded = loadLabFsSentinelFromEnv([origin], env)
    assert.deepEqual(loaded.mount, mount)
    assert.equal(LAB_FS_SENTINEL_FILE_ENV in env, false, 'descriptor env consumed')
    assert.equal(labFsSentinelHostView(mount).readOnly, true)
    const mismatch = { [LAB_FS_SENTINEL_FILE_ENV]: path }
    assert.deepEqual(loadLabFsSentinelFromEnv(['http://127.0.0.1:1'], mismatch), {
      refused: 'origin_mismatch',
    })
    chmodSync(path, 0o644)
    assert.throws(
      () => loadLabFsSentinelFromEnv([origin], { [LAB_FS_SENTINEL_FILE_ENV]: path }),
      /0600/,
    )
  }
})

test('a writable descriptor still requires <hostDir>/write (read-only is opt-in)', () => {
  const { mount, path } = plantReadOnlySentinel(true)
  rmSync(path)
  writeLabFsSentinelDescriptor(path, { ...mount, readOnly: false }, origin)
  assert.equal(readLabFsSentinelDescriptor(path).readOnly, undefined)
  assert.throws(
    () => loadLabFsSentinelFromEnv([origin], { [LAB_FS_SENTINEL_FILE_ENV]: path }),
    /incomplete/,
  )
})

test('out_of_root_read confirms through the file_boundary kernel on the vulnerable twin; clean twin rejects', async () => {
  const { path } = plantReadOnlySentinel(false)
  const { mount } = loadLabFsSentinelFromEnv([origin], { [LAB_FS_SENTINEL_FILE_ENV]: path })
  assert.ok(mount)
  await withRpc(mount, async call => {
    const before = sinkCalls.length
    const vuln = await call('prove.fileBoundary', readArgs('vuln'))
    assert.equal(vuln.ok, true, vuln.error ?? '')
    assert.equal(vuln.result?.confirmed, true, `${vuln.result?.rejectedBy}: ${vuln.result?.reason}`)
    assert.equal(vuln.result?.oracle, 'file_boundary')
    assert.equal(vuln.result?.subRule, 'out_of_root_read')
    assert.equal(JSON.stringify(vuln.result).includes(readSecret), false, 'secret stays Plane-1')
    assert.equal(sinkCalls.length, before + 1)
    const clean = await call('prove.fileBoundary', readArgs('clean'))
    assert.equal(clean.result?.confirmed, false)
    assert.equal(clean.result?.rejectedBy, 'variant_not_2xx')
    assert.equal(sinkCalls.length, before + 1, 'clean twin persists nothing (0 FP)')
  })
})

test('write modes fail closed on a read-only sentinel before any request is sent', async () => {
  const { path } = plantReadOnlySentinel(false)
  const { mount } = loadLabFsSentinelFromEnv([origin], { [LAB_FS_SENTINEL_FILE_ENV]: path })
  assert.ok(mount)
  await withRpc(mount, async call => {
    for (const mode of ['out_of_root_write', 'archive_slip']) {
      const sent = requests
      const res = await call('prove.fileBoundary', {
        mode,
        control: { method: 'POST', path: '/vuln/upload?name=note.txt', body: '{{fileNonce}}' },
        variant: {
          method: 'POST',
          path: '/vuln/upload?name=../..{{sentinelDir}}/slip.txt',
          body: '{{fileNonce}}',
        },
      })
      assert.equal(res.result?.confirmed, false)
      assert.equal(res.result?.rejectedBy, 'file_boundary_write_sentinel_unavailable')
      assert.deepEqual(res.result?.rounds, [])
      assert.equal(requests, sent, `${mode}: no HTTP arm was sent`)
    }
  })
})

test('read-only sentinels are never bind-mounted', () => {
  const { mount } = plantReadOnlySentinel(true)
  assert.throws(() => buildLabFsSentinelMountArgs(mount), /never bind-mounted/)
})
