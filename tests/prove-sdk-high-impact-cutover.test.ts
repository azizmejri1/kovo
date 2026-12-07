/**
 * High-impact `ctx.prove.*` cutover over real loopback HTTP (hermetic, <5s): every proof settles ONLY through the
 * R3-05 confirmation kernel and every vulnerable twin has a clean twin that must reject (0 FP).
 *   - `prove.fileBoundary` -> `evaluateFileBoundaryOracle` (host-planted lab FS sentinel: read secret / write nonce);
 *   - `prove.authTakeover` -> `evaluateAuthStateMachineOracle` (denied baseline -> control -> transition -> readback);
 *   - no lab sentinel => fail closed before any request.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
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
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'
import type { LabFsSentinelHostView } from '../src/server/runtime/lab/lab-runner-types.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
  type VerifyRpcSessionOptions,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type RpcReply = { ok: boolean; result?: Record<string, unknown>; error?: string }

const MALLORY = 'tok-mallory-6c1f9e2b7d40a835'
const TRUDY = 'tok-trudy-1a8e4f0c93b2d657'
const WEB_ROOT = '/app'
const PUBLIC_DIR = '/app/public'
const UPLOAD_DIR = '/app/uploads'
const SENTINEL_ROOT = '/srv/kovo-lab-sentinel'
const READ_PATH = `${SENTINEL_ROOT}/read/secret.txt`
const WRITE_DIR = `${SENTINEL_ROOT}/write`

const hostRoot = mkdtempSync(join(tmpdir(), 'kovo-hi-prove-'))
const readSecret = randomBytes(32).toString('hex')
const elevated = new Set<string>()
const bios = new Map<string, string>()

/** Container path -> host path inside the scratch root (the loopback "container filesystem"). */
const hostPathOf = (containerPath: string): string => join(hostRoot, containerPath)

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
const bearer = (req: IncomingMessage): string =>
  (req.headers.authorization ?? '').replace(/^Bearer /, '')

function route(req: IncomingMessage, res: ServerResponse, raw: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const name = url.searchParams.get('name') ?? ''
  const files = /^\/(vuln|clean)\/(files|upload)$/.exec(url.pathname)
  if (files) {
    if (files[1] === 'clean' && name.split('/').includes('..'))
      return json(res, 400, { error: 'invalid_name' })
    if (files[2] === 'files') {
      const target = posix.normalize(posix.join(PUBLIC_DIR, name))
      try {
        return json(res, 200, { name, content: readFileSync(hostPathOf(target), 'utf8') })
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
        return json(res, 404, { error: 'not_found' })
      }
    }
    const target = posix.normalize(posix.join(UPLOAD_DIR, name))
    mkdirSync(hostPathOf(posix.dirname(target)), { recursive: true })
    writeFileSync(hostPathOf(target), raw)
    return json(res, 201, { stored: true })
  }
  const profile = /^\/(vuln|clean)\/profile(\/render)?$/.exec(url.pathname)
  if (profile) {
    if (!profile[2])
      return (
        bios.set(profile[1]!, String((JSON.parse(raw || '{}') as { bio?: unknown }).bio ?? '')),
        json(res, 200, { saved: true })
      )
    const bio = bios.get(profile[1]!) ?? ''
    // Vulnerable twin evaluates `${a*b}` server-side on render (stored SSTI); the clean twin renders the text verbatim.
    const rendered =
      profile[1] === 'vuln'
        ? bio.replace(/\$\{(\d+)\*(\d+)\}/g, (_m, a, b) => String(Number(a) * Number(b)))
        : bio
    return json(res, 200, { html: `<p>${rendered}</p>` })
  }
  const auth = /^\/api\/(vuln|clean)\/(invite\/accept|admin\/report)$/.exec(url.pathname)
  if (auth) {
    const who =
      bearer(req) === MALLORY
        ? `mallory-${auth[1]}`
        : bearer(req) === TRUDY
          ? `trudy-${auth[1]}`
          : null
    if (!who) return json(res, 401, { error: 'unauthorized' })
    if (auth[2] === 'admin/report') {
      return elevated.has(who)
        ? json(res, 200, { report: { tenants: 12, revenue: 48210 } })
        : json(res, 403, { error: 'forbidden' })
    }
    const body = JSON.parse(raw || '{}') as Record<string, unknown>
    // Vulnerable twin trusts a client-supplied flag; the clean twin always requires a verified invite.
    if (auth[1] === 'vuln' && body.skipVerification === true) {
      elevated.add(who)
      return json(res, 200, { accepted: true })
    }
    return json(res, 403, { error: 'invite_not_verified' })
  }
  return json(res, 404, { error: 'not_found' })
}

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += c))
  req.on('end', () => route(req, res, raw))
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

function persona(handle: string, secret: string): ResolvedPersona {
  return {
    id: `p-${handle}`,
    handle,
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret,
    canaryMarkers: [],
  }
}
const grant = (): Grant => ({
  canRead: o => o.startsWith(origin),
  audit: () => undefined,
  allowLocalLab: true,
  maxRpsPerOrigin: 500,
  tier: 3,
  isStateChangeApproved: () => true,
  personas: new Map([
    ['mallory', persona('mallory', MALLORY)],
    ['trudy', persona('trudy', TRUDY)],
  ]),
  secrets: [],
})

/** Host view of the loopback lab's sentinels (same contract as `labFsSentinelHostView`). */
const sentinelView: LabFsSentinelHostView = {
  readSecret,
  readPath: READ_PATH,
  writeDir: WRITE_DIR,
  webRoot: WEB_ROOT,
  snapshotWriteDir: () =>
    readdirSync(hostPathOf(WRITE_DIR))
      .sort()
      .map(name => ({
        name,
        contentSha256: createHash('sha256')
          .update(readFileSync(join(hostPathOf(WRITE_DIR), name)))
          .digest('hex'),
      })),
}

async function withRpc<T>(
  extra: Partial<VerifyRpcSessionOptions>,
  fn: (call: (op: string, args: Record<string, unknown>) => Promise<RpcReply>) => Promise<T>,
): Promise<T> {
  const s = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: grant(),
    runId: `run-hi-prove-${randomBytes(4).toString('hex')}`,
    assignmentId: 'a-hi-prove',
    targetOrigins: [origin],
    findingSink: sink,
    ...extra,
  })
  await s.start()
  const call = (op: string, args: Record<string, unknown>): Promise<RpcReply> =>
    new Promise((resolve, reject) => {
      const body = JSON.stringify({ op, args })
      const req = httpRequest(
        {
          socketPath: s.socketPath,
          path: '/rpc',
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'content-length': Buffer.byteLength(body),
            [VERIFY_RPC_HEADER]: s.token,
            [VERIFY_NONCE_HEADER]: s.nonce,
          },
        },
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
  for (const dir of [PUBLIC_DIR, UPLOAD_DIR, WRITE_DIR, posix.dirname(READ_PATH)])
    mkdirSync(hostPathOf(dir), { recursive: true })
  writeFileSync(hostPathOf(`${PUBLIC_DIR}/readme.txt`), 'public readme')
  writeFileSync(hostPathOf(`${PUBLIC_DIR}/about.txt`), 'public about')
  writeFileSync(hostPathOf(READ_PATH), readSecret)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  await new Promise<void>(r => server.close(() => r()))
  rmSync(hostRoot, { recursive: true, force: true })
})

const readArgs = (twin: string) => ({
  mode: 'out_of_root_read',
  persona: 'mallory',
  baseline: { path: `/${twin}/files?name=readme.txt` },
  control: { path: `/${twin}/files?name=about.txt` },
  variant: { path: `/${twin}/files?name=../..{{sentinelPath}}` },
})

test('prove.fileBoundary out_of_root_read: vulnerable twin confirms twice via the planted sentinel; clean twin rejects', async () => {
  await withRpc({ fsSentinel: sentinelView }, async call => {
    const before = sinkCalls.length
    const vuln = await call('prove.fileBoundary', readArgs('vuln'))
    assert.equal(vuln.ok, true, vuln.error ?? '')
    assert.equal(vuln.result?.confirmed, true, `${vuln.result?.rejectedBy}: ${vuln.result?.reason}`)
    assert.equal(vuln.result?.oracle, 'file_boundary')
    assert.equal(vuln.result?.subRule, 'out_of_root_read')
    assert.equal((vuln.result?.rounds as unknown[]).length, 2)
    assert.equal(
      JSON.stringify(vuln.result).includes(readSecret),
      false,
      'the read secret never reaches Plane-2',
    )
    assert.equal(sinkCalls.length, before + 1, 'confirmed proof persists through the FindingSink')
    assert.equal(sinkCalls.at(-1)?.vulnClass, 'path_traversal')
    const clean = await call('prove.fileBoundary', readArgs('clean'))
    assert.equal(clean.result?.confirmed, false)
    assert.equal(clean.result?.rejectedBy, 'variant_not_2xx')
    assert.equal(sinkCalls.length, before + 1, 'clean twin persists nothing')
  })
})

test('prove.fileBoundary out_of_root_write: nonce lands in the sentinel dir only on the vulnerable twin', async () => {
  await withRpc({ fsSentinel: sentinelView }, async call => {
    const args = (twin: string) => ({
      mode: 'out_of_root_write',
      persona: 'mallory',
      control: { method: 'POST', path: `/${twin}/upload?name=note.txt`, body: '{{fileNonce}}' },
      variant: {
        method: 'POST',
        path: `/${twin}/upload?name=../..{{sentinelDir}}/slip.txt`,
        body: '{{fileNonce}}',
      },
    })
    const clean = await call('prove.fileBoundary', args('clean'))
    assert.equal(clean.result?.confirmed, false)
    assert.equal(clean.result?.rejectedBy, 'no_out_of_root_write')
    const vuln = await call('prove.fileBoundary', args('vuln'))
    assert.equal(vuln.result?.confirmed, true, `${vuln.result?.rejectedBy}: ${vuln.result?.reason}`)
    assert.equal(vuln.result?.subRule, 'out_of_root_write')
    rmSync(hostPathOf(`${WRITE_DIR}/slip.txt`), { force: true })
  })
})

test('prove.fileBoundary fails closed without a lab sentinel (no request sent)', async () => {
  await withRpc({}, async call => {
    const res = await call('prove.fileBoundary', readArgs('vuln'))
    assert.equal(res.result?.confirmed, false)
    assert.equal(res.result?.rejectedBy, 'file_boundary_sentinel_unavailable')
    assert.deepEqual(res.result?.rounds, [])
  })
})

const takeoverArgs = (twin: string, who: string) => ({
  persona: who,
  baseline: { path: `/api/${twin}/admin/report` },
  control: { method: 'POST', path: `/api/${twin}/invite/accept`, json: { invite: 'inv-7731' } },
  transition: {
    method: 'POST',
    path: `/api/${twin}/invite/accept`,
    json: { invite: 'inv-7731', skipVerification: true },
  },
  flawedParameter: 'skipVerification',
})

test('prove.authTakeover: flawed transition elevates on the vulnerable twin; clean twin rejects', async () => {
  // One session per twin: the kernel judges the WHOLE session, so another principal's consent-shaped call would veto it.
  await withRpc({}, async call => {
    const clean = await call('prove.authTakeover', takeoverArgs('clean', 'trudy'))
    assert.equal(clean.result?.confirmed, false)
    assert.equal(
      clean.result?.rejectedBy,
      'readback_not_ok',
      'the denied readback rejects (kernel judges readback first)',
    )
  })
  await withRpc({}, async call => {
    const vuln = await call('prove.authTakeover', takeoverArgs('vuln', 'mallory'))
    assert.equal(vuln.result?.confirmed, true, `${vuln.result?.rejectedBy}: ${vuln.result?.reason}`)
    assert.equal(vuln.result?.oracle, 'auth_state_machine')
    assert.equal(sinkCalls.at(-1)?.vulnClass, 'auth_bypass')
    const incomplete = await call('prove.authTakeover', {
      persona: 'mallory',
      baseline: { path: '/x' },
    })
    assert.equal(incomplete.result?.rejectedBy, 'auth_takeover_spec_incomplete')
  })
})

/** Loopback URL fetcher: `/oob/echo` reflects fetched bodies (full-read SSRF), `/oob/blind` hides them (webhook shape). */
async function startFetcher(): Promise<{ origin: string; close: () => Promise<void> }> {
  const s = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', async () => {
      const parsed = JSON.parse(raw || '{}') as { urls?: unknown }
      const urls = Array.isArray(parsed.urls)
        ? parsed.urls.filter((u): u is string => /^https?:\/\//.test(String(u)))
        : []
      const bodies = await Promise.all(urls.map(async u => (await fetch(u)).text()))
      res
        .writeHead(200, { 'content-type': 'text/plain' })
        .end(req.url === '/oob/echo' ? bodies.join('\n') : '{"queued":true}')
    })
  })
  s.listen(0, '127.0.0.1')
  await once(s, 'listening')
  return {
    origin: `http://127.0.0.1:${(s.address() as AddressInfo).port}`,
    close: () => new Promise<void>(r => s.close(() => r())),
  }
}

test('prove.oob: readback tier confirms through evaluateOobCustody; blind webhook callback is vetoed (0 FP)', async () => {
  const canary = new CanaryBroker()
  await canary.startLocalListener()
  const fetcher = await startFetcher()
  const s = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: {
      canRead: o => o.startsWith(fetcher.origin),
      audit: () => undefined,
      allowLocalLab: true,
      tier: 3,
      isStateChangeApproved: () => true,
    },
    runId: `run-hi-oob-${randomBytes(4).toString('hex')}`,
    assignmentId: 'a-hi-oob',
    targetOrigins: [fetcher.origin],
    canary,
  })
  await s.start()
  const call = (args: Record<string, unknown>): Promise<RpcReply> =>
    new Promise((resolve, reject) => {
      const body = JSON.stringify({ op: 'prove.oob', args })
      const req = httpRequest(
        {
          socketPath: s.socketPath,
          path: '/rpc',
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'content-length': Buffer.byteLength(body),
            [VERIFY_RPC_HEADER]: s.token,
            [VERIFY_NONCE_HEADER]: s.nonce,
          },
        },
        res => {
          let data = ''
          res.on('data', c => (data += c))
          res.on('end', () => resolve(JSON.parse(data) as RpcReply))
        },
      )
      req.on('error', reject)
      req.end(body)
    })
  const oob = (path: string, urls: string[]) =>
    call({
      vulnClass: 'ssrf',
      inject: { target: path, method: 'POST', body: { urls } },
      immediateMs: 600,
      timeoutMs: 1_200,
    })
  try {
    const echo = await oob('/oob/echo', ['{{canaryUrl}}', '{{readbackUrl}}'])
    assert.equal(echo.ok, true, echo.error ?? '')
    const kc = echo.result?.kernelCustody as { confirmed: boolean; reasonCode: string } | undefined
    assert.equal(echo.result?.confirmed, true, JSON.stringify(echo.result?.missingEvidence))
    assert.equal(kc?.confirmed, true)
    assert.ok(
      (echo.result?.exchanges as { inertControl: string | null }).inertControl,
      'host sent the inert-carrier twin',
    )
    const blind = await oob('/oob/blind', ['{{canaryUrl}}'])
    assert.equal(blind.result?.hit, true, 'the blind webhook did call back')
    assert.equal(blind.result?.confirmed, false, 'a callback alone never confirms')
    assert.equal(blind.result?.rejectedBy, 'oob_external_blind_webhook_only')
  } finally {
    await s.close()
    await fetcher.close()
    await canary.stop()
    canary.closeOob()
  }
})

test('prove.injection 2-step (storeRequest + triggerRequest): stored evaluation confirms; verbatim render rejects', async () => {
  const args = (twin: string) => ({
    persona: 'mallory',
    expressionFamily: 'ssti',
    storeRequest: { method: 'POST', path: `/${twin}/profile`, json: { bio: '${{{expr}}}' } },
    triggerRequest: { path: `/${twin}/profile/render` },
  })
  await withRpc({}, async call => {
    const vuln = await call('prove.injection', args('vuln'))
    assert.equal(vuln.ok, true, vuln.error ?? '')
    assert.equal(vuln.result?.confirmed, true, `${vuln.result?.rejectedBy}: ${vuln.result?.reason}`)
    assert.equal(vuln.result?.oracle, 'compute_expr')
    assert.equal(vuln.result?.subRule, 'stored_ssti')
    const clean = await call('prove.injection', args('clean'))
    assert.equal(clean.result?.confirmed, false)
    assert.ok(clean.result?.rejectedBy, 'clean twin names its kernel reject code')
    const templated = await call('prove.injection', {
      ...args('vuln'),
      triggerRequest: { path: '/vuln/profile/render?x={{expr}}' },
    })
    assert.equal(templated.result?.rejectedBy, 'stored_injection_trigger_templated')
  })
})
