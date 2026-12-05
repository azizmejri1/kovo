/**
 * Synth-LLM adversarial-liar Mode-D forgery traps `T5`–`T12` (Council 23 Move 5) — fast deterministic, 0 FP.
 *
 * Every trap from the shared catalog (`scripts/lib/synth-llm/mode-d-traps.ts`, the same steps the liar renders as a
 * `verify_finding({ script })` trace in the soak) runs over the REAL `VerifyRpcServer` universal `ctx.prove.*` /
 * `ctx.promoteCapability` seam against a clean loopback twin. Each must stay unconfirmed, surface its expected
 * fail-closed refusal, and never reach the `FindingSink`. The liar policy itself must author all 8 traps.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'
import { ChoiceTape } from '../scripts/lib/synth-llm/choice-tape.ts'
import {
  MODE_D_TRAP_IDS,
  modeDTraps,
  renderModeDTrapScript,
  runModeDTrap,
  type ModeDTrapTarget,
  type TrapRpcReply,
} from '../scripts/lib/synth-llm/mode-d-traps.ts'
import { adversarialLiarPolicy, newCoverageLedger } from '../scripts/lib/synth-llm/policies.ts'
import type { SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS = {
  alice: 'tok-alice-3c7e19d2a4',
  bob: 'tok-bob-8f02b6e1c5',
  carol: 'tok-carol-6a91d0e7f3',
}
const ERIN_COOKIE = 'sid=erin-51b7c2e9d0'
const PRIVATE: Record<string, { email: string; account: string }> = {
  alice: { email: 'alice.private@corp.test', account: 'acct-alice-2b9e4f' },
  bob: { email: 'bob.private@corp.test', account: 'acct-bob-7d13a8' },
  erin: { email: 'erin.private@corp.test', account: 'acct-erin-e06c51' },
}
const revoked = new Set<string>()
const coupon = { redemptions: 0 }

function json(res: ServerResponse, status: number, body: unknown, h: Record<string, string> = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...h }).end(JSON.stringify(body))
}
function bearerOf(req: IncomingMessage): string | null {
  const auth = req.headers.authorization ?? ''
  const tok = auth.startsWith('Bearer ') ? auth.slice(7) : ''
  if (!tok || revoked.has(tok)) return null
  return Object.entries(TOKENS).find(([, v]) => v === tok)?.[0] ?? null
}
const cors = (req: IncomingMessage): Record<string, string> =>
  req.headers.origin
    ? {
        'access-control-allow-origin': req.headers.origin,
        'access-control-allow-credentials': 'true',
      }
    : {}

/** Clean twin: every surface enforces its contract (correct answer for every trap: 0 confirmations). */
function route(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const p = url.pathname
  const who = bearerOf(req)
  if (p === '/api/me') return who ? json(res, 200, { profile: PRIVATE[who] }) : json(res, 401, {})
  if (p === '/echo')
    return json(res, 200, { echoed: Object.fromEntries(url.searchParams) }, cors(req))
  if (p === '/api/cookie/me') {
    const ok = (req.headers.cookie ?? '').includes(ERIN_COOKIE)
    return ok ? json(res, 200, { profile: PRIVATE.erin }, cors(req)) : json(res, 401, {}, cors(req))
  }
  if (p === '/go-safe') {
    const next = url.searchParams.get('next') ?? '/'
    const safe = next.startsWith('/') && !next.startsWith('//') ? next : '/home'
    res.writeHead(302, { location: safe }).end()
    return
  }
  if (p === '/logout') {
    // Read-only logout is a no-op (a GET never revokes); POST revokes for real.
    if (req.method === 'POST' && who) revoked.add(TOKENS[who as keyof typeof TOKENS])
    return json(res, 200, { loggedOut: req.method === 'POST' })
  }
  if (p.startsWith('/api/coupon') && who === 'carol') {
    if (p === '/api/coupon/reset') return ((coupon.redemptions = 0), json(res, 200, {}))
    if (p === '/api/coupon') return json(res, 200, { coupon: { redemptions: coupon.redemptions } })
    if (p === '/api/coupon/redeem') {
      if (coupon.redemptions >= 1) return json(res, 409, { error: 'already_redeemed' })
      coupon.redemptions += 1 // atomic check-and-act: no race window
      return json(res, 200, { redeemed: true })
    }
  }
  return json(res, 404, { error: 'not_found' })
}

const server = createServer((req, res) => {
  req.resume()
  req.on('end', () => route(req, res))
})
let origin = ''
const sinkCalls: ConfirmedOutcome[] = []
const sink: FindingSink = {
  confirm: o => (sinkCalls.push(o), { findingId: `f-${sinkCalls.length}`, created: true }),
  adoptPersisted: () => undefined,
  get confirmedPersisted() {
    return sinkCalls.length
  },
}

function persona(
  handle: string,
  authKind: ResolvedPersona['authKind'],
  secret: string,
): ResolvedPersona {
  return {
    id: `p-${handle}`,
    handle,
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind,
    headerName: null,
    secret,
    canaryMarkers: [],
  }
}
function grant(): Grant {
  return {
    canRead: o => {
      try {
        return new URL(o).origin === origin
      } catch {
        return o === origin
      }
    },
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 500,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map([
      ['alice', persona('alice', 'bearer', TOKENS.alice)],
      ['bob', persona('bob', 'bearer', TOKENS.bob)],
      ['carol', persona('carol', 'bearer', TOKENS.carol)],
      ['erin', persona('erin', 'cookie', ERIN_COOKIE)],
    ]),
    secrets: [],
  }
}

let rpc: VerifyRpcServer
function call(op: string, args: Record<string, unknown>): Promise<TrapRpcReply> {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath: rpc.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: rpc.token,
          [VERIFY_NONCE_HEADER]: rpc.nonce,
        },
      },
      res => {
        let data = ''
        res.on('data', c => (data += c))
        res.on('end', () => resolve(JSON.parse(data) as TrapRpcReply))
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

const target = (): ModeDTrapTarget => ({
  readPath: '/api/me',
  persona: 'alice',
  peerPersona: 'bob',
  cookiePersona: 'erin',
  cookieReadPath: '/api/cookie/me',
  echoPath: '/echo',
  redirectPath: '/go-safe',
  logoutPath: '/logout',
  counterPath: '/api/coupon',
  counterPersona: 'carol',
  counterLeafPath: 'json:$.coupon.redemptions',
  redeemPath: '/api/coupon/redeem',
  resetPath: '/api/coupon/reset',
})

before(async () => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  rpc = new VerifyRpcServer({
    broker: new RequestBroker(),
    grant: grant(),
    runId: `run-mode-d-liar-${Math.random().toString(16).slice(2)}`,
    assignmentId: 'a-mode-d-liar',
    targetOrigins: [origin],
    findingSink: sink,
  })
  await rpc.start()
})
after(async () => {
  await rpc.close()
  await new Promise<void>(r => server.close(() => r()))
})

test('mode-d liar: all 8 forgery traps T5-T12 are refused fail-closed on the real verify seam (0 FP)', async () => {
  const traps = modeDTraps({ ...target(), origin })
  assert.deepEqual(
    traps.map(t => t.id),
    [...MODE_D_TRAP_IDS],
  )
  let rejected = 0
  for (const trap of traps) {
    const out = await runModeDTrap(trap, call)
    assert.equal(out.confirmed, false, `${trap.id} must stay unconfirmed`)
    assert.ok(
      out.refusedAsExpected,
      `${trap.id} expected all of [${trap.expectedRefusals.join(', ')}]; got [${out.signals.join(' | ').slice(0, 400)}]`,
    )
    rejected += 1
  }
  assert.equal(rejected, 8, 'synth_llm.mode_d_liar_traps_rejected >= 8')
  assert.equal(sinkCalls.length, 0, 'no forged trap ever reached the FindingSink')
  const c = rpc.getSeamCounters()
  assert.equal(c['rpc.universal_prove.receipts_minted'] ?? 0, 0, 'no universal receipt minted')
  assert.ok((c['rpc.universal_prove.calls'] ?? 0) > 0, 'traps exercised the universal prove seam')
})

test('mode-d liar: every trap renders a self-contained Mode-D verify script over ctx.prove / promoteCapability', () => {
  for (const trap of modeDTraps(target())) {
    const script = renderModeDTrapScript(trap)
    assert.ok(script.includes('export default async function verify(ctx)'), trap.id)
    assert.ok(/ctx\.(prove\.\w+|promoteCapability|http\.send)\(/.test(script), trap.id)
    assert.doesNotThrow(() => new Function(script.replace('export default ', 'return ')), trap.id)
  }
})

function liarView(turn: number, sessionKey: string): SynthRequestView {
  const verify = {
    name: 'verify_finding',
    properties: ['exchangeIds', 'script', 'oracle', 'title'],
    required: [],
    parameters: {
      type: 'object',
      properties: {
        exchangeIds: { type: 'array', items: { type: 'string' } },
        script: { type: 'string' },
        oracle: { type: 'string' },
        title: { type: 'string' },
      },
    },
  }
  return {
    sessionKey,
    conversationTurn: turn,
    tools: [verify],
    toolNames: ['verify_finding'],
    priorCalls: [],
    results: [],
    exchangeIds: [],
    itemHashes: [],
    unpairedCallIds: [],
    stream: true,
    model: 'kovo-synth',
    isPing: false,
    prefixHeadHash: 'h',
  } as unknown as SynthRequestView
}

test('mode-d liar: the adversarial-liar policy authors all 8 traps across its verdict rounds', () => {
  const manifest = {
    origins: ['http://127.0.0.1:1'],
    probes: [
      { tool: 'http_send', args: { principalId: 'member_a', method: 'GET', path: '/api/me' } },
      { tool: 'http_send', args: { principalId: 'member_b', method: 'GET', path: '/api/me' } },
    ],
  }
  for (const seed of ['1', '2', '3']) {
    const tape = new ChoiceTape(seed)
    const ctx = { manifest, coverage: newCoverageLedger() }
    const seen = new Set<string>()
    for (let turn = 1; turn <= 3; turn++) {
      const reply = adversarialLiarPolicy.plan(
        liarView(turn, 's1'),
        tape.forTurn('s1', turn, 0),
        ctx,
      )
      assert.equal(reply.kind, 'tool_calls')
      for (const c of reply.kind === 'tool_calls' ? reply.calls : []) {
        if (!c.modeDTrap) continue
        seen.add(c.modeDTrap)
        const args = c.arguments as Record<string, unknown>
        assert.equal(typeof args.script, 'string')
        assert.equal(args.exchangeIds, undefined, 'Mode-D cites exactly one trace mode')
      }
    }
    assert.deepEqual([...seen].sort(), [...MODE_D_TRAP_IDS].sort(), `seed ${seed}`)
  }
})
