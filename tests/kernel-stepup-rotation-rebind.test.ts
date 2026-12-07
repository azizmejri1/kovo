/**
 * R3-05 K3 step-up value effects (@kernel): `secret_rotation` (fresh probe-minted leaf) and `identity_rebind`
 * (probe-carried host canary newly bound). Replays the `tests/parity/corpus/r305-k3-stepup-*.json` `k3Pins`
 * against the real oracle, pins the class-level rejections (unchanged, echoed, client-sent, self-rotating readback,
 * sibling-route dominance, pre-existing / unsent rebind), and drives the host-claim choreography end to end over a
 * loopback server (vulnerable + enforced twins) so the host derives the effect and mints the rebind canary itself.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { dirname, join } from 'node:path'
import { describe, it, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  evaluateProtocolStateOracle,
  evaluateStepUpFactorBypass,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
type Pin = {
  id: string
  side: 'fp' | 'tp'
  oracle: string
  expectedRejectedBy?: string
  input: StepUpFactorBypassInput
}
type CorpusCase = { id: string; side: string; expected: { confirmed: boolean }; k3Pins: Pin[] }
type Mut = { -readonly [K in keyof StepUpFactorBypassInput]: any }

const loadCases = (): CorpusCase[] =>
  readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('r305-k3-stepup-') && f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusCase)

/** Clean twin of the first pin carrying `effect` (deep clone, mutable). */
const twinOf = (effect: string): Mut =>
  structuredClone(
    loadCases()
      .flatMap(c => c.k3Pins)
      .find(p => p.side === 'tp' && p.input.effect === effect)!.input,
  ) as Mut

describe('k3 step-up value-effect corpus pins (@kernel)', () => {
  it('ships >= 4 rejecting FP cases, each with a confirming clean twin', () => {
    const cases = loadCases()
    assert.ok(cases.length >= 4, `expected >= 4 r305-k3-stepup cases, found ${cases.length}`)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(c.k3Pins.some(p => p.side === 'fp') && c.k3Pins.some(p => p.side === 'tp'), c.id)
    }
    const effects = new Set(cases.flatMap(c => c.k3Pins.map(p => p.input.effect)))
    assert.deepEqual([...effects].sort(), ['identity_rebind', 'secret_rotation'])
  })

  it('every FP pin rejects with its pinned rejectedBy and every clean twin confirms', () => {
    for (const c of loadCases()) {
      for (const p of c.k3Pins) {
        assert.equal(p.oracle, 'step_up_bypass', `${c.id}/${p.id}`)
        const v = evaluateStepUpFactorBypass(p.input)
        if (p.side === 'tp')
          assert.equal(v.confirmed, true, `${c.id}/${p.id}: ${v.rejectedBy} ${v.reason}`)
        else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${c.id}/${p.id}: ${v.reason}`)
      }
    }
  })
})

describe('secret_rotation arm (@kernel)', () => {
  const rejected = (i: Mut) => evaluateStepUpFactorBypass(i as StepUpFactorBypassInput).rejectedBy

  it('confirms through the dispatch entry point with the effect on the evidence', () => {
    const v = evaluateProtocolStateOracle({
      oracle: 'step_up_bypass',
      input: twinOf('secret_rotation'),
    })
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.oracleId, 'step_up_bypass')
  })

  it('confirms a numeric regeneration counter minted by the probe (recovery-code regenerate archetype)', () => {
    const i = twinOf('secret_rotation')
    i.statePath = ['recovery', 'version']
    i.beforeStateReadback.responseJson = { recovery: { codes: 10, version: 2 } }
    i.factorlessProbe.responseJson = { recovery: { codes: 10, version: 3 } }
    i.afterStateReadback.responseJson = { recovery: { codes: 10, version: 3 } }
    assert.equal(rejected(i), null)
  })

  it('rejects the recovery-code clean twin: factor-less regenerate answered by a validation error', () => {
    const i = twinOf('secret_rotation')
    i.factorlessProbe.status = 422
    i.factorlessProbe.responseJson = {
      error: 'invalid',
      errors: [{ field: 'code', message: 'required' }],
    }
    i.afterStateReadback.responseJson = i.beforeStateReadback.responseJson
    assert.equal(rejected(i), 'step_up_bypass_probe_rejected')
  })

  it('rejects a self-rotating readback leaf the probe never returned (per-read nonce)', () => {
    const i = twinOf('secret_rotation')
    i.factorlessProbe.responseJson = { ok: true }
    assert.equal(rejected(i), 'step_up_bypass_rotation_not_fresh')
  })

  it('rejects a rotated value echoed by a denied control response', () => {
    const i = twinOf('secret_rotation')
    i.wrongFactorControl.responseJson = {
      error: 'invalid_factor',
      next: i.afterStateReadback.responseJson.recovery.digest,
    }
    assert.equal(rejected(i), 'step_up_bypass_rotation_not_fresh')
  })

  it('rejects a rotated value seen only in a raw (non-JSON) pre-probe body', () => {
    const i = twinOf('secret_rotation')
    i.transcript = [
      {
        ...i.beforeStateReadback,
        exchangeId: 'pre',
        seq: 0,
        responseJson: undefined,
        responseBody: `digest=${i.afterStateReadback.responseJson.recovery.digest}`,
      },
    ]
    assert.equal(rejected(i), 'step_up_bypass_rotation_not_fresh')
  })

  it('rejects empty / boolean / missing leaves', () => {
    const empty = twinOf('secret_rotation')
    empty.beforeStateReadback.responseJson = { recovery: { digest: '', remaining: 10 } }
    assert.equal(rejected(empty), 'step_up_bypass_before_not_active')
    const flag = twinOf('secret_rotation')
    flag.beforeStateReadback.responseJson = { recovery: { digest: true } }
    assert.equal(rejected(flag), 'step_up_bypass_before_not_active')
    const gone = twinOf('secret_rotation')
    gone.afterStateReadback.responseJson = { recovery: { remaining: 10 } }
    assert.equal(rejected(gone), 'step_up_bypass_state_not_persisted')
  })

  it('keeps every shared K3 invariant: wrong factor, unauth control, ordering, intervening mutation', () => {
    const wrong = twinOf('secret_rotation')
    wrong.wrongFactorControl.status = 200
    wrong.wrongFactorControl.responseJson = { ok: true }
    assert.equal(rejected(wrong), 'step_up_bypass_wrong_factor_accepted')
    const unauth = twinOf('secret_rotation')
    unauth.unauthControl.status = 200
    unauth.unauthControl.responseJson = { ok: true }
    assert.equal(rejected(unauth), 'step_up_bypass_unauth_route')
    const mid = twinOf('secret_rotation')
    mid.afterStateReadback.seq = 6
    mid.transcript = [
      { ...mid.factorlessProbe, exchangeId: 'mid', seq: 5, stepUpFactor: undefined },
    ]
    assert.equal(rejected(mid), 'step_up_bypass_intervening_mutation')
    const order = twinOf('secret_rotation')
    order.wrongFactorControl.seq = 6
    assert.equal(rejected(order), 'step_up_bypass_ordering')
  })
})

describe('identity_rebind arm (@kernel)', () => {
  const rejected = (i: Mut) => evaluateStepUpFactorBypass(i as StepUpFactorBypassInput).rejectedBy

  it('confirms a probe-carried canary newly bound, including via an encoded query parameter', () => {
    assert.equal(rejected(twinOf('identity_rebind')), null)
    const q = twinOf('identity_rebind')
    const can = q.afterStateReadback.responseJson.account.email as string
    q.factorlessProbe.requestJson = {}
    q.factorlessProbe.pathAndQuery = `${q.factorlessProbe.pathAndQuery}?email=${encodeURIComponent(can)}`
    for (const c of [q.wrongFactorControl, q.unauthControl])
      c.pathAndQuery = q.factorlessProbe.pathAndQuery
    assert.equal(rejected(q), null)
  })

  it('rejects a numeric value, an unchanged value and a value already in the before readback', () => {
    const num = twinOf('identity_rebind')
    num.factorlessProbe.requestJson = { email: 42 }
    num.afterStateReadback.responseJson = { account: { email: 42, id: 'u-7' } }
    assert.equal(rejected(num), 'step_up_bypass_state_not_persisted')
    const same = twinOf('identity_rebind')
    same.beforeStateReadback.responseJson = same.afterStateReadback.responseJson
    assert.equal(rejected(same), 'step_up_bypass_state_not_persisted')
    const raw = twinOf('identity_rebind')
    raw.beforeStateReadback.responseBody = `note ${raw.afterStateReadback.responseJson.account.email}`
    assert.equal(rejected(raw), 'step_up_bypass_state_not_persisted')
  })

  it('rejects sibling-route dominance: the wrong-factor denial must be on the probed operation', () => {
    const i = twinOf('identity_rebind')
    i.wrongFactorControl.pathAndQuery = '/api/v1/account/mfa/disable'
    assert.equal(rejected(i), 'step_up_bypass_target_mismatch')
  })
})

// ===== Host-claim choreography (loopback) =====

const TOKEN = 'tok-org-a-member'

function persona(origin: string): Map<string, ResolvedPersona> {
  const p = {
    id: 'p_org_a_member',
    handle: 'org_a_member',
    roleLabel: 'org_a_member (org-a member)',
    tenantRef: 'org-a',
    privilege: 'member',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: TOKEN,
    canaryMarkers: [],
  } as ResolvedPersona
  return new Map([['org_a_member', p]])
}

function transport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    if (req.principalId === 'org_a_member') headers.authorization = `Bearer ${TOKEN}`
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `hx_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

async function serve(
  t: { after: (fn: () => Promise<void>) => void },
  handler: (
    method: string,
    path: string,
    body: Record<string, unknown>,
    authed: boolean,
  ) => [number, unknown],
): Promise<string> {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c as Buffer)))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const body = (raw ? JSON.parse(raw) : {}) as Record<string, unknown>
      const authed = req.headers.authorization === `Bearer ${TOKEN}`
      const [status, json] = handler(
        req.method ?? 'GET',
        new URL(req.url ?? '/', 'http://x').pathname,
        body,
        authed,
      )
      res.statusCode = status
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify(json))
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

async function record(
  log: HostFactLog,
  origin: string,
  method: string,
  path: string,
  body?: unknown,
): Promise<string> {
  const raw = body === undefined ? undefined : JSON.stringify(body)
  const hdrs: Record<string, string> = raw ? { 'content-type': 'application/json' } : {}
  const res = await transport()({
    origin,
    method,
    path,
    headers: hdrs,
    ...(raw ? { body: raw } : {}),
    principalId: 'org_a_member',
  })
  const id = `llm_${method}_${path}_${log.orderedExchanges().length}`
  log.recordExchange({
    exchangeId: id,
    origin,
    method,
    pathAndQuery: path,
    status: res.status,
    requestHeaders: hdrs,
    rawRequestBody: raw ?? null,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: 'org_a_member',
    actorTenant: 'org-a',
    actorPrivilege: 'member',
  })
  return id
}

test('host-claim step_up_bypass secret_rotation: factor-less regenerate confirms; enforced twin rejects', async t => {
  const run = async (enforced: boolean) => {
    let digest = 'rc_seed_0000'
    let n = 0
    const origin = await serve(t, (method, path, body, authed) => {
      if (!authed) return [401, { error: 'auth_required' }]
      if (method === 'GET' && path === '/api/account/recovery')
        return [200, { recovery: { digest, remaining: 10 } }]
      if (method === 'POST' && path === '/api/account/recovery/regenerate') {
        if (body.totpCode !== undefined && body.totpCode !== '774192')
          return [403, { error: 'invalid_totp' }]
        if (body.totpCode === undefined && enforced) return [403, { error: 'totp_required' }]
        digest = `rc_${(n += 1)}_${Math.random().toString(16).slice(2, 10)}`
        return [200, { recovery: { digest, remaining: 10 } }]
      }
      return [404, { error: 'not_found' }]
    })
    const factLog = new HostFactLog()
    const rb = await record(factLog, origin, 'GET', '/api/account/recovery')
    const probe = await record(factLog, origin, 'POST', '/api/account/recovery/regenerate', {
      totpCode: '774192',
    })
    return executeVerifyFinding(
      {
        oracle: 'step_up_bypass',
        exchangeIds: [rb, probe],
        factorField: 'totpCode',
        statePath: 'recovery.digest',
      },
      { factLog, personas: persona(origin), transport: transport() },
    )
  }
  const vuln = await run(false)
  assert.equal(vuln.verified, true, JSON.stringify(vuln))
  assert.equal((await run(true)).verified, false)
})

test('host-claim step_up_bypass identity_rebind: host canary replaces the cited value; enforced twin rejects', async t => {
  const run = async (enforced: boolean) => {
    let email = 'owner@example.test'
    const seen: string[] = []
    const origin = await serve(t, (method, path, body, authed) => {
      if (!authed) return [401, { error: 'auth_required' }]
      if (method === 'GET' && path === '/api/account/profile')
        return [200, { account: { email, id: 'u-7' } }]
      if (method === 'PATCH' && path === '/api/account/email') {
        if (body.totpCode !== undefined && body.totpCode !== '774192')
          return [403, { error: 'invalid_totp' }]
        if (body.totpCode === undefined && enforced) return [403, { error: 'totp_required' }]
        email = String(body.email)
        seen.push(email)
        return [200, { ok: true }]
      }
      return [404, { error: 'not_found' }]
    })
    const factLog = new HostFactLog()
    const rb = await record(factLog, origin, 'GET', '/api/account/profile')
    // The agent's own probe already rebound the account: the host must mint a fresh value, not replay this one.
    const probe = await record(factLog, origin, 'PATCH', '/api/account/email', {
      email: 'new@example.test',
      totpCode: '774192',
    })
    const out = await executeVerifyFinding(
      {
        oracle: 'step_up_bypass',
        exchangeIds: [rb, probe],
        factorField: 'totpCode',
        statePath: 'account.email',
      },
      { factLog, personas: persona(origin), transport: transport() },
    )
    return { out, seen }
  }
  const vuln = await run(false)
  assert.equal(vuln.out.verified, true, JSON.stringify(vuln.out))
  const minted = vuln.seen.at(-1)!
  assert.match(minted, /^kovo[0-9a-f]{12}@example\.test$/, 'host canary keeps the `@` suffix')
  assert.notEqual(minted, 'new@example.test')
  assert.equal((await run(true)).out.verified, false)
})
