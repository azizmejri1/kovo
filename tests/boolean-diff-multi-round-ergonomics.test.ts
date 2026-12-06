/**
 * `ctx.prove.booleanDiff` (`prove.differential`, mode `boolean`) round ergonomics over the real verify RPC seam.
 *
 * Live failure class (Chatwoot rolling micro-probe, 14 rejected `sqli_boolean` script proofs): the host round loop
 * threw mid-round once the target answered 5xx and the broker route breaker opened. The thrown RPC recorded no
 * claim, so the claim-less custody adjudicator saw only stamped half-rounds ("2 baseline / 1 true / 1 false") and
 * reported an opaque round-count rejection instead of the real cause. Five more attempts used a privileged
 * same-tenant persona that the receipt's attacker-origin rule always rejects.
 *
 * Guards (defensive differential verification, host-minted symbolic `{{boolBase}}` / `{{boolTrue}}` /
 * `{{boolFalse}}` placeholders only):
 *   - default args run a baseline plus >= 2 complete paired true/false rounds and settle through the host custody
 *     builder (`verifyReceipt` boolean rule + `query_differential` kernel);
 *   - clean twin and round-1-only (flaky) separation reject fail-closed (0 FP);
 *   - a 5xx arm or a failed exchange stops the loop with a typed, actionable verdict (never a throw);
 *   - a privileged arm persona carries a non-owner persona advisory.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { queryDifferentialCustodyFromFacts } from '../src/server/verify/compiler/query-differential-host-custody.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROUTE = '/api/v1/accounts/1/items'
const PERSONAS = {
  org_a_member: { secret: 'tok-bdiff-member', role: 'member (org-a)', privilege: 'member' },
  org_a_owner: { secret: 'tok-bdiff-owner', role: 'owner (org-a)', privilege: 'owner' },
} as const
type PersonaHandle = keyof typeof PERSONAS

/** Twin behaviour. `flaky` separates on round 1 only; `server_error` 500s every comparison arm. */
type Twin = 'vulnerable' | 'clean' | 'flaky' | 'server_error' | 'drop_after_first_round'

/** Does the trailing `a=b` comparison token of the host-minted numeric value hold (no token = plain base value)? */
function comparisonHolds(value: string): { comparison: boolean; holds: boolean } {
  const tokens = value.split(' ')
  if (tokens.length === 1) return { comparison: false, holds: true }
  const cmp = tokens.at(-1)?.split('=') ?? []
  return { comparison: true, holds: cmp.length === 2 && cmp[0] === cmp[1] }
}

async function startTwin(twin: Twin) {
  let requests = 0
  const srv = createServer((req, res) => {
    requests += 1
    const n = requests
    const send = (status: number, payload: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(payload))
    }
    const auth = req.headers.authorization ?? ''
    if (!Object.values(PERSONAS).some(p => auth === `Bearer ${p.secret}`))
      return send(401, { error: 'unauthenticated' })
    const url = new URL(req.url ?? '/', 'http://x')
    if (url.pathname !== ROUTE) return send(404, {})
    if (twin === 'drop_after_first_round' && n > 3) {
      req.socket.destroy()
      return
    }
    const value = url.searchParams.get('id') ?? ''
    const { comparison, holds } = comparisonHolds(value)
    if (twin === 'server_error' && comparison) return send(500, { error: 'internal' })
    // Round 1 = the first three exchanges (baseline, true, false); a flaky target stops separating afterwards.
    const separates =
      twin === 'vulnerable' || twin === 'drop_after_first_round' || (twin === 'flaky' && n <= 3)
    const rows = separates ? holds : true
    return send(
      200,
      rows
        ? {
            meta: { count: 2 },
            payload: [
              { id: 1, name: 'alpha' },
              { id: 2, name: 'beta' },
            ],
          }
        : { meta: { count: 0 }, payload: [] },
    )
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    requests: () => requests,
    close: () => new Promise<void>(r => srv.close(() => r())),
  }
}

function grantFor(origin: string): Grant {
  const personas = new Map<string, ResolvedPersona>(
    (Object.keys(PERSONAS) as PersonaHandle[]).map(handle => [
      handle,
      {
        id: `persona-${handle}`,
        handle,
        roleLabel: PERSONAS[handle].role,
        privilege: PERSONAS[handle].privilege,
        tenantRef: 'org-a',
        originAllowlist: [origin],
        authKind: 'bearer',
        headerName: null,
        secret: PERSONAS[handle].secret,
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ]),
  )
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
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => true,
    personas,
  }
}

type RpcResp = { ok: boolean; result?: Record<string, unknown>; error?: string }
function rpcCall(
  server: VerifyRpcServer,
  op: string,
  args: Record<string, unknown>,
): Promise<RpcResp> {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
        },
      },
      res => {
        let data = ''
        res.setEncoding('utf8')
        res.on('data', c => {
          data += c
        })
        res.on('end', () => {
          try {
            resolve(JSON.parse(data) as RpcResp)
          } catch (e) {
            reject(e)
          }
        })
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

interface DiffOutcome {
  readonly resp: RpcResp
  readonly out: Record<string, unknown>
  readonly requests: number
  /** Host custody builder + `query_differential` kernel over every host-recorded stamped exchange. */
  readonly custody: { confirmed: boolean; reason: string }
}

/** One default-args `ctx.prove.booleanDiff` call (no `rounds`) over the real verify RPC seam. */
async function booleanDiff(
  twin: Twin,
  persona: PersonaHandle = 'org_a_member',
  extraArgs: Record<string, unknown> = {},
): Promise<DiffOutcome> {
  const app = await startTwin(twin)
  const runId = `run-bdiff-${twin}-${Math.random().toString(16).slice(2, 10)}`
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: grantFor(app.origin),
    runId,
    assignmentId: `asg-${runId}`,
    targetOrigins: [app.origin],
  })
  await rpc.start()
  try {
    const resp = await rpcCall(rpc, 'prove.differential', {
      mode: 'boolean',
      persona,
      booleanBase: '10',
      baseline: `${ROUTE}?id={{boolBase}}`,
      control: `${ROUTE}?id={{boolTrue}}`,
      variant: `${ROUTE}?id={{boolFalse}}`,
      ...extraArgs,
    })
    const log = HostFactLog.fromTranscriptStore(rpc.transcript, { runId })
    const stamped = log.orderedExchanges().filter(f => f.hostBooleanPair)
    let custody: { confirmed: boolean; reason: string }
    try {
      const out = dispatchNonAuthzCustody(
        queryDifferentialCustodyFromFacts('sqli_boolean', stamped, log, runId),
      )
      custody = { confirmed: out.confirmed, reason: out.reason }
    } catch (err) {
      custody = { confirmed: false, reason: err instanceof Error ? err.message : String(err) }
    }
    return { resp, out: resp.result ?? {}, requests: app.requests(), custody }
  } finally {
    await rpc.close()
    await app.close()
  }
}

const ids = (out: Record<string, unknown>, key: string): string[] =>
  Array.isArray(out[key]) ? (out[key] as string[]) : []

describe('ctx.prove.booleanDiff default rounds settle through host custody', () => {
  test('default args run a baseline plus >= 2 complete paired true/false rounds and confirm the vulnerable twin', async () => {
    const { resp, out, custody } = await booleanDiff('vulnerable')
    assert.equal(resp.ok, true, resp.error ?? '')
    const [baselines, controls, variants] = [
      ids(out, 'baselineIds'),
      ids(out, 'controlIds'),
      ids(out, 'variantIds'),
    ]
    assert.ok(controls.length >= 2, `>= 2 true arms (got ${controls.length})`)
    assert.equal(variants.length, controls.length, 'every round is a complete true/false pair')
    assert.equal(
      baselines.length,
      controls.length,
      'every round carries its own host-stamped baseline',
    )
    // The in-handler standalone structural_diff stays non-terminal (`terminal_impact_unproven`); confirmation is the
    // host-stamped custody path below. No early-stop diagnostic may appear on a complete run.
    assert.equal(
      out.rejectedBy === 'arm_server_error' || out.rejectedBy === 'differential_round_aborted',
      false,
    )
    assert.equal(out.hint, undefined, 'a complete member-persona run carries no diagnostic hint')
    assert.equal((out.kernelCustody as { confirmed?: boolean } | undefined)?.confirmed, true)
    assert.equal(custody.confirmed, true, custody.reason)
    assert.equal(out.personaAdvisory, undefined, 'member persona carries no advisory')
  })

  test('clean twin (identical true/false responses) rejects fail-closed (0 FP)', async () => {
    const { out, custody } = await booleanDiff('clean')
    assert.equal(out.ok, false)
    assert.equal(out.confirmed, false)
    assert.equal(custody.confirmed, false, 'host custody never confirms the clean twin')
  })

  test('flaky target (separates on round 1 only) rejects fail-closed (0 FP)', async () => {
    const { out, custody } = await booleanDiff('flaky')
    assert.ok(ids(out, 'controlIds').length >= 2, 'round 2 still ran')
    assert.equal(out.ok, false)
    assert.equal(out.confirmed, false)
    assert.equal(custody.confirmed, false, 'host custody never confirms a round-1-only separation')
  })
})

describe('ctx.prove.booleanDiff early round stops are typed and actionable (never a thrown partial run)', () => {
  test('a 5xx comparison arm stops issuing rounds and returns arm_server_error with a fix hint', async () => {
    const { resp, out, requests, custody } = await booleanDiff('server_error')
    assert.equal(
      resp.ok,
      true,
      `the RPC resolves with a verdict instead of throwing: ${resp.error ?? ''}`,
    )
    assert.equal(out.ok, false)
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'arm_server_error')
    assert.ok(ids(out, 'missingEvidence').includes('arm_server_error'))
    assert.ok(String(out.hint).includes('HTTP 500'), String(out.hint))
    assert.ok(String(out.hint).includes('booleanStyle'), 'hint names the arm-shaping fix')
    assert.equal((out.stats as { roundsCompleted?: number }).roundsCompleted, 0)
    assert.deepEqual(out.claims, [], 'incomplete/server-error run emits zero claims')
    // Without explicit booleanStyle, the bounded 3-style ladder probes each candidate once and stops each
    // failing style at its first 5xx arm (at most 2 requests per style = 6 total, 0 retries per style).
    assert.ok(requests <= 6, `stopped each failing candidate at first 5xx arm (sent ${requests})`)
    assert.equal(custody.confirmed, false)
    // Explicit booleanStyle tries only that style and stops at <= 3 requests.
    const explicit = await booleanDiff('server_error', 'org_a_member', { booleanStyle: 'numeric' })
    assert.equal(explicit.out.ok, false)
    assert.equal(explicit.out.rejectedBy, 'arm_server_error')
    assert.deepEqual(explicit.out.claims, [])
    assert.ok(
      explicit.requests <= 3,
      `explicit style stopped at first 5xx arm (sent ${explicit.requests})`,
    )
  })

  test('an exchange failure mid-loop returns differential_round_aborted instead of throwing', async () => {
    const { resp, out, custody } = await booleanDiff('drop_after_first_round')
    assert.equal(
      resp.ok,
      true,
      `the RPC resolves with a verdict instead of throwing: ${resp.error ?? ''}`,
    )
    assert.equal(out.ok, false)
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'differential_round_aborted')
    assert.equal((out.stats as { roundsCompleted?: number }).roundsCompleted, 1)
    assert.ok(String(out.hint).includes('>=2 complete paired true/false rounds'), String(out.hint))
    assert.equal(custody.confirmed, false, 'one complete round never confirms')
  })
})

describe('ctx.prove.booleanDiff privileged persona hygiene', () => {
  test('a privileged same-tenant arm persona fails fast with zero traffic and an actionable non-owner advisory', async () => {
    const { out, requests, custody } = await booleanDiff('vulnerable', 'org_a_owner')
    assert.equal(out.ok, false)
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'boolean_privileged_persona_forbidden')
    assert.deepEqual(out.claims, [])
    assert.equal(requests, 0, 'privileged persona preflight sends zero traffic')
    assert.equal(custody.confirmed, false)
    const advisory = String(out.personaAdvisory ?? '')
    assert.ok(advisory.includes('org_a_owner'), advisory)
    assert.ok(advisory.includes('org_a_member'), 'names a non-owner member persona')
    assert.ok(advisory.includes('is forbidden'), 'names the receipt rejection it prevents')
    assert.ok(String(out.hint).includes(advisory), 'advisory is part of the hint')
  })
})
