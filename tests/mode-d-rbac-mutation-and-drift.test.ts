/**
 * Mode-D same-tenant RBAC (`oracle: 'intra_tenant_rbac_bfla'`) scripts that use `ctx.prove.mutation` /
 * `ctx.prove.isolation`: the submission class reaches the prove handlers (no silent `mass_assignment` claim), persona /
 * promoted-arm aliases bind the intended arm, a 401 from a still-live persona is an access decision (not session
 * drift), and single-hop `impact` / `boundary` rejections route to the untouched `intra_tenant_rbac_bfla` kernel WITH
 * host role premises — vulnerable twin confirms, clean twins (401 / 403 / no premise / public) reject at 0 FP.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import type { ScriptProofExchange } from '../src/server/proof-receipt.ts'
import {
  adjudicateScriptProofTranscript,
  scriptAdjudicationRejectCodes,
  scriptProofAdjudicationTrigger,
  scriptWitnessFallback,
  type ScriptProofTranscriptView,
} from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import {
  handleProveAccessBoundary,
  handleProvePersistedMutation,
  resolveMutationImpactClass,
} from '../src/server/verify/inline/verify-prove-handlers-boundary.ts'
import type { ProveHandlerHost } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  handleUniversalProve,
  type UniversalProveHost,
} from '../src/server/verify/rpc/universal-prove-handlers.ts'
import { createEgressSanitizer } from '../src/server/boundary/egress/sanitizer.ts'
import type { VerifyVerdict } from '../src/server/verify/rpc/verify-rpc.ts'
import {
  buildAgentScriptProofOutcome,
  hasUnrecoveredAuthenticated401,
  type AgentScriptProofOutcomeInput,
} from '../src/server/verify/script/agent-script-proof-outcome.ts'
import type { AgentScriptAttemptCapture } from '../src/server/verify/script/agent-script-proof-types.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const SETTINGS = '/api/v1/admin/settings'
const ITEM = '/api/v1/admin/items/1'
const RBAC = 'intra_tenant_rbac_bfla'

/** Loopback REST app: `p_high` is privileged, `p_low` is a same-tenant lower-privilege persona, no token = anon. */
type Twin = 'vulnerable' | 'deny401' | 'deny403' | 'public'
let twin: Twin = 'vulnerable'
let server: Server
let origin = ''

function statusFor(token: string | undefined, method: string): number {
  if (!token) return twin === 'public' ? 200 : 401
  if (token === 'tok-p_high' || method === 'GET' || twin === 'vulnerable' || twin === 'public')
    return 200
  return twin === 'deny401' ? 401 : 403
}

before(async () => {
  let value = 'initial'
  server = createServer((req, res) => {
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '') || undefined
    const status = statusFor(token, req.method ?? 'GET')
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      if (status === 200 && req.method === 'PUT')
        value = String(JSON.parse(raw || '{}').value ?? value)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(status === 200 ? { settings: { value } } : { message: 'denied' }))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => new Promise<void>(r => server.close(() => r())))

/** Prove host whose exchanges hit the loopback app; every exchange also lands in a host fact log. */
function loopbackHost(defaultVulnClass?: string) {
  const transcript = new TranscriptStore()
  const log = new HostFactLog()
  const sent: Record<string, unknown>[] = []
  const host: ProveHandlerHost = {
    runId: 'run-mode-d-rbac-mutation',
    transcript,
    defaultOrigin: origin,
    canaryBroker: undefined,
    ...(defaultVulnClass ? { defaultVulnClass } : {}),
    scrubRecord: v => v,
    async runOob() {
      return {}
    },
    async runRace() {
      return {}
    },
    async runHttpExchange(args, nonce) {
      sent.push(args)
      const method = String(args.method ?? 'GET').toUpperCase()
      const target = new URL(String(args.url ?? args.path ?? '/'), origin)
      const cap = args.capability as { handle?: string } | undefined
      const actor = (typeof args.persona === 'string' && args.persona) || cap?.handle || null
      const headers: Record<string, string> = actor ? { authorization: `Bearer tok-${actor}` } : {}
      const body = typeof args.body === 'string' ? args.body : undefined
      const res = await fetch(target, { method, headers, ...(body ? { body } : {}) })
      const text = await res.text()
      const pathAndQuery = target.pathname + target.search
      const rec = transcript.record({
        op: 'http',
        startedAt: 1_000 + sent.length * 10,
        durationMs: 5,
        request: {
          origin,
          method,
          pathAndQuery,
          headers,
          bodyBytes: 0,
          bodySha256: '0'.repeat(64),
          nonce,
          sessionRole: String(args.sessionGroupRole ?? 'probe'),
        },
        body: text,
        response: {
          status: res.status,
          headers: { 'content-type': 'application/json' },
          bodyBytes: Buffer.byteLength(text),
          bodySha256: '1'.repeat(64),
          mediaType: 'application/json',
          redirectOrigins: [],
        },
      })
      log.recordExchange({
        exchangeId: rec.exchangeId,
        origin,
        method,
        pathAndQuery,
        status: res.status,
        requestHeaders: headers,
        responseHeaders: { 'content-type': 'application/json' },
        rawResponseBody: text,
        actor,
        sessionRole: String(args.sessionGroupRole ?? 'probe'),
      } as Parameters<HostFactLog['recordExchange']>[0])
      return {
        exchangeId: rec.exchangeId,
        status: res.status,
        method,
        pathAndQuery,
        headers: { 'content-type': 'application/json' },
        body: text,
        bodyPreview: text.slice(0, 120),
        bodyBytes: Buffer.byteLength(text),
        bodySha256: '1'.repeat(64),
        durationMs: 5,
        personaHandle: actor,
      }
    },
  }
  return { host, sent, log }
}

type MutationOut = { claim: { impactClass: string; vulnClass?: string }; rejectedBy: string | null }
const mutate = (host: ProveHandlerHost, extra: Record<string, unknown> = {}) =>
  handleProvePersistedMutation(
    host,
    {
      readRoute: SETTINGS,
      mutation: { path: SETTINGS, method: 'PUT', body: JSON.stringify({ value: 'changed' }) },
      fieldPath: 'settings.value',
      ...extra,
    },
    'n-mut',
  ) as Promise<MutationOut>

describe('prove.mutation class threading', () => {
  it('an omitted impactClass resolves from the submission class (never a silent mass_assignment)', async () => {
    twin = 'vulnerable'
    const { host } = loopbackHost(RBAC)
    const out = await mutate(host, { controlPersona: 'p_high', probePersona: 'p_low' })
    assert.equal(out.claim.impactClass, 'bfla')
    assert.equal(out.claim.vulnClass, RBAC)
  })

  it('keeps mass_assignment as the default and lets an explicit impactClass win', () => {
    assert.deepEqual(resolveMutationImpactClass({}, undefined), {
      impactClass: 'mass_assignment',
      vulnClass: null,
    })
    assert.equal(resolveMutationImpactClass({}, 'mass_assignment').impactClass, 'mass_assignment')
    assert.equal(resolveMutationImpactClass({ impactClass: 'csrf' }, RBAC).impactClass, 'csrf')
    assert.equal(
      resolveMutationImpactClass({ vulnClass: 'bola' }, RBAC).impactClass,
      'authorization',
    )
    assert.equal(resolveMutationImpactClass({}, 'tenancy_canary').impactClass, 'authorization')
  })

  it('probePersona / controlPersona bind the mutate / read arms (never an anonymous write)', async () => {
    twin = 'vulnerable'
    const { host, sent } = loopbackHost(RBAC)
    await mutate(host, { controlPersona: 'p_high', probePersona: 'p_low' })
    assert.deepEqual(
      sent.map(a => a.persona),
      ['p_high', 'p_low', 'p_high'],
    )
  })

  it('mutateArm / readArm promoted arms resolve through handleUniversalProve', async () => {
    twin = 'vulnerable'
    const { host, sent } = loopbackHost(RBAC)
    const arms: Record<string, { handle: string; target: string }> = {
      arm_low: { handle: 'p_low', target: origin },
      arm_high: { handle: 'p_high', target: origin },
    }
    const uhost = {
      legacyHost: host,
      bump() {},
      promotedArm: (id: string) => arms[id],
    } as unknown as UniversalProveHost
    await handleUniversalProve(
      uhost,
      'prove.mutation',
      {
        readRoute: SETTINGS,
        mutation: { path: SETTINGS, method: 'PUT', body: JSON.stringify({ value: 'x' }) },
        readArm: { arm: 'arm_high' },
        mutateArm: { arm: 'arm_low' },
      },
      'n-arm',
    )
    const handles = sent.map(a => (a.capability as { handle?: string } | undefined)?.handle)
    assert.deepEqual(handles, ['p_high', 'p_low', 'p_high'])
  })

  it('prove.isolation without vulnClass inherits the submission class', async () => {
    twin = 'vulnerable'
    const { host } = loopbackHost(RBAC)
    const out = (await handleProveAccessBoundary(
      host,
      { route: SETTINGS, controlPersona: 'p_high', probePersona: 'p_low' },
      'n-iso',
    )) as { claim: { vulnClass?: string } }
    assert.equal(out.claim.vulnClass, RBAC)
  })
})

const ex = (persona: string | null, status: number): ScriptProofExchange =>
  ({ personaHandle: persona, status }) as ScriptProofExchange

describe('scoped session-drift detection', () => {
  it('a persona with a 2xx elsewhere in the attempt is live: its 401 is not drift', () => {
    assert.equal(hasUnrecoveredAuthenticated401([ex('p_low', 200), ex('p_low', 401)]), false)
  })
  it('a persona with only 401s is still drift; anonymous 401s never are', () => {
    assert.equal(hasUnrecoveredAuthenticated401([ex('p_high', 200), ex('p_low', 401)]), true)
    assert.equal(hasUnrecoveredAuthenticated401([ex(null, 401), ex('p_low', 200)]), false)
  })
})

const roleEx = (persona: string, status: number, sessionRole: string): ScriptProofExchange =>
  ({ personaHandle: persona, status, sessionRole }) as ScriptProofExchange

describe('control arms never witness shared-session drift', () => {
  it('a control-only 401 (isolated control session) is not session drift', () => {
    assert.equal(hasUnrecoveredAuthenticated401([roleEx('p_low', 401, 'control')]), false)
  })
  it('an unrecovered 401 on a probe / setup / unlabelled arm is still drift', () => {
    assert.equal(hasUnrecoveredAuthenticated401([roleEx('p_low', 401, 'probe')]), true)
    assert.equal(hasUnrecoveredAuthenticated401([roleEx('p_low', 401, 'setup')]), true)
    assert.equal(hasUnrecoveredAuthenticated401([ex('p_low', 401)]), true)
  })
})

type DriftRow = { id: string; persona: string; status: number; role: string; op?: string }

/** Unconfirmed `oracle_failed` outcome over a real host fact log (no live network). */
function driftOutcome(rows: DriftRow[], claims: Record<string, unknown>[], missing: string[]) {
  const log = new HostFactLog()
  for (const r of rows) {
    log.recordExchange({
      exchangeId: r.id,
      ...(r.op ? { op: r.op } : {}),
      origin: 'http://app.test',
      method: 'POST',
      pathAndQuery: '/api/v1/fetch',
      status: r.status,
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{}',
      actor: r.persona,
      sessionRole: r.role,
    } as Parameters<HostFactLog['recordExchange']>[0])
  }
  const cap = {
    claims,
    transcript: { size: 0, list: () => [] },
    factLog: log,
    hostTranscript: null,
    composites: [],
    evaluateSingleHop: () => ({ confirmed: false, reason: 'n/a', singleHop: null }),
    title: null,
    severity: null,
    description: null,
  } as unknown as AgentScriptAttemptCapture
  const attempt = {
    attempt: 1 as const,
    nonce: 'n',
    exitCode: 0,
    durationMs: 1,
    oraclePassed: false,
    failures: [],
    claimCount: 1,
    exchangeCount: rows.length,
    transcriptDigest: 'd',
    signaturesValid: true,
    causal: [],
    title: null,
    nonceMismatch: false,
    rejectedBy: 'oob',
    missingEvidence: missing,
    transcriptSummary: [],
  }
  const verdict: VerifyVerdict = {
    confirmed: false,
    reason: 'oracle_failed',
    detail: 'Verification oracle rejected the claims.',
    attempts: [attempt],
    disagreements: [],
    claimTitle: null,
    rejectedBy: 'oob',
    missingEvidence: missing,
    transcriptSummary: [],
  }
  const input: AgentScriptProofOutcomeInput = {
    params: {
      targetOrigins: ['http://app.test'],
    } as unknown as AgentScriptProofOutcomeInput['params'],
    verdict,
    attempts: new Map([[1, cap]]),
    a1: cap,
    a2: undefined,
    latestCapture: cap,
    workerSanitizer: createEgressSanitizer(),
    transcriptDigests: [],
    sealedCapabilities: [],
    transcriptRecords: [],
    hostTranscript: null,
  }
  return buildAgentScriptProofOutcome(input).verdict
}

describe('Mode-D non-AuthZ prove.oob keeps its diagnostics over unrelated 401s', () => {
  const oobClaim = { kind: 'oob', exchangeId: 'mint', expectHit: true }
  const mint: DriftRow = { id: 'mint', persona: 'p_low', status: 200, role: 'setup', op: 'oob' }
  const missing = ['oob_callback_hit']

  it('control-only 401 does not relabel the oob failure session_drifted', () => {
    const v = driftOutcome(
      [{ id: 'ctl', persona: 'p_high', status: 401, role: 'control' }],
      [oobClaim],
      missing,
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.reason, 'oracle_failed')
    assert.deepEqual(v.missingEvidence, ['oob_callback_hit'])
  })

  it('an unrelated (non-probe-arm) 401 preserves oob_callback_hit instead of session_drifted', () => {
    const v = driftOutcome(
      [
        { id: 'side', persona: 'p_high', status: 401, role: 'setup' },
        { ...mint, persona: 'p_low' },
      ],
      [oobClaim],
      missing,
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.reason, 'oracle_failed')
    assert.notEqual(v.reason, 'session_drifted')
    assert.deepEqual(v.missingEvidence, ['oob_callback_hit'])
    assert.match(v.detail, /missing-evidence: oob_callback_hit/)
  })

  it('an unrecovered injection/probe-arm 401 with no 2xx is still session_drifted', () => {
    const v = driftOutcome(
      [{ id: 'inj', persona: 'p_low', status: 401, role: 'probe' }],
      [oobClaim],
      missing,
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.reason, 'session_drifted')
  })
})

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: string, privilege: 'owner' | 'member'): ResolvedPersona => ({
    id: `id_${handle}`,
    handle,
    roleLabel: `${handle} (t_1 ${privilege})`,
    tenantRef: 't_1',
    privilege,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: `tok-${handle}`,
    canaryMarkers: [],
  })
  return new Map([
    ['p_high', mk('p_high', 'owner')],
    ['p_low', mk('p_low', 'member')],
  ])
}

const premiseFor = (method: string, path: string): IntraTenantRolePremise => ({
  kind: 'whitebox_guard',
  hostVerified: true,
  operationKey: `${method} ${path}`,
  file: 'internal/api/router.go',
  line: 42,
  symbol: 'AdminHandler',
  guardPattern: 'requireRole("owner")',
  requiredRole: 'owner',
  scope: 'target',
})

/** Script shape: privileged control, p_low readback (live session), 2x p_low probe, then anon denied control. */
async function runScript(
  method: 'GET' | 'PUT' | 'DELETE',
  path: string,
  opts: { lowReadback: boolean },
) {
  const { host, log } = loopbackHost(RBAC)
  const send = (persona: string | null, m: string, role: string) =>
    host.runHttpExchange(
      {
        path,
        method: m,
        ...(persona ? { persona } : {}),
        sessionGroupRole: role,
        ...(m === 'PUT' ? { body: JSON.stringify({ value: 'x' }) } : {}),
      },
      'n-script',
    )
  const ids = [await send('p_high', method, 'control')]
  if (opts.lowReadback) ids.push(await send('p_low', 'GET', 'control'))
  ids.push(await send('p_low', method, 'probe'), await send('p_low', method, 'probe'))
  ids.push(await send(null, method, 'control'))
  return { log, ids }
}

/** The outcome layer's rejection for a single-hop `impact` claim (drift label applied only for dead sessions). */
function impactRejected(
  log: HostFactLog,
  statuses: readonly ScriptProofExchange[],
): ScriptProofTranscriptView {
  const reason = hasUnrecoveredAuthenticated401(statuses) ? 'session_drifted' : 'probe_unhealthy'
  return {
    verdict: { confirmed: false, reason, rejectedBy: 'impact' },
    receipt: null,
    compositeReceipt: null,
    hostTranscript: log.toHostSignedTranscript(),
  }
}

async function adjudicateTwin(
  t: Twin,
  method: 'GET' | 'PUT' | 'DELETE',
  path: string,
  premises: readonly IntraTenantRolePremise[],
  lowReadback = true,
) {
  twin = t
  const { log, ids } = await runScript(method, path, { lowReadback })
  const proof = impactRejected(
    log,
    ids.map(r => ex(r.personaHandle, r.status)),
  )
  assert.equal(scriptProofAdjudicationTrigger(proof, RBAC), 'rbac_role_premise')
  const out = adjudicateScriptProofTranscript({
    proof,
    runId: 'run-mode-d-rbac-mutation',
    personas: personas(),
    vulnClassHint: RBAC,
    hostRolePremises: premises,
  })
  assert.ok(out, 'impact-rejected RBAC script is re-adjudicated')
  return { out, proof }
}

describe('loopback vulnerable vs. clean twins (impact-rejected Mode-D RBAC scripts)', () => {
  it('vulnerable GET: confirms via the intra_tenant_rbac_bfla kernel', async () => {
    const { out } = await adjudicateTwin('vulnerable', 'GET', SETTINGS, [
      premiseFor('GET', SETTINGS),
    ])
    assert.equal(out.oracleId, RBAC)
    assert.equal(out.confirmed, true, out.reason)
    assert.ok(out.receiptRow)
  })

  for (const [method, path] of [
    ['PUT', SETTINGS],
    ['DELETE', ITEM],
  ] as const) {
    it(`vulnerable ${method}: lacks only host readback markers -> handed to the 2x witness replay`, async () => {
      const { out, proof } = await adjudicateTwin('vulnerable', method, path, [
        premiseFor(method, path),
      ])
      assert.equal(out.oracleId, RBAC)
      assert.equal(out.confirmed, false)
      assert.equal(out.missingFact, 'before_after_readback')
      const fallback = scriptWitnessFallback(proof, out, 'run-mode-d-rbac-mutation')
      assert.ok(
        fallback && fallback.exchangeIds.length > 0,
        'signed fact log handed to the host witness replay',
      )
    })
  }

  for (const lowReadback of [true, false]) {
    it(`clean twin 401 (lowReadback=${lowReadback}): probe_not_ok, never session drift`, async () => {
      for (const [method, path] of [
        ['PUT', SETTINGS],
        ['DELETE', ITEM],
      ] as const) {
        const { out, proof } = await adjudicateTwin(
          'deny401',
          method,
          path,
          [premiseFor(method, path)],
          lowReadback,
        )
        assert.equal(proof.verdict.reason, lowReadback ? 'probe_unhealthy' : 'session_drifted')
        assert.equal(out.confirmed, false)
        assert.equal(out.receiptRow, undefined)
        assert.equal(out.rejectedBy, 'probe_not_ok')
        const codes = scriptAdjudicationRejectCodes(out)
        assert.equal(
          codes.failedStage,
          out.missingFact ? `missing_${out.missingFact}` : 'probe_not_ok',
        )
        assert.notEqual(codes.failedStage, 'session_drifted')
        assert.equal(scriptWitnessFallback(proof, out, 'run-mode-d-rbac-mutation'), null)
      }
    })
  }

  it('clean twin 403: probe_not_ok (0 FP)', async () => {
    const { out } = await adjudicateTwin('deny403', 'PUT', SETTINGS, [premiseFor('PUT', SETTINGS)])
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'probe_not_ok')
  })

  it('clean twin without a host role premise: missing_role_restriction_premise (0 FP)', async () => {
    const { out, proof } = await adjudicateTwin('vulnerable', 'PUT', SETTINGS, [])
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'missing_role_restriction_premise')
    assert.equal(scriptWitnessFallback(proof, out, 'run-mode-d-rbac-mutation'), null)
  })

  it('clean twin public endpoint (anon 200): public_operation_veto (0 FP)', async () => {
    const { out } = await adjudicateTwin('public', 'PUT', SETTINGS, [premiseFor('PUT', SETTINGS)])
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'public_operation_veto')
    assert.equal(scriptAdjudicationRejectCodes(out).failedStage, 'public_operation_veto')
  })
})

describe('RBAC adjudication routing scope', () => {
  const log = new HostFactLog()
  log.recordExchange({
    exchangeId: 'ex_1',
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery: SETTINGS,
    status: 200,
    requestHeaders: {},
    responseHeaders: {},
    rawResponseBody: '{}',
    actor: 'p_low',
    sessionRole: 'probe',
  } as Parameters<HostFactLog['recordExchange']>[0])
  const view = (reason: string, rejectedBy: string): ScriptProofTranscriptView => ({
    verdict: { confirmed: false, reason, rejectedBy },
    receipt: null,
    compositeReceipt: null,
    hostTranscript: log.toHostSignedTranscript(),
  })

  it('impact / boundary single-hop rejections route across every health reason', () => {
    for (const rb of ['impact', 'boundary', 'receipt'])
      for (const reason of [
        'probe_unhealthy',
        'baseline_unhealthy',
        'session_drifted',
        'claim_not_reproduced',
      ])
        assert.equal(
          scriptProofAdjudicationTrigger(view(reason, rb), RBAC),
          'rbac_role_premise',
          `${rb}/${reason}`,
        )
  })

  it('integrity / execution failures and non-claim rejectors stay final', () => {
    for (const reason of [
      'nonce_mismatch',
      'transcript_mismatch',
      'execution_failed',
      'composite_stage_rejected',
    ])
      assert.equal(scriptProofAdjudicationTrigger(view(reason, 'impact'), RBAC), null, reason)
    assert.equal(scriptProofAdjudicationTrigger(view('probe_unhealthy', 'oracle'), RBAC), null)
    assert.equal(scriptProofAdjudicationTrigger(view('probe_unhealthy', 'impact'), 'sqli'), null)
  })

  it('witness fallback: recoverable control / readback gaps only, and never a receipt-judged probe', () => {
    const adj = (missingFact: string) =>
      ({ trigger: 'rbac_role_premise', confirmed: false, missingFact }) as Parameters<
        typeof scriptWitnessFallback
      >[1]
    for (const slot of ['privileged_control', 'anon_denied_control', 'before_after_readback'])
      for (const rb of ['impact', 'boundary'])
        assert.ok(
          scriptWitnessFallback(view('probe_unhealthy', rb), adj(slot), 'r'),
          `${rb}/${slot}`,
        )
    assert.equal(
      scriptWitnessFallback(
        view('probe_unhealthy', 'impact'),
        adj('role_restriction_premise'),
        'r',
      ),
      null,
    )
    assert.equal(
      scriptWitnessFallback(view('probe_unhealthy', 'receipt'), adj('privileged_control'), 'r'),
      null,
    )
  })

  it('reject codes keep missing_* stages and surface code-shaped kernel rejectors', () => {
    assert.equal(
      scriptAdjudicationRejectCodes({ missingFact: 'privileged_control', rejectedBy: 'x_y' })
        .failedStage,
      'missing_privileged_control',
    )
    assert.equal(
      scriptAdjudicationRejectCodes({ missingFact: null, rejectedBy: 'probe_not_ok' }).failedStage,
      'probe_not_ok',
    )
    assert.equal(
      scriptAdjudicationRejectCodes({ missingFact: null, rejectedBy: 'Free text' }).failedStage,
      'transcript_adjudication_rejected',
    )
  })
})
