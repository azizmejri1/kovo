/**
 * C13 S3 — pure sync `protocol-state` custody oracle family (defensive QA confirmation kernel).
 *
 * Covers the four sub-oracles (`evaluateJwtOauthBypass`, `evaluateCsrfBypass`, `evaluateSerialTwinRace`,
 * `evaluateAuthorityTwinMassAssign`) with confirming control-vs-variant custody chains and rejecting FP variants,
 * and runs every `tests/parity/corpus/c13-fp-protocol-*.json` `c13Pins` entry (rejecting FP variant + confirming
 * clean twin) against the real oracle.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateAuthorityTwinMassAssign,
  evaluateCsrfBypass,
  evaluateJwtOauthBypass,
  evaluateProtocolStateOracle,
  evaluateSerialTwinRace,
  type AuthorityTwinMassAssignInput,
  type CsrfBypassInput,
  type JwtOauthBypassInput,
  type ProtocolExchange,
  type ProtocolStateVerdict,
  type SerialTwinRaceInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import type { RestrictedFieldPremise } from '../src/server/kernel/oracles/protocol-state-mass-premise.ts'

type Mutable<T> = { -readonly [K in keyof T]: T[K] extends object ? Mutable<T[K]> : T[K] }
type Ex = Mutable<ProtocolExchange> & { responseJson?: any; requestJson?: any }

const ORIGIN = 'https://app.example.test'
const ex = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  extra: Partial<Ex> = {},
): Ex => ({ exchangeId, seq, origin: ORIGIN, method, pathAndQuery, status, ...extra })

// ----------------------------------------------------------------------------------------------- builders

function jwtBase() {
  const p = '/api/v1/account/me',
    body = { user: { id: 'u-100', email: 'alice@example.test' }, plan: 'pro' }
  return {
    tamperKind: 'alg_none' as JwtOauthBypassInput['tamperKind'],
    validBaseline: ex('jwt-base', 1, 'GET', p, 200, {
      principalId: 'alice',
      credentialFingerprint: 'fp-genuine',
      responseJson: body,
    }),
    invalidControl: ex('jwt-ctrl', 2, 'GET', p, 401, {
      credentialFingerprint: 'fp-garbage',
      responseJson: { error: 'invalid_token' },
    }),
    tamperedProbe: ex('jwt-probe', 3, 'GET', p, 200, {
      credentialFingerprint: 'fp-forged',
      responseJson: structuredClone(body),
    }),
  }
}

const CANARY = 'kovo-csrf-canary-7f3a9c21e5'
function csrfBase() {
  const p = '/api/v1/profile',
    victim = { principalId: 'victim', credentialFingerprint: 'fp-victim' }
  return {
    canary: CANARY,
    validCsrfControl: ex('csrf-valid', 1, 'POST', p, 200, {
      ...victim,
      csrfToken: 'valid',
      requestOrigin: ORIGIN,
      requestJson: { bio: 'ctrl' },
      responseJson: { ok: true },
    }),
    unauthControl: ex('csrf-unauth', 2, 'POST', p, 401, {
      csrfToken: 'missing',
      requestOrigin: 'https://evil.example.net',
      requestJson: { bio: 'anon' },
      responseJson: { error: 'login_required' },
    }),
    beforeReadback: ex('csrf-before', 3, 'GET', p, 200, {
      principalId: 'victim',
      responseJson: { displayName: 'Victim', bio: 'ctrl' },
    }),
    crossOriginProbe: ex('csrf-probe', 4, 'POST', p, 200, {
      ...victim,
      credentialCarrier: 'cookie' as const,
      csrfToken: 'missing',
      requestOrigin: 'https://evil.example.net',
      requestJson: { bio: CANARY },
      responseJson: { ok: true },
    }),
    afterReadback: ex('csrf-after', 5, 'GET', p, 200, {
      principalId: 'victim',
      responseJson: { displayName: 'Victim', bio: CANARY },
    }),
  }
}

function raceBase() {
  const p = '/api/v1/coupons/redeem',
    body = { code: 'WELCOME10' },
    ok = { ok: true },
    dup = { ok: false, error: 'already_redeemed' }
  const par = [1, 2, 3, 4, 5].map(i =>
    ex(`p${i}`, i, 'POST', p, 200, {
      principalId: 'alice',
      requestJson: body,
      responseJson: ok,
      startedAtMs: 1000 + i,
      endedAtMs: 1100 + i,
    }),
  )
  const ser = [1, 2, 3, 4, 5].map(i =>
    ex(`s${i}`, 5 + i, 'POST', p, i === 1 ? 200 : 409, {
      principalId: 'alice',
      requestJson: body,
      responseJson: i === 1 ? ok : dup,
      startedAtMs: 2000 + i * 200,
      endedAtMs: 2100 + i * 200,
    }),
  )
  return {
    allowedLimit: 1,
    parallelBatch: {
      batchId: 'par',
      freshStateId: 'state-a',
      stateBefore: 100 as number | null,
      stateAfter: 50 as number | null,
      exchanges: par,
    },
    serialControlTwin: {
      batchId: 'ser',
      freshStateId: 'state-b',
      stateBefore: 100 as number | null,
      stateAfter: 90 as number | null,
      exchanges: ser,
    },
  }
}

function massBase() {
  const p = '/api/v1/users/me',
    who = { principalId: 'mallory', credentialFingerprint: 'fp-mallory' }
  return {
    vulnClass: 'mass_assignment' as AuthorityTwinMassAssignInput['vulnClass'],
    restrictedWritePath: ['role'],
    restrictedReadPath: ['role'],
    attackerValue: 'admin' as string | number | boolean,
    benignFieldPath: ['name'],
    benignValue: 'Mallory B' as string | number | boolean,
    writerAuthority: {
      hostVerified: true,
      principalId: 'mallory',
      privilege: 'low_priv' as const,
      tenant: 'tenant-a',
    },
    restrictedFieldPremise: {
      kind: 'schema_read_only',
      hostVerified: true,
      target: { method: 'PATCH', pathTemplate: '/api/v1/users/{userId}' },
      fieldPath: ['role'],
      declaration: 'read_only',
      schemaRef: '#/components/schemas/Input',
      file: 'openapi.yaml',
      line: 7,
    } as RestrictedFieldPremise | null,
    beforeReadback: ex('ma-before', 1, 'GET', p, 200, {
      ...who,
      responseJson: { id: 'u-7', name: 'Mallory', role: 'user' },
    }),
    benignControlWrite: ex('ma-benign', 2, 'PATCH', p, 200, {
      ...who,
      requestJson: { name: 'Mallory B' },
      responseJson: { ok: true },
    }),
    cleanTwinReadback: ex('ma-twin', 3, 'GET', p, 200, {
      ...who,
      responseJson: { id: 'u-7', name: 'Mallory B', role: 'user' },
    }),
    probeWrite: ex('ma-probe', 4, 'PATCH', p, 200, {
      ...who,
      requestJson: { role: 'admin' },
      responseJson: { ok: true },
    }),
    afterReadback: ex('ma-after', 5, 'GET', p, 200, {
      ...who,
      responseJson: { id: 'u-7', name: 'Mallory B', role: 'admin' },
    }),
  }
}

const PP = 'kovo-pp-canary-91c2d4e8b7'
function ppBase() {
  const b = massBase(),
    p = '/api/v1/settings'
  for (const k of [
    'beforeReadback',
    'benignControlWrite',
    'cleanTwinReadback',
    'probeWrite',
    'afterReadback',
  ] as const)
    b[k].pathAndQuery = p
  return {
    ...b,
    vulnClass: 'prototype_pollution' as AuthorityTwinMassAssignInput['vulnClass'],
    restrictedWritePath: ['__proto__', 'kovoPolluted'],
    restrictedReadPath: ['kovoPolluted'],
    attackerValue: PP,
    benignFieldPath: ['theme'],
    benignValue: 'dark',
    beforeReadback: { ...b.beforeReadback, responseJson: { theme: 'light' } },
    benignControlWrite: { ...b.benignControlWrite, requestJson: { theme: 'dark' } },
    cleanTwinReadback: { ...b.cleanTwinReadback, responseJson: { theme: 'dark' } },
    probeWrite: {
      ...b.probeWrite,
      requestJson: JSON.parse(`{"__proto__":{"kovoPolluted":"${PP}"}}`),
    },
    afterReadback: { ...b.afterReadback, responseJson: { theme: 'dark', kovoPolluted: PP } },
  }
}

const rejects = (v: ProtocolStateVerdict, code: string) => {
  assert.equal(v.confirmed, false, `expected rejection ${code}, got confirmed`)
  assert.equal(v.rejectedBy, `${v.oracleId}_${code}`, v.reason)
  assert.equal(v.missingEvidence.length, 1)
}
const confirms = (v: ProtocolStateVerdict) => {
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  assert.equal(v.rejectedBy, null)
}

// ----------------------------------------------------------------------------------------------- corpus pins

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
interface Pin {
  id: string
  side: 'tp' | 'fp'
  oracle: string
  expectedRejectedBy?: string
  input: unknown
}
interface C13Case {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  paths: Record<string, boolean>
  c13Pins: Pin[]
}
const EVALUATORS: Record<string, (i: any) => ProtocolStateVerdict> = {
  jwt_oauth_bypass: evaluateJwtOauthBypass,
  csrf_bypass: evaluateCsrfBypass,
  serial_twin_race: evaluateSerialTwinRace,
  authority_twin_mass_assign: evaluateAuthorityTwinMassAssign,
}

describe('c13 protocol-state corpus pins (@kernel)', () => {
  const cases: C13Case[] = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('c13-fp-protocol-') && f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as C13Case)

  it('ships >= 8 rejecting FP corpus cases covering all four sub-oracles, each with an FP variant and a clean twin', () => {
    assert.ok(cases.length >= 8, `expected >= 8 c13-fp-protocol cases, found ${cases.length}`)
    for (const c of cases) {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.covers.files.includes('src/server/kernel/oracles/protocol-state.ts'))
      assert.ok(
        Object.values(c.paths).filter(Boolean).length >= 2,
        `${c.id}: needs >= 2 entry points`,
      )
      assert.ok(c.c13Pins.some(p => p.side === 'fp') && c.c13Pins.some(p => p.side === 'tp'), c.id)
    }
    assert.deepEqual(
      [...new Set(cases.flatMap(c => c.c13Pins.map(p => p.oracle)))].sort(),
      Object.keys(EVALUATORS).sort(),
    )
  })

  it('every FP pin rejects with its pinned rejectedBy and every clean twin confirms', () => {
    for (const c of cases) {
      for (const p of c.c13Pins) {
        const v = evaluateProtocolStateOracle(p as never)
        if (p.side === 'tp')
          assert.equal(v.confirmed, true, `${c.id}/${p.id}: ${v.rejectedBy} ${v.reason}`)
        else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${c.id}/${p.id}: ${v.reason}`)
      }
    }
  })
})

// ----------------------------------------------------------------------------------------------- 1. JWT / OAuth

describe('evaluateJwtOauthBypass (@kernel)', () => {
  it('confirms a forged credential accepted with baseline parity while a garbage credential is denied', () => {
    const v = evaluateJwtOauthBypass(jwtBase())
    confirms(v)
    assert.equal(v.oracleId, 'jwt_oauth_bypass')
  })
  it('FP: open endpoint — the invalid control is also accepted', () => {
    const i = jwtBase()
    i.invalidControl.status = 200
    i.invalidControl.responseJson = { plan: 'pro' }
    rejects(evaluateJwtOauthBypass(i), 'open_endpoint')
  })
  it('FP: invalid control not rejected with an auth denial (404 / 500)', () => {
    for (const st of [404, 500]) {
      const i = jwtBase()
      i.invalidControl.status = st
      rejects(evaluateJwtOauthBypass(i), 'invalid_control_not_auth_denied')
    }
  })
  it('FP: forged credential rejected, or a 2xx carrying a structured failure envelope', () => {
    const a = jwtBase()
    a.tamperedProbe.status = 401
    rejects(evaluateJwtOauthBypass(a), 'tampered_rejected')
    const b = jwtBase()
    b.tamperedProbe.responseJson = { ok: false, error: 'bad_signature' }
    rejects(evaluateJwtOauthBypass(b), 'tampered_rejected')
  })
  it('FP: forged credential returns a public stub lacking the baseline structure', () => {
    const i = jwtBase()
    i.tamperedProbe.responseJson = { plan: 'free' }
    rejects(evaluateJwtOauthBypass(i), 'tampered_shape_mismatch')
  })
  it('FP: the "forged" credential is the genuine one re-sent, or a credential fingerprint is missing', () => {
    const a = jwtBase()
    a.tamperedProbe.credentialFingerprint = 'fp-genuine'
    rejects(evaluateJwtOauthBypass(a), 'credential_custody')
    const b = jwtBase()
    b.invalidControl.credentialFingerprint = null
    rejects(evaluateJwtOauthBypass(b), 'credential_custody')
  })
  it('fails closed on target mismatch, anonymous baseline, unknown tamper kind, missing or reused arms', () => {
    const a = jwtBase()
    a.invalidControl.pathAndQuery = '/api/v1/other'
    rejects(evaluateJwtOauthBypass(a), 'target_mismatch')
    const b = jwtBase()
    b.validBaseline.principalId = null
    rejects(evaluateJwtOauthBypass(b), 'baseline_anonymous')
    rejects(
      evaluateJwtOauthBypass({ ...jwtBase(), tamperKind: 'guess' as never }),
      'unknown_tamper_kind',
    )
    rejects(evaluateJwtOauthBypass({ ...jwtBase(), tamperedProbe: null }), 'missing_arm')
    const c = jwtBase()
    c.tamperedProbe.seq = 1
    rejects(evaluateJwtOauthBypass(c), 'arm_reuse')
  })
})

// ----------------------------------------------------------------------------------------------- 2. CSRF

describe('evaluateCsrfBypass (@kernel)', () => {
  it('confirms a cross-origin token-less write whose canary persists in the victim readback', () => {
    const v = evaluateCsrfBypass(csrfBase())
    confirms(v)
    assert.deepEqual(v.evidence.afterCanaryPaths, ['bio'])
  })
  it('FP: CSRF without state persistence (probe 200, readback unchanged)', () => {
    const i = csrfBase()
    i.afterReadback.responseJson = structuredClone(i.beforeReadback.responseJson)
    rejects(evaluateCsrfBypass(i), 'state_not_persisted')
  })
  it('R3-05 FP: bearer/header credential is not browser-ambient, so a token-less write is not CSRF', () => {
    for (const carrier of ['header', null, undefined] as const) {
      const i = csrfBase()
      ;(i.crossOriginProbe as { credentialCarrier?: string | null }).credentialCarrier = carrier
      rejects(evaluateCsrfBypass(i), 'credential_not_ambient')
    }
  })
  it('FP: CSRF on an unauthenticated route (unauth control accepted)', () => {
    const i = csrfBase()
    i.unauthControl.status = 200
    i.unauthControl.responseJson = { ok: true }
    rejects(evaluateCsrfBypass(i), 'unauth_route')
  })
  it('FP: probe carried a valid token, or was same-origin', () => {
    const a = csrfBase()
    a.crossOriginProbe.csrfToken = 'valid'
    rejects(evaluateCsrfBypass(a), 'probe_token_not_bypassed')
    const b = csrfBase()
    b.crossOriginProbe.requestOrigin = ORIGIN
    rejects(evaluateCsrfBypass(b), 'probe_not_cross_origin')
    const c = csrfBase()
    c.crossOriginProbe.requestOrigin = null
    rejects(evaluateCsrfBypass(c), 'probe_not_cross_origin')
  })
  it('FP: canary already present before the probe, or written by a control', () => {
    const a = csrfBase()
    a.beforeReadback.responseJson = { bio: CANARY }
    rejects(evaluateCsrfBypass(a), 'canary_preexisting')
    const b = csrfBase()
    b.validCsrfControl.requestJson = { bio: CANARY }
    rejects(evaluateCsrfBypass(b), 'control_carries_canary')
  })
  it('FP: readbacks do not bracket the probe, or a control runs inside the readback window', () => {
    const a = csrfBase()
    a.afterReadback.seq = 0
    rejects(evaluateCsrfBypass(a), 'ordering')
    const b = csrfBase()
    b.validCsrfControl.seq = 6
    b.afterReadback.seq = 7
    rejects(evaluateCsrfBypass(b), 'control_inside_window')
  })
  it('fails closed on session custody, weak canary, non-mutating probe, failed valid control', () => {
    const a = csrfBase()
    a.afterReadback.principalId = 'someone-else'
    rejects(evaluateCsrfBypass(a), 'session_custody')
    rejects(evaluateCsrfBypass({ ...csrfBase(), canary: 'short' }), 'weak_canary')
    const b = csrfBase()
    for (const k of ['crossOriginProbe', 'validCsrfControl', 'unauthControl'] as const)
      b[k].method = 'GET'
    rejects(evaluateCsrfBypass(b), 'probe_not_mutating')
    const c = csrfBase()
    c.validCsrfControl.status = 403
    rejects(evaluateCsrfBypass(c), 'valid_control_failed')
    const d = csrfBase()
    d.unauthControl.credentialFingerprint = 'fp-victim'
    rejects(evaluateCsrfBypass(d), 'unauth_control_has_session')
  })
})

// ----------------------------------------------------------------------------------------------- 3. serial-twin race

describe('evaluateSerialTwinRace (@kernel)', () => {
  it('confirms a barrier batch exceeding a limit the identical serial twin on fresh state enforced', () => {
    const v = evaluateSerialTwinRace(raceBase())
    confirms(v)
    assert.equal(v.evidence.parallelSuccesses, 5)
    assert.equal(v.evidence.serialSuccesses, 1)
  })
  it('FP: idempotent endpoint — serial twin also allows N successes', () => {
    const i = raceBase()
    for (const x of i.serialControlTwin.exchanges) {
      x.status = 200
      x.responseJson = { ok: true }
    }
    rejects(evaluateSerialTwinRace(i), 'serial_also_exceeds_limit')
  })
  it('FP: "parallel" batch never overlapped, serial twin overlapped, or the twins interleave', () => {
    const a = raceBase()
    a.parallelBatch.exchanges.forEach((x, k) => {
      x.startedAtMs = 1000 + k * 200
      x.endedAtMs = 1100 + k * 200
    })
    rejects(evaluateSerialTwinRace(a), 'parallel_not_overlapping')
    const b = raceBase()
    b.serialControlTwin.exchanges[1]!.startedAtMs = 2250
    rejects(evaluateSerialTwinRace(b), 'serial_overlapping')
    const c = raceBase()
    c.serialControlTwin.exchanges.forEach((x, k) => {
      x.startedAtMs = 1050 + k * 2
      x.endedAtMs = 1051 + k * 2
    })
    rejects(evaluateSerialTwinRace(c), 'twins_interleaved')
  })
  it('FP: twin ran on the same (depleted) state, or with different requests', () => {
    const a = raceBase()
    a.serialControlTwin.freshStateId = 'state-a'
    rejects(evaluateSerialTwinRace(a), 'serial_not_fresh_state')
    const b = raceBase()
    b.serialControlTwin.exchanges[0]!.requestJson = { code: 'OTHER' }
    rejects(evaluateSerialTwinRace(b), 'twin_request_mismatch')
  })
  it('FP: 2xx with structured failure envelopes is not counted as success', () => {
    const i = raceBase()
    for (const x of i.parallelBatch.exchanges.slice(1))
      x.responseJson = { ok: false, error: 'already_redeemed' }
    rejects(evaluateSerialTwinRace(i), 'parallel_within_limit')
  })
  it('FP: success counts without a matching conserved-state effect', () => {
    const a = raceBase()
    a.parallelBatch.stateAfter = null
    rejects(evaluateSerialTwinRace(a), 'missing_state_readback')
    const b = raceBase()
    b.parallelBatch.stateAfter = 90
    rejects(evaluateSerialTwinRace(b), 'parallel_delta_not_exceeding')
    const c = raceBase()
    c.serialControlTwin.stateBefore = 120
    c.serialControlTwin.stateAfter = 110
    rejects(evaluateSerialTwinRace(c), 'twin_baseline_mismatch')
    const d = raceBase()
    d.serialControlTwin.stateAfter = 100
    rejects(evaluateSerialTwinRace(d), 'serial_state_unchanged')
  })
  it('fails closed on invalid limit, undersized or mismatched batches, serial twin that never succeeds', () => {
    rejects(evaluateSerialTwinRace({ ...raceBase(), allowedLimit: 0 }), 'invalid_limit')
    rejects(evaluateSerialTwinRace({ ...raceBase(), allowedLimit: 5 }), 'batch_too_small')
    const a = raceBase()
    a.serialControlTwin.exchanges.pop()
    rejects(evaluateSerialTwinRace(a), 'twin_size_mismatch')
    const b = raceBase()
    b.serialControlTwin.exchanges[0]!.status = 409
    rejects(evaluateSerialTwinRace(b), 'serial_never_succeeded')
    const c = raceBase()
    c.parallelBatch.exchanges[0]!.endedAtMs = null
    rejects(evaluateSerialTwinRace(c), 'missing_timing')
    rejects(evaluateSerialTwinRace({ ...raceBase(), serialControlTwin: null }), 'missing_batch')
  })
  it('R3-05 FP: serial twin "enforcement" by throttle / 5xx / auth noise is not an invariant', () => {
    for (const st of [429, 500, 503, 401, 302]) {
      const i = raceBase()
      for (const x of i.serialControlTwin.exchanges.slice(1)) x.status = st
      rejects(evaluateSerialTwinRace(i), 'serial_refusal_not_semantic')
    }
    for (const st of [403, 404, 422]) {
      const i = raceBase()
      for (const x of i.serialControlTwin.exchanges.slice(1)) x.status = st
      confirms(evaluateSerialTwinRace(i))
    }
  })
})

// ----------------------------------------------------------------------------------------------- 4. authority twin

describe('evaluateAuthorityTwinMassAssign (@kernel)', () => {
  it('confirms mass assignment: restricted value appears only after the restricted write', () => {
    confirms(evaluateAuthorityTwinMassAssign(massBase()))
  })
  it('confirms prototype pollution with a host-minted canary on an own-property readback', () => {
    confirms(evaluateAuthorityTwinMassAssign(ppBase()))
  })
  it('FP: mass-assignment value already present in the baseline readback', () => {
    const i = massBase()
    i.beforeReadback.responseJson.role = 'admin'
    rejects(evaluateAuthorityTwinMassAssign(i), 'value_preexisting')
  })
  it('FP: server-ignored restricted field (write 200, readback unchanged)', () => {
    const i = massBase()
    i.afterReadback.responseJson.role = 'user'
    rejects(evaluateAuthorityTwinMassAssign(i), 'restricted_not_persisted')
  })
  it('FP: server-defaulted value already visible in the clean-twin readback', () => {
    const a = massBase()
    a.cleanTwinReadback.responseJson.role = 'admin'
    rejects(evaluateAuthorityTwinMassAssign(a), 'server_defaulted')
    const b = ppBase()
    Object.assign(b.cleanTwinReadback.responseJson, { other: PP })
    rejects(evaluateAuthorityTwinMassAssign(b), 'server_defaulted')
  })
  it('FP: benign control also sets the restricted field, or the benign write is not reflected', () => {
    const a = massBase()
    a.benignControlWrite.requestJson = { name: 'Mallory B', role: 'admin' }
    rejects(evaluateAuthorityTwinMassAssign(a), 'benign_carries_restricted')
    const b = massBase()
    b.cleanTwinReadback.responseJson.name = 'Mallory'
    rejects(evaluateAuthorityTwinMassAssign(b), 'benign_not_persisted')
  })
  it('FP: inherited (non-own) property in a readback never counts as persisted pollution', () => {
    const i = ppBase()
    i.afterReadback.responseJson = Object.assign(Object.create({ kovoPolluted: PP }), {
      theme: 'dark',
    })
    rejects(evaluateAuthorityTwinMassAssign(i), 'restricted_not_persisted')
  })
  it('fails closed on ordering, class/path mismatch, weak pollution canary, rejected probe, mixed sessions', () => {
    const a = massBase()
    a.cleanTwinReadback.seq = 9
    rejects(evaluateAuthorityTwinMassAssign(a), 'ordering')
    rejects(
      evaluateAuthorityTwinMassAssign({
        ...massBase(),
        restrictedWritePath: ['__proto__', 'role'],
      }),
      'class_path_mismatch',
    )
    rejects(
      evaluateAuthorityTwinMassAssign({ ...ppBase(), restrictedWritePath: ['kovoPolluted'] }),
      'class_path_mismatch',
    )
    rejects(evaluateAuthorityTwinMassAssign({ ...ppBase(), attackerValue: true }), 'weak_canary')
    const b = massBase()
    b.probeWrite.status = 403
    rejects(evaluateAuthorityTwinMassAssign(b), 'probe_rejected')
    const c = massBase()
    c.afterReadback.principalId = 'admin-viewer'
    rejects(evaluateAuthorityTwinMassAssign(c), 'readback_session_custody')
    const d = massBase()
    d.benignControlWrite.principalId = 'other'
    rejects(evaluateAuthorityTwinMassAssign(d), 'write_session_custody')
    rejects(
      evaluateAuthorityTwinMassAssign({ ...massBase(), benignValue: 'admin' }),
      'benign_not_distinct',
    )
  })
})

// ----------------------------------------------------------------------------------------------- purity

describe('protocol-state purity (@kernel)', () => {
  it('is deterministic, returns frozen verdicts, and never mutates its input', () => {
    const inputs: Array<[(i: any) => ProtocolStateVerdict, () => unknown]> = [
      [evaluateJwtOauthBypass, jwtBase],
      [evaluateCsrfBypass, csrfBase],
      [evaluateSerialTwinRace, raceBase],
      [evaluateAuthorityTwinMassAssign, massBase],
    ]
    for (const [fn, build] of inputs) {
      const input = build(),
        snapshot = structuredClone(input)
      const a = fn(input),
        b = fn(input)
      assert.deepEqual(a, b)
      assert.ok(
        Object.isFrozen(a) && Object.isFrozen(a.evidence) && Object.isFrozen(a.missingEvidence),
      )
      assert.deepEqual(input, snapshot)
    }
  })
  it('fails closed (never throws) on null / garbage input', () => {
    for (const fn of Object.values(EVALUATORS)) {
      for (const bad of [null, undefined, {}, { exchanges: 'x' }])
        assert.equal(fn(bad).confirmed, false)
    }
  })
  it('dispatches every sub-oracle through evaluateProtocolStateOracle and rejects unknown ones', () => {
    confirms(evaluateProtocolStateOracle({ oracle: 'serial_twin_race', input: raceBase() }))
    const v = evaluateProtocolStateOracle({ oracle: 'nope', input: {} } as never)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'protocol_state_unknown_oracle')
    assert.equal(evaluateProtocolStateOracle(null as never).confirmed, false)
  })
  it('compiles without unused CsrfBypassInput / SerialTwinRaceInput drift', () => {
    const c: CsrfBypassInput = csrfBase(),
      r: SerialTwinRaceInput = raceBase()
    assert.ok(c && r)
  })
})
