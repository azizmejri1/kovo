/**
 * Auth-state-machine (account takeover) routing + per-op high-impact telemetry (hermetic, <5s, no network):
 *   (a) the `auth_state` high-impact sink compiles to the kernel `auth_state_machine` oracle (never `protocol-state`);
 *   (b) `verify_finding` intercepts account-takeover aliases: script only (`auth_takeover_needs_script` + recipe);
 *   (c) the unit dossier, Tier-0 hunter brief and blueprint brief carry the `ctx.prove.authTakeover` recipe, and the
 *       code-auditor lane credits the `high_impact` sink family;
 *   (d) `prove.authTakeover` / `prove.fileBoundary` bump `rpc.prove.<op>.{calls,refused,confirmed,rejected}`;
 *   (e) a kernel-attested authenticated takeover scores PR:L (pre-auth bypass stays PR:N).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { HIGH_IMPACT_KIND_META } from '../src/server/discovery/audit/sink-high-impact-families.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { buildUnitSinkDossier } from '../src/server/engine/app-knowledge-unit-dossier.ts'
import {
  AUTH_STATE_MACHINE_LANE,
  emittedSinkFamiliesForBlueprint,
} from '../src/server/engine/code-auditor-nudges.ts'
import { hypothesisUnitModuleOf } from '../src/server/engine/swarm-blackboard.ts'
import { blueprintBrief, hypothesisUnitRecipe } from '../src/server/engine/swarm-unit-planning.ts'
import {
  executeVerifyFinding,
  VERIFY_FINDING_PROMPT_RULE,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { confirmedCvssOf } from '../src/server/verify/confirmed-finding-copy.ts'
import {
  AUTH_TAKEOVER_PROVE_RECIPE,
  isAuthTakeoverClass,
} from '../src/server/verify/compiler/auth-takeover-hints.ts'
import {
  handleProveHighImpact,
  proveOutcomeOf,
} from '../src/server/verify/rpc/prove-high-impact-handlers.ts'
import type { UniversalProveHost } from '../src/server/verify/rpc/universal-prove-handlers.ts'

const ORIGIN = 'http://127.0.0.1:9'

describe('auth_state high-impact sink routing', () => {
  it('compiles auth_state_transition to the auth_state_machine kernel oracle', () => {
    assert.deepEqual(HIGH_IMPACT_KIND_META.auth_state_transition, [
      'high_impact',
      'auth_state_machine',
    ])
    assert.equal(
      Object.values(HIGH_IMPACT_KIND_META).some(([, oracle]) => oracle === 'protocol-state'),
      false,
    )
  })

  it('resolves exact account-takeover aliases only', () => {
    for (const label of [
      'auth_state_machine',
      'Account-Takeover',
      'session_fixation',
      'auth_takeover',
    ])
      assert.equal(isAuthTakeoverClass(label), true, label)
    for (const label of ['auth_bypass', 'missing_authentication', 'takeover', '', undefined])
      assert.equal(isAuthTakeoverClass(label), false, String(label))
  })
})

describe('verify_finding auth-takeover intercept', () => {
  const deps = (onScript?: (vulnClass: string | undefined) => void) => ({
    factLog: new HostFactLog({ runId: 'run-ato-routing' }),
    personas: new Map(),
    transport: {} as never,
    runScriptProof: async (input: { vulnClass?: string }) => {
      onScript?.(input.vulnClass)
      return { confirmed: false, reason: 'Claims did not survive transcript re-check' }
    },
  })

  for (const oracle of ['auth_state_machine', 'account_takeover', 'session_fixation']) {
    it(`${oracle} with cited exchanges rejects auth_takeover_needs_script + the recipe`, async () => {
      const out = await executeVerifyFinding({ oracle, exchangeIds: ['ex-1'] }, deps() as never)
      assert.equal(out.verified, false)
      if (out.verified) return
      assert.equal(out.failureCode, 'auth_takeover_needs_script')
      assert.equal(out.nextHint, AUTH_TAKEOVER_PROVE_RECIPE)
      assert.match(out.nextHint, /ctx\.prove\.authTakeover/)
    })
  }

  it('a script settles hint-less through the host script proof (never unknown_oracle)', async () => {
    let routed: string | undefined = 'unset'
    const out = await executeVerifyFinding(
      { oracle: 'auth_state_machine', script: 'await ctx.prove.authTakeover({})' },
      deps(v => (routed = v)) as never,
    )
    assert.equal(out.verified, false)
    if (out.verified) return
    assert.notEqual(out.failureCode, 'unknown_oracle')
    assert.equal(routed, undefined, 'no worker-chosen class is handed to the script proof')
  })

  it('the prompt rule names both high-impact script-only proofs', () => {
    assert.match(VERIFY_FINDING_PROMPT_RULE, /script only via ctx\.prove\.authTakeover/)
    assert.match(VERIFY_FINDING_PROMPT_RULE, /script only via ctx\.prove\.fileBoundary/)
  })
})

describe('auth-takeover recipe in dossiers, hunter briefs and the auditor lane', () => {
  const hyp: CompiledSinkHypothesis = {
    id: 'h_auth_state',
    family: 'high_impact',
    kind: 'auth_state_transition',
    file: 'src/routes/invites.ts',
    line: 42,
    entrypointFile: 'src/routes/invites.ts',
    entrypointLine: 30,
    entrypointKind: 'http',
    operationKey: 'http:POST /api/invites/accept',
    hops: 0,
    unboundParams: ['token'],
    codeSlice: '',
    suggestedOracle: HIGH_IMPACT_KIND_META.auth_state_transition[1],
    summary: 'caller input reaches an auth / token state',
  }

  it('the unit dossier carries the ctx.prove.authTakeover recipe once', () => {
    const index = buildAppKnowledgeIndex({
      routes: [],
      staticSurface: {
        routeIr: [],
        sinkHypotheses: [hyp, { ...hyp, id: 'h_auth_state_2', line: 50 }],
        serverActions: { sourceOnly: [] },
      },
    })
    const dossier = buildUnitSinkDossier(index, {
      module: hypothesisUnitModuleOf(hyp),
      origin: ORIGIN,
    })
    assert.equal(dossier.listed, 2)
    assert.match(dossier.text, /suggested oracle: auth_state_machine/)
    assert.equal(dossier.text.split(`prove recipe: ${AUTH_TAKEOVER_PROVE_RECIPE}`).length - 1, 1)
    assert.deepEqual(
      emittedSinkFamiliesForBlueprint(index, {
        vulnClass: 'auth_state_machine',
        proofPath: 'ctx.prove.authTakeover',
        endpoint: '/api/invites/accept',
        sinkFile: hyp.file,
      }),
      ['high_impact'],
    )
  })

  it('Tier-0 and blueprint briefs route to ctx.prove.authTakeover; the auditor lane names it', () => {
    assert.match(
      hypothesisUnitRecipe('high_impact', new Set(['auth_state_transition'])),
      /authTakeover/,
    )
    assert.match(
      hypothesisUnitRecipe('high_impact', new Set(['outbound_fetch_url'])),
      /ctx\.prove\.oob/,
    )
    const brief = blueprintBrief({
      vulnClass: 'account_takeover',
      origin: ORIGIN,
      method: 'POST',
      endpoint: '/api/invites/accept',
      sinkFile: hyp.file,
      emittedBy: 'auditor-1',
    })
    assert.ok(brief.includes(AUTH_TAKEOVER_PROVE_RECIPE))
    const viaProof = blueprintBrief({
      vulnClass: 'broken_auth',
      oracleId: 'auth_state_machine via ctx.prove.authTakeover',
      origin: ORIGIN,
      method: 'POST',
      endpoint: '/api/invites/accept',
      sinkFile: hyp.file,
      emittedBy: 'auditor-1',
    })
    assert.ok(viaProof.includes(AUTH_TAKEOVER_PROVE_RECIPE))
    assert.match(AUTH_STATE_MACHINE_LANE, /proofPath ctx\.prove\.authTakeover/)
    for (const rule of [
      'low-privilege',
      'denied',
      '>= 3 chars',
      'no other persona',
      'automatically',
      'one',
    ])
      assert.ok(AUTH_TAKEOVER_PROVE_RECIPE.includes(rule), rule)
  })
})

describe('per-op high-impact prove telemetry', () => {
  const fakeHost = (counters: string[]): UniversalProveHost =>
    ({
      bump: (c: string) => counters.push(c),
      scrubRecord: <T>(v: T): T => v,
      fsSentinel: () => undefined,
      capturedTemplate: () => undefined,
    }) as unknown as UniversalProveHost

  it('a refused authTakeover bumps calls + refused (+ code); no request is sent', async () => {
    const counters: string[] = []
    const out = await handleProveHighImpact(
      fakeHost(counters),
      'prove.authTakeover',
      { persona: 'mallory', baseline: { path: '/x' } },
      'nonce',
    )
    assert.equal(proveOutcomeOf(out).outcome, 'refused')
    assert.deepEqual(
      counters.filter(c => c.startsWith('rpc.prove.')),
      [
        'rpc.prove.auth_takeover.calls',
        'rpc.prove.auth_takeover.refused',
        'rpc.prove.auth_takeover.refused.auth_takeover_spec_incomplete',
      ],
    )
  })

  it('a sentinel-less fileBoundary bumps calls + refused (+ code)', async () => {
    const counters: string[] = []
    await handleProveHighImpact(fakeHost(counters), 'prove.fileBoundary', {}, 'nonce')
    assert.deepEqual(
      counters.filter(c => c.startsWith('rpc.prove.')),
      [
        'rpc.prove.file_boundary.calls',
        'rpc.prove.file_boundary.refused',
        'rpc.prove.file_boundary.refused.file_boundary_sentinel_unavailable',
      ],
    )
  })

  it('classifies confirmed / rejected rounds and drops unsafe codes', () => {
    assert.deepEqual(proveOutcomeOf({ confirmed: true, rounds: [{}] }), {
      outcome: 'confirmed',
      code: null,
    })
    assert.deepEqual(
      proveOutcomeOf({ confirmed: false, rejectedBy: 'readback_not_ok', rounds: [{}] }),
      {
        outcome: 'rejected',
        code: 'readback_not_ok',
      },
    )
    assert.equal(proveOutcomeOf({ rejectedBy: 'Bad Code/../x', rounds: [{}] }).code, null)
  })
})

describe('auth_state_machine CVSS profile', () => {
  const score = (requiredRole?: string) =>
    confirmedCvssOf({
      vulnClass: 'auth_bypass',
      method: 'POST',
      hostCustody: true,
      receipt: { receipt: requiredRole ? { requiredRole } : {} },
    })

  it('a kernel-attested authenticated takeover is PR:L; a pre-auth bypass stays PR:N', () => {
    const takeover = score('mallory')!
    assert.equal(takeover.components.PR, 'L')
    assert.equal(takeover.components.C, 'H')
    assert.equal(takeover.components.I, 'H')
    assert.equal(score()!.components.PR, 'N')
    assert.ok(takeover.score < score()!.score)
  })
})
