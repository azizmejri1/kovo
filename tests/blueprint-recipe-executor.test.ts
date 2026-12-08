/**
 * C34 W1-C `$0` Turn-0 `BlueprintRecipeExecutor`: kernel-confirmed recipes settle at zero LLM turns, genuine target
 * denial (HTTP 401 / 403, GraphQL FORBIDDEN) settles `refuted_clean`, and every malformed / ceremony /
 * timeout failure falls back to a repair hunter with a structured `Turn0RecipeDiagnostic` (never `refuted_clean`).
 * Also: bounded pool (<= 4 in flight), per-persona slot binding (zero cross-persona bleed), transport envelopes, the
 * typed `bp/*` unit recipe brief, and Pass-2 retry eligibility of recoverable `bp/*` units. BH24: `refuted_clean` and the
 * Turn-0 lane settlement derive ONLY from `turn0RefutationEvidence` (GraphQL UNAUTHENTICATED / UNAUTHORIZED stays
 * repairable; null evidence never settles `refuted`). Hermetic, < 2s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  BLUEPRINT_TURN0_EXECUTED_EVENT,
  BlueprintRecipeExecutor,
  isRecoverableTurn0Failure,
  KERNEL_EVALUATIONS_EVENT,
  withTurn0Receipt,
  type BlueprintRecipeExecutorDeps,
  type BlueprintTurn0Result,
  type Turn0RecipeDiagnostic,
  type Turn0VerifyContext,
  type Turn0VerifyResult,
} from '../src/server/engine/blueprint-recipe-executor.ts'
import type { CamVerificationRecipeV1 } from '../src/server/engine/code-auditor-recipe.ts'
import type { PersonaObjectEntry } from '../src/server/engine/persona-object-ledger.ts'
import { swarmClaimKey, type SwarmWorkUnit } from '../src/server/engine/swarm-blackboard.ts'
import { blueprintWorkUnit, SwarmFrontierLedger } from '../src/server/engine/swarm-unit-planning.ts'
import {
  BLUEPRINT_OUTCOME_SETTLED_EVENT,
  turn0RefutationEvidence,
} from '../src/server/engine/swarm-blueprint-settlement.ts'
import { SwarmBlueprintTurn0Lane } from '../src/server/engine/swarm-blueprint-turn0.ts'
import type { VerifyFindingArgs } from '../src/server/engine/tools/verify-finding.ts'

const ORIGIN = 'http://app.test'
const PERSONAS = { victim: 'alice', attacker: 'mallory', anonymous: 'anon' }

type RecipeOverrides = {
  wireTarget?: Partial<CamVerificationRecipeV1['wireTarget']>
  requestTemplate?: Partial<CamVerificationRecipeV1['requestTemplate']>
  defect?: Partial<CamVerificationRecipeV1['defect']>
} & Partial<Omit<CamVerificationRecipeV1, 'wireTarget' | 'requestTemplate' | 'defect'>>

function recipe(o: RecipeOverrides = {}): CamVerificationRecipeV1 {
  const { wireTarget, requestTemplate, defect, ...rest } = o
  return {
    schema: 'kovo.cam.recipe/v1',
    wireTarget: {
      transport: 'rest',
      method: 'GET',
      endpoint: '/api/projects/{projectId}',
      ...wireTarget,
    },
    requestTemplate: { contentType: 'none', ...requestTemplate },
    prereqSteps: [
      { actor: 'victim', method: 'POST', endpoint: '/api/projects', body: { name: 'canary' } },
    ],
    defect: {
      vulnClass: 'idor',
      oracle: 'tenancy_canary',
      verifyMode: 'witness_replay',
      proveMethod: 'isolation',
      attackerRole: 'cross_tenant_member',
      ...defect,
    },
    guardAnchor: {
      sinkFile: 'src/routes/projects.ts',
      sinkLine: 42,
      handlerSymbol: 'getProject',
      traceChain: [],
      guardChain: [],
      guardGapKind: 'missing_tenant_scope',
    },
    cleanTwinFalsifier: {
      dominatingPredicateKind: 'tenant_scope_filter',
      expectedCleanBehavior: 'cross-tenant read returns 404',
    },
    ...rest,
  }
}

let seq = 0
function unit(r: CamVerificationRecipeV1 = recipe()): SwarmWorkUnit {
  const module = `bp/${++seq}/${r.defect.vulnClass}`
  return {
    origin: ORIGIN,
    module,
    claimKey: swarmClaimKey(ORIGIN, module),
    track: 'blueprint',
    recipe: r,
  }
}

const LEDGER: PersonaObjectEntry[] = [
  {
    resourceId: 'p-alice',
    entityKind: 'project',
    ownerPersona: 'alice',
    tenant: 't1',
    role: 'member',
    fieldName: 'id',
    mintSource: 'resource_harvest',
  },
  {
    resourceId: 'p-mallory',
    entityKind: 'project',
    ownerPersona: 'mallory',
    tenant: 't2',
    role: 'member',
    fieldName: 'id',
    mintSource: 'resource_harvest',
  },
]
const ledgerOf = (entries: readonly PersonaObjectEntry[]) => ({
  query: (f: { ownerPersona?: string; entityKind?: string; fieldName?: string }) =>
    entries.filter(
      e =>
        (!f.ownerPersona || e.ownerPersona === f.ownerPersona) &&
        (!f.entityKind || e.entityKind === f.entityKind) &&
        (!f.fieldName || e.fieldName === f.fieldName),
    ),
})

const confirmed = (): Turn0VerifyResult => ({
  outcome: {
    verified: true,
    oracleId: 'tenancy_canary',
    vulnClass: 'idor',
    reason: 'ok',
    roundsConfirmed: 2,
    exchangeIds: ['x1'],
    findingId: 'f1',
    findingCreated: true,
    mode: 'C',
  },
})
const rejected = (
  failureCode: string,
  probe?: Turn0VerifyResult['probe'],
  responsePreview = '',
): Turn0VerifyResult => ({
  outcome: {
    verified: false,
    failureCode,
    rejectedBy: 'kernel:tenancy_canary',
    offendingKey: null,
    reason: `rejected: ${failureCode}`,
    responsePreview,
    nextHint: 'fix it',
    round: 1,
    mode: 'C',
  },
  ...(probe ? { probe } : {}),
})

function harness(
  verify: (args: VerifyFindingArgs, ctx: Turn0VerifyContext) => Promise<Turn0VerifyResult>,
  extra: Partial<BlueprintRecipeExecutorDeps> = {},
) {
  const calls: { args: VerifyFindingArgs; ctx: Turn0VerifyContext }[] = []
  const events: { kind: string; detail: Readonly<Record<string, unknown>> }[] = []
  const exec = new BlueprintRecipeExecutor({
    verifyFinding: (args, ctx) => {
      calls.push({ args, ctx })
      return verify(args, ctx)
    },
    resolvePersonas: () => PERSONAS,
    objectLedger: ledgerOf(LEDGER),
    emit: (kind, detail) => events.push({ kind, detail }),
    ...extra,
  })
  return { exec, calls, events }
}

describe('BlueprintRecipeExecutor dispatch', () => {
  it('witness_replay confirms at $0 through the kernel port, tagged blueprint_turn0, slots bound from the victim slice', async () => {
    const { exec, calls, events } = harness(async () => confirmed())
    const res = await exec.execute(unit())
    assert.equal(res.outcome, 'confirmed')
    assert.equal(res.diagnostic, undefined)
    assert.equal(calls.length, 1)
    assert.equal(calls[0]!.ctx.source, 'blueprint_turn0')
    const steps = calls[0]!.args.reproducer!
    assert.deepEqual(
      steps.map(s => [s.principalId, s.method, s.path]),
      [
        ['alice', 'POST', '/api/projects'],
        ['mallory', 'GET', '/api/projects/p-alice'],
      ],
    )
    assert.equal(calls[0]!.args.oracle, 'tenancy_canary')
    const kernel = events.find(e => e.kind === KERNEL_EVALUATIONS_EVENT)
    assert.equal(kernel?.detail.source, 'blueprint_turn0')
    assert.equal(kernel?.detail.confirmed, true)
    const executed = events.find(e => e.kind === BLUEPRINT_TURN0_EXECUTED_EVENT)
    assert.equal(executed?.detail.outcome, 'confirmed')
  })

  it('never binds a slot from another persona slice (zero cross-persona bleed -> repair_fallback missing_slot)', async () => {
    const { exec, calls } = harness(async () => confirmed(), {
      objectLedger: ledgerOf(LEDGER.filter(e => e.ownerPersona === 'mallory')),
    })
    const res = await exec.execute(unit())
    assert.equal(calls.length, 0)
    assert.equal(res.outcome, 'repair_fallback')
    assert.equal(res.diagnostic?.reasonCode, 'missing_slot')
    assert.equal(res.diagnostic?.missingSetup, 'projectId@alice')
    assert.equal(isRecoverableTurn0Failure(res.diagnostic), true)
  })

  it('mode_d_prove compiles a Mode D script and dispatches it with the oracle', async () => {
    const { exec, calls } = harness(async () => confirmed())
    const r = recipe({
      wireTarget: { endpoint: '/api/projects/p-1' },
      defect: { verifyMode: 'mode_d_prove' },
    })
    const res = await exec.execute(unit(r))
    assert.equal(res.outcome, 'confirmed')
    assert.equal(res.verifyMode, 'mode_d_prove')
    assert.match(calls[0]!.args.script ?? '', /ctx\.prove\.isolation\(/)
    assert.equal(calls[0]!.args.reproducer, undefined)
  })

  it('mode_d_prove compile failure is a repair_fallback at the compile stage', async () => {
    const { exec, calls } = harness(async () => confirmed())
    const r = recipe({ defect: { verifyMode: 'mode_d_prove', proveMethod: 'mutation' } })
    const res = await exec.execute(unit(r))
    assert.equal(calls.length, 0)
    assert.equal(res.outcome, 'repair_fallback')
    assert.deepEqual(
      [res.diagnostic?.failedStage, res.diagnostic?.reasonCode],
      ['compile', 'compile_failed'],
    )
  })

  it('host_claim dispatches the typed claim args and strips proof handles', async () => {
    const { exec, calls } = harness(async () => confirmed())
    const r = recipe({
      defect: {
        verifyMode: 'host_claim',
        oracle: 'mass_assignment',
        hostClaimArgs: { entitySlot: 'user', fieldPath: 'role', script: 'x', exchangeIds: ['e'] },
      },
    })
    await exec.execute(unit(r))
    const args = calls[0]!.args
    assert.equal(args.entitySlot, 'user')
    assert.equal(args.fieldPath, 'role')
    assert.equal(args.oracle, 'mass_assignment')
    assert.equal(args.script, undefined)
    assert.equal(args.exchangeIds, undefined)
  })
})

describe('BlueprintRecipeExecutor transports', () => {
  const targetOf = async (
    r: CamVerificationRecipeV1,
    extra: Partial<BlueprintRecipeExecutorDeps> = {},
  ) => {
    const { exec, calls } = harness(async () => confirmed(), extra)
    await exec.execute(unit(r))
    const steps = calls[0]!.args.reproducer!
    return steps[r.prereqSteps.length]!
  }

  it('GraphQL posts the document on the canonical mount with slot-bound variables', async () => {
    const t = await targetOf(
      recipe({
        wireTarget: {
          transport: 'graphql',
          method: 'POST',
          endpoint: '/gql',
          operation: 'project',
        },
        requestTemplate: {
          contentType: 'json',
          graphql: {
            document: 'query P($id: ID!) { project(id: $id) { id } }',
            operationName: 'P',
            variables: { id: '{projectId}' },
          },
        },
      }),
    )
    assert.equal(t.method, 'POST')
    assert.equal(t.path, '/gql')
    assert.deepEqual(JSON.parse(t.body!).variables, { id: 'p-alice' })
  })

  it('tRPC SuperJSON query encodes the envelope in ?input= ; plain mutation posts the raw input', async () => {
    const q = await targetOf(
      recipe({
        wireTarget: { transport: 'trpc', method: 'GET', endpoint: '/api/trpc/project.get' },
        requestTemplate: {
          contentType: 'json',
          trpc: { procedure: 'project.get', kind: 'query', input: { id: '{projectId}' } },
        },
      }),
      { trpcTransformer: () => 'superjson' },
    )
    assert.equal(q.method, 'GET')
    const input = new URL(`${ORIGIN}${q.path}`).searchParams.get('input')
    assert.deepEqual(JSON.parse(input!), { json: { id: 'p-alice' } })
    const m = await targetOf(
      recipe({
        wireTarget: { transport: 'trpc', method: 'POST', endpoint: '/api/trpc/project.delete' },
        requestTemplate: {
          contentType: 'json',
          trpc: { procedure: 'project.delete', kind: 'mutation', input: { id: 'x' } },
        },
      }),
    )
    assert.deepEqual([m.method, JSON.parse(m.body!)], ['POST', { id: 'x' }])
  })

  it('Next.js Server Action carries the action id header and JSON args', async () => {
    const t = await targetOf(
      recipe({
        wireTarget: {
          transport: 'next_action',
          method: 'POST',
          endpoint: '/dashboard',
          operation: 'abc123',
        },
        requestTemplate: { contentType: 'json', nextActionArgs: ['{projectId}'] },
      }),
    )
    assert.equal(t.headers?.['next-action'], 'abc123')
    assert.deepEqual(JSON.parse(t.body!), ['p-alice'])
  })

  it('REST multipart and form bodies are encoded per content type', async () => {
    const mp = await targetOf(
      recipe({
        wireTarget: { method: 'POST', endpoint: '/api/upload' },
        requestTemplate: { contentType: 'multipart', body: { title: 'x' } },
      }),
    )
    assert.match(mp.headers?.['content-type'] ?? '', /^multipart\/form-data; boundary=/)
    assert.match(mp.body ?? '', /name="title"\r\n\r\nx\r\n/)
    const form = await targetOf(
      recipe({
        wireTarget: { method: 'POST', endpoint: '/api/x' },
        requestTemplate: { contentType: 'form', body: { a: '1' } },
      }),
    )
    assert.equal(form.body, 'a=1')
  })
})

describe('BlueprintRecipeExecutor classification', () => {
  const classify = async (res: Turn0VerifyResult) => {
    const { exec } = harness(async () => res)
    return exec.execute(unit())
  }

  it('HTTP 403 on the attacker probe is a genuine denial -> refuted_clean', async () => {
    const res = await classify(rejected('probe_not_ok_or_empty_data', { status: 403 }))
    assert.equal(res.outcome, 'refuted_clean')
    assert.equal(res.diagnostic?.probeStatus, 403)
    assert.equal(isRecoverableTurn0Failure(res.diagnostic), false)
  })

  it('GraphQL FORBIDDEN error extension on a 200 is genuine denial -> refuted_clean', async () => {
    const preview = JSON.stringify({
      errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }],
    })
    const res = await classify(rejected('probe_not_ok_or_empty_data', { status: 200 }, preview))
    assert.equal(res.outcome, 'refuted_clean')
    assert.equal(res.diagnostic?.graphqlErrorCode, 'FORBIDDEN')
    assert.equal(turn0RefutationEvidence(res.diagnostic)?.kind, 'graphql_forbidden')
  })

  it('BH24: GraphQL UNAUTHENTICATED / UNAUTHORIZED alone is a setup failure, never refuted_clean', async () => {
    for (const code of ['UNAUTHENTICATED', 'UNAUTHORIZED', 'unauthenticated']) {
      const preview = JSON.stringify({ errors: [{ message: 'no', extensions: { code } }] })
      for (const probe of [{ status: 200 }, { status: 200, graphqlErrorCode: code }]) {
        const res = await classify(rejected('graphql_error_unclassified', probe, preview))
        assert.equal(res.outcome, 'repair_fallback', code)
        assert.equal(res.diagnostic?.graphqlErrorCode, code.toUpperCase())
        assert.equal(turn0RefutationEvidence(res.diagnostic), null, code)
        assert.equal(
          withTurn0Receipt(unit(), res).turn0Diagnostic,
          res.diagnostic,
          'repair hunter gets the receipt',
        )
      }
    }
  })

  it('BH24: refuted_clean <=> direct-denial turn0RefutationEvidence (one authoritative rule, no split brain)', async () => {
    const gql = (code: string) =>
      JSON.stringify({ errors: [{ message: 'no', extensions: { code } }] })
    const cases: Array<[string, Turn0VerifyResult['probe'], string]> = [
      ['probe_not_ok_or_empty_data', { status: 401 }, ''],
      ['probe_not_ok_or_empty_data', { status: 403 }, ''],
      ['probe_not_ok_or_empty_data', { status: 200 }, gql('FORBIDDEN')],
      ['probe_not_ok_or_empty_data', { status: 200 }, gql('UNAUTHENTICATED')],
      ['probe_not_ok_or_empty_data', { status: 200 }, gql('UNAUTHORIZED')],
      ['probe_not_ok_or_empty_data', { status: 400 }, ''],
      ['probe_not_ok_or_empty_data', { status: 422 }, ''],
      ['probe_not_ok_or_empty_data', { status: 404 }, ''],
      ['probe_not_ok_or_empty_data', { status: 500 }, ''],
      ['control_not_denied', { status: 200 }, ''],
      ['preflight_no_victim_setup', { status: 403 }, ''],
    ]
    for (const [code, probe, preview] of cases) {
      const res = await classify(rejected(code, probe, preview))
      const evidence = turn0RefutationEvidence(res.diagnostic)
      const direct = evidence !== null && evidence.kind !== 'kernel_refuted'
      assert.equal(res.outcome === 'refuted_clean', direct, JSON.stringify([code, probe, preview]))
      if (res.outcome === 'refuted_clean') assert.notEqual(evidence, null)
      // Pass-2 eligibility never admits a genuine denial.
      if (evidence) assert.equal(isRecoverableTurn0Failure(res.diagnostic), false)
    }
  })

  it('BH24: the Turn-0 lane never settles `refuted` on null evidence (fail-closed -> repair hunter)', async () => {
    const events: Array<[string, Record<string, unknown>]> = []
    const lane = new SwarmBlueprintTurn0Lane({
      executeTool: async () => '',
      onConfirmed: () => {},
      onDrained: () => {},
      signal: new AbortController().signal,
      emit: (type, data) => events.push([type, data as Record<string, unknown>]),
    })
    const u = unit()
    const settle = async (diagnostic: Turn0RecipeDiagnostic) => {
      const result: BlueprintTurn0Result = {
        module: u.module,
        claimKey: swarmClaimKey(ORIGIN, u.module),
        outcome: 'refuted_clean',
        verifyMode: 'witness_replay',
        durationMs: 1,
        diagnostic,
      }
      // A forged `refuted_clean` (the pre-BH24 split brain): the lane must re-derive from the evidence helper.
      Object.assign(lane, { executor: { execute: async () => result } })
      let repaired: SwarmWorkUnit | undefined
      let settled: string | undefined
      await new Promise<void>(done => {
        lane.submit(u, {
          repair: unit => ((repaired = unit), done()),
          settled: outcome => ((settled = outcome), done()),
        })
      })
      return { repaired, settled }
    }
    const ZERO_STATS = { queued: 0, launched: 0, confirmed: 0, refuted: 0, inconclusive: 0 }
    const base = {
      failedStage: 'verify',
      reasonCode: 'graphql_error_unclassified',
      probeStatus: 200,
    }
    for (const graphqlErrorCode of ['UNAUTHENTICATED', 'UNAUTHORIZED']) {
      const out = await settle({ ...base, graphqlErrorCode })
      assert.equal(out.settled, undefined, graphqlErrorCode)
      assert.equal(out.repaired?.turn0Diagnostic?.graphqlErrorCode, graphqlErrorCode)
    }
    assert.equal(lane.mergeStats(ZERO_STATS).refuted, 0, 'never damped live_refuted')
    assert.equal(events.filter(([t]) => t === BLUEPRINT_OUTCOME_SETTLED_EVENT).length, 0)
    const forbidden = await settle({ ...base, graphqlErrorCode: 'FORBIDDEN' })
    assert.equal(forbidden.settled, 'refuted')
    assert.equal(lane.mergeStats(ZERO_STATS).refuted, 1)
    const ev = events.find(([t]) => t === BLUEPRINT_OUTCOME_SETTLED_EVENT)?.[1]
    assert.equal(ev?.refutationKind, 'graphql_forbidden')
  })

  it('malformed 400 / 422 / 404 are repair_fallback with a structured diagnostic (never refuted_clean)', async () => {
    for (const status of [400, 422, 404]) {
      const res = await classify(
        rejected('probe_not_ok_or_empty_data', {
          status,
          responseText: JSON.stringify({ error: 'name is required' }),
        }),
      )
      assert.equal(res.outcome, 'repair_fallback', String(status))
      assert.equal(res.diagnostic?.probeStatus, status)
      assert.equal(res.diagnostic?.failedStage, 'verify')
      assert.equal(res.diagnostic?.bodyExcerpt, 'name is required')
      assert.equal(res.diagnostic?.pathTemplate, '/api/projects/{projectId}')
      assert.equal(isRecoverableTurn0Failure(res.diagnostic), true)
    }
  })

  it('preflight_no_victim_setup is ceremony: repair_fallback even when its setup step saw a 403', async () => {
    const res = await classify(rejected('preflight_no_victim_setup', { status: 403 }))
    assert.equal(res.outcome, 'repair_fallback')
    assert.equal(res.diagnostic?.probeStatus, undefined)
    assert.equal(res.diagnostic?.setupStatus, 403)
    assert.equal(res.diagnostic?.missingSetup, 'victim_setup')
    assert.equal(res.diagnostic?.failedStage, 'prereq')
    assert.match(res.diagnostic?.rejectReason ?? '', /preflight_no_victim_setup/)
    assert.equal(isRecoverableTurn0Failure(res.diagnostic), true)
  })

  it('an unbound persona is a repair_fallback, never a kernel call', async () => {
    const { exec, calls } = harness(async () => confirmed(), { resolvePersonas: () => null })
    const res = await exec.execute(unit())
    assert.equal(calls.length, 0)
    assert.equal(res.diagnostic?.reasonCode, 'persona_unbound')
  })

  it('withTurn0Receipt attaches the receipt only to repair units', async () => {
    const u = unit()
    const { exec } = harness(async () => rejected('probe_not_ok_or_empty_data', { status: 400 }))
    const repaired = withTurn0Receipt(u, await exec.execute(u))
    assert.equal(repaired.turn0Diagnostic?.probeStatus, 400)
    const { exec: e2 } = harness(async () => rejected('x', { status: 403 }))
    assert.equal(withTurn0Receipt(u, await e2.execute(u)).turn0Diagnostic, undefined)
  })
})

describe('BlueprintRecipeExecutor bounds', () => {
  it('caps the pool at <= 4 recipes in flight (requests above the registered cap are clamped)', async () => {
    let inFlight = 0
    let peak = 0
    const { exec } = harness(
      async () => {
        inFlight += 1
        peak = Math.max(peak, inFlight)
        await new Promise(res => setTimeout(res, 5))
        inFlight -= 1
        return confirmed()
      },
      { concurrency: 16 },
    )
    const results = await exec.executeAll(Array.from({ length: 12 }, () => unit()))
    assert.equal(results.length, 12)
    assert.ok(results.every(r => r.outcome === 'confirmed'))
    assert.equal(peak, 4)
  })

  it('a recipe past its timeout aborts and falls back to repair (never refuted_clean)', async () => {
    let signal: AbortSignal | undefined
    const { exec, events } = harness(
      (_args, ctx) => {
        signal = ctx.signal
        return new Promise<Turn0VerifyResult>(() => undefined)
      },
      { timeoutMs: 20 },
    )
    const res = await exec.execute(unit())
    assert.equal(res.outcome, 'repair_fallback')
    assert.equal(res.diagnostic?.reasonCode, 'turn0_timeout')
    assert.equal(signal?.aborted, true)
    assert.equal(
      events.find(e => e.kind === BLUEPRINT_TURN0_EXECUTED_EVENT)?.detail.outcome,
      'repair_fallback',
    )
  })

  it('a thrown port error is a repair_fallback carrying no raw error message', async () => {
    const { exec } = harness(async () => {
      throw new Error('secret-bearing message')
    })
    const res = await exec.execute(unit())
    assert.equal(res.outcome, 'repair_fallback')
    assert.equal(res.diagnostic?.reasonCode, 'turn0_error')
    assert.doesNotMatch(JSON.stringify(res.diagnostic), /secret-bearing/)
  })
})

describe('bp/* unit planning', () => {
  it('a recipe-carrying blueprint becomes a typed unit with the structured recipe brief', () => {
    const r = recipe()
    const u = blueprintWorkUnit(
      {
        vulnClass: 'idor',
        origin: ORIGIN,
        method: 'GET',
        endpoint: '/api/projects/{projectId}',
        sinkFile: 'a.ts',
        emittedBy: 'w1',
        recipe: r,
      },
      'bp/1/idor',
    )
    assert.equal(u.recipe, r)
    assert.match(
      u.brief ?? '',
      /^Exploit Blueprint recipe \(kovo\.cam\.recipe\/v1, idor\): rest GET/,
    )
    assert.match(u.brief ?? '', /oracle tenancy_canary via witness_replay \(prove\.isolation\)/)
  })

  it('Pass-2 retries a bp/* unit only on a recoverable Turn-0 ceremony failure (never refuted / denial)', () => {
    let recipes = 0
    const board = {
      touchLease: () => true,
      leaseExpiryFromNow: () => 0,
      expiredClaims: () => [],
      observationsFor: () => [],
      recipesFor: () =>
        Array.from({ length: recipes }, () => ({ origin: ORIGIN, pathTemplate: '/api/projects' })),
      tenantIds: () => [],
    }
    const ledger = new SwarmFrontierLedger(board)
    const lease = { workClass: 'blueprint' } as never
    const base = unit()
    const recoverable = {
      ...base,
      turn0Diagnostic: { failedStage: 'prereq', reasonCode: 'preflight_no_victim_setup' },
    }
    const denied = {
      ...unit(),
      turn0Diagnostic: {
        failedStage: 'verify',
        reasonCode: 'probe_not_ok_or_empty_data',
        probeStatus: 403,
      },
    }
    const refutedByHunter = {
      ...unit(),
      turn0Diagnostic: { failedStage: 'prereq', reasonCode: 'preflight_no_victim_setup' },
    }
    ledger.noteClaimed('w1', recoverable, lease)
    ledger.noteClaimed('w2', denied, lease)
    ledger.noteClaimed('w3', refutedByHunter, lease)
    ledger.noteFinished('w1', false)
    ledger.noteFinished('w2', false)
    ledger.noteFinished('w3', false, true)
    recipes = 1
    const res = ledger.refresh([ORIGIN], () => false)
    assert.deepEqual(
      res.retried.map(r => r.unit.claimKey),
      [recoverable.claimKey],
    )
    assert.equal(res.units[0]?.pass, 2)
    assert.equal(res.units[0]?.turn0Diagnostic?.reasonCode, 'preflight_no_victim_setup')
  })
})
