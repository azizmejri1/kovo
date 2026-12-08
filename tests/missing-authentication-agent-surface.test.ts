/**
 * CWE-306 `missing_authentication` agent surface contract (<1s, hermetic).
 *
 * The host + kernel auth-state differential already settles CWE-306 end to end; this guard keeps every agent-facing
 * surface (verify_finding rule / schema / dispatch, Mode D guide, Code Auditor Track 1, blueprint briefs, script
 * vulnClass routing, prove handler alias rewrite) steering the LLM to the one shape that can settle it: a Mode D
 * script recording an anonymous sibling guard plus `ctx.prove.isolation({ probePersona: null })`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import {
  CODE_AUDITOR_TOOL_NAMES,
  runCodeAuditorLoop,
  type CodeAuditorTurnRequest,
} from '../src/server/engine/code-auditor-worker.ts'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { planSwarmWorkUnits, SwarmBlackboard } from '../src/server/engine/swarm-blackboard.ts'
import {
  isMissingAuthHypothesisUnit,
  MISSING_AUTH_HYPOTHESIS_KICKOFF_RULE,
} from '../src/server/engine/swarm-module-signals.ts'
import {
  buildSwarmHunterPrompt,
  defaultSwarmContextBudget,
  swarmModuleSignals,
} from '../src/server/engine/swarm-worker.ts'
import {
  executeVerifyFinding,
  VERIFY_FINDING_PI_TOOL,
  VERIFY_FINDING_PROMPT_RULE,
} from '../src/server/engine/tools/verify-finding.ts'
import { scriptProveVulnClass } from '../src/server/engine/tools/verify-finding-script-hint.ts'
import type { MissingAuthenticationRejectCode } from '../src/server/kernel/support/missing-authentication.ts'
import {
  canonicalMissingAuthLabel,
  isMissingAuthClass,
  MISSING_AUTH_NEXT_HINTS,
  missingAuthHintFromReason,
} from '../src/server/verify/compiler/missing-auth-hints.ts'
import { createHostFactLog } from '../src/server/verify/compiler/trace-to-kernel.ts'
import {
  MISSING_AUTH_PROVE_RECIPE,
  VERIFY_FINDING_MODE_D_PROVE_GUIDE,
} from '../src/server/verify/script/plain-reproducer-shim.ts'

const SCRIPT =
  "export default async function (ctx) { await ctx.http.get('/api/files/envelope/env_1'); " +
  "await ctx.prove.isolation({ vulnClass: 'missing_authentication', route: '/api/files/upload-pdf', method: 'POST', " +
  "controlPersona: 'alice', probePersona: null }) }"

function deps(seen: string[] = []) {
  return {
    factLog: createHostFactLog(),
    personas: new Map(),
    transport: async () => {
      throw new Error('missing_authentication never uses the choreography transport')
    },
    runScriptProof: async (req: { vulnClass: string }) => {
      seen.push(req.vulnClass)
      return {
        confirmed: false,
        reason:
          'missing_authentication rejected (missing_non_public_premise): no host-recorded credential-free 401/403.',
      }
    },
  }
}

describe('missing_authentication agent surface', () => {
  it('verify_finding prompt rule, tool description and the 6-line Mode D guide teach the CWE-306 script shape', () => {
    assert.ok(
      VERIFY_FINDING_PROMPT_RULE.includes(
        'missing_authentication (CWE-306): script only, omit oracle',
      ),
    )
    assert.ok(VERIFY_FINDING_PI_TOOL.description.includes('missing_authentication'))
    assert.ok(VERIFY_FINDING_PROMPT_RULE.endsWith(VERIFY_FINDING_MODE_D_PROVE_GUIDE))
    for (const token of ['missing_authentication', 'probePersona: null', '401/403', 'sibling'])
      assert.ok(VERIFY_FINDING_MODE_D_PROVE_GUIDE.includes(token), `Mode D guide names ${token}`)
    assert.equal(VERIFY_FINDING_MODE_D_PROVE_GUIDE.split('\n').length, 6)
    for (const token of [
      'ctx.http.get(',
      'ctx.prove.isolation(',
      'probePersona: null',
      '401/403',
      'multipart',
      'multipart/form-data',
      'Content-Disposition: form-data',
      'filename=',
      'Origin',
      "origin: '<origin:0>'",
      'expectControlDenied: false',
    ])
      assert.ok(MISSING_AUTH_PROVE_RECIPE.includes(token), `recipe names ${token}`)
    assert.ok(
      !MISSING_AUTH_PROVE_RECIPE.includes('scriptRunId'),
      'the recipe never primes a scriptRunId',
    )
  })

  it('hyp/authentication units brief + kickoff ONE Mode D script with the dossier request shape and guarded sibling', () => {
    const origin = 'https://a.test'
    const sink: CompiledSinkHypothesis = {
      id: 'sink_auth',
      family: 'authentication',
      kind: 'missing_authentication',
      file: 'server/uploads.ts',
      line: 7,
      entrypointFile: 'server/uploads.ts',
      entrypointLine: 7,
      entrypointKind: 'http',
      operationKey: 'http:POST /api/uploads/pdf',
      hops: 0,
      unboundParams: ['file'],
      codeSlice: '',
      suggestedOracle: 'missing_authentication',
      summary: 'POST handler mutates state with no authentication middleware or identity check',
      requestShapeHint:
        'multipart/form-data; file field(s): file; include Origin: <origin:0> (CSRF middleware)',
      guardedSibling: 'GET /api/uploads/items/:id',
    }
    const knowledge = buildAppKnowledgeIndex({
      routes: [],
      staticSurface: { routeIr: [], sinkHypotheses: [sink], serverActions: { sourceOnly: [] } },
    })
    const signals = swarmModuleSignals(knowledge)
    assert.ok(
      signals.some(
        s => s.tier === 0 && s.staticOp && s.label.includes('missing authentication (CWE-306)'),
      ),
      'every missing_authentication hypothesis is a Tier-0 static lead',
    )
    const units = planSwarmWorkUnits([origin], [], signals, {
      hypotheses: knowledge.surface.sinkHypotheses,
    })
    const unit = units.find(u => isMissingAuthHypothesisUnit(u.module))
    assert.equal(unit?.module, 'hyp/authentication/api/uploads/pdf')
    const { kickoff, dossier } = buildSwarmHunterPrompt(
      {
        workerId: 'hunter-1',
        role: 'hunter',
        brief: unit!.brief ?? '',
        maxTurns: 1,
        focus: { origin, module: unit!.module },
      },
      knowledge,
    )
    const text = String(kickoff.content)
    assert.equal(dossier?.total, 1)
    assert.ok(text.includes(MISSING_AUTH_HYPOTHESIS_KICKOFF_RULE), 'CWE-306 kickoff rule')
    for (const [name, t] of [
      ['brief', unit!.brief ?? ''],
      ['kickoff', text],
    ] as const) {
      assert.ok(t.includes(MISSING_AUTH_PROVE_RECIPE), `${name} carries the recipe`)
      assert.match(
        t,
        /verify_finding\(\{ ?script ?\}\)/,
        `${name} names verify_finding({ script })`,
      )
      assert.ok(t.includes('ctx.prove.isolation('), `${name} names ctx.prove.isolation`)
      assert.ok(!t.includes('scriptRunId'), `${name} never directs CWE-306 to a scriptRunId`)
      assert.ok(
        !t.includes('3-request run_sandbox_script proof'),
        `${name} has no generic sandbox proof rule`,
      )
    }
    assert.ok(
      text.includes(
        `request shape: multipart/form-data; file field(s): file; include Origin: ${origin}`,
      ),
    )
    assert.ok(text.includes('guarded sibling (401/403 guard): GET /api/uploads/items/:id'))
  })

  it('the rendered Code Auditor system prompt pairs missing_authentication with ctx.prove.isolation', async () => {
    const requests: CodeAuditorTurnRequest[] = []
    await runCodeAuditorLoop({
      workerId: 'auditor-cwe306',
      toolNames: CODE_AUDITOR_TOOL_NAMES,
      driver: async req => {
        requests.push(req)
        return { actions: [{ tool: 'complete', summary: 'done' }] }
      },
      executeSource: async () => '{"ok":true}',
      host: {
        blackboard: new SwarmBlackboard(),
        knowledge: buildAppKnowledgeIndex({ routes: [] }),
        origins: ['https://a.test'],
        signal: new AbortController().signal,
        turnBudgetExhausted: () => false,
        isRunStop: () => false,
        onEvent: () => undefined,
      },
      onTurn: () => undefined,
      onDriverOutcome: () => undefined,
      contextBudget: defaultSwarmContextBudget(),
    })
    assert.match(
      requests[0]!.system,
      /vulnClass missing_authentication with proveMethod ctx\.prove\.isolation/,
    )
    assert.match(requests[0]!.system, /multipart/)
  })

  it('a missing_authentication blueprint briefs a Mode D verify_finding script, never a scriptRunId submission', () => {
    const base = { origin: 'https://a.test', method: 'POST', sinkFile: 'upload.ts', emittedBy: 'w' }
    for (const [i, vulnClass] of ['missing_authentication', 'cwe_306', 'missing_auth'].entries()) {
      const out = new SwarmBlackboard().enqueueBlueprintUnit({
        ...base,
        endpoint: `/api/u${i}`,
        vulnClass,
      })
      assert.ok(out.enqueued)
      const brief = out.enqueued ? (out.unit.brief ?? '') : ''
      assert.match(brief, /verify_finding\(\{ ?script ?\}\)/)
      assert.ok(brief.includes('ctx.prove.isolation('))
      assert.ok(!/submit the scriptRunId/.test(brief), 'never directs CWE-306 to scriptRunId')
    }
    const idor = new SwarmBlackboard().enqueueBlueprintUnit({
      ...base,
      endpoint: '/api/q',
      vulnClass: 'idor',
    })
    assert.ok(
      idor.enqueued && /submit the scriptRunId/.test(idor.unit.brief ?? ''),
      'other classes unchanged',
    )
  })

  it('scriptProveVulnClass reads ctx.prove.isolation and the legacy access-boundary calls', () => {
    assert.equal(scriptProveVulnClass(SCRIPT), 'missing_authentication')
    for (const call of ['ctx.prove_access_boundary', 'ctx.proveAccessBoundary'])
      assert.equal(
        scriptProveVulnClass(
          `export default async function (ctx) { await ${call}({ route: '/r', vulnClass: 'missing_authentication' }) }`,
        ),
        'missing_authentication',
      )
    assert.equal(
      scriptProveVulnClass(
        'export default async function (ctx) { await ctx.http.get({ vulnClass: "x" }) }',
      ),
      undefined,
    )
  })

  it('oracle missing_authentication: non-script traces get the recipe, script traces route the CWE-306 vulnClass', async () => {
    for (const args of [
      { oracle: 'missing_authentication', exchangeIds: ['ex-1'] },
      { oracle: 'CWE-306', scriptRunId: 'run-1' },
    ]) {
      const out = await executeVerifyFinding(args, {
        ...deps(),
        resolveScriptRun: () => ['ex-1'],
      } as never)
      assert.equal(out.verified, false)
      if (!out.verified) {
        assert.equal(out.failureCode, 'missing_auth_needs_script')
        assert.equal(out.nextHint, MISSING_AUTH_PROVE_RECIPE)
      }
    }
    for (const oracle of ['missing_authentication', 'missing_auth', undefined]) {
      const seen: string[] = []
      const out = await executeVerifyFinding(
        { script: SCRIPT, ...(oracle ? { oracle } : {}) },
        deps(seen) as never,
      )
      assert.deepEqual(seen, ['missing_authentication'], `oracle=${oracle}`)
      assert.equal(out.verified, false)
      if (!out.verified) {
        assert.notEqual(out.failureCode, 'unknown_oracle')
        assert.equal(out.nextHint, MISSING_AUTH_NEXT_HINTS.missing_non_public_premise)
      }
    }
  })

  it('every kernel reject code maps to its hint; foreign reasons map to nothing', () => {
    const codes: MissingAuthenticationRejectCode[] = [
      'missing_arms',
      'probe_denied',
      'probe_not_anonymous',
      'control_not_authenticated',
      'non_mutating_method',
      'operation_mismatch',
      'credential_lifecycle',
      'no_persisted_resource',
      'missing_non_public_premise',
      'publicness',
    ]
    assert.deepEqual(Object.keys(MISSING_AUTH_NEXT_HINTS).sort(), [...codes].sort())
    for (const code of codes) {
      const hint = missingAuthHintFromReason(`missing_authentication rejected (${code}): detail`)
      assert.equal(hint, MISSING_AUTH_NEXT_HINTS[code])
      assert.ok(hint && hint.length > 20)
    }
    for (const code of ['probe_denied', 'credential_lifecycle', 'publicness'] as const)
      assert.match(MISSING_AUTH_NEXT_HINTS[code], /do not retry/)
    assert.match(MISSING_AUTH_NEXT_HINTS.probe_not_anonymous, /probePersona: null/)
    assert.equal(missingAuthHintFromReason('kernel rejected (probe_denied)'), undefined)
    assert.equal(
      missingAuthHintFromReason('missing_authentication rejected (not_a_code): x'),
      undefined,
    )
  })

  it('explicit CWE-306 aliases rewrite to missing_authentication; unauthenticated_* stays untouched', () => {
    for (const alias of [
      'missing_auth',
      'missing_authn',
      'missing_authentication_for_critical_function',
      'cwe-306',
      'CWE_306',
    ])
      assert.equal(canonicalMissingAuthLabel(alias), 'missing_authentication', alias)
    for (const other of ['unauthenticated_access', 'auth_bypass', 'bfla'])
      assert.equal(canonicalMissingAuthLabel(other), other)
    assert.equal(isMissingAuthClass(undefined), false)
  })
})
