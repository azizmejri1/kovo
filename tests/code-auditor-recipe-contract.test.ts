/**
 * C34 W0-A `kovo.cam.recipe/v1` contract: the deterministic host canonicalizer (GraphQL mount resolution,
 * repo-relative paths, fail-closed credential-header stripping, `verifyMode` resolution), the closed-enum JSON
 * Schema, the Mode-D compiler, and Solo / CLI-bridge prompt parity. Hermetic, < 1s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { BLUEPRINT_PROOF_PATHS, proofRef } from '../src/server/engine/code-auditor-emit.ts'
import { renderCodeAuditorSystemPrompt } from '../src/server/engine/code-auditor-prompts.ts'
import {
  CAM_RECIPE_JSON_SCHEMA,
  canonicalizeRecipeDraft,
  compileRecipeToModeDScript,
  stripRecipeCredentialHeaders,
} from '../src/server/engine/code-auditor-recipe.ts'
import { TURN0_RECIPE_MAX_STEPS } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'

const repoDir = mkdtempSync(join(tmpdir(), 'kovo-recipe-'))
after(() => rmSync(repoDir, { recursive: true, force: true }))

const draft = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  wireTarget: {
    transport: 'rest',
    method: 'MUTATION',
    endpoint: '/graphql#gql:updateWorkspace',
    origin: 'http://app.test/',
  },
  requestTemplate: {
    contentType: 'json',
    headers: {
      'x-api-key': 'k',
      Authorization: 'Bearer t',
      Cookie: 's=1',
      'X-CSRF-Token': 'c',
      'x-workspace-id': 'w1',
    },
    body: { query: 'mutation { updateWorkspace }' },
  },
  prereqSteps: [{ actor: 'victim', method: 'post', endpoint: '/graphql', body: {} }],
  defect: {
    vulnClass: 'bola',
    oracle: 'tenancy_canary',
    proveMethod: 'ctx.prove.mutation',
    attackerRole: 'cross_tenant_member',
  },
  guardAnchor: {
    sinkFile: `${repoDir}/src/workspace.resolver.ts`,
    sinkLine: 42,
    handlerSymbol: 'WorkspaceResolver.updateWorkspace',
    traceChain: [`${repoDir}/src/workspace.resolver.ts:42`, 'src/workspace.service.ts:10'],
    guardChain: [`${repoDir}/src/guards/workspace.guard.ts:7`],
    guardGapKind: 'missing_tenant_scope',
  },
  cleanTwinFalsifier: {
    dominatingPredicateKind: 'tenant_scope_filter',
    expectedCleanBehavior: 'deny 403',
  },
  ...over,
})

const ok = (
  raw: unknown,
  ctx = { repoDir, graphqlMountByOp: new Map([['updateWorkspace', '/metadata']]) },
) => {
  const r = canonicalizeRecipeDraft(raw, ctx)
  assert.ok(r.ok, `expected ok, got ${JSON.stringify(r)}`)
  return r.recipe
}

describe('canonicalizeRecipeDraft', () => {
  it('maps MUTATION #gql:<field> to POST on the mapped GraphQL mount', () => {
    const r = ok(draft())
    assert.deepEqual(r.wireTarget, {
      transport: 'graphql',
      method: 'POST',
      origin: 'http://app.test',
      endpoint: '/metadata',
      operation: 'updateWorkspace',
    })
    assert.equal(r.prereqSteps[0]?.method, 'POST')
    const kindKeyed = ok(draft(), {
      repoDir,
      graphqlMountByOp: new Map([['mutation:updateWorkspace', '/meta2']]),
    })
    assert.equal(kindKeyed.wireTarget.endpoint, '/meta2')
    const fallback = canonicalizeRecipeDraft(draft(), { repoDir, graphqlMounts: ['/api/gql'] })
    assert.ok(fallback.ok && fallback.recipe.wireTarget.endpoint === '/api/gql')
  })

  it('maps #trpc:<proc> onto the resolved tRPC mount', () => {
    const wt = { transport: 'rest', method: 'POST', endpoint: '/x#trpc:post.delete' }
    const r = canonicalizeRecipeDraft(draft({ wireTarget: wt }), { repoDir, trpcMount: '/trpc/' })
    assert.ok(r.ok)
    assert.equal(r.recipe.wireTarget.endpoint, '/trpc/post.delete')
    assert.equal(r.recipe.wireTarget.transport, 'trpc')
  })

  it('strips absolute repoDir prefixes and refuses paths outside the repo', () => {
    const g = ok(draft()).guardAnchor
    assert.equal(g.sinkFile, 'src/workspace.resolver.ts')
    assert.deepEqual(g.traceChain, ['src/workspace.resolver.ts:42', 'src/workspace.service.ts:10'])
    assert.deepEqual(g.guardChain, ['src/guards/workspace.guard.ts:7'])
    const out = canonicalizeRecipeDraft(
      draft({ guardAnchor: { ...(draft().guardAnchor as object), sinkFile: '/etc/passwd' } }),
      { repoDir },
    )
    assert.deepEqual(out, { ok: false, code: 'PATH_OUTSIDE_REPO', field: 'guardAnchor.sinkFile' })
    const up = canonicalizeRecipeDraft(
      draft({ guardAnchor: { ...(draft().guardAnchor as object), sinkFile: '../x.ts' } }),
      { repoDir },
    )
    assert.equal(up.ok, false)
  })

  it('strips credential headers fail-closed', () => {
    assert.deepEqual(ok(draft()).requestTemplate.headers, { 'x-workspace-id': 'w1' })
    assert.deepEqual(
      stripRecipeCredentialHeaders({
        'Proxy-Authorization': 'x',
        'X-Client-Secret': 's',
        ok: 1,
        'bad name': 'v',
      }),
      {},
    )
    assert.deepEqual(stripRecipeCredentialHeaders(['a']), {})
  })

  it('resolves verifyMode deterministically', () => {
    const hostClaim = (oracle: string) =>
      draft({
        defect: {
          vulnClass: oracle,
          oracle,
          proveMethod: 'isolation',
          attackerRole: 'same_tenant_lower_role',
          hostClaimArgs: {},
        },
      })
    assert.equal(ok(hostClaim('field_scope_rls')).defect.verifyMode, 'host_claim')
    assert.equal(ok(hostClaim('step_up_bypass')).defect.verifyMode, 'host_claim')
    const noArgs = draft({
      defect: {
        vulnClass: 'field_scope_rls',
        oracle: 'field_scope_rls',
        proveMethod: 'isolation',
        attackerRole: 'self',
      },
    })
    assert.equal(canonicalizeRecipeDraft(noArgs, { repoDir }).ok, false)
    const cwe306 = draft({
      defect: {
        vulnClass: 'missing_authentication',
        proveMethod: 'isolation',
        attackerRole: 'anonymous',
      },
    })
    assert.equal(ok(cwe306).defect.verifyMode, 'mode_d_prove')
    const sqli = draft({
      defect: {
        vulnClass: 'sqli',
        oracle: 'sqli_boolean',
        proveMethod: 'booleanDiff',
        attackerRole: 'anonymous',
      },
    })
    assert.equal(ok(sqli).defect.verifyMode, 'mode_d_prove')
    assert.equal(ok(draft()).defect.verifyMode, 'witness_replay')
  })

  it('refuses unknown enums and over-long step lists', () => {
    const bad = canonicalizeRecipeDraft(
      draft({ defect: { ...(draft().defect as object), oracle: 'made_up' } }),
      { repoDir },
    )
    assert.deepEqual(bad, { ok: false, code: 'INVALID_ENUM', field: 'defect.oracle' })
    const steps = Array.from({ length: TURN0_RECIPE_MAX_STEPS + 1 }, () => ({
      actor: 'victim',
      method: 'GET',
      endpoint: '/a',
    }))
    assert.deepEqual(canonicalizeRecipeDraft(draft({ prereqSteps: steps }), { repoDir }), {
      ok: false,
      code: 'TOO_MANY_STEPS',
      field: 'prereqSteps',
    })
  })
})

describe('CAM_RECIPE_JSON_SCHEMA', () => {
  const props = CAM_RECIPE_JSON_SCHEMA.properties as Record<
    string,
    { properties: Record<string, { enum?: string[]; pattern?: string }> }
  >
  it('closes every enum and pins origin-relative endpoints', () => {
    assert.equal(CAM_RECIPE_JSON_SCHEMA.additionalProperties, false)
    assert.deepEqual(props.wireTarget!.properties.transport!.enum, [
      'rest',
      'graphql',
      'trpc',
      'next_action',
    ])
    assert.ok(props.wireTarget!.properties.method!.enum!.includes('POST'))
    assert.ok(!props.wireTarget!.properties.method!.enum!.includes('MUTATION'))
    assert.equal(props.wireTarget!.properties.endpoint!.pattern, '^/')
    assert.deepEqual(props.defect!.properties.proveMethod!.enum, [...BLUEPRINT_PROOF_PATHS])
    for (const k of ['oracle', 'attackerRole', 'verifyMode'])
      assert.ok(props.defect!.properties[k]!.enum!.length > 0, k)
    assert.ok(props.defect!.properties.oracle!.enum!.includes('field_scope_rls'))
    assert.ok(props.guardAnchor!.properties.guardGapKind!.enum!.length > 0)
    assert.ok(props.cleanTwinFalsifier!.properties.dominatingPredicateKind!.enum!.length > 0)
  })
})

describe('compileRecipeToModeDScript', () => {
  it('emits a guarded-sibling probe + ctx.prove.isolation for CWE-306', () => {
    const r = ok(
      draft({
        wireTarget: { transport: 'rest', method: 'POST', endpoint: '/api/upload' },
        guardedSibling: { method: 'GET', endpoint: '/api/upload/list' },
        defect: {
          vulnClass: 'missing_authentication',
          proveMethod: 'isolation',
          attackerRole: 'anonymous',
        },
      }),
    )
    const out = compileRecipeToModeDScript(r, { control: 'owner', attacker: 'peer' })
    assert.ok(out.ok)
    assert.match(out.script, /ctx\.http\.get\("\/api\/upload\/list"\)/)
    assert.match(
      out.script,
      /ctx\.prove\.isolation\(\{"vulnClass":"missing_authentication".*"probePersona":null/,
    )
    assert.deepEqual(compileRecipeToModeDScript(ok(draft()), { control: 'a', attacker: 'b' }), {
      ok: false,
      code: 'NOT_MODE_D',
    })
  })
})

describe('renderCodeAuditorSystemPrompt', () => {
  const base = {
    toolNames: ['read_source', 'emit_blueprint'],
    origins: ['http://app.test'],
    graphqlMounts: ['/metadata'],
  }
  const solo = renderCodeAuditorSystemPrompt({ ...base, mode: 'in_process' })
  const bridge = renderCodeAuditorSystemPrompt({ ...base, mode: 'cli_bridge' })
  const rules = (p: string): string => {
    const end = p.indexOf('\n', p.indexOf('Valid proveMethod values:'))
    return p.slice(p.indexOf('Audit your mission targets'), end < 0 ? undefined : end)
  }
  it('renders byte-identical Track 1/2/3 + recipe + proof-path rules in both modes', () => {
    assert.equal(rules(solo), rules(bridge))
    for (const needle of [
      'Track 1',
      'Track 2',
      'Track 3',
      'GraphQL: method POST',
      'tRPC:',
      'Server Action:',
    ]) {
      assert.ok(rules(solo).includes(needle), needle)
    }
    for (const m of BLUEPRINT_PROOF_PATHS) assert.ok(rules(solo).includes(proofRef(m)), m)
    assert.ok(
      solo.includes('GraphQL mounts: /metadata') && bridge.includes('GraphQL mounts: /metadata'),
    )
  })
  it('differs only in the tool-surface line and output footer', () => {
    assert.match(solo, /call emit_blueprint/)
    assert.match(
      bridge,
      /ONE JSON object \{"blueprints": \[\.\.\.\], "guardContracts": \[\.\.\.\]\}/,
    )
    assert.doesNotMatch(bridge, /finish via complete\(\)/)
  })
})
