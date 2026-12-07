/**
 * Monorepo workspace-package policy premises:
 *   1. a router package importing `@acme/service` (in-repo `package.json` entry) inherits the service's literal role
 *      check: the operation is `op_guarded` and binds a host role premise;
 *   2. an unresolvable import (service package outside the walk, broken relative path) keeps the calling handler
 *      `op_unbound` (never `unguardedOperations`, never refuted as `premise_not_applicable`), while a handler with no
 *      such call stays `op_unguarded` (clean twin);
 *   3. every host premise lookup shares ONE `matchHostRolePremise` with tRPC `GET` / `POST` method parity.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import ts from 'typescript'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { buildImportGraph } from '../src/server/discovery/route-ir/import-graph.ts'
import { autoResolvedRolePremises } from '../src/server/engine/tools/verify-finding-premises.ts'
import type { IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  buildPolicyOperationIndex,
  classifyPremiseCoverage,
} from '../src/server/verify/inline/role-premise-coverage.ts'
import { matchHostRolePremise } from '../src/server/verify/inline/role-premise-matcher.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function writeRepo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-monorepo-policy-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const ROUTER_FILE = 'packages/router/src/project-router.ts'
const SERVICE_MANIFEST = JSON.stringify({
  name: '@acme/service',
  main: './dist/index.js',
  exports: { '.': { types: './dist/index.d.ts', import: './dist/index.js' } },
})
const SERVICE_SRC = [
  `import { db } from './db'`,
  `export async function removeProjectMember(user: { id: string; role: string }, memberId: string) {`,
  `  if (user.role !== 'ADMIN') throw new Error('forbidden')`,
  `  return db.member.delete({ where: { id: memberId } })`,
  `}`,
].join('\n')
const routerSrc = (importLine: string): string =>
  [
    `import { z } from 'zod'`,
    `import { router, authedProcedure } from './trpc'`,
    importLine,
    `export const projectRouter = router({`,
    `  removeMember: authedProcedure.input(z.object({ memberId: z.string() })).mutation(async ({ ctx, input }) => {`,
    `    await removeProjectMember(ctx.user, input.memberId)`,
    `    return { ok: true }`,
    `  }),`,
    `  listMembers: authedProcedure.query(async ({ ctx }) => {`,
    `    return ctx.db.member.findMany()`,
    `  }),`,
    `})`,
  ].join('\n')
const monorepo = (opts: { readonly withService: boolean; readonly importLine?: string }): string =>
  writeRepo({
    'package.json': JSON.stringify({
      name: 'acme-root',
      private: true,
      workspaces: ['packages/*'],
    }),
    'packages/router/package.json': JSON.stringify({ name: '@acme/router', main: 'src/index.ts' }),
    [ROUTER_FILE]: routerSrc(
      opts.importLine ?? `import { removeProjectMember } from '@acme/service'`,
    ),
    ...(opts.withService
      ? {
          'packages/service/package.json': SERVICE_MANIFEST,
          'packages/service/src/index.ts': SERVICE_SRC,
        }
      : {}),
  })

const trpcProbe = (method: 'GET' | 'POST', proc: string) =>
  decodeProtocolRequest({
    origin: 'http://app.test',
    method,
    path: `/api/trpc/${proc}`,
    ...(method === 'POST'
      ? { headers: { 'content-type': 'application/json' }, body: '{"memberId":"m1"}' }
      : {}),
  })
const REMOVE_KEY = 'POST /api/trpc/project.removeMember'

describe('workspace package import resolution', () => {
  const sf = (path: string, text: string) => ({
    path,
    sf: ts.createSourceFile(path, text, ts.ScriptTarget.Latest, false),
  })
  const manifests = [
    { path: 'packages/service/package.json', content: SERVICE_MANIFEST },
    {
      path: 'packages/util/package.json',
      content: JSON.stringify({
        name: '@acme/util',
        exports: { '.': './src/main.ts', './*': './src/lib/*.ts' },
      }),
    },
    {
      path: 'packages/dup-a/package.json',
      content: JSON.stringify({ name: '@acme/dup', main: 'index.ts' }),
    },
    {
      path: 'packages/dup-b/package.json',
      content: JSON.stringify({ name: '@acme/dup', main: 'index.ts' }),
    },
  ]
  const files = [
    'packages/service/src/index.ts',
    'packages/util/src/main.ts',
    'packages/util/src/lib/fmt.ts',
    'packages/dup-a/index.ts',
    'packages/dup-b/index.ts',
  ]
  const graph = buildImportGraph([sf('app/a.ts', `export const x = 1`)], [], {
    packageManifests: manifests,
    moduleFiles: files,
  })

  test('declared build entries map to checked-in sources; `./*` subpaths and the root entry resolve', () => {
    assert.equal(graph.resolveModule('app/a.ts', '@acme/service'), 'packages/service/src/index.ts')
    assert.equal(graph.resolveModule('app/a.ts', '@acme/util'), 'packages/util/src/main.ts')
    assert.equal(graph.resolveModule('app/a.ts', '@acme/util/fmt'), 'packages/util/src/lib/fmt.ts')
  })

  test('ambiguous package names, unknown packages and missing subpaths never resolve (fail closed)', () => {
    assert.equal(graph.resolveModule('app/a.ts', '@acme/dup'), null)
    assert.equal(graph.resolveModule('app/a.ts', '@acme/missing'), null)
    assert.equal(graph.resolveModule('app/a.ts', '@acme/util/absent'), null)
    assert.equal(
      buildImportGraph([], []).resolveModule('app/a.ts', '@acme/service'),
      null,
      'no manifests => no binding',
    )
  })
})

describe('monorepo service role check binds the router operation', () => {
  test('resolved `@acme/service` role check => op_guarded + bound host role premise', () => {
    const root = monorepo({ withService: true })
    const model = extractPolicyModel({ repoRoot: root, env: {} })
    const premise = model.rolePremises.find(p => p.operationHint === REMOVE_KEY)
    assert.ok(
      premise,
      `expected a premise on ${REMOVE_KEY}, got ${JSON.stringify(model.rolePremises.map(p => p.operationHint))}`,
    )
    assert.deepEqual([...premise.requiredRoles], ['admin'])
    assert.equal(
      premise.file,
      ROUTER_FILE,
      'premise binds the router handler, not the service file',
    )
    assert.ok(!(model.unguardedOperations ?? []).includes(REMOVE_KEY))

    const index = buildPolicyOperationIndex(model)
    assert.equal(
      classifyPremiseCoverage(trpcProbe('POST', 'project.removeMember'), index),
      'op_guarded',
    )
    const bound = autoResolvedRolePremises(root, REMOVE_KEY)
    assert.ok(bound.premises.length > 0, 'the verified premise binds the replayed operation')
    assert.ok(
      bound.premises.every(p => p.operationKey === REMOVE_KEY && p.requiredRole === 'admin'),
    )
  })

  test('unresolvable service import keeps the handler op_unbound; a handler without the call stays op_unguarded', () => {
    for (const [label, root] of [
      ['service package outside the walk', monorepo({ withService: false })],
      [
        'broken relative import',
        monorepo({
          withService: true,
          importLine: `import { removeProjectMember } from './missing'`,
        }),
      ],
    ] as const) {
      const model = extractPolicyModel({ repoRoot: root, env: {} })
      assert.equal(model.rolePremises.length, 0, `${label}: no premise is invented`)
      assert.ok(
        !(model.unguardedOperations ?? []).includes(REMOVE_KEY),
        `${label}: never cleanly unguarded`,
      )
      const index = buildPolicyOperationIndex(model)
      assert.equal(
        classifyPremiseCoverage(trpcProbe('POST', 'project.removeMember'), index),
        'op_unbound',
        label,
      )
      assert.equal(
        classifyPremiseCoverage(trpcProbe('GET', 'project.listMembers'), index),
        'op_unguarded',
        `${label}: clean twin`,
      )
    }
  })

  test('a workspace manifest over the byte budget marks the policy model truncated (never silent)', () => {
    const clean = extractPolicyModel({ repoRoot: monorepo({ withService: true }), env: {} })
    assert.equal(clean.truncated, false, 'in-budget manifests: not truncated')

    const root = monorepo({ withService: true })
    mkdirSync(join(root, 'packages/huge/src'), { recursive: true })
    writeFileSync(
      join(root, 'packages/huge/package.json'),
      JSON.stringify({ name: '@acme/huge', description: 'x'.repeat(300 * 1024) }),
    )
    writeFileSync(join(root, 'packages/huge/src/index.ts'), `export const huge = 1`)
    const model = extractPolicyModel({ repoRoot: root, env: {} })
    assert.equal(model.truncated, true, 'skipped manifest surfaces as `truncated`')
    assert.ok(
      model.rolePremises.some(p => p.operationHint === REMOVE_KEY),
      'in-budget packages still resolve',
    )
  })
})

describe('matchHostRolePremise (one authoritative premise lookup)', () => {
  const premise = (operationKey: string, hostVerified = true): IntraTenantRolePremise =>
    ({
      kind: 'whitebox_guard',
      operationKey,
      requiredRole: 'admin',
      hostVerified,
      file: ROUTER_FILE,
      line: 6,
      symbol: 'removeMember',
      guardPattern: "role !== 'ADMIN'",
      scope: 'target',
    }) as IntraTenantRolePremise

  test('tRPC GET / POST method parity binds the procedure and re-keys onto the probe', () => {
    const probe = trpcProbe('GET', 'project.removeMember')
    const hit = matchHostRolePremise([premise(REMOVE_KEY)], probe)
    assert.ok(hit)
    assert.equal(
      hit.operationKey,
      probe.operationKey,
      're-keyed: the kernel binds a premise by exact key',
    )
    assert.equal(
      classifyPremiseCoverage(
        probe,
        buildPolicyOperationIndex({
          rolePremises: [
            {
              kind: 'whitebox_guard_premise',
              resource: 'projectRouter',
              operationHint: REMOVE_KEY,
              requiredRoles: ['admin'],
              file: 'src/router.ts',
              line: 6,
              evidenceSummary: "role !== 'ADMIN'",
            },
          ],
          guardLevelLeads: [],
        }),
      ),
      'op_guarded',
    )
  })

  test('exact key wins; other procedures, unverified premises (verifiedOnly) and bare keys never bind loosely', () => {
    const post = trpcProbe('POST', 'project.removeMember')
    const exact = premise(REMOVE_KEY)
    assert.equal(
      matchHostRolePremise([premise('GET /api/trpc/project.removeMember'), exact], post),
      exact,
    )
    assert.equal(matchHostRolePremise([premise('POST /api/trpc/project.archive')], post), null)
    assert.equal(
      matchHostRolePremise([premise(REMOVE_KEY, false)], trpcProbe('GET', 'project.removeMember'), {
        verifiedOnly: true,
      }),
      null,
    )
    assert.equal(
      matchHostRolePremise([premise(REMOVE_KEY)], 'GET /api/trpc/project.removeMember'),
      null,
      'bare key: exact only',
    )
    assert.equal(
      matchHostRolePremise(
        [premise('DELETE /api/members/:id')],
        decodeProtocolRequest({
          origin: 'http://app.test',
          method: 'GET',
          path: '/api/members/42',
        }),
      ),
      null,
      'REST method stays strict',
    )
  })

  test('with `unguardedOperations` present, tier leads alone never mark an operation unguarded', () => {
    const index = buildPolicyOperationIndex({
      rolePremises: [],
      guardLevelLeads: [{ routeHint: REMOVE_KEY, guardStrengthTier: 'none' }],
      unguardedOperations: [],
    })
    assert.equal(
      classifyPremiseCoverage(trpcProbe('POST', 'project.removeMember'), index),
      'op_unbound',
    )
    const legacy = buildPolicyOperationIndex({
      rolePremises: [],
      guardLevelLeads: [{ routeHint: REMOVE_KEY, guardStrengthTier: 'none' }],
    })
    assert.equal(
      classifyPremiseCoverage(trpcProbe('POST', 'project.removeMember'), legacy),
      'op_unguarded',
    )
  })
})
