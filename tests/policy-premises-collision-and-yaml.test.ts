/**
 * BH21 policy-premise precision: operation keys must fail closed when a name-only binding is ambiguous, and nested
 * route grammars must never collapse two distinct operations onto one key.
 *
 *   - BH21-01: two `'use server'` modules exporting the same name (or two distinct Phase-0 action ids sharing an export
 *     name) never stamp one `#next-action:<id>` onto both; a unique export name still binds.
 *   - BH21-02: an inline nested tRPC sub-router (`settings: createTRPCRouter({ .. })`) mounts under its parent's key.
 *   - BH21-03: an OpenAPI YAML block scalar (`description: |`) or multi-line plain scalar never truncates the document.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  bindServerActionsToPolicyLeads,
  extractPolicyModel,
  type NextServerActionBinding,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { buildServerActionMap } from '../src/server/discovery/audit/policy-schema-premises.ts'

type Files = Readonly<Record<string, string>>

function modelOf(
  files: Files,
  runtimeServerActions?: readonly NextServerActionBinding[],
): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-bh21-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return extractPolicyModel({
      repoRoot: root,
      env: {},
      ...(runtimeServerActions ? { runtimeServerActions } : {}),
    })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const ID_A = 'a1'.repeat(20)
const ID_B = 'b2'.repeat(20)
const ID_C = 'c3'.repeat(20)

const guardedAction = (name: string): string =>
  [
    `export async function ${name}(input: FormData) {`,
    `  const session = await getSession()`,
    `  if (session.user.role !== 'ADMIN') throw new Error('forbidden')`,
    `  return db.settings.update({ data: input })`,
    `}`,
  ].join('\n')
const memberAction = (name: string): string =>
  [
    `export async function ${name}(input: FormData) {`,
    `  const session = await getSession()`,
    `  return db.profile.update({ where: { id: session.user.id }, data: input })`,
    `}`,
  ].join('\n')

const SERVER_ACTION_FILES: Files = {
  'app/admin/settings/actions.ts': [
    `'use server'`,
    guardedAction('update'),
    guardedAction('purgeSettings'),
  ].join('\n'),
  'app/profile/actions.ts': [`'use server'`, memberAction('update')].join('\n'),
}

test('BH21-01: colliding Server Action export names never bind a privileged premise to the other action id', () => {
  const actions: NextServerActionBinding[] = [
    { actionId: ID_A, exportName: 'update', pageRoute: '/profile' },
    { actionId: ID_C, exportName: 'purgeSettings', pageRoute: '/admin/settings' },
  ]
  const m = modelOf(SERVER_ACTION_FILES, actions)
  const all = [
    ...m.rolePremises.map(p => p.operationHint),
    ...m.missingGuardLeads.map(l => l.operationHint),
  ]
  const ops = [
    ...all,
    ...m.guardLevelLeads.map(l => l.operationHint),
    ...(m.unguardedOperations ?? []),
  ]
  assert.ok(
    !ops.some(op => op.includes(`#next-action:${ID_A}`)),
    `ambiguous export name stays unbound: ${ops.join(' | ')}`,
  )
  const purge = m.rolePremises.find(
    p => p.operationHint === `POST /admin/settings#next-action:${ID_C}`,
  )
  assert.ok(purge, 'a unique export name still binds its Phase-0 action id')
  assert.ok(purge.requiredRoles.includes('admin'))
})

test('BH21-01: buildServerActionMap fails closed on distinct ids for one export name, dedupes the same id', () => {
  const map = buildServerActionMap([
    { actionId: ID_A, exportName: 'update', pageRoute: '/' },
    { actionId: ID_B, exportName: 'Update ', pageRoute: '/admin' },
    { actionId: ID_C, exportName: 'archive', pageRoute: '/' },
    { actionId: ID_C.toUpperCase(), exportName: 'archive', pageRoute: '/projects' },
  ])
  assert.equal(map.get('update'), undefined, 'two distinct action ids share `update`: unbound')
  const archive = map.get('archive')
  assert.equal(
    archive?.pageRoute,
    '/projects',
    'same id (case-insensitive): concrete page beats `/`',
  )
  assert.equal(archive?.actionId.toLowerCase(), ID_C)
})

test('BH21-01: bindServerActionsToPolicyLeads leaves colliding lead symbols from distinct files unbound', () => {
  interface Lead {
    readonly file: string
    readonly line: number
    readonly enclosingSymbol: string
    readonly nextActionId?: string
    readonly operationHint: string
    readonly rolePremise: { readonly operationHint: string }
  }
  const lead = (file: string, enclosingSymbol: string): Lead => ({
    file,
    line: 2,
    enclosingSymbol,
    operationHint: `mutation x (${enclosingSymbol})`,
    rolePremise: { operationHint: `mutation x (${enclosingSymbol})` },
  })
  const actions = [
    { actionId: ID_A, exportName: 'update', pageRoute: '/profile' },
    { actionId: ID_C, exportName: 'purgeSettings', pageRoute: '/admin/settings' },
  ]
  const bound = bindServerActionsToPolicyLeads(
    [
      lead('app/a/actions.ts', 'update'),
      lead('app/b/actions.ts', 'update'),
      lead('app/a/actions.ts', 'purgeSettings'),
    ],
    actions,
  )
  assert.equal(bound[0]!.nextActionId, undefined)
  assert.equal(bound[1]!.nextActionId, undefined)
  assert.equal(bound[2]!.nextActionId, ID_C)
  assert.equal(bound[2]!.rolePremise.operationHint, `POST /admin/settings#next-action:${ID_C}`)
  const single = bindServerActionsToPolicyLeads([lead('app/a/actions.ts', 'update')], actions)
  assert.equal(single[0]!.nextActionId, ID_A, 'a single lead for the name still binds')
})

const TRPC_BUILDERS: Files = {
  'src/server/trpc.ts': [
    `export const protectedProcedure = t.procedure.use(enforceUserIsAuthed)`,
    `export const adminProcedure = protectedProcedure.use(({ ctx, next }) => {`,
    `  if (ctx.user.role !== 'ADMIN') throw new TRPCError({ code: 'FORBIDDEN' })`,
    `  return next()`,
    `})`,
  ].join('\n'),
}

test('BH21-02: inline nested tRPC sub-router procedures mount under the parent key', () => {
  const m = modelOf({
    ...TRPC_BUILDERS,
    'src/server/routers/project.ts': [
      `export const projectRouter = createTRPCRouter({`,
      `  update: protectedProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {`,
      `    return ctx.db.project.update({ where: { id: input.id }, data: input })`,
      `  }),`,
      `  settings: createTRPCRouter({`,
      `    update: adminProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {`,
      `      return ctx.db.projectSettings.update({ where: { id: input.id }, data: input })`,
      `    }),`,
      `  }),`,
      `  archive: protectedProcedure.mutation(async ({ ctx }) => ctx.db.project.archive()),`,
      `})`,
    ].join('\n'),
  })
  const outer = 'POST /api/trpc/project.update'
  const inner = 'POST /api/trpc/project.settings.update'
  assert.ok(
    !m.rolePremises.some(p => p.operationHint === outer),
    'outer member procedure carries no admin premise',
  )
  const premise = m.rolePremises.find(
    p => p.kind === 'whitebox_guard_premise' && p.operationHint === inner,
  )
  assert.ok(
    premise,
    `nested admin procedure keyed under its sub-router: ${m.rolePremises.map(p => p.operationHint)}`,
  )
  assert.deepEqual([...premise.requiredRoles], ['admin'])
  assert.ok(m.rules.some(r => r.routeHint === inner))
  assert.ok(!m.rules.some(r => r.routeHint === outer))
  const archive = m.guardLevelLeads.find(l => l.enclosingSymbol === 'archive')
  assert.equal(
    archive?.routeHint,
    'POST /api/trpc/project.archive',
    'siblings after the nested router keep the parent key',
  )
})

const openApiDoc = (descriptionLines: readonly string[]): string =>
  [
    `openapi: 3.0.0`,
    `info:`,
    `  title: Demo`,
    `  version: 1.0.0`,
    `security:`,
    `  - oauth: [admin]`,
    `paths:`,
    `  /public/status:`,
    `    get:`,
    ...descriptionLines,
    `      security: []`,
    `      responses:`,
    `        '200':`,
    `          description: ok`,
    `  /admin/purge:`,
    `    post:`,
    `      summary: purge`,
    `      responses:`,
    `        '200':`,
    `          description: ok`,
  ].join('\n')

for (const [label, lines] of [
  [
    'literal block scalar',
    [
      `      description: |`,
      `        Returns status.`,
      `        security: [admin]`,
      `        - note`,
    ],
  ],
  ['folded strip block scalar', [`      description: >-`, `        Returns`, `          status.`]],
  ['multi-line plain scalar', [`      description: Returns the`, `        current status.`]],
  [
    'list item block scalar',
    [
      `      tags:`,
      `        - |`,
      `          multi`,
      `          line`,
      `        - name: x`,
      `          note: |`,
      `            deeper`,
    ],
  ],
] as const) {
  test(`BH21-03: OpenAPI YAML ${label} keeps the operation-level security override and later paths`, () => {
    const m = modelOf({ 'openapi.yaml': openApiDoc(lines) })
    const ops = m.rolePremises
      .filter(p => p.kind === 'schema_role_annotation')
      .map(p => p.operationHint)
    assert.ok(
      !ops.includes('GET /public/status'),
      `security: [] after the scalar wins: ${ops.join(' | ')}`,
    )
    assert.ok(
      ops.includes('POST /admin/purge'),
      `paths after the scalar are still parsed: ${ops.join(' | ')}`,
    )
  })
}
