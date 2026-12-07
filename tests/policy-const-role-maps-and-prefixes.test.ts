/**
 * Fail-closed constant role maps, framework mount prefixes, `canActivate`-proven guard factories, composed tRPC routers, and
 * the single-walk session policy surface (normalized operation-identity premise binding).
 *
 * Every positive has a clean twin that must yield 0 premises: a map key admitting members, an undefined / ambiguous map, a
 * write-payload filter, a member-capability factory flag, an unproven factory body, an ambiguous mount prefix, and a read
 * whose only premise is a sibling inference.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { buildConstRoleMapIndex } from '../src/server/discovery/audit/policy-const-role-maps.ts'
import { buildMountPrefixResolver } from '../src/server/discovery/audit/policy-framework-prefixes.ts'
import {
  extractPolicyModel,
  privRoles,
  rankRoles,
  ROLE_RANK,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import type { RoleSetTools } from '../src/server/discovery/audit/policy-role-sets.ts'
import { collectTrpcRouterKeys } from '../src/server/discovery/audit/trpc-router-keys.ts'
import {
  attachSessionPolicySurface,
  autoResolvedRolePremises,
} from '../src/server/engine/tools/verify-finding-premises.ts'
import {
  bindsThroughCandidate,
  premiseKeyCandidates,
} from '../src/server/verify/inline/role-premise-projection.ts'

type Files = Readonly<Record<string, string>>

const modelOf = (files: Files): PolicyModel =>
  extractPolicyModel({
    index: {
      files: Object.entries(files).map(([rel, text]) => ({
        rel,
        ext: rel.slice(rel.lastIndexOf('.')),
        text,
      })),
      truncated: false,
      bytesRead: 0,
    },
    env: {},
  })
/** On-disk repo (workspace `package.json` manifests resolve `@scope/lib/server-only/..` imports). */
function diskModelOf(files: Files): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-const-role-maps-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return extractPolicyModel({ repoRoot: root, env: {} })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}
const premiseRoles = (m: PolicyModel, op: string): string[][] =>
  m.rolePremises.filter(p => p.operationHint === op).map(p => [...p.requiredRoles])
const hints = (m: PolicyModel): string[] =>
  [...new Set(m.rolePremises.map(p => p.operationHint))].sort()

/** Role vocabulary probe mirroring the extractor's tools (canonical ladder tokens only). */
const TOOLS: RoleSetTools = {
  rolesInArgs: text =>
    rankRoles(
      (text.match(/[A-Za-z_$][\w$]*/g) ?? [])
        .map(t => t.toLowerCase().replace(/^role_?(?=.)/, ''))
        .filter(t => ROLE_RANK.includes(t)),
    ),
  privRoles,
}

// ---- 1. fail-closed constant role maps -------------------------------------------------------------------------------

const TEAM_MAP = [
  `export const TEAM_ROLE_PERMISSIONS_MAP = {`,
  `  VIEW_TEAM_SETTINGS: [TeamMemberRole.ADMIN, TeamMemberRole.OWNER],`,
  `  MANAGE_TEAM: [TeamMemberRole.ADMIN, TeamMemberRole.OWNER],`,
  `  VIEW_TEAM: [TeamMemberRole.ADMIN, TeamMemberRole.MEMBER],`,
  `  DELETE_TEAM: PRIVILEGED_TEAM_ROLES,`,
  `  SPREAD: [...PRIVILEGED_TEAM_ROLES],`,
  `} as const`,
  `export const PRIVILEGED_TEAM_ROLES = [TeamMemberRole.OWNER] as const`,
].join('\n')
const mapFile = { 'packages/lib/constants/teams.ts': TEAM_MAP }

const service = (filter: string, key = 'where'): Files => ({
  ...mapFile,
  'packages/lib/server-only/team/update-team.ts': [
    `export async function updateTeamService({ teamId, userId, data }: Args) {`,
    `  const team = await prisma.team.findFirst({`,
    `    ${key}: {`,
    `      id: teamId,`,
    `      members: { some: { userId, ${filter} } },`,
    `    },`,
    `  })`,
    `  if (!team) throw new AppError('UNAUTHORIZED')`,
    `  return prisma.team.update({ where: { id: teamId }, data })`,
    `}`,
  ].join('\n'),
  'apps/web/src/server/routers/team.router.ts': [
    `import { updateTeamService } from '@scope/lib/server-only/team/update-team'`,
    `export const teamRouter = router({`,
    `  updateTeam: authenticatedProcedure.input(ZUpdate).mutation(async ({ ctx, input }) => {`,
    `    return updateTeamService({ teamId: input.teamId, userId: ctx.user.id, data: input.data })`,
    `  }),`,
    `})`,
  ].join('\n'),
  'package.json': JSON.stringify({ workspaces: ['apps/*', 'packages/*'] }),
  'apps/web/package.json': JSON.stringify({ name: 'web' }),
  'packages/lib/package.json': JSON.stringify({ name: '@scope/lib' }),
})
const TEAM_OP = 'POST /api/trpc/team.updateTeam'

test('const map index: unique all-privileged entries resolve; member / undefined / ambiguous / spread entries fail closed', () => {
  const idx = buildConstRoleMapIndex([{ rel: 'a.ts', text: TEAM_MAP }], TOOLS)
  assert.deepEqual(idx.lookup('TEAM_ROLE_PERMISSIONS_MAP', 'MANAGE_TEAM')?.roles, [
    'owner',
    'admin',
  ])
  assert.deepEqual(
    idx.lookup('TEAM_ROLE_PERMISSIONS_MAP', 'VIEW_TEAM_SETTINGS')?.roles,
    ['owner', 'admin'],
    'key names never decide',
  )
  assert.equal(
    idx.lookup('TEAM_ROLE_PERMISSIONS_MAP', 'VIEW_TEAM'),
    null,
    'a member entry vetoes the whole set',
  )
  assert.deepEqual(
    idx.lookup('TEAM_ROLE_PERMISSIONS_MAP', 'DELETE_TEAM')?.roles,
    ['owner'],
    'one hop to a const array',
  )
  assert.deepEqual(idx.lookup('PRIVILEGED_TEAM_ROLES')?.roles, ['owner'], 'bare const array')
  assert.equal(idx.lookup('TEAM_ROLE_PERMISSIONS_MAP', 'SPREAD'), null, 'spread entries are opaque')
  assert.equal(idx.lookup('TEAM_ROLE_PERMISSIONS_MAP', 'MISSING'), null)
  assert.equal(
    idx.lookup('UNDEFINED_MAP', 'MANAGE_TEAM'),
    null,
    'an undefined map never defaults to admin',
  )
  const twice = buildConstRoleMapIndex(
    [
      { rel: 'a.ts', text: TEAM_MAP },
      {
        rel: 'b.ts',
        text: `const TEAM_ROLE_PERMISSIONS_MAP = { MANAGE_TEAM: [TeamMemberRole.MEMBER] }`,
      },
    ],
    TOOLS,
  )
  assert.equal(
    twice.lookup('TEAM_ROLE_PERMISSIONS_MAP', 'MANAGE_TEAM'),
    null,
    'two repo definitions: ambiguous',
  )
})

test('P: camelCase `teamRole: { in: MAP[K] }` filter in a server-only service binds the calling tRPC procedure', () => {
  for (const key of [`'MANAGE_TEAM'`, `'VIEW_TEAM_SETTINGS'`]) {
    const m = diskModelOf(service(`teamRole: { in: TEAM_ROLE_PERMISSIONS_MAP[${key}] }`))
    assert.deepEqual(premiseRoles(m, TEAM_OP), [['owner', 'admin']], key)
  }
  const viaArray = diskModelOf(service(`organisationRole: { in: PRIVILEGED_TEAM_ROLES }`))
  assert.deepEqual(premiseRoles(viaArray, TEAM_OP), [['owner']])
})

test('P: filter key and tested-expression NAMES never decide; a filter of any size binds structurally', () => {
  // A neutral key over a structurally resolved all-privileged constant binds like `teamRole:`.
  const neutral = diskModelOf(service(`tier: { in: TEAM_ROLE_PERMISSIONS_MAP['MANAGE_TEAM'] }`))
  assert.deepEqual(premiseRoles(neutral, TEAM_OP), [['owner', 'admin']])
  // > 4096 chars of sibling filter entries between `where: {` and the key: no char-window cliff.
  const wide = Array.from({ length: 200 }, (_, i) => `field${i}: { not: null },`).join(' ')
  const big = diskModelOf(
    service(`${wide} teamRole: { in: TEAM_ROLE_PERMISSIONS_MAP['MANAGE_TEAM'] }`),
  )
  assert.ok(wide.length > 4096)
  assert.deepEqual(
    premiseRoles(big, TEAM_OP),
    [['owner', 'admin']],
    'a large where filter still binds',
  )
  const bigPayload = diskModelOf(
    service(`${wide} teamRole: { in: TEAM_ROLE_PERMISSIONS_MAP['MANAGE_TEAM'] }`, 'data'),
  )
  assert.deepEqual(premiseRoles(bigPayload, TEAM_OP), [], 'a large write payload is never a filter')
  // A role-ish key over an unresolved constant never binds by its name.
  const unresolved = diskModelOf(service(`memberRoles: { in: UNKNOWN_ROLE_SET }`))
  assert.deepEqual(premiseRoles(unresolved, TEAM_OP), [])
})

test('N: member-admitting, undefined, or write-payload map filters mint no premise (0 FP)', () => {
  for (const filter of [
    `teamRole: { in: TEAM_ROLE_PERMISSIONS_MAP['VIEW_TEAM'] }`,
    `teamRole: { in: UNDEFINED_PERMISSIONS_MAP['MANAGE_TEAM'] }`,
    `teamRole: { in: TEAM_ROLE_PERMISSIONS_MAP['SPREAD'] }`,
  ]) {
    assert.deepEqual(premiseRoles(diskModelOf(service(filter)), TEAM_OP), [], filter)
  }
  const payload = diskModelOf(
    service(`teamRole: { in: TEAM_ROLE_PERMISSIONS_MAP['MANAGE_TEAM'] }`, 'data'),
  )
  assert.deepEqual(premiseRoles(payload, TEAM_OP), [], 'a write payload is never a filter')
})

const includesAction = (key: string, deny: string): Files => ({
  ...mapFile,
  'apps/web/src/app/settings/actions.ts': [
    `'use server'`,
    `export async function deleteTeamAction(input: Input) {`,
    `  const member = await getMembership(input.teamId)`,
    `  if (!TEAM_ROLE_PERMISSIONS_MAP['${key}'].includes(member.role)) ${deny}`,
    `  return removeTeam(input.teamId)`,
    `}`,
  ].join('\n'),
})

test('P / N: `MAP[K].includes(x.role)` guards only with an all-privileged entry and an authorization deny', () => {
  const guarded = modelOf(includesAction('MANAGE_TEAM', `throw new ForbiddenError('forbidden')`))
  const roles = guarded.rolePremises
    .filter(p => p.operationHint.includes('deleteTeamAction'))
    .map(p => [...p.requiredRoles])
  assert.deepEqual(roles, [['owner', 'admin']])
  // The tested expression's name never decides: a structurally resolved constant set binds over any operand.
  const files = includesAction('MANAGE_TEAM', `throw new ForbiddenError('forbidden')`)
  const rel = 'apps/web/src/app/settings/actions.ts'
  const neutral = modelOf({ ...files, [rel]: files[rel]!.replace('member.role)', 'member.kind)') })
  assert.deepEqual(
    neutral.rolePremises
      .filter(p => p.operationHint.includes('deleteTeamAction'))
      .map(p => [...p.requiredRoles]),
    [['owner', 'admin']],
  )
  const unresolved = modelOf({
    ...files,
    [rel]: files[rel]!.replace(`TEAM_ROLE_PERMISSIONS_MAP['MANAGE_TEAM']`, 'ADMIN_ROLES'),
  })
  assert.equal(
    unresolved.rolePremises.filter(p => p.operationHint.includes('deleteTeamAction')).length,
    0,
    'an undefined constant named like a role set never binds',
  )
  for (const [key, deny] of [
    ['VIEW_TEAM', `throw new ForbiddenError('forbidden')`],
    ['MANAGE_TEAM', `throw new ValidationError('bad input')`],
  ] as const) {
    const m = modelOf(includesAction(key, deny))
    assert.equal(
      m.rolePremises.filter(p => p.operationHint.includes('deleteTeamAction')).length,
      0,
      `${key} / ${deny}`,
    )
  }
})

// ---- 2. framework mount prefixes + canActivate-proven guard factories ------------------------------------------------

const ACCESS_POLICY_GUARD = `
export const AccessPolicyGuard = (policy: AccessPolicy): Type<CanActivate> => {
  class AccessPolicyMixin implements CanActivate {
    async canActivate(context: ExecutionContext): Promise<boolean> {
      const ok = await this.permissions.hasAll(context, policy.requiredPermissionFlags)
      if (!ok) throw new ForbiddenException()
      return true
    }
  }
  return mixin(AccessPolicyMixin)
}`
const SETTINGS_GUARD = `
export const SettingsPermissionGuard = (flag: PermissionFlagType): Type<CanActivate> => {
  class SettingsPermissionMixin implements CanActivate {
    async canActivate(context: ExecutionContext): Promise<boolean> {
      if (!(await this.permissions.userHasWorkspaceSettingPermission(context, flag))) throw new ForbiddenException()
      return true
    }
  }
  return mixin(SettingsPermissionMixin)
}`
const controller = (guard: string): string => `
@Controller('metadata/views')
export class ViewsController {
  @UseGuards(${guard})
  @Patch(':id')
  async update(@Param('id') id: string, @Body() body: UpdateViewInput) {
    return this.views.update(id, body)
  }
}`
const POLICY = `AccessPolicyGuard({
    authPrincipals: { userSession: true, apiKey: false },
    requiredPermissionFlags: [PermissionFlagType.SECURITY],
  })`
const nestApp = (guard: string, main: string, extra: Files = {}): Files => ({
  'packages/server/src/main.ts': main,
  'packages/server/src/views/views.controller.ts': controller(guard),
  'packages/server/src/guards/access-policy.guard.ts': ACCESS_POLICY_GUARD,
  'packages/server/src/guards/settings-permission.guard.ts': SETTINGS_GUARD,
  ...extra,
})
const MAIN = `const app = await NestFactory.create(AppModule)\napp.setGlobalPrefix('rest')\nawait app.listen(3000)`

test("setGlobalPrefix('rest') binds @Controller('metadata/views') onto PATCH /rest/metadata/views/:id", () => {
  const m = modelOf(nestApp(POLICY, MAIN))
  const p = m.rolePremises.find(x => x.operationHint === 'PATCH /rest/metadata/views/:id')
  assert.ok(p, `expected a mounted premise, got ${JSON.stringify(hints(m))}`)
  assert.deepEqual([...p.requiredRoles], ['admin'])
  assert.match(
    p.evidenceSummary,
    /principals userSession$/,
    'authPrincipals metadata rides along (false entries dropped)',
  )
  const bare = m.rolePremises.filter(
    x => x.kind === 'schema_role_annotation' && x.operationHint === 'PATCH /metadata/views/:id',
  )
  assert.equal(bare.length, 0, 'the policy premise is keyed on the mounted wire route only')
})

test('ambiguous / excluded mount prefixes fail closed or keep the bare route', () => {
  const twoPrefixes = `${MAIN}\napp.setGlobalPrefix('api')`
  const ambiguous = hints(modelOf(nestApp(POLICY, twoPrefixes)))
  assert.ok(
    !ambiguous.some(h => /^PATCH \/(?:rest|api)\//.test(h)),
    `two prefixes for one app bind no mounted key: ${ambiguous}`,
  )
  const resolver = buildMountPrefixResolver([
    {
      rel: 'packages/server/src/main.ts',
      text: `app.setGlobalPrefix('rest', { exclude: ['health', 'auth/(.*)'] })`,
    },
    { rel: 'packages/other/src/main.ts', text: `app.setGlobalPrefix(prefixFromEnv())` },
    {
      rel: 'packages/server/src/app.module.ts',
      text: `RouterModule.register([{ path: 'admin', module: AdminModule, children: [{ path: 'billing', module: BillingModule }] }])`,
    },
    {
      rel: 'packages/server/src/admin/admin.module.ts',
      text: `@Module({ controllers: [AdminController] })\nexport class AdminModule {}`,
    },
  ])
  assert.equal(
    resolver(
      'packages/server/src/views/views.controller.ts',
      'ViewsController',
      'metadata/views/:id',
    ),
    'rest',
  )
  assert.equal(
    resolver('packages/server/src/health.controller.ts', 'HealthController', 'health'),
    '',
    'excluded path',
  )
  assert.equal(
    resolver('packages/server/src/auth.controller.ts', 'AuthController', 'auth/login'),
    '',
    'wildcard exclude',
  )
  assert.equal(
    resolver('packages/server/src/admin/admin.controller.ts', 'AdminController', 'users'),
    'rest/admin',
  )
  assert.equal(
    resolver('packages/other/src/x.controller.ts', 'XController', 'x'),
    undefined,
    'dynamic prefix: fail closed',
  )
  assert.deepEqual([...resolver.prefixes].sort(), [
    'admin',
    'admin/billing',
    'rest',
    'rest/admin',
    'rest/admin/billing',
  ])
})

/** Repo role presets: the member role is granted VIEWS, the admin role WORKSPACE (attribution by sibling label / key). */
const PRESETS = {
  'packages/server/src/roles/standard-roles.ts': `
export const STANDARD_ROLES = [
  { label: 'Member', permissionFlags: [PermissionFlagType.VIEWS] },
  { label: 'Admin', permissionFlags: [PermissionFlagType.WORKSPACE, PermissionFlagType.VIEWS] },
]
export const BY_ROLE = { [WorkspaceRole.OWNER]: [PermissionFlagType.WORKSPACE] }`,
}

test('canActivate-proven factory binds the mounted key; member-granted flags and unproven bodies never do', () => {
  const proven = modelOf(
    nestApp('SettingsPermissionGuard(PermissionFlagType.WORKSPACE)', MAIN, PRESETS),
  )
  assert.deepEqual(premiseRoles(proven, 'PATCH /rest/metadata/views/:id'), [['admin']])
  const capability = modelOf(
    nestApp('SettingsPermissionGuard(PermissionFlagType.VIEWS)', MAIN, PRESETS),
  )
  assert.equal(
    capability.rolePremises.length,
    0,
    'a flag a repo preset grants to the member role never implies admin',
  )
  const unattributed = modelOf(
    nestApp('SettingsPermissionGuard(PermissionFlagType.WORKSPACE)', MAIN, {
      'packages/server/src/flags.ts': 'export const SHOWN_FLAGS = [PermissionFlagType.WORKSPACE]',
    }),
  )
  assert.equal(
    unattributed.rolePremises.length,
    0,
    'an unattributed listing is no proof of admin exclusivity',
  )
  const files = nestApp('SettingsPermissionGuard(PermissionFlagType.WORKSPACE)', MAIN)
  const { ['packages/server/src/guards/settings-permission.guard.ts']: _body, ...unproven } = files
  assert.equal(
    modelOf(unproven).rolePremises.length,
    0,
    'no canActivate body on disk: no premise (C6-P1)',
  )
})

test('@Module -> controller mapping is AST-based: long decorator / comment runs bind, dynamic or split modules fail closed', () => {
  const noise = Array.from(
    { length: 12 },
    (_, i) => `/* module note ${i}: wiring kept for docs */`,
  ).join('\n')
  const longModule = [
    `@Module({ controllers: [AdminController] })`,
    noise,
    `@SetMetadata('scope', 'internal-admin-surface-for-operations')`,
    `// trailing comment between the decorator stack and the class keyword`,
    `export class AdminModule {}`,
  ].join('\n')
  assert.ok(longModule.indexOf('export class') - longModule.indexOf(')') > 500)
  const base = [
    { rel: 'packages/server/src/main.ts', text: `app.setGlobalPrefix('rest')` },
    {
      rel: 'packages/server/src/app.module.ts',
      text: `RouterModule.register([{ path: 'admin', module: AdminModule }])`,
    },
    { rel: 'packages/server/src/admin/admin.module.ts', text: longModule },
  ]
  const ctrl = (r: ReturnType<typeof buildMountPrefixResolver>): string | undefined =>
    r('packages/server/src/admin/admin.controller.ts', 'AdminController', 'users')
  assert.equal(
    ctrl(buildMountPrefixResolver(base)),
    'rest/admin',
    '>500 chars of decorators / comments',
  )
  const dynamic = buildMountPrefixResolver([
    ...base,
    {
      rel: 'packages/server/src/x.module.ts',
      text: `@Module(buildModuleOptions())\nexport class XModule {}`,
    },
  ])
  assert.equal(ctrl(dynamic), undefined, 'a dynamic @Module hides its controllers: fail closed')
  const split = buildMountPrefixResolver([
    ...base,
    {
      rel: 'packages/server/src/legacy.module.ts',
      text: `@Module({ controllers: [AdminController] })\nexport class LegacyModule {}`,
    },
  ])
  assert.equal(ctrl(split), undefined, 'one controller under two mounts is ambiguous')
})

// ---- 3. composed tRPC routers ----------------------------------------------------------------------------------------

test('tRPC keys: export default router, mergeRouters, aliased imports and barrel re-exports compose dotted paths', () => {
  const keys = collectTrpcRouterKeys([
    {
      rel: 'src/routers/envelope/get.ts',
      text: `export const getEnvelopeRoute = authedProcedure.query(() => 1)`,
    },
    {
      rel: 'src/routers/envelope/router.ts',
      text: `import { getEnvelopeRoute } from './get'\nexport default router({ get: getEnvelopeRoute })`,
    },
    {
      rel: 'src/routers/team/router.ts',
      text: `import { deleteTeamRoute as remove } from './delete'\nexport const teamRouter = router({ remove })`,
    },
    {
      rel: 'src/routers/index.ts',
      text: `export { default as envelopeRouter } from './envelope/router'`,
    },
    { rel: 'src/routers/misc.ts', text: `export const miscRouter = router({ ping: pingRoute })` },
    {
      rel: 'src/routers/app.ts',
      text: [
        `import { envelopeRouter } from './index'`,
        `import { teamRouter as team } from './team/router'`,
        `import { miscRouter } from './misc'`,
        `const nested = router({ envelope: envelopeRouter, team })`,
        `export const appRouter = mergeRouters(nested, miscRouter)`,
      ].join('\n'),
    },
  ])
  assert.equal(keys.get('getEnvelopeRoute'), 'envelope.get')
  assert.equal(keys.get('deleteTeamRoute'), 'team.remove')
  assert.equal(keys.get('pingRoute'), 'ping', 'merged children keep the parent prefix')
})

// ---- 4. normalized operation identity + single-walk session surface --------------------------------------------------

test('premise key candidates: tRPC method twin and known mount prefixes only; reads never bind a sibling inference', () => {
  assert.deepEqual(premiseKeyCandidates('GET /api/trpc/team.get'), [
    'GET /api/trpc/team.get',
    'POST /api/trpc/team.get',
  ])
  assert.deepEqual(premiseKeyCandidates('PATCH /rest/metadata/views/:id', ['rest', 'api']), [
    'PATCH /rest/metadata/views/:id',
    'PATCH /metadata/views/:id',
  ])
  assert.deepEqual(
    premiseKeyCandidates('PATCH /restore/x', ['rest']),
    ['PATCH /restore/x'],
    'whole segments only',
  )
  assert.equal(bindsThroughCandidate('sibling_handler_premise', true), false)
  assert.equal(bindsThroughCandidate('whitebox_guard_premise', true), true)
  assert.equal(bindsThroughCandidate('sibling_handler_premise', false), true)
})

test('verify_finding reuses the attached session policy model (duplicate_walk == 0) and binds the mounted wire key', () => {
  // The repo root does not exist on disk: any second (fallback) walk would find nothing, so a premise proves reuse.
  const repoRoot = '/nonexistent/kovo-session-policy-root'
  const nestFiles = nestApp(
    'SettingsPermissionGuard(PermissionFlagType.WORKSPACE)',
    `const app = await NestFactory.create(AppModule)`,
  )
  const policyModel = modelOf(nestFiles) // unmounted: the extractor keys `PATCH /metadata/views/:id`
  assert.equal(
    autoResolvedRolePremises(repoRoot, 'PATCH /rest/metadata/views/:id').premises.length,
    0,
    'no session: fallback walk',
  )
  const detach = attachSessionPolicySurface(repoRoot, { policyModel, mountPrefixes: ['rest'] })
  try {
    const exact = autoResolvedRolePremises(repoRoot, 'PATCH /metadata/views/:id')
    assert.ok(exact.premises.length > 0, 'exact key resolves from the attached model (no re-walk)')
    const mounted = autoResolvedRolePremises(repoRoot, 'PATCH /rest/metadata/views/:id')
    assert.ok(mounted.premises.length > 0, 'mounted probe key binds the controller premise')
    assert.ok(
      mounted.premises.every(p => p.operationKey === 'PATCH /rest/metadata/views/:id'),
      're-keyed to the probe',
    )
    assert.equal(
      autoResolvedRolePremises(repoRoot, 'PATCH /other/metadata/views/:id').premises.length,
      0,
      'unknown mount',
    )
  } finally {
    detach()
  }
  assert.equal(
    autoResolvedRolePremises(repoRoot, 'PATCH /metadata/views/:id').premises.length,
    0,
    'detached on release',
  )
})
