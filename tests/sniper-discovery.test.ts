/**
 * Framework route discovery: dynamic App Router `[param]` page materialization, full Next.js chunk-map harvest,
 * chained safe-action schema wrappers, canonical operation route identity (GraphQL / metadata plane / Next-Action),
 * NestJS GraphQL mount resolution, and structural (target-noun-free) policy guard grammar.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { extractNestGraphqlResolvers } from '../src/server/discovery/graph/nest-graphql-resolvers.ts'
import {
  discoverAppRouterPageSeeds,
  extractNextChunkMapUrls,
  materializeAppRouterRoute,
  NextServerActionLedger,
} from '../src/server/discovery/nextjs-server-actions.ts'
import { rankAndClusterAstRoutes } from '../src/server/discovery/providers/phase0-recon.ts'
import {
  API_PLANE_PATH_RE,
  STANDARD_GRAPHQL_MOUNTS,
  graphqlSeedMounts,
  looksLikeGraphqlResponse,
  noteDeclaredGraphqlMount,
} from '../src/server/discovery/providers/phase0/json-harvest.ts'
import { routeKey } from '../src/server/discovery/providers/phase0/route-ranking.ts'
import { sdlRootOperationTemplates } from '../src/server/discovery/providers/phase0/static-routes.ts'
import type { StaticExtractedRoute } from '../src/server/discovery/providers/phase0/types.ts'
import {
  extractNextChunkUrlsFromHtml,
  extractServerActionParamShapesFromRepo,
  hydrateServerActionBody,
  inferPagePathFromChunkUrl,
  MAX_NEXT_CHUNK_FETCHES,
  planNextChunkFetches,
  resolveNextActionPagePath,
} from '../src/server/engine/next-action-hydrate.ts'
import type { PersonaObjectEntry } from '../src/server/engine/persona-object-ledger.ts'
import {
  DISCOVERY_PARSE_CEILINGS,
  resolveNextChunkFetchBudget,
} from '../src/server/run-safety-budgets.ts'

type Files = Record<string, string>
function withRepo<T>(files: Files, fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'kovo-route-discovery-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const entry = (fieldName: string, entityKind: string, resourceId: string): PersonaObjectEntry =>
  ({ fieldName, entityKind, resourceId, tenant: 'victim' }) as unknown as PersonaObjectEntry

const SCOPED_ACTIONS = [
  `'use server'`,
  `import { z } from 'zod'`,
  `import { authActionClient } from '@/lib/safe-action'`,
  `export const rotateScopeKeyAction = authActionClient`,
  `  .metadata({ name: 'rotate-scope-key', rules: ['a', 'b'] })`,
  `  .schema(`,
  `    z.object({`,
  `      scopeAlphaId: z.string(),`,
  `      label: z.string(),`,
  `    }),`,
  `  )`,
  `  .action(async ({ parsedInput }) => parsedInput)`,
].join('\n')

test('dynamic [param] App Router page: repo seed keeps the template and materializes from authenticated URLs / ids', async () => {
  await withRepo(
    {
      'app/[scopeAlphaId]/settings/page.tsx': `import { rotateScopeKeyAction } from './actions'\nexport default function P() { return <form action={rotateScopeKeyAction} /> }`,
      'app/[scopeAlphaId]/settings/actions.ts': SCOPED_ACTIONS,
      'app/dashboard/page.tsx': `export default function D() { return null }`,
      'app/[[...catchAll]]/page.tsx': `export default function C() { return null }`,
    },
    async root => {
      const seeds = discoverAppRouterPageSeeds(root)
        .map(s => s.route)
        .sort()
      assert.deepEqual(seeds, ['/:scopeAlphaId/settings', '/dashboard'])

      assert.equal(
        materializeAppRouterRoute('/:scopeAlphaId/settings', {
          concreteUrls: ['/sa-77/overview?tab=1'],
        }),
        '/sa-77/settings',
      )
      assert.equal(
        materializeAppRouterRoute('/[scopeAlphaId]/settings', {
          ids: [entry('scopeAlphaId', 'scopeAlpha', 'sa-9')],
        }),
        '/sa-9/settings',
      )
      assert.equal(
        materializeAppRouterRoute('/:scopeAlphaId/settings', {
          ids: [entry('unrelatedId', 'unrelated', 'x')],
        }),
        undefined,
      )
      assert.equal(materializeAppRouterRoute('/static/page', {}), '/static/page')

      // Pass 1 visits the static page; its authenticated redirect target materializes the [param] page in pass 2.
      const visited: string[] = []
      const ledger = new NextServerActionLedger()
      const n = await ledger.visitPageSeeds({
        origin: 'http://app.test',
        origins: ['http://app.test'],
        reposDir: root,
        scripts: ['/_next/static/chunks/main-app.js'],
        links: [],
        shouldStop: () => false,
        visit: async route => {
          visited.push(route)
          return route === '/dashboard' ? ['/sa-1/overview'] : []
        },
      })
      assert.equal(n, 2)
      assert.deepEqual(visited, ['/dashboard', '/sa-1/settings'])
    },
  )
})

test('dynamic [param] actions.ts: chained .metadata().schema() wrapper parses, page template binds persona ids, body hydrates', () => {
  withRepo({ 'app/[scopeAlphaId]/settings/actions.ts': SCOPED_ACTIONS }, root => {
    const shape = extractServerActionParamShapesFromRepo(root).find(
      s => s.actionName === 'rotateScopeKeyAction',
    )
    assert.ok(shape, 'multi-line chained safe-action wrapper is parsed')
    assert.deepEqual(shape.paramNames, ['scopeAlphaId', 'label'])
    assert.deepEqual(
      shape.fkFields,
      ['scopeAlphaId'],
      'structural <entity>Id field is a foreign key without any noun table',
    )
    assert.equal(
      shape.inferredPagePath,
      undefined,
      'the [param] segment is never silently dropped into a wrong static page',
    )
    assert.equal(shape.inferredPageTemplate, '/:scopeAlphaId/settings')

    const victim = [entry('scopeAlphaId', 'scopeAlpha', 'sa-victim')]
    assert.equal(resolveNextActionPagePath({}, shape, [], victim), '/sa-victim/settings')
    assert.equal(
      resolveNextActionPagePath({ pagePath: '/:scopeAlphaId/settings' }, shape, [], victim),
      '/sa-victim/settings',
    )
    assert.equal(
      resolveNextActionPagePath({}, shape, [], []),
      '/',
      'an unbound template is never POSTed',
    )
    const body = hydrateServerActionBody(shape, victim, [], { canary: 'kovo_canary_1' })
    assert.equal(body.secondaryFkField, 'scopeAlphaId')
    assert.equal(body.victimFkId, 'sa-victim')
  })
})

test('Next.js chunk discovery: > 12 app chunks, webpack runtime + build-manifest + flight chunk maps, dynamic chunk page', () => {
  const origin = 'http://app.test'
  const html = Array.from(
    { length: 30 },
    (_, i) => `<script src="/_next/static/chunks/app/r${i}/page-${i}.js"></script>`,
  ).join('')
  const urls = extractNextChunkUrlsFromHtml(html, origin)
  assert.equal(urls.length, 30)
  assert.ok(MAX_NEXT_CHUNK_FETCHES > 12)
  assert.equal(resolveNextChunkFetchBudget(300), 300, 'budget scales to the discovered chunk map')
  assert.ok(resolveNextChunkFetchBudget(1_000_000) < 1_000_000, 'finite DoS ceiling')
  const notes: Array<[string, number, number]> = []
  const scanCap = DISCOVERY_PARSE_CEILINGS.nextHtmlChunkScanChars
  extractNextChunkUrlsFromHtml(`${html}${' '.repeat(scanCap)}`, origin, (c, cap, n) =>
    notes.push([c, cap, n]),
  )
  assert.deepEqual(
    notes.map(n => n[0]),
    ['next_html_chunk_scan'],
    'HTML scan ceiling hits emit structured truncation telemetry',
  )
  const pages = Array.from({ length: Math.ceil(MAX_NEXT_CHUNK_FETCHES / 30) + 1 }, (_, i) => ({
    origin: `http://p${i}.test`,
    html: html.replaceAll('/_next/', `http://p${i}.test/_next/`),
  }))
  const runNotes: string[] = []
  const plan = planNextChunkFetches([...pages, pages[0]!], c => runNotes.push(c))
  assert.equal(plan.length, MAX_NEXT_CHUNK_FETCHES, 'run-level chunk ceiling bounds the fetch plan')
  assert.deepEqual(runNotes, ['next_chunk_fetches_per_run'])

  const ids = Array.from({ length: 20 }, (_, i) => 100 + i)
  const hashes = ids.map(id => `${id}:"${(id * 7919).toString(16).padStart(8, 'a')}"`).join(',')
  const runtime = `r.u=function(e){return"static/chunks/"+(({105:"app/[scopeAlphaId]/settings/page"})[e]||e)+"-"+{${hashes}}[e]+".js"}`
  const fromRuntime = extractNextChunkMapUrls(runtime)
  assert.equal(fromRuntime.length, 20)
  assert.ok(
    fromRuntime.includes(
      `/_next/static/chunks/app/[scopeAlphaId]/settings/page-${(105 * 7919).toString(16).padStart(8, 'a')}.js`,
    ),
  )
  assert.ok(
    fromRuntime.includes(
      `/_next/static/chunks/100-${(100 * 7919).toString(16).padStart(8, 'a')}.js`,
    ),
  )

  const manifest = `self.__BUILD_MANIFEST={"/x":["static/chunks/pages/x-abc123.js"]};self.__next_f.push([1,"[\\"static/chunks/app/y/page-def456.js\\"]"])`
  assert.deepEqual(extractNextChunkMapUrls(manifest).sort(), [
    '/_next/static/chunks/app/y/page-def456.js',
    '/_next/static/chunks/pages/x-abc123.js',
  ])
  assert.deepEqual(extractNextChunkMapUrls('"static/chunks/../../etc.js"'), [])

  // Ceiling hits are reported as structured truncation telemetry, never dropped silently.
  const { nextChunkMapUrlsPerBody } = DISCOVERY_PARSE_CEILINGS
  const truncations: Array<[string, number, number]> = []
  const huge = Array.from(
    { length: nextChunkMapUrlsPerBody + 5 },
    (_, i) => `"static/chunks/c${i}.js"`,
  ).join(',')
  const capped = extractNextChunkMapUrls(huge, (c, cap, observed) =>
    truncations.push([c, cap, observed]),
  )
  assert.equal(capped.length, nextChunkMapUrlsPerBody)
  assert.deepEqual(truncations, [
    ['next_chunk_map_urls', nextChunkMapUrlsPerBody, nextChunkMapUrlsPerBody + 1],
  ])
  const quiet: string[] = []
  extractNextChunkMapUrls(manifest, c => quiet.push(c))
  assert.deepEqual(quiet, [])

  // One webpack id->hash literal larger than its registered entry ceiling is reported, not clipped silently.
  const { nextChunkMapLiteralEntries } = DISCOVERY_PARSE_CEILINGS
  const hashLiteral = Array.from(
    { length: nextChunkMapLiteralEntries + 3 },
    (_, i) => `${i}:"${(0xabc000 + i).toString(16)}"`,
  ).join(',')
  const literalRuntime = `e.u=e=>"static/chunks/"+e+"."+{${hashLiteral}}[e]+".js"`
  const literalCaps: Array<[string, number, number]> = []
  const fromLiteral = extractNextChunkMapUrls(literalRuntime, (c, cap, observed) =>
    literalCaps.push([c, cap, observed]),
  )
  assert.equal(fromLiteral.length, Math.min(nextChunkMapLiteralEntries, nextChunkMapUrlsPerBody))
  assert.ok(
    literalCaps.some(
      ([c, cap, observed]) =>
        c === 'next_chunk_map_literal_entries' &&
        cap === nextChunkMapLiteralEntries &&
        observed === nextChunkMapLiteralEntries + 3,
    ),
  )

  assert.equal(
    inferPagePathFromChunkUrl('/_next/static/chunks/app/[scopeAlphaId]/settings/page-1.js'),
    null,
  )
  assert.equal(
    inferPagePathFromChunkUrl('/_next/static/chunks/app/(g)/billing/page-1.js'),
    '/billing',
  )
})

const route = (method: string, pathTemplate: string): StaticExtractedRoute => ({
  method,
  pathTemplate,
  framework: 'graphql',
  authRequirement: null,
  ownershipGuard: null,
  sinkKinds: [],
  riskScore: 50,
  params: [],
  codeLocation: { repo: 'r', file: 'f.ts', startLine: 1, endLine: 1 },
})

test('canonical operation identity: distinct GraphQL ops (incl. metadata plane) and Next-Actions never collapse', () => {
  const routes = [
    route('POST', '/graphql#gql:query:OpA'),
    route('POST', '/gql-meta#gql:query:OpB'),
    route('POST', '/api/graphql#gql:mutation:opC'),
    route('POST', '/api/graphql#gql:mutation:opD'),
    route('POST', '/metadata#gql:mutation:opE'),
    route('POST', '/app/settings#next-action:aaaa'),
    route('POST', '/app/settings#next-action:bbbb'),
    route('POST', '/app/settings'),
  ]
  const keys = routes.map(routeKey)
  assert.equal(new Set(keys).size, routes.length)
  assert.equal(
    routeKey(route('GET', '/rest/items/:id')),
    'GET /rest/items/:id',
    'REST keys stay byte-identical',
  )
  const plan = rankAndClusterAstRoutes({ routes, maxRepresentativesPerCluster: 1 })
  assert.deepEqual(
    plan.probeSubset.map(routeKey).sort(),
    [...keys].sort(),
    'every multiplexed operation is probed',
  )

  // Non-standard GraphQL mounts are derived per origin from declared operation routes, never hardcoded.
  assert.deepEqual([...STANDARD_GRAPHQL_MOUNTS], ['/graphql', '/api/graphql'])
  const mounts = new Map<string, Set<string>>()
  for (const r of routes) noteDeclaredGraphqlMount(mounts, 'http://a.test', r.pathTemplate)
  noteDeclaredGraphqlMount(mounts, 'http://b.test', '/rest/items/:id')
  assert.deepEqual([...graphqlSeedMounts(mounts, 'http://a.test')].sort(), [
    '/api/graphql',
    '/gql-meta',
    '/graphql',
    '/metadata',
  ])
  assert.deepEqual([...graphqlSeedMounts(mounts, 'http://b.test')].sort(), [
    '/api/graphql',
    '/graphql',
  ])
  assert.ok(API_PLANE_PATH_RE.test('/graphql/x') && !API_PLANE_PATH_RE.test('/metadata/objects'))
  assert.ok(
    looksLikeGraphqlResponse({
      status: 400,
      mediaType: 'application/json',
      body: '{"errors":[{"message":"x"}]}',
    }),
  )
  assert.ok(
    !looksLikeGraphqlResponse({
      status: 200,
      mediaType: 'text/html',
      body: '<html>graphql</html>',
    }),
  )
  assert.ok(
    !looksLikeGraphqlResponse({
      status: 200,
      mediaType: 'application/json',
      body: '{"version":"1"}',
    }),
  )

  assert.deepEqual(
    sdlRootOperationTemplates(
      '"""doc"""\ntype Query {\n  me: User\n  items(\n    first: Int\n  ): [Item]\n}\nextend type Mutation { rotateKey(id: ID!): Boolean # c\n}',
      '/graphql',
    ),
    ['/graphql#gql:query:me', '/graphql#gql:query:items', '/graphql#gql:mutation:rotateKey'],
  )
})

function nestCtx(content: string) {
  const routes: Array<{ path: string; guards: string[] }> = []
  const warnings: string[] = []
  const braceOpens: number[] = []
  for (let i = 0; i < content.length; i += 1) if (content[i] === '{') braceOpens.push(i)
  const ctx = {
    delimiters: { braceOpens },
    lineAt: (index: number) => content.slice(0, index).split('\n').length,
    findBraceClose: (open: number) => {
      let depth = 0
      for (let i = open; i < content.length; i += 1) {
        if (content[i] === '{') depth += 1
        else if (content[i] === '}' && --depth === 0) return i
      }
      return -1
    },
    routesRemaining: () => true,
    consumeMatchAttempt: () => true,
    addRoute: (r: { path: string; guards: string[] }) => {
      routes.push(r)
      return true
    },
    addWarning: (msg: string) => {
      warnings.push(msg)
    },
  }
  return { ctx, routes, warnings }
}

test('NestJS GraphQL: GraphQLModule.forRoot({ path }) mount replaces the hardcoded /graphql endpoint', () => {
  const resolver = [
    `import { Mutation, Query, Resolver } from '@nestjs/graphql'`,
    `@Resolver()`,
    `export class ScopeResolver {`,
    `  @Query(() => Boolean)`,
    `  async scopeInfo() { return true }`,
    `  @Mutation(() => Boolean)`,
    `  async rotateScopeKey() { return true }`,
    `}`,
  ].join('\n')
  const module = [
    `@Module({ imports: [GraphQLModule.forRoot<ApolloDriverConfig>({`,
    `  driver: ApolloDriver,`,
    `  path: '/gql-meta/',`,
    `})] })`,
    `export class MetaModule {}`,
  ].join('\n')
  const sameFile = `${module}\n${resolver}`
  const a = nestCtx(sameFile)
  assert.ok(extractNestGraphqlResolvers('meta.ts', sameFile, a.ctx))
  assert.deepEqual(
    a.routes.map(r => r.path),
    ['/gql-meta#gql:query:scopeInfo', '/gql-meta#gql:mutation:rotateScopeKey'],
  )

  const c = nestCtx(resolver)
  extractNestGraphqlResolvers('scope.resolver.ts', resolver, c.ctx)
  assert.equal(
    c.routes[0]!.path,
    '/graphql#gql:query:scopeInfo',
    'default mount without a declaration',
  )

  // Ambiguous multi-mount files never guess one declared mount; they fall back to the default endpoint.
  const dual = `GraphQLModule.forRootAsync({ useFactory: () => ({ path: '/gql-a' }) })\nGraphQLModule.forRoot({ path: "/gql-b" })`
  const d = nestCtx(`${dual}\n${resolver}`)
  extractNestGraphqlResolvers('dual.ts', `${dual}\n${resolver}`, d.ctx)
  assert.equal(d.routes[0]!.path, '/graphql#gql:query:scopeInfo')
  assert.deepEqual(a.warnings, [])

  // An unclosed forRoot window past the registered scan ceiling is reported, never clipped silently.
  const { nestGraphqlMountScanChars } = DISCOVERY_PARSE_CEILINGS
  const unclosed = `GraphQLModule.forRoot({ driver: ApolloDriver, ${' '.repeat(nestGraphqlMountScanChars)}`
  const w = nestCtx(`${unclosed}\n${resolver}`)
  extractNestGraphqlResolvers('wide.ts', `${unclosed}\n${resolver}`, w.ctx)
  assert.equal(w.warnings.length, 1)
  assert.match(
    w.warnings[0]!,
    new RegExp(`nest_graphql_mount_scan \\(${nestGraphqlMountScanChars} chars`),
  )
  assert.equal(w.routes[0]!.path, '/graphql#gql:query:scopeInfo')
})

test('structural policy guards (role comparison / reversed comparison / role-list membership) replace target-app nouns', () => {
  const src = [
    `export const scopeRouter = router({`,
    `  updateScope: authenticatedProcedure`,
    `    .input(z.object({ scopeId: z.string(), name: z.string() }))`,
    `    .mutation(async ({ ctx, input }) => {`,
    `      if (ctx.member.role !== ScopeRole.ADMIN) throw new Error('denied')`,
    `      return updateScope(input)`,
    `    }),`,
    `  rotateScopeKey: authenticatedProcedure`,
    `    .input(z.object({ scopeId: z.string() }))`,
    `    .mutation(async ({ ctx, input }) => {`,
    `      if (![ScopeRole.ADMIN, ScopeRole.OWNER].includes(ctx.member.role)) throw new Error('denied')`,
    `      return rotate(input)`,
    `    }),`,
    `  archiveScope: authenticatedProcedure`,
    `    .input(z.object({ scopeId: z.string() }))`,
    `    .mutation(async ({ ctx, input }) => {`,
    `      if (ScopeRole.OWNER !== ctx.member.role) throw new Error('denied')`,
    `      return archive(input)`,
    `    }),`,
    `})`,
  ].join('\n')
  const model = withRepo({ 'src/server/routers/scope/scope-router.ts': src }, root =>
    extractPolicyModel({ repoRoot: root, env: {} }),
  )
  const guarded = new Set(
    model.rolePremises.filter(p => p.kind === 'whitebox_guard_premise').map(p => p.operationHint),
  )
  for (const op of ['updateScope', 'rotateScopeKey', 'archiveScope'])
    assert.ok(guarded.has(`POST /api/trpc/scope.${op}`), op)
  // Unrecognized permission-enum members and named authorization helpers never default to a speculative admin role.
  const speculative = withRepo(
    {
      'src/server/routers/scope/grant-router.ts': [
        `export const grantRouter = router({`,
        `  rotateGrant: authenticatedProcedure.mutation(async ({ ctx }) => {`,
        `    await assertGrant(ctx, ScopePermission.MANAGE_KEYS)`,
        `    await checkAuthorization('scope:archive', ctx)`,
        `    return rotate()`,
        `  }),`,
        `})`,
      ].join('\n'),
    },
    root => extractPolicyModel({ repoRoot: root, env: {} }),
  )
  assert.ok(
    !speculative.rules.some(r => r.action === 'MANAGE_KEYS' || r.action === 'scope:archive'),
    'no speculative guard rules',
  )
  assert.equal(model.missingGuardLeads.length, 0)

  // Procedure / action-client builders are guards only when their DEFINITION chains `.use(...)` middleware carrying
  // an explicit role guard (inline, via a referenced middleware, or inherited from the base builder). Names never count.
  const builderDefs = [
    `export const authedProcedure = t.procedure.use(isAuthed)`,
    `const requireElevated = t.middleware(({ ctx, next }) => {`,
    `  if (ctx.user.role !== 'OWNER') throw new TRPCError({ code: 'FORBIDDEN' })`,
    `  return next()`,
    `})`,
    `export const gatedProcedure = authedProcedure.use(requireElevated)`,
    `export const nestedProcedure = gatedProcedure.use(({ next }) => next())`,
    `export const elevatedClient = createSafeActionClient()`,
    `  .use(async ({ ctx, next }) => {`,
    `    if (ctx.session.user.role !== 'ADMIN') throw new Error('forbidden')`,
    `    return next()`,
    `  })`,
    `export const adminProcedure = t.procedure`,
    `export const ownerActionClient = createSafeActionClient().use(logRequests)`,
  ].join('\n')
  const builders = [
    `export const a = gatedProcedure.mutation(() => 1)`,
    `export const b = elevatedClient.action(async () => 1)`,
    `export const c = nestedProcedure.query(() => 1)`,
    `export const d = authedProcedure.query(() => 1)`,
    `export const e = adminProcedure.mutation(() => 1)`,
    `export const f = ownerActionClient.action(async () => 1)`,
  ].join('\n')
  const builderModel = withRepo(
    { 'src/server/trpc.ts': builderDefs, 'src/server/routers/builders.ts': builders },
    root => extractPolicyModel({ repoRoot: root, env: {} }),
  )
  const procedureRules = builderModel.rules.filter(
    r => r.guardKind === 'role_procedure' && r.file.endsWith('builders.ts'),
  )
  assert.deepEqual([...new Set(procedureRules.map(r => r.line))].sort(), [1, 2, 3])
  assert.deepEqual(Object.fromEntries(procedureRules.map(r => [r.line, r.role])), {
    1: 'owner',
    2: 'admin',
    3: 'owner',
  })

  const nouns = [
    'WorkspacePermission',
    'isTeamRoleWithinUserHierarchy',
    'ROLE_PERMISSIONS_MAP',
    'RoleWithinUser',
    'workspaceAdmin',
    'teamOwner',
    'survid',
    'survey',
  ]
  for (const file of [
    'src/server/discovery/audit/policy-model-extractor.ts',
    'src/server/engine/next-action-hydrate.ts',
  ]) {
    const text = readFileSync(join(import.meta.dirname, '..', file), 'utf8')
    for (const noun of nouns)
      assert.ok(!text.includes(noun), `${file} carries no target-app noun ${noun}`)
  }
})
