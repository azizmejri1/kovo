/**
 * Turn-1 Action/World Briefing + `--no-llm` vs `agentic` protocol-surface seam parity (<2s, hermetic).
 *
 * Locks that:
 *   1. the read-only `AppKnowledgeIndex` renders a deterministic Turn-1 briefing that surfaces Next.js Server Actions,
 *      tRPC procedures, GraphQL ops on every mount (incl. `/metadata`), tenant-context headers, and role premises;
 *   2. the briefing leads every swarm worker kickoff and stays byte-identical across turns (and shared across workers),
 *      so the provider prompt prefix never churns;
 *   3. every GraphQL op/mount, bound role premise, Server Action, and tenant-header slot the deterministic floor
 *      (matrix sweep) consumes is visible to the agentic swarm (agentic dominates or equals `--no-llm`);
 *   4. truncation is bounded and fully counted; an empty surface renders nothing.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { GraphqlSdlOperation } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  extractNextChunkMapUrls,
  NextServerActionLedger,
} from '../src/server/discovery/nextjs-server-actions.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import {
  bindServerActionsToPolicyLeads,
  type MissingRoleGuardLead,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  buildAppKnowledgeIndex,
  buildProtocolSurface,
} from '../src/server/engine/app-knowledge-index.ts'
import { analyzeRepoAuthXRay } from '../src/server/engine/auth-xray.ts'
import type { ContextMessage } from '../src/server/engine/context-fork.ts'
import { withSuffixGraphqlOperations } from '../src/server/engine/matrix-sweep-graphql-ops.ts'
import {
  planTenantHeaderSwapSlots,
  resolveStaticTenantHeaderSurface,
} from '../src/server/engine/matrix-sweep-tenant-headers.ts'
import { mergeServerActions } from '../src/server/engine/next-action-hydrate.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { RuntimeServerAction } from '../src/server/engine/probing-helpers.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import { SwarmBlackboard } from '../src/server/engine/swarm-blackboard.ts'
import {
  runSwarmWorkerLoop,
  type SwarmWorkerHost,
  type SwarmWorkerSpec,
} from '../src/server/engine/swarm-worker.ts'
import { buildHostRolePremisesFromPolicy } from '../src/server/verify/inline/live-tenancy-verifier.ts'

const O = 'http://app.local'
const ACTION_ID = 'a'.repeat(39) + '1'

const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${O} ${method} ${pathTemplate}`,
  origin: O,
  method,
  pathTemplate,
  authSchemes: [],
  isMutation: method !== 'GET',
  isAuthInfra: false,
  authoritative: true,
})

const ROUTES: GridRoute[] = [
  route('GET', '/api/projects'),
  route('POST', '/api/trpc/project.delete'),
  route('GET', '/api/trpc/project.list'),
  route('POST', '/graphql'),
  route('POST', '/graphql#gql:mutation:deleteProject'),
  route('POST', '/metadata#gql:mutation:createOneField'),
]

const SDL: GraphqlSdlOperation[] = [
  { type: 'Query', field: 'project', file: 'schema.graphql', line: 4 },
  { type: 'Mutation', field: 'updateObject', file: 'runtime:/metadata', line: 0 },
]

const ACTIONS: RuntimeServerAction[] = [
  { origin: O, actionId: ACTION_ID, exportName: 'archiveProject', pageRoute: '/projects/[id]' },
]

const lead = (
  over: Partial<MissingRoleGuardLead> & Pick<MissingRoleGuardLead, 'id'>,
): MissingRoleGuardLead => {
  const operationHint = over.routeHint ?? over.operationHint ?? 'archiveProject'
  return {
    language: 'typescript',
    resource: 'workspace',
    file: 'server/policy.ts',
    line: 10,
    enclosingSymbol: 'archiveProject',
    operationHint,
    requiredRoles: ['admin'],
    guardedSiblings: ['deleteProject'],
    confidence: 'high',
    reason: 'privileged_sibling_divergence',
    rolePremise: {
      kind: 'whitebox_guard_premise',
      resource: 'workspace',
      operationHint,
      requiredRoles: ['admin'],
      file: 'server/policy.ts',
      line: 10,
      evidenceSummary: "requireRole('admin')",
    },
    ...over,
  } as MissingRoleGuardLead
}

const LEADS: MissingRoleGuardLead[] = [
  lead({
    id: 'lead-meta',
    enclosingSymbol: 'removeMember',
    routeHint: 'POST /metadata#removeWorkspaceMember',
  }),
  lead({ id: 'lead-action', confidence: 'medium', reason: 'role_defining_mutation' }),
]

const repoDir = mkdtempSync(join(tmpdir(), 'kovo-briefing-'))
mkdirSync(join(repoDir, 'server'), { recursive: true })
writeFileSync(
  join(repoDir, 'server', 'team-context.ts'),
  "export const teamOf = (req: any) => req.headers['x-team-id'] ?? fetchTeam('/api/projects')\n",
)
after(() => rmSync(repoDir, { recursive: true, force: true }))

const authXRay = analyzeRepoAuthXRay(repoDir)
const indexOf = (routes = ROUTES, leads = LEADS, sdl = SDL, actions = ACTIONS) =>
  buildAppKnowledgeIndex({
    routes,
    authXRay,
    policyLeads: leads,
    sdlOperations: sdl,
    serverActions: actions,
  })

describe('Turn-1 Action/World Briefing', () => {
  it('surfaces Server Actions, tRPC, GraphQL /metadata ops, tenant headers and role premises deterministically', () => {
    const index = indexOf()
    const text = index.turnOneBriefing
    for (const needle of [
      '# Turn-1 Action/World Briefing',
      `next-action=${ACTION_ID} export=archiveProject [role-guard lead]`,
      'mutation project.delete -> POST',
      'query project.list -> GET',
      'GraphQL operations (mounts: /graphql, /metadata)',
      '/metadata mutation createOneField',
      '/metadata mutation updateObject',
      '/metadata mutation removeWorkspaceMember',
      '/graphql mutation deleteProject',
      '/graphql query project',
      'x-team-id read in server/team-context.ts',
      'host-verified POST /metadata#removeWorkspaceMember requires admin',
    ])
      assert.ok(text.includes(needle), `briefing must include: ${needle}\n${text}`)
    // Host-verified, high-confidence sibling premises rank first.
    assert.equal(index.surface.rolePremises[0]?.leadId, 'lead-meta')
    // Pure function of the surface: shuffled inputs render byte-identical text.
    const shuffled = indexOf([...ROUTES].reverse(), [...LEADS].reverse(), [...SDL].reverse())
    assert.equal(shuffled.turnOneBriefing, text)
    assert.deepEqual(shuffled.surface, index.surface)
    assert.equal(index.briefingStats.chars, text.length)
    assert.equal(index.briefingStats.charBudgetHit, false)
    assert.ok(Object.values(index.briefingStats.truncated).every(n => n === 0))
  })

  it('leads every worker kickoff and stays byte-stable across turns and shared across workers', async () => {
    const index = indexOf()
    const seen = new Map<string, { system: string[]; kickoff: string[] }>()
    const host: SwarmWorkerHost = {
      blackboard: new SwarmBlackboard(),
      knowledge: index,
      routeCatalog: ROUTES.map(r => `${r.method} ${r.origin}${r.pathTemplate}`).join('\n'),
      spawnWorker: () => ({ accepted: false, reason: 'test' }),
      isOriginQuarantined: () => false,
      turnBudgetExhausted: () => false,
    }
    const runWorker = (spec: SwarmWorkerSpec) =>
      runSwarmWorkerLoop({
        spec,
        host,
        onTurn: () => undefined,
        executeTool: async () => JSON.stringify({ ok: true }),
        driver: async req => {
          const rec = seen.get(req.workerId) ?? { system: [], kickoff: [] }
          rec.system.push(req.system)
          rec.kickoff.push(String((req.messages[0] as ContextMessage).content))
          seen.set(req.workerId, rec)
          const actions = [{ tool: 'repo_search', kinds: ['tenant_header'] }]
          return req.turn >= 3 ? { actions: [{ tool: 'complete' }] } : { actions }
        },
      })
    const focus = { origin: O, module: 'projects' }
    await runWorker({
      workerId: 'hunter-1',
      role: 'hunter',
      brief: 'Hunt projects.',
      focus,
      maxTurns: 5,
    })
    await runWorker({ workerId: 'hunter-2', role: 'hunter', brief: 'Hunt metadata.', maxTurns: 5 })
    const a = seen.get('hunter-1')!
    const b = seen.get('hunter-2')!
    assert.equal(a.kickoff.length, 3)
    assert.ok(
      a.kickoff.every(k => k === a.kickoff[0]),
      'kickoff is byte-identical on every turn',
    )
    assert.ok(
      a.system.every(s => s === a.system[0]),
      'system prompt is byte-identical on every turn',
    )
    assert.ok(a.kickoff[0]!.startsWith(index.turnOneBriefing), 'briefing leads the kickoff')
    assert.ok(
      b.kickoff[0]!.startsWith(`${index.turnOneBriefing}\n--- Worker hunter-2 (hunter) ---`),
    )
    assert.equal(a.system[0], b.system[0], 'run-wide system prefix shared by every worker')
    // The tenant-header slots stay reachable through repo_search beyond the briefing page.
    assert.ok(index.entries.some(e => e.kind === 'tenant_header' && e.symbol === 'x-team-id'))
  })

  it('scales with the one-page budget, counts each dropped row, and never crowds out a small section', () => {
    const many = Array.from({ length: 40 }, (_, i) =>
      route('POST', `/api/trpc/proc${String(i).padStart(2, '0')}.run`),
    )
    // No fixed row micro-cap: a section renders in full while the page budget remains.
    const roomy = buildAppKnowledgeIndex({ routes: many })
    assert.equal(roomy.briefingStats.listed.trpc_procedures, 40)
    assert.equal(roomy.briefingStats.charBudgetHit, false)
    for (const maxMapChars of [900, 1_600]) {
      const tight = buildAppKnowledgeIndex({
        routes: many,
        observedTenantHeaders: ['x-org-id'],
        maxMapChars,
      })
      const { listed, truncated, charBudgetHit, chars } = tight.briefingStats
      assert.equal(charBudgetHit, true, `budget ${maxMapChars}`)
      assert.ok(tight.turnOneBriefing.length <= maxMapChars, `budget ${maxMapChars}`)
      assert.equal(chars, tight.turnOneBriefing.length)
      assert.equal(listed.trpc_procedures + truncated.trpc_procedures, 40)
      assert.ok(tight.turnOneBriefing.includes(`- …+${truncated.trpc_procedures} more`))
      // The one-row tenant section after the large tRPC section is still listed (round-robin allocation).
      assert.equal(listed.tenant_headers, 1, `budget ${maxMapChars}`)
    }
    // Below the page floor whole sections drop, still fully counted.
    const floor = buildAppKnowledgeIndex({
      routes: many,
      observedTenantHeaders: ['x-org-id'],
      maxMapChars: 1,
    })
    assert.ok(floor.turnOneBriefing.length <= 400)
    const f = floor.briefingStats
    assert.equal(f.listed.trpc_procedures + f.truncated.trpc_procedures, 40)
    assert.equal(f.listed.tenant_headers + f.truncated.tenant_headers, 1)
    const empty = buildAppKnowledgeIndex({ routes: [route('GET', '/healthz')] })
    assert.equal(empty.turnOneBriefing, '')
    assert.equal(empty.briefingStats.chars, 0)
  })
})

describe('agentic vs --no-llm protocol-surface seam parity', () => {
  const index = indexOf()
  const { surface } = index

  it('every GraphQL op and mount the floor sweeps (SDL + suffix + policy-lead + runtime /metadata) is visible', () => {
    const floor = withSuffixGraphqlOperations({
      routes: ROUTES,
      sdlOperations: SDL,
      policyLeads: LEADS,
    })
    const agentic = new Set(surface.graphqlOperations.map(op => `${op.type}:${op.field}`))
    for (const op of floor.sdlOperations ?? [])
      assert.ok(agentic.has(`${op.type}:${op.field}`), `${op.type}.${op.field}`)
    for (const r of floor.routes ?? []) {
      const path = r.pathTemplate.split('?')[0] ?? ''
      if (/^\/(?:graphql|metadata)$/.test(path))
        assert.ok(surface.graphqlMounts.includes(path), path)
    }
    assert.ok(surface.graphqlMounts.includes('/metadata'))
  })

  it('every bound role premise and Server Action the floor consumes is visible to the agentic swarm', () => {
    const merged = mergeServerActions(ACTIONS)
    const bound = bindServerActionsToPolicyLeads(LEADS, merged)
    const byLead = new Map(surface.rolePremises.map(p => [p.leadId, p] as const))
    for (const l of bound) {
      const p = byLead.get(l.id)
      assert.ok(p, `premise for ${l.id}`)
      assert.deepEqual(p.requiredRoles, l.requiredRoles)
    }
    const hostKeys = new Set(
      surface.rolePremises.filter(p => p.hostVerified).map(p => p.operationKey),
    )
    for (const hp of buildHostRolePremisesFromPolicy(bound.map(l => l.rolePremise)))
      assert.ok(hostKeys.has(hp.operationKey), `host premise ${hp.operationKey}`)
    const ids = new Set(surface.serverActions.map(a => a.actionId))
    for (const a of merged) assert.ok(ids.has(a.actionId))
    assert.ok(
      index.turnOneBriefing.includes(`#next-action:${ACTION_ID}`),
      'action-bound lead carries its Next-Action op',
    )
  })

  it('every tenant-header slot the --no-llm planner builds is visible to the agentic swarm', () => {
    const statics = resolveStaticTenantHeaderSurface({ repoDir })
    const names = new Set(surface.tenantHeaders.map(h => h.headerName))
    assert.deepEqual(statics.headers, ['x-team-id'])
    for (const h of statics.headers) assert.ok(names.has(h))
    const principals = [
      {
        id: 'team_a_owner',
        tenantId: 'team-a',
        role: 'owner',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'team_b_owner',
        tenantId: 'team-b',
        role: 'owner',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
    ] as const
    const ledger = new PersonaObjectLedger({ principals: [...principals] })
    ledger.recordObservedTenantHeaders('team_a_owner', { 'x-team-id': 'team_a_9f2k' })
    ledger.recordObservedTenantHeaders('team_b_owner', { 'x-team-id': 'team_b_4c7q' })
    const persona = (p: (typeof principals)[number]) => ({
      persona: p.id,
      tenant: p.tenantId,
      role: p.role,
      anonymous: false,
    })
    const slots = planTenantHeaderSwapSlots({
      ledger,
      routes: ROUTES,
      repoDir,
      victimOwner: persona(principals[0]),
      attackerOwner: persona(principals[1]),
    })
    assert.ok(slots.length > 0, 'floor plans tenant-header swap slots')
    for (const s of slots) assert.ok(names.has(s.tenantHeaderSwap!.headerName), s.slotId)
  })

  it('ledger-observed tenant headers and the full session host role premises reach the briefing', () => {
    const sessionPremises = [
      ...buildHostRolePremisesFromPolicy(
        bindServerActionsToPolicyLeads(LEADS, mergeServerActions(ACTIONS)).map(l => l.rolePremise),
      ),
      {
        kind: 'role_defining_mutation',
        hostVerified: true,
        operationKey: 'POST /api/members/promote',
        requiredRole: 'owner',
        effectKind: 'role_change',
        changedField: 'role',
      } as const,
    ]
    const wired = buildAppKnowledgeIndex({
      routes: ROUTES,
      authXRay,
      policyLeads: LEADS,
      sdlOperations: SDL,
      serverActions: ACTIONS,
      observedTenantHeaders: ['X-Workspace-Id', 'authorization'],
      hostRolePremises: sessionPremises,
    })
    const names = wired.surface.tenantHeaders.map(h => h.headerName)
    assert.deepEqual(
      names,
      ['x-team-id', 'x-workspace-id'],
      'observed names merge; non-tenant headers drop',
    )
    assert.ok(wired.turnOneBriefing.includes('x-workspace-id observed on live persona traffic'))
    for (const p of sessionPremises) {
      const row = wired.surface.rolePremises.find(
        r => r.operationKey === p.operationKey && r.requiredRoles.includes(p.requiredRole),
      )
      assert.ok(row, `session premise ${p.operationKey}`)
    }
    // Lead-covered premises are not duplicated; the uncovered one is added as a session premise.
    const extra = wired.surface.rolePremises.filter(r => r.source === 'session_premise')
    assert.deepEqual(
      extra.map(r => r.operationKey),
      ['POST /api/members/promote'],
    )
    assert.ok(
      wired.turnOneBriefing.includes(
        'host-verified POST /api/members/promote requires owner (role_defining_mutation, high)',
      ),
    )
    assert.ok(wired.entries.some(e => e.kind === 'role_premise' && e.id === extra[0]!.leadId))
  })

  it('the session-level surface (recorded by both turn sources) equals the agentic briefing surface', () => {
    const session = buildProtocolSurface({
      routes: ROUTES,
      policyLeads: LEADS,
      sdlOperations: SDL,
      serverActions: ACTIONS,
      repoDir,
    })
    assert.deepEqual(session, surface)
  })
})

describe('Turn-1 briefing tRPC surface (every discovery route form)', () => {
  const trpcRepo = mkdtempSync(join(tmpdir(), 'kovo-briefing-trpc-'))
  mkdirSync(join(trpcRepo, 'src', 'server'), { recursive: true })
  writeFileSync(
    join(trpcRepo, 'package.json'),
    JSON.stringify({ name: 'docapp', dependencies: { '@trpc/server': '10.0.0' } }),
  )
  writeFileSync(
    join(trpcRepo, 'src', 'server', 'router.ts'),
    [
      "import { initTRPC } from '@trpc/server'",
      'const t = initTRPC.create()',
      'export const router = t.router',
      'export const procedure = t.procedure',
      'export const documentRouter = router({',
      '  getDocument: procedure.query(() => null),',
      '  deleteDocument: procedure.mutation(() => null),',
      '})',
      'export const appRouter = router({ document: documentRouter })',
      '',
    ].join('\n'),
  )
  after(() => rmSync(trpcRepo, { recursive: true, force: true }))

  it('lists static `trpc:` / `#trpc:` forms and never lists a catch-all mount as a procedure', () => {
    const surface = buildProtocolSurface({
      routes: [
        route('GET', '/api/trpc/{trpc}'),
        route('POST', 'trpc:team.invite'),
        route('POST', '/api/trpc#trpc:envelope.send'),
      ],
    })
    assert.deepEqual(
      surface.trpcProcedures.map(t => `${t.kind} ${t.procedure}`),
      ['mutation envelope.send', 'mutation team.invite'],
    )
    // A bare static `trpc:<proc>` row renders on the observed live mount (the sweep's wire path), never `trpc:`.
    assert.equal(
      surface.trpcProcedures.find(t => t.procedure === 'team.invite')?.path,
      '/api/trpc/team.invite',
    )
    const plain = buildProtocolSurface({
      routes: [route('GET', '/trpc/health.ping'), route('POST', 'trpc:team.invite')],
    })
    assert.equal(
      plain.trpcProcedures.find(t => t.procedure === 'team.invite')?.path,
      '/trpc/team.invite',
    )
  })

  it('projects repo-extracted procedures onto the live tRPC mount exactly like the --no-llm sweep (non-zero)', () => {
    const routes = [route('GET', '/api/trpc/{trpc}'), route('GET', '/api/health')]
    const index = buildAppKnowledgeIndex({ routes, authXRay: analyzeRepoAuthXRay(trpcRepo) })
    const procs = index.surface.trpcProcedures.map(t => `${t.kind} ${t.procedure} ${t.path}`)
    assert.deepEqual(procs, [
      'mutation document.deleteDocument /api/trpc/document.deleteDocument',
      'query document.getDocument /api/trpc/document.getDocument',
    ])
    assert.equal(index.briefingStats.listed.trpc_procedures, 2)
    assert.ok(index.turnOneBriefing.includes('mutation document.deleteDocument -> POST'))
    const session = buildProtocolSurface({ routes, repoDir: trpcRepo })
    assert.deepEqual(session.trpcProcedures, index.surface.trpcProcedures)
  })
})

describe('authenticated Next.js Server Action harvest + static route/action knowledge index', () => {
  const nextRepo = mkdtempSync(join(tmpdir(), 'kovo-next-static-'))
  const files: Record<string, string> = {
    'app/(app)/scopes/[scopeId]/settings/actions.ts': [
      "'use server'",
      'export async function renameScopeAction(input: { scopeId: string; name: string }) {',
      '  return input',
      '}',
      'export const revokeScopeKeyAction = async (input: { keyId: string }) => input',
      '',
    ].join('\n'),
    'app/(app)/scopes/[scopeId]/settings/page.tsx': [
      "import { renameScopeAction, revokeScopeKeyAction } from './actions'",
      'export default function Page() {',
      '  return <form action={renameScopeAction}><button formAction={revokeScopeKeyAction} /></form>',
      '}',
      '',
    ].join('\n'),
    'app/api/v1/items/route.ts':
      'export async function GET() { return Response.json([]) }\nexport async function POST() { return Response.json({}) }\n',
    'app/api/v1/hooks/[hookId]/route.ts':
      'export async function DELETE() { return new Response(null) }\n',
  }
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(join(nextRepo, rel, '..'), { recursive: true })
    writeFileSync(join(nextRepo, rel), body)
  }
  after(() => rmSync(nextRepo, { recursive: true, force: true }))

  const hex = (n: number) => n.toString(16).padStart(40, '0')
  const ref = (id: string, name: string) =>
    `(0,n.createServerReference)("${id}",n.callServer,void 0,n.findSourceMapURL,"${name}")`
  const PUBLIC_ID = hex(1)
  const RENAME_ID = hex(2)
  const LAZY_ID = hex(3)

  it('follows the authenticated landing redirect + webpack chunk map to actions absent from the public page', async () => {
    // Anonymous landing page: one public action. Authenticated pages and their lazily loaded chunks hold the rest.
    const chunks: Record<string, string> = {
      '/_next/static/chunks/app/page-pub.js': ref(PUBLIC_ID, 'subscribeNewsletterAction'),
      '/_next/static/chunks/app/(app)/scopes/[scopeId]/settings/page-s1.js': ref(
        RENAME_ID,
        'renameScopeAction',
      ),
      '/_next/static/chunks/812.ab12cd34.js': ref(LAZY_ID, 'revokeScopeKeyAction'),
    }
    const runtime = 'r.u=e=>"static/chunks/"+({}[e]||e)+"."+{812:"ab12cd34"}[e]+".js"'
    const pages: Record<string, { redirect?: string; scripts: string[]; body: string }> = {
      '/': { redirect: '/scopes/sc-7/overview', scripts: [], body: '' },
      '/scopes/sc-7/settings': {
        scripts: ['/_next/static/chunks/app/(app)/scopes/[scopeId]/settings/page-s1.js'],
        body: `<script>${runtime}</script>`,
      },
    }
    const ledger = new NextServerActionLedger()
    const O2 = 'http://next.local'
    const publicChunk = '/_next/static/chunks/app/page-pub.js'
    ledger.add({ origin: O2, pageRoute: '/', chunkPath: publicChunk, code: chunks[publicChunk]! })
    const visited: string[] = []
    const n = await ledger.visitPageSeeds({
      origin: O2,
      origins: [O2],
      reposDir: nextRepo,
      scripts: ['/_next/static/chunks/main-app.js'],
      links: [],
      shouldStop: () => false,
      visit: async route => {
        visited.push(route)
        const page = pages[route]
        if (!page) return []
        const queued = [...page.scripts, ...extractNextChunkMapUrls(page.body)]
        for (const chunkPath of queued) {
          const code = chunks[chunkPath]
          if (code) ledger.add({ origin: O2, pageRoute: route, chunkPath, code })
        }
        return page.redirect ? [page.redirect] : [route]
      },
    })
    // `:scopeId` stayed unbound until the authenticated landing redirect supplied it; then the settings page was visited.
    assert.deepEqual(visited, ['/', '/scopes/sc-7/settings'])
    assert.equal(n, 2)
    const byName = new Map(ledger.hints().map(h => [h.exportName, h]))
    assert.equal(byName.get('renameScopeAction')?.actionId, RENAME_ID)
    assert.equal(byName.get('renameScopeAction')?.pageRoute, '/scopes/sc-7/settings')
    assert.equal(
      byName.get('revokeScopeKeyAction')?.actionId,
      LAZY_ID,
      'webpack chunk-map chunk harvested',
    )
    assert.equal(byName.get('revokeScopeKeyAction')?.pageRoute, '/scopes/sc-7/settings')
    assert.equal(ledger.hints().length, 3)
  })

  it('persists every ledger action in the fact (no 40-action slice) so the coordinator sees the full harvest', () => {
    const ledger = new NextServerActionLedger()
    const code = Array.from({ length: 30 }, (_, i) => ref(hex(100 + i), `act${i}Action`)).join(';')
    for (let c = 0; c < 2; c += 1) {
      ledger.add({ origin: O, code: code.replaceAll('"00000000', `"${c}0000000`) })
    }
    const facts: Array<{ data: { actions: unknown[] } }> = []
    const storage = {
      run: () => ({ id: 'run_1' }),
      worker: () => ({ id: 'w_1' }),
      addFact: (_r: unknown, _w: unknown, fact: { data: { actions: unknown[] } }) =>
        facts.push(fact),
      event: () => undefined,
    }
    assert.equal(ledger.flush(storage as never, 'run_1', 'w_1'), 1)
    assert.equal(facts[0]!.data.actions.length, 60)
  })

  it('indexes static route handlers + source-only actions even when AuthXRay routes are sparse', () => {
    const ir = extractRouteGuardIR({ root: nextRepo })
    const xray = analyzeRepoAuthXRay(nextRepo)
    assert.equal(xray.routes.length, 0, 'fixture reproduces the sparse AuthXRay route set')
    const sparse = buildAppKnowledgeIndex({ routes: [route('GET', '/healthz')], authXRay: xray })
    assert.equal(sparse.stats.byKind.static_route ?? 0, 0)
    const index = buildAppKnowledgeIndex({
      routes: [route('GET', '/healthz')],
      authXRay: xray,
      staticRoutes: ir.records,
    })
    const statics = index.entries
      .filter(e => e.kind === 'static_route')
      .map(e => `${e.method} ${e.pathTemplate} ${e.file}:${e.line}`)
      .sort()
    assert.deepEqual(statics, [
      'DELETE /api/v1/hooks/:hookId app/api/v1/hooks/[hookId]/route.ts:1',
      'GET /api/v1/items app/api/v1/items/route.ts:1',
      'POST /api/v1/items app/api/v1/items/route.ts:2',
    ])
    const actions = index.entries.filter(e => e.kind === 'server_action')
    assert.deepEqual(actions.map(e => e.symbol).sort(), [
      'renameScopeAction',
      'revokeScopeKeyAction',
    ])
    assert.ok(
      actions.every(
        e =>
          e.pathTemplate === '/scopes/:scopeId/settings' && e.file?.endsWith('settings/actions.ts'),
      ),
    )
    assert.ok(
      index.architectureMap.includes('server actions: 2 (0 with a live Next-Action id)'),
      index.architectureMap,
    )
  })

  it('pairs static `use server` exports with harvested live Next-Action ids by export name', () => {
    const ir = extractRouteGuardIR({ root: nextRepo })
    const live: RuntimeServerAction[] = [
      {
        origin: O,
        actionId: RENAME_ID,
        exportName: 'renameScopeAction',
        pageRoute: '/scopes/sc-7/settings',
      },
      { origin: O, actionId: hex(9) },
    ]
    const index = buildAppKnowledgeIndex({
      routes: [route('GET', '/healthz')],
      serverActions: live,
      staticRoutes: ir.records,
    })
    const actions = index.entries.filter(e => e.kind === 'server_action')
    const rename = actions.filter(e => e.symbol === 'renameScopeAction')
    assert.equal(
      rename.length,
      1,
      'a paired static export is not duplicated as a source-only entry',
    )
    assert.equal(rename[0]!.id, `action:${RENAME_ID}`)
    assert.equal(rename[0]!.file, 'app/(app)/scopes/[scopeId]/settings/actions.ts')
    assert.equal(rename[0]!.line, 2)
    assert.ok(
      rename[0]!.summary.includes('source app/(app)/scopes/[scopeId]/settings/actions.ts:2'),
    )
    const revoke = actions.find(e => e.symbol === 'revokeScopeKeyAction')
    assert.ok(
      revoke?.id.startsWith('action-src:'),
      'unpaired static export stays indexed as source-only',
    )
    assert.ok(revoke!.summary.includes('source only'))
    assert.ok(
      actions.some(e => e.id === `action:${hex(9)}` && !e.file),
      'unnamed live id never guesses a source',
    )
    assert.equal(actions.length, 3)
  })
})
