/**
 * Stream 13 — framework-agnostic white-box LLM exploration + authenticated SPA capture wiring guards.
 *
 *  1. A `packages/*` monorepo with ONE NestJS/GraphQL server unit (0 static routes) enters multi-turn `sharded_app`
 *     mode instead of the 1-turn, tool-less `chunked` planner; a single-root app with > 20 code files shards too, while
 *     a tiny single-dir repo stays chunked.
 *  2. The per-app auditor exposes `grep_source` + `read_source` + `read_app_files` (all registered in `OPTION7_PI_TOOLS`
 *     so `models.stream` actually ships them), executes real `grep_source` calls jailed to the app root (path traversal,
 *     absolute paths, and sibling packages are denied / invisible), and replays follow-ups as paired tool call + result.
 *  3. Phase-0's authenticated SPA crawl honors the wider per-origin page ceiling on small-org runs (more than the old
 *     10-page total, so anon + two personas each reach several screens) and stays bounded on wide multi-origin runs.
 *
 * Hermetic: temp dirs + scripted turn drivers + a stub browser; zero network, zero LLM, zero Docker.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { crawlStateGraph, resolveSpaCrawlMaxPages } from '../src/server/discovery/providers/phase0-recon.ts'
import { OPTION7_PI_TOOLS } from '../src/server/v9/live-turn-driver.ts'
import { buildWorkspaceAuditMatrix, detectRepoLayout } from '../src/server/v9/multirepo-layout.ts'
import type { InvestigatorAction, Option7TurnDriver, Option7TurnRequest } from '../src/server/v9/option7-coordinator.ts'
import { MAX_SOURCE_CALLS_PER_ASSET, WHITEBOX_PRIMED_SOURCE_CALLS_PER_ASSET } from '../src/server/v9/source-call-budgets.ts'
import { AUDITOR_FOLLOWUP_TOOL_NAMES, extractFollowUpRequests, fulfillFollowUps } from '../src/server/v9/whitebox-auditor-followups.ts'
import { resolveShardedAuditBudgets } from '../src/server/v9/whitebox-app-auditor.ts'
import { runWhiteBoxPipeline, shouldShard, type WhiteBoxStaticMatrixStats } from '../src/server/v9/whitebox-pipeline.ts'
import { PLANNER_TOOL_NAME } from '../src/server/v9/whitebox-plan-json.ts'
import { makeLabGrant, makeStore, setupApprovedRun, withEnv } from './v4-tier-helpers.ts'

const API = 'https://api.example.test'

function put(root: string, rel: string, body: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, body, 'utf8')
}

/** npm-workspaces monorepo: one NestJS + GraphQL server under `packages/`, one UI library, a sibling secret package. */
function buildPackagesMonorepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-wb-spa-pkgs-'))
  put(root, 'package.json', JSON.stringify({ name: 'acme', private: true, workspaces: ['packages/*'] }))
  put(root, 'packages/acme-server/package.json', JSON.stringify({
    name: 'acme-server', dependencies: { '@nestjs/core': '10.3.0', '@nestjs/graphql': '12.0.0', graphql: '16.8.1' },
  }))
  put(root, 'packages/acme-server/src/main.ts', `import { NestFactory } from '@nestjs/core'\nimport { AppModule } from './app.module'\nexport async function bootstrap() { const app = await NestFactory.create(AppModule); await app.listen(3000) }\n`)
  put(root, 'packages/acme-server/src/app.module.ts', `import { WorkspaceModule } from './workspace/workspace.module'\nexport class AppModule { static imports = [WorkspaceModule] }\n`)
  put(root, 'packages/acme-server/src/workspace/workspace.module.ts', `import { WorkspaceResolver } from './workspace.resolver'\nexport class WorkspaceModule { static providers = [WorkspaceResolver] }\n`)
  put(root, 'packages/acme-server/src/workspace/workspace.resolver.ts', [
    `import { WorkspaceAuthGuard } from '../guards/workspace-auth.guard'`,
    `// @Resolver() — GraphQL entrypoints are not REST routes, so static extraction finds none.`,
    `export class WorkspaceResolver {`,
    `  // @UseGuards(WorkspaceAuthGuard)`,
    `  async workspaceMembers(workspaceId: string) { return { workspaceId } }`,
    `  async exportWorkspace(workspaceId: string) { return { workspaceId } } // no guard: tenant scoping missing`,
    `}`,
  ].join('\n'))
  put(root, 'packages/acme-server/src/guards/workspace-auth.guard.ts', `export class WorkspaceAuthGuard { canActivate(ctx: { user?: { workspaceId?: string } }) { return Boolean(ctx.user?.workspaceId) } }\n`)
  put(root, 'packages/acme-ui/package.json', JSON.stringify({ name: 'acme-ui', dependencies: { react: '18.2.0' } }))
  put(root, 'packages/acme-ui/src/Button.tsx', `export const Button = () => null\n`)
  // Sibling package secret: must never be reachable from the server unit's jailed grep.
  put(root, 'packages/acme-billing/package.json', JSON.stringify({ name: 'acme-billing' }))
  put(root, 'packages/acme-billing/src/keys.ts', `export const SIBLING_CANARY_NEVER_GREPPED = 'UseGuards'\n`)
  return root
}

const hypothesisAction = (file: string): InvestigatorAction => ({
  tool: PLANNER_TOOL_NAME,
  hypotheses: [{
    title: 'exportWorkspace resolver lacks the workspace auth guard used by sibling resolvers',
    assetKey: 'tenant_isolation', priority: 90, routes: ['POST /graphql'], invariant: 'tenant_isolation',
    steps: ['1. Control: workspaceMembers as member_a of another workspace (expect denial)', '2. Variant: exportWorkspace with the same principal and compare'],
    sourceFiles: [`${file}:6`], evidenceSource: 'llm_audit', authState: 'user',
  }],
} as unknown as InvestigatorAction)

test('Bug #1: a packages/* monorepo with ONE NestJS/GraphQL unit and 0 static routes runs the multi-turn sharded auditor with source tools', async () => {
  const root = buildPackagesMonorepo()
  const outside = mkdtempSync(join(tmpdir(), 'kovo-wb-spa-outside-'))
  try {
    writeFileSync(join(outside, 'secret.ts'), 'export const OUTSIDE_CANARY = "UseGuards"\n', 'utf8')
    const requests: Option7TurnRequest[] = []
    const turnDriver: Option7TurnDriver = async req => {
      requests.push(req)
      if (!req.branchId.startsWith('wb_audit_')) return [hypothesisAction('packages/acme-server/src/main.ts')]
      if (requests.filter(r => r.branchId.startsWith('wb_audit_')).length === 1) {
        return [
          { tool: 'grep_source', query: 'UseGuards', callId: 'call_g1' },
          { tool: 'grep_source', query: 'OUTSIDE_CANARY', pathPrefix: '../../..', callId: 'call_g2' },
          { tool: 'grep_source', query: 'canActivate', pathPrefix: outside, callId: 'call_g3' },
          { tool: 'read_source', path: 'src/guards/workspace-auth.guard.ts', callId: 'call_r1' },
        ] as unknown as InvestigatorAction[]
      }
      return [hypothesisAction('src/workspace/workspace.resolver.ts')]
    }
    let matrix: WhiteBoxStaticMatrixStats | undefined
    const res = await runWhiteBoxPipeline({
      repoDir: root, allowedOrigins: [API], allowedPersonas: ['member_a', 'member_b'], turnDriver, trivy: 'off', env: {},
      onMatrixStats: m => { matrix = m },
    })
    assert.equal(matrix?.mode, 'sharded_app', 'a single packages/* web/API unit must not fall back to the 1-turn chunked planner')
    assert.equal(matrix?.webApps, 1)
    assert.ok((matrix?.staticRoutes ?? 0) <= 4, `GraphQL resolvers yield few/no static routes (got ${matrix?.staticRoutes})`)
    const audits = requests.filter(r => r.branchId.startsWith('wb_audit_'))
    assert.equal(requests.length, audits.length, 'every planner turn is a sharded per-app audit turn (no chunked wb_plan_* turn)')
    assert.ok(audits.length >= 2, 'the shard took a follow-up source turn before submitting')
    for (const name of ['grep_source', 'read_source', 'read_app_files', PLANNER_TOOL_NAME]) {
      assert.ok(audits[0]!.toolNames.includes(name), `turn 1 must expose ${name}: ${audits[0]!.toolNames.join(',')}`)
    }
    const prompt = audits[0]!.messages.map(m => m.content).join('\n')
    assert.ok(prompt.includes('Static route extraction only acts as a seed hint'), 'sparse static routes tell the LLM to map entrypoints from source')
    assert.ok(prompt.includes('"grep_source"'), 'system prompt documents grep_source')

    const followUp = audits[1]!.messages
    const toolResults = followUp.filter(m => m.role === 'tool')
    assert.equal(toolResults.length, 4, 'one read pair + three grep pairs')
    for (const t of toolResults) {
      assert.ok(followUp.some(m => m.role === 'assistant' && m.name === t.name), `tool result ${t.name} is paired with its tool call`)
    }
    const transcript = followUp.map(m => m.content).join('\n')
    assert.ok(transcript.includes('packages/acme-server/src/workspace/workspace.resolver.ts:4'), 'grep matches are re-rooted to workspace-relative paths')
    assert.ok(transcript.includes('canActivate(ctx'), 'read_source window delivered')
    assert.ok(transcript.includes('PATH_TRAVERSAL') || transcript.includes('PATH_OUTSIDE_REPO'), 'traversal grep is rejected with a jail error')
    assert.ok(!transcript.includes('OUTSIDE_CANARY = '), 'files outside the repo never leak')
    assert.ok(!transcript.includes('SIBLING_CANARY_NEVER_GREPPED'), 'sibling packages are outside the app jail')

    const stats = res.planStats
    const shard = stats.shardResults?.[0]
    assert.equal(shard?.followUpTurns, 1)
    assert.equal(shard?.followUpGreps, 3)
    assert.ok(shard?.followUpDeniedPaths.includes('../../..') && shard.followUpDeniedPaths.includes(outside), `denied: ${JSON.stringify(shard?.followUpDeniedPaths)}`)
    assert.ok(res.hypotheses.some(h => h.file === 'packages/acme-server/src/workspace/workspace.resolver.ts'), 'app-relative citations re-root to the workspace')
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(outside, { recursive: true, force: true })
  }
})

test('Bug #1: a single-root API with > 20 code files shards; a tiny single-dir repo stays chunked; the env flag still wins', () => {
  const big = mkdtempSync(join(tmpdir(), 'kovo-wb-spa-big-'))
  const tiny = mkdtempSync(join(tmpdir(), 'kovo-wb-spa-tiny-'))
  try {
    for (const root of [big, tiny]) put(root, 'package.json', JSON.stringify({ name: 'svc', dependencies: { fastify: '4.26.0' } }))
    for (let i = 0; i < 24; i += 1) put(big, `src/modules/m${i}.ts`, `export const handler${i} = (req: unknown) => req\n`)
    for (let i = 0; i < 3; i += 1) put(tiny, `src/m${i}.ts`, `export const handler${i} = (req: unknown) => req\n`)
    const decide = (root: string, env: NodeJS.ProcessEnv = {}): boolean => {
      const layout = detectRepoLayout(root)
      return shouldShard(root, layout, buildWorkspaceAuditMatrix(root, { layout }), env)
    }
    assert.equal(decide(big), true, 'substantial single-root service gets multi-turn sharded exploration')
    assert.equal(decide(tiny), false, 'tiny toy repo keeps the chunked planner')
    assert.equal(decide(big, { KOVO_WB_SHARDED_AUDITOR: '0' }), false)
    assert.equal(decide(tiny, { KOVO_WB_SHARDED_AUDITOR: '1' }), true)
  } finally {
    rmSync(big, { recursive: true, force: true })
    rmSync(tiny, { recursive: true, force: true })
  }
})

test('Bug #2: every auditor follow-up tool is registered in OPTION7_PI_TOOLS and budgets are bounded', () => {
  const registered = new Set(OPTION7_PI_TOOLS.map(t => t.name))
  for (const name of [...AUDITOR_FOLLOWUP_TOOL_NAMES, PLANNER_TOOL_NAME]) {
    assert.ok(registered.has(name), `${name} must be in OPTION7_PI_TOOLS or models.stream silently drops it`)
  }
  assert.deepEqual([...AUDITOR_FOLLOWUP_TOOL_NAMES].sort(), ['grep_source', 'read_app_files', 'read_source'])
  assert.equal(resolveShardedAuditBudgets({ appCount: 1, env: {} }).maxFollowUpTurns, 4, 'default 4 bounded follow-up turns')
  assert.equal(resolveShardedAuditBudgets({ appCount: 1, env: {}, maxFollowUpTurns: 50 }).maxFollowUpTurns, 6, 'hard ceiling')
  assert.equal(resolveShardedAuditBudgets({ appCount: 1, env: { KOVO_WB_AUDITOR_FOLLOWUP_TURNS: '0' } }).maxFollowUpTurns, 0)
  assert.equal(MAX_SOURCE_CALLS_PER_ASSET, 12)
  assert.equal(WHITEBOX_PRIMED_SOURCE_CALLS_PER_ASSET, 8)
})

test('Bug #2: grep_source follow-ups are jailed to the app root (traversal, absolute, symlink escape) and parse from JSON text', () => {
  const root = buildPackagesMonorepo()
  const outside = mkdtempSync(join(tmpdir(), 'kovo-wb-spa-escape-'))
  try {
    writeFileSync(join(outside, 'leak.ts'), 'export const ESCAPE_CANARY = 1\n', 'utf8')
    symlinkSync(outside, join(root, 'packages/acme-server/src/escape-dir'))
    const appAbs = join(root, 'packages/acme-server')
    const reqs = extractFollowUpRequests([
      { tool: 'complete', summary: JSON.stringify({ grep_source: [{ query: 'ESCAPE_CANARY' }, { query: 'canActivate', pathPrefix: 'packages/acme-server/src/guards' }] }) },
      { tool: 'grep_source', query: 'x', pathPrefix: '../acme-billing' },
    ] as unknown as InvestigatorAction[])
    assert.equal(reqs.greps.length, 3)
    const out = fulfillFollowUps(appAbs, 'packages/acme-server', reqs, 't1')
    const results = out.messages.filter(m => m.role === 'tool').map(m => JSON.parse(m.content) as Record<string, unknown>)
    assert.equal(results[0]!.ok, true)
    assert.equal(results[0]!.matchCount, 0, 'symlinked dir escaping the app root is never traversed')
    assert.equal(results[1]!.ok, true)
    assert.deepEqual(results[1]!.matches, ['packages/acme-server/src/guards/workspace-auth.guard.ts:1: export class WorkspaceAuthGuard { canActivate(ctx: { user?: { workspaceId?: string } }) { return Boolean(ctx.user?.workspaceId) } }'])
    assert.equal(results[2]!.ok, false)
    assert.deepEqual(out.deniedPaths, ['../acme-billing'])
    assert.ok(!out.messages.some(m => m.content.includes('ESCAPE_CANARY = 1')))
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(outside, { recursive: true, force: true })
  }
})

test('Bug #3: SPA crawl page ceiling is wide on small orgs, bounded on wide multi-origin runs, and budget-capped', () => {
  assert.equal(resolveSpaCrawlMaxPages(200, 1), 24)
  assert.equal(resolveSpaCrawlMaxPages(200, 3), 24)
  assert.equal(resolveSpaCrawlMaxPages(200, 6), 16)
  assert.equal(resolveSpaCrawlMaxPages(200, 40), 10, 'wide multi-origin runs keep the legacy 10-page bound')
  assert.equal(resolveSpaCrawlMaxPages(12, 1), 6, 'never more than half the remaining origin budget')
  assert.equal(resolveSpaCrawlMaxPages(2, 1), 1)
})

const ORIGIN = 'https://spa.fixture.test'
const SCREENS = ['dashboard', 'settings', 'billing', 'members', 'invoices', 'reports', 'projects', 'tasks', 'files', 'audit', 'webhooks', 'tokens',
  'profile', 'teams', 'roles', 'exports', 'imports', 'integrations', 'notifications', 'analytics', 'calendar', 'inbox', 'contacts', 'pipeline']

/** Stub broker-proxied browser: `/` links every authenticated screen; records each (persona, path) visit. */
function makeSpaBrowser(visits: Array<{ persona: string; path: string }>): ScopedBrowser {
  const page = (pathAndQuery: string) => ({
    origin: ORIGIN, finalUrl: `${ORIGIN}${pathAndQuery}`, title: 'fixture', status: 200,
    domSnippet: '<html><body><div id="app"></div></body></html>',
    links: pathAndQuery === '/' ? SCREENS.map(s => `/${s}`) : [], forms: [], xhrRequests: [], allRequests: [], blockedOrigins: [], consoleMessages: [],
    postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false },
    cookieNames: [], localStorageKeys: [], sessionStorageKeys: [], canaryCheck: { token: null, triggered: false, detail: null },
    domSinkTraces: [], exchangeIds: [], exchanges: [] as BrokerExchangeResult[], durationMs: 1,
  })
  return {
    visitPage: async (req: { pathAndQuery: string; persona?: string }) => {
      visits.push({ persona: req.persona ?? 'anonymous', path: req.pathAndQuery })
      return page(req.pathAndQuery)
    },
  } as unknown as ScopedBrowser
}

test('Bug #3: authenticated SPA crawl with anon + two personas visits more than the old 10-page total on a single-origin run', async t => {
  const { storage } = makeStore(t, 'kovo-wb-spa-crawl-')
  const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], budgetRequests: 900 })
  const visits: Array<{ persona: string; path: string }> = []
  const crawlBudget = 200
  const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => crawlStateGraph({
    storage, runId: setup.runId, scopeRevision: setup.run.scopeRevision, origin: ORIGIN,
    personas: ['user-a', 'user-b'], maxPages: resolveSpaCrawlMaxPages(crawlBudget, 1), maxDepth: 3, budgetRemaining: crawlBudget,
    browser: makeSpaBrowser(visits), grant: makeLabGrant(ORIGIN), signal: AbortSignal.timeout(30_000),
  }))
  assert.ok(result.pagesVisited > 10 && result.pagesVisited <= 24, `pagesVisited=${result.pagesVisited}`)
  assert.equal(visits.length, result.pagesVisited)
  for (const persona of ['user-a', 'user-b']) {
    const n = visits.filter(v => v.persona === persona).length
    assert.ok(n > 3, `${persona} must reach more than 3 authenticated screens (got ${n})`)
  }
  assert.ok(visits.filter(v => v.persona === 'anonymous').length <= Math.floor(24 * 0.4), 'anonymous pass stays within its 40% share')
})
