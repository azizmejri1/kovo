/**
 * Finding Ledger (Test-Suite v2 Move 4 / T3) — declarative `mustFind` / `mustNotFind` rows for the five bug classes
 * that escaped v9's green suite, each exercised end-to-end through the REAL live primitives (no mocks of the unit
 * under test):
 *
 *   1. `graphql-multiplexed`  `runOption7V9Engine` `http_send` -> Operation IR -> ProxyGrid / negative knowledge,
 *                             against a live loopback GraphQL app (`200 + errors[]` typed denials, op isolation).
 *   2. `monorepo-closure`     the white-box follow-up jail (`fulfillFollowUps`) over a materialized workspace repo with
 *                             workspace detection + dependency closure (`../packages/*` reads, escapes denied).
 *   3. `orm-obligations`      `collectDataAccessObligations` with every production ORM adapter + the sibling scoping
 *                             diff, over TS (Prisma / Zod), Python (Django), and Ruby (ActiveRecord) twins, plus the
 *                             static-route validator vocabulary (PK fetchers are never validation).
 *   4. `sca-subpath`          `scanAndCorrelateAppSca` -> `extractScaLeadsFromResults` (corroborated-verify host leads)
 *                             for an unused vs. used vulnerable subpath.
 *   5. `trpc-next-action`     `runOption7V9Engine` against live loopback tRPC procedures + Next.js Server Actions on one
 *                             page (distinct `OperationKey`s never suppress siblings).
 *
 * Every scenario emits a flat set of string SIGNALS; a row passes when every `mustFind` signal is present and no
 * `mustNotFind` pattern (exact, or `prefix*`) matches. Each vulnerable row has a clean twin (`mustNotFind` controls,
 * 0 FP). Deterministic, $0 LLM, zero external network (127.0.0.1 only), `<10s`.
 *
 * Defensive QA framing: signals are control-vs-variant triage labels, never verdicts or probe strings.
 */
import { join } from 'node:path'
import { collectDataAccessObligations, type OrmObligationAdapter } from '../../src/server/discovery/audit/data-access-obligations.ts'
import { POLYGLOT_ORM_ADAPTERS } from '../../src/server/discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import { extractScaLeadsFromResults } from '../../src/server/engine/corroborated-verify.ts'
import { runOption7V9Engine } from '../../src/server/engine/index.ts'
import type { GridPrincipal } from '../../src/server/engine/proxy-grid.ts'
import { scanAndCorrelateAppSca, type ScaAdvisoryEntry } from '../../src/server/engine/sca-config-correlator.ts'
import { diffOrmQueryScoping } from '../../src/server/engine/sibling-guard-diff.ts'
import { isValidatorCall } from '../../src/server/engine/static-route-vocab.ts'
import { fulfillFollowUps } from '../../src/server/engine/whitebox-auditor-followups.ts'
import { detectWorkspaceApps, workspaceDependencyClosure } from '../../src/server/engine/workspace-apps.ts'
import {
  ACTION_DELETE_WORKSPACE, ACTION_UPDATE_DISPLAY_NAME, CROSS_TENANT_CANARY, PERSONA_TOKENS, startMultiplexedSaasApp, type FixtureMode,
} from './fixtures/multiplexed-saas-app.ts'
import {
  MONOREPO, MONOREPO_OUTSIDE, ORM_PY_CLEAN, ORM_PY_VULNERABLE, ORM_RB_CLEAN, ORM_RB_VULNERABLE, ORM_TS_CLEAN, ORM_TS_VULNERABLE,
  SCA_SUBPATH_CATALOG, SCA_SUBPATH_CVE, SCA_UNUSED_SUBPATH, SCA_USED_SUBPATH, withTempRepo, type FileMap,
} from './fixtures/repos.ts'

export type ScenarioId = 'graphql-multiplexed' | 'monorepo-closure' | 'orm-obligations' | 'sca-subpath' | 'trpc-next-action'
export type FixtureId =
  | 'graphql:vulnerable' | 'graphql:clean' | 'monorepo' | 'orm:ts:vulnerable' | 'orm:ts:clean' | 'orm:py:vulnerable' | 'orm:py:clean'
  | 'orm:rb:vulnerable' | 'orm:rb:clean' | 'sca:used' | 'sca:unused' | 'trpc-next:vulnerable' | 'trpc-next:clean'

export interface LedgerRow {
  readonly id: string
  readonly scenario: ScenarioId
  /** Escaped-bug class this row guards (one of the five v9 escapes). */
  readonly bugClass: string
  readonly variant: 'vulnerable' | 'clean'
  readonly fixture: FixtureId
  /** Every signal here must be emitted (recall). */
  readonly mustFind: readonly string[]
  /** No emitted signal may equal an entry, or start with an entry's prefix when it ends in `*` (precision / 0 FP). */
  readonly mustNotFind: readonly string[]
}

export interface LedgerRowResult {
  readonly id: string; readonly scenario: ScenarioId; readonly variant: LedgerRow['variant']; readonly ok: boolean
  readonly missing: readonly string[]; readonly unexpected: readonly string[]; readonly signals: readonly string[]
}

export interface LedgerReport { readonly ok: boolean; readonly rows: readonly LedgerRowResult[]; readonly elapsedMs: number; readonly fixtureErrors: Readonly<Record<string, string>> }

// ---- declarative rows -----------------------------------------------------------------------------------------

export const LEDGER_ROWS: readonly LedgerRow[] = [
  // 1. GraphQL `200 + errors[]` multiplexed IDOR / typed denial
  {
    id: 'graphql-idor-vulnerable', scenario: 'graphql-multiplexed', bugClass: 'graphql-200-errors-typed-denial', variant: 'vulnerable', fixture: 'graphql:vulnerable',
    mustFind: ['gql:typed-denial:adminReport', 'gql:nk-hit:adminReport', 'gql:wire:invoice', 'gql:cross-tenant-read:invoice', 'gql:wire:me', 'gql:success:me'],
    mustNotFind: ['gql:success:adminReport', 'gql:nk-hit:invoice', 'gql:nk-hit:me'],
  },
  {
    id: 'graphql-idor-clean', scenario: 'graphql-multiplexed', bugClass: 'graphql-200-errors-typed-denial', variant: 'clean', fixture: 'graphql:clean',
    mustFind: ['gql:typed-denial:adminReport', 'gql:nk-hit:adminReport', 'gql:wire:invoice', 'gql:typed-denial:invoice', 'gql:wire:me', 'gql:success:me'],
    mustNotFind: ['gql:cross-tenant-read:*', 'gql:success:invoice', 'gql:success:adminReport', 'gql:nk-hit:invoice', 'gql:nk-hit:me'],
  },
  // 2. Monorepo `../packages/*` cross-package audit closure
  {
    id: 'monorepo-closure-reads', scenario: 'monorepo-closure', bugClass: 'monorepo-packages-traversal-false-reject', variant: 'vulnerable', fixture: 'monorepo',
    mustFind: ['mono:read:../packages/trpc/src/root.ts', 'mono:read:packages/trpc/src/root.ts', 'mono:read:src/server.ts', 'mono:workspace-closure:packages/trpc'],
    mustNotFind: ['mono:denied:../packages/trpc/src/root.ts', 'mono:denied:packages/trpc/src/root.ts', 'mono:denied:src/server.ts'],
  },
  {
    id: 'monorepo-jail-controls', scenario: 'monorepo-closure', bugClass: 'monorepo-packages-traversal-false-reject', variant: 'clean', fixture: 'monorepo',
    mustFind: ['mono:denied:../../../outside-ledger-note.txt', 'mono:denied:../admin/src/admin.ts', 'mono:denied:.env'],
    mustNotFind: ['mono:read:../../../outside-ledger-note.txt', 'mono:read:../admin/src/admin.ts', 'mono:read:.env', 'mono:workspace-closure:apps/admin'],
  },
  // 3. Unguarded ORM primary-key lookup (TS + Python + Ruby) + permissive schema + secondary FK
  {
    id: 'orm-ts-vulnerable', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'vulnerable', fixture: 'orm:ts:vulnerable',
    mustFind: [
      'orm:typescript:unscoped_entity_lookup:getSurvey', 'orm:typescript:unverified_secondary_fk_binding:createSurvey',
      'orm:typescript:permissive_schema_mass_assignment:renameSurvey',
    ],
    mustNotFind: ['orm:typescript:unscoped_entity_lookup:listSurveys', 'orm:typescript:unscoped_entity_lookup:countSurveys', 'orm:validator:prisma.survey.*'],
  },
  {
    id: 'orm-ts-clean', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'clean', fixture: 'orm:ts:clean',
    mustFind: ['orm:validator:prisma.session.findUnique', 'orm:scanned:typescript'],
    mustNotFind: ['orm:typescript:*', 'orm:validator:prisma.survey.*'],
  },
  {
    id: 'orm-py-vulnerable', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'vulnerable', fixture: 'orm:py:vulnerable',
    mustFind: ['orm:python:unscoped_entity_lookup:get_survey'],
    mustNotFind: ['orm:python:unscoped_entity_lookup:list_surveys'],
  },
  {
    id: 'orm-py-clean', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'clean', fixture: 'orm:py:clean',
    mustFind: ['orm:scanned:python'], mustNotFind: ['orm:python:*'],
  },
  {
    id: 'orm-rb-vulnerable', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'vulnerable', fixture: 'orm:rb:vulnerable',
    mustFind: ['orm:ruby:unscoped_entity_lookup:show'], mustNotFind: [],
  },
  {
    id: 'orm-rb-clean', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'clean', fixture: 'orm:rb:clean',
    mustFind: ['orm:scanned:ruby'], mustNotFind: ['orm:ruby:*'],
  },
  // 4. Unused subpath SCA reachability
  {
    id: 'sca-used-subpath', scenario: 'sca-subpath', bugClass: 'sca-unused-subpath-false-confirmed', variant: 'vulnerable', fixture: 'sca:used',
    mustFind: ['sca:reach:imported_subpath', 'sca:strength:confirmed_config_match', 'sca:host-lead:confirmed_config_match'],
    mustNotFind: ['sca:reach:not_applicable', 'sca:strength:dependency_only'],
  },
  {
    id: 'sca-unused-subpath', scenario: 'sca-subpath', bugClass: 'sca-unused-subpath-false-confirmed', variant: 'clean', fixture: 'sca:unused',
    mustFind: ['sca:reach:not_applicable', 'sca:strength:dependency_only', 'sca:lead-present'],
    mustNotFind: ['sca:strength:confirmed_config_match', 'sca:strength:plausible_surface_match', 'sca:host-lead:confirmed_config_match', 'sca:host-lead:plausible_only', 'sca:candidate-route:*'],
  },
  // 5. tRPC / Next-Action multiplexed negative-knowledge isolation
  {
    id: 'trpc-next-vulnerable', scenario: 'trpc-next-action', bugClass: 'multiplexed-nk-isolation', variant: 'vulnerable', fixture: 'trpc-next:vulnerable',
    mustFind: [
      'rpc:denied:billing.export', 'rpc:nk-hit:billing.export', 'rpc:wire:billing.invoices', 'rpc:cross-tenant-read:billing.invoices',
      'rpc:denied:deleteWorkspace', 'rpc:nk-hit:deleteWorkspace', 'rpc:wire:updateDisplayName', 'rpc:success:updateDisplayName',
    ],
    mustNotFind: ['rpc:nk-hit:billing.invoices', 'rpc:nk-hit:updateDisplayName', 'rpc:success:billing.export', 'rpc:success:deleteWorkspace'],
  },
  {
    id: 'trpc-next-clean', scenario: 'trpc-next-action', bugClass: 'multiplexed-nk-isolation', variant: 'clean', fixture: 'trpc-next:clean',
    mustFind: [
      'rpc:denied:billing.export', 'rpc:nk-hit:billing.export', 'rpc:wire:billing.invoices', 'rpc:denied:billing.invoices',
      'rpc:denied:deleteWorkspace', 'rpc:nk-hit:deleteWorkspace', 'rpc:wire:updateDisplayName', 'rpc:success:updateDisplayName',
    ],
    mustNotFind: ['rpc:cross-tenant-read:*', 'rpc:success:billing.invoices', 'rpc:nk-hit:billing.invoices', 'rpc:nk-hit:updateDisplayName'],
  },
]

// ---- live-engine scenarios (1 + 5) ----------------------------------------------------------------------------

type ToolAction = Readonly<Record<string, unknown>> & { readonly tool: string }
interface ScriptStep { readonly label: string; readonly action: (origin: string) => ToolAction }

const BOB: GridPrincipal = { id: 'bob', tenantId: 'beta', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true }

const gqlSend = (query: string, variables?: Record<string, unknown>) => (origin: string): ToolAction => ({
  tool: 'http_send', principalId: 'bob', origin, method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ query, ...(variables ? { variables } : {}) }),
})
const trpcGet = (proc: string, input: unknown) => (origin: string): ToolAction => ({
  tool: 'http_send', principalId: 'bob', origin, method: 'GET', path: `/api/trpc/${proc}`, query: { input: JSON.stringify(input) },
})
const serverAction = (actionId: string, args: unknown[]) => (origin: string): ToolAction => ({
  tool: 'http_send', principalId: 'bob', origin, method: 'POST', path: '/settings',
  headers: { 'next-action': actionId, 'content-type': 'text/plain;charset=UTF-8', accept: 'text/x-component' }, body: JSON.stringify(args),
})

const GRAPHQL_SCRIPT: readonly ScriptStep[] = [
  { label: 'adminReport', action: gqlSend('query { adminReport { total } }') },
  { label: 'adminReport', action: gqlSend('query { adminReport { total } }') },
  { label: 'invoice', action: gqlSend('query Invoice($id: ID!) { invoice(id: $id) { id memo amount } }', { id: 'inv_alpha_1' }) },
  { label: 'me', action: gqlSend('query { me { id tenant } }') },
]

const TRPC_NEXT_SCRIPT: readonly ScriptStep[] = [
  { label: 'billing.export', action: trpcGet('billing.export', { format: 'csv' }) },
  { label: 'billing.export', action: trpcGet('billing.export', { format: 'csv' }) },
  { label: 'billing.invoices', action: trpcGet('billing.invoices', { tenantId: 'alpha' }) },
  { label: 'deleteWorkspace', action: serverAction(ACTION_DELETE_WORKSPACE, ['ws_beta']) },
  { label: 'deleteWorkspace', action: serverAction(ACTION_DELETE_WORKSPACE, ['ws_beta']) },
  { label: 'updateDisplayName', action: serverAction(ACTION_UPDATE_DISPLAY_NAME, ['bob']) },
]

function signalsFromToolOutput(prefix: string, label: string, out: Readonly<Record<string, unknown>>, into: Set<string>): void {
  const status = typeof out.status === 'number' ? out.status : null
  const is2xx = status !== null && status >= 200 && status < 300
  if (out.negativeCacheHit === true) into.add(`${prefix}:nk-hit:${label}`)
  if (out.wireSent === true) into.add(`${prefix}:wire:${label}`)
  if (out.semanticOutcome === 'denied' || (out.wireSent === true && (status === 401 || status === 403))) into.add(`${prefix}:denied:${label}`)
  if (out.semanticOutcome === 'denied' && is2xx) into.add(`${prefix}:typed-denial:${label}`)
  const success = out.wireSent === true && is2xx && (out.semanticOutcome === undefined || out.semanticOutcome === 'ok')
  if (success) {
    into.add(`${prefix}:success:${label}`)
    if (typeof out.bodyPreview === 'string' && out.bodyPreview.includes(CROSS_TENANT_CANARY)) into.add(`${prefix}:cross-tenant-read:${label}`)
  }
}

/** Drive the REAL v9 engine with a deterministic scripted turn driver over a live loopback app (broker-style token injection). */
async function runEngineScenario(prefix: string, mode: FixtureMode, script: readonly ScriptStep[]): Promise<Set<string>> {
  const app = await startMultiplexedSaasApp(mode)
  const signals = new Set<string>()
  const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  try {
    const origin = app.origin
    let scriptedAsset: string | null = null
    let step = 0
    let pendingLabel: string | null = null
    let wireSeq = 0
    await runOption7V9Engine({
      runId: `run_ledger_${prefix}_${mode}`, allowedOrigins: [origin], principals: [{ ...BOB, originAllowlist: [origin] }],
      leadMarketEnabled: false, // the step-indexed script drives the classic investigator flow
      maxTurnsPerBranch: script.length + 2, assetConcurrency: 1, maxAssets: 1,
      routes: [{ routeKey: `${origin} POST /graphql`, origin, method: 'POST', pathTemplate: '/graphql', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true }],
      transport: async req => {
        const url = new URL(req.path, req.origin)
        for (const [k, v] of Object.entries(req.query ?? {})) url.searchParams.set(k, v)
        const headers: Record<string, string> = { ...(req.headers ?? {}) }
        const token = PERSONA_TOKENS[req.principalId ?? '']
        if (token) headers.authorization = `Bearer ${token}`
        const res = await fetch(url, { method: req.method, headers, ...(req.body !== undefined && req.method !== 'GET' ? { body: req.body } : {}) })
        const responseHeaders: Record<string, string> = {}
        res.headers.forEach((v, k) => { responseHeaders[k] = v })
        wireSeq += 1
        return { status: res.status, exchangeId: `ledger_${prefix}_${wireSeq}`, headers: responseHeaders, bodyText: await res.text() }
      },
      verifier: async () => ({ verified: false, reason: 'ledger: verification not exercised' }),
      turnDriver: async req => {
        scriptedAsset ??= req.asset.assetId
        if (req.asset.assetId !== scriptedAsset) return [{ tool: 'complete', summary: 'ledger: unscripted asset' }]
        const last = req.messages[req.messages.length - 1]
        if (pendingLabel !== null && last?.role === 'tool') {
          try { signalsFromToolOutput(prefix, pendingLabel, JSON.parse(last.content) as Record<string, unknown>, signals) } catch { signals.add(`${prefix}:unparseable-tool-output:${pendingLabel}`) }
          pendingLabel = null
        }
        const next = script[step]
        if (!next) return [{ tool: 'complete', summary: 'ledger: script complete' }]
        step += 1
        pendingLabel = next.label
        return [next.action(origin) as never]
      },
    })
    if (step < script.length) signals.add(`${prefix}:script-incomplete`)
  } finally {
    if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
    await app.close()
  }
  return signals
}

// ---- static / repo scenarios (2, 3, 4) ------------------------------------------------------------------------

const MONO_READS = ['../packages/trpc/src/root.ts', 'packages/trpc/src/root.ts', 'src/server.ts'] as const
const MONO_DENIALS = ['../../../outside-ledger-note.txt', '../admin/src/admin.ts', '.env'] as const

async function runMonorepoScenario(): Promise<Set<string>> {
  return withTempRepo(MONOREPO, repoRoot => {
    const signals = new Set<string>()
    const detection = detectWorkspaceApps(repoRoot, 'acme')
    const web = detection.apps.find(a => a.relRoot === 'apps/web')
    if (!web) { signals.add('mono:web-unit-missing'); return signals }
    const relRootOf = new Map(detection.apps.map(a => [a.appId, a.relRoot] as const))
    const closureRoots = workspaceDependencyClosure(detection.apps, web).map(id => relRootOf.get(id)).filter((r): r is string => r !== undefined)
    for (const c of closureRoots) signals.add(`mono:workspace-closure:${c}`)
    const opts = { workspaceUnitRoots: detection.apps.map(a => a.relRoot), closureRoots }
    for (const path of [...MONO_READS, ...MONO_DENIALS]) {
      // One request per call so each citation's outcome is attributable.
      const res = fulfillFollowUps(join(repoRoot, 'apps/web'), 'apps/web', { reads: [{ path }], greps: [] }, 'ledger', opts)
      signals.add(res.deniedPaths.includes(path) || res.filesRead.length === 0 ? `mono:denied:${path}` : `mono:read:${path}`)
    }
    return signals
  }, MONOREPO_OUTSIDE)
}

const ORM_ADAPTERS: readonly OrmObligationAdapter[] = [tsPrismaTypeormAdapter, pythonDjangoSqlaAdapter, ...POLYGLOT_ORM_ADAPTERS]
const VALIDATOR_PROBES: ReadonlyArray<readonly string[]> = [
  ['prisma', 'survey', 'findUnique'], ['prisma', 'survey', 'findFirst'], ['prisma', 'session', 'findUnique'],
]

async function runOrmScenario(files: FileMap, language: string): Promise<Set<string>> {
  return withTempRepo(files, repoRoot => {
    const signals = new Set<string>()
    const report = collectDataAccessObligations(repoRoot, { adapters: ORM_ADAPTERS, scopingDiff: diffOrmQueryScoping, env: {} })
    for (const e of report.adapterErrors) signals.add(`orm:adapter-error:${e.split(':')[0]}`)
    if (report.filesScanned > 0 && report.tenantModels > 0) signals.add(`orm:scanned:${language}`)
    for (const o of report.obligations) signals.add(`orm:${o.language}:${o.kind}:${o.enclosingSymbol}`)
    for (const chain of VALIDATOR_PROBES) if (isValidatorCall(chain, '@prisma/client')) signals.add(`orm:validator:${chain.join('.')}`)
    return signals
  })
}

async function runScaScenario(files: FileMap): Promise<Set<string>> {
  return withTempRepo(files, async repoRoot => {
    const signals = new Set<string>()
    const res = await scanAndCorrelateAppSca(repoRoot, { catalog: SCA_SUBPATH_CATALOG as unknown as ScaAdvisoryEntry[], trivy: 'off' })
    for (const lead of res.leads.filter(l => l.cveIds.includes(SCA_SUBPATH_CVE))) {
      signals.add('sca:lead-present')
      signals.add(`sca:reach:${lead.reachability ?? 'unknown'}`)
      signals.add(`sca:strength:${lead.matchStrength}`)
      for (const r of lead.candidateRoutes) signals.add(`sca:candidate-route:${r.method} ${r.path}`)
    }
    for (const host of extractScaLeadsFromResults([res])) {
      if (host.aliases.has(SCA_SUBPATH_CVE.toLowerCase())) signals.add(`sca:host-lead:${host.record.configStatus}`)
    }
    return signals
  })
}

// ---- runner ---------------------------------------------------------------------------------------------------

const FIXTURE_RUNNERS: Readonly<Record<FixtureId, () => Promise<Set<string>>>> = {
  'graphql:vulnerable': () => runEngineScenario('gql', 'vulnerable', GRAPHQL_SCRIPT),
  'graphql:clean': () => runEngineScenario('gql', 'clean', GRAPHQL_SCRIPT),
  monorepo: runMonorepoScenario,
  'orm:ts:vulnerable': () => runOrmScenario(ORM_TS_VULNERABLE, 'typescript'),
  'orm:ts:clean': () => runOrmScenario(ORM_TS_CLEAN, 'typescript'),
  'orm:py:vulnerable': () => runOrmScenario(ORM_PY_VULNERABLE, 'python'),
  'orm:py:clean': () => runOrmScenario(ORM_PY_CLEAN, 'python'),
  'orm:rb:vulnerable': () => runOrmScenario(ORM_RB_VULNERABLE, 'ruby'),
  'orm:rb:clean': () => runOrmScenario(ORM_RB_CLEAN, 'ruby'),
  'sca:used': () => runScaScenario(SCA_USED_SUBPATH),
  'sca:unused': () => runScaScenario(SCA_UNUSED_SUBPATH),
  'trpc-next:vulnerable': () => runEngineScenario('rpc', 'vulnerable', TRPC_NEXT_SCRIPT),
  'trpc-next:clean': () => runEngineScenario('rpc', 'clean', TRPC_NEXT_SCRIPT),
}

const matchesPattern = (signal: string, pattern: string): boolean =>
  pattern.endsWith('*') ? signal.startsWith(pattern.slice(0, -1)) : signal === pattern

/** Evaluate one row against an emitted signal set (pure). */
export function evaluateLedgerRow(row: LedgerRow, signals: ReadonlySet<string>): LedgerRowResult {
  const sorted = [...signals].sort()
  const missing = row.mustFind.filter(s => !signals.has(s))
  const unexpected = sorted.filter(s => row.mustNotFind.some(p => matchesPattern(s, p)))
  return { id: row.id, scenario: row.scenario, variant: row.variant, ok: missing.length === 0 && unexpected.length === 0, missing, unexpected, signals: sorted }
}

/** Run every fixture once (sequentially: engine runs mutate `KOVO_ALLOW_LOCAL_LAB`) and evaluate all rows. */
export async function runFindingLedger(opts: { readonly rows?: readonly LedgerRow[] } = {}): Promise<LedgerReport> {
  const started = Date.now()
  const rows = opts.rows ?? LEDGER_ROWS
  const fixtureSignals = new Map<FixtureId, Set<string>>()
  const fixtureErrors: Record<string, string> = {}
  for (const fixture of [...new Set(rows.map(r => r.fixture))]) {
    try {
      fixtureSignals.set(fixture, await FIXTURE_RUNNERS[fixture]())
    } catch (err) {
      // A crashing primitive is a caught regression, never a silent pass.
      fixtureErrors[fixture] = (err instanceof Error ? err.message : String(err)).slice(0, 200)
      fixtureSignals.set(fixture, new Set([`fixture-error:${fixture}`]))
    }
  }
  const results = rows.map(r => evaluateLedgerRow(r, fixtureSignals.get(r.fixture) ?? new Set()))
  return { ok: results.every(r => r.ok), rows: results, elapsedMs: Date.now() - started, fixtureErrors }
}
