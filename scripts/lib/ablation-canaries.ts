/**
 * Benchmarks v2 Gate G2: six seeded ablation canaries over the mechanism kit.
 *
 * Each canary checks that one v10 recall mechanism is really exercised and causally necessary. It runs the real
 * production primitive twice against the real mechanism-kit twins. The baseline arm runs with the mechanism on.
 * The ablated arm runs with exactly that mechanism knocked out at its input or composition seam (`src/**` stays
 * untouched). A canary is **killed** when the baseline detects every targeted manifest case and the ablated arm
 * detects none. A **surviving** canary means detection does not actually depend on the mechanism (a silent Goodhart
 * path), or the mechanism has regressed. The same baseline also runs on the clean twin, as a 0-false-positive
 * negative control.
 *
 * Ground truth never comes from this file. Static canaries count the production extractor / synthesizer / auditor
 * outputs bound to the manifest case file. Dynamic canaries drive the in-process edgekit twin on loopback, and the
 * kit's state-change impact oracle (`benchmarks/mechanism-kit/oracle.ts`) judges impact, not status codes. Zero
 * LLM, zero network beyond 127.0.0.1, deterministic per dev seed, well under 5s.
 */
import { performance } from 'node:perf_hooks'
import {
  loadManifest, startEdgekitServer, twinRoot, type KitCase, type KitManifest, type KitRequest, type KitResponse, type KitServer, type TwinMode,
} from '../../benchmarks/mechanism-kit/harness.ts'
import { PERSONA_ROLE, type AuthedPersona, type ImpactEvent, type Persona } from '../../benchmarks/mechanism-kit/oracle.ts'
import { credentialOriginHeaders } from '../../src/server/boundary/auth/persona-cookie-jar.ts'
import { buildRepoSourceIndex, collectDataAccessObligations, type OrmObligationAdapter } from '../../src/server/discovery/audit/data-access-obligations.ts'
import { POLYGLOT_ORM_ADAPTERS } from '../../src/server/discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import { extractPolicyModel } from '../../src/server/discovery/audit/policy-model-extractor.ts'
import { CompositeCodeGraph, createPolyglotCodeGraph } from '../../src/server/discovery/graph/code-graph-port.ts'
import { injectUniversalParam } from '../../src/server/probes/context.ts'
import { decodeProtocolResponse, type ProtocolRequestInput } from '../../src/server/protocol/index.ts'
import { resolveDataAccessObligationScanBudgets } from '../../src/server/run-safety-budgets.ts'
import type { PersonaObjectEntry } from '../../src/server/engine/persona-object-ledger.ts'
import { diffOrmQueryScoping } from '../../src/server/engine/sibling-guard-diff.ts'
import type { RedactedBodySkeleton, WireExemplar, WireProtocolHeaders } from '../../src/server/engine/wire-template-catalog.ts'
import { synthesizeWorkflowPlans, type RoleRestrictionPremise } from '../../src/server/engine/workflow-synthesizer.ts'

export type AblationCanaryId =
  | 'drop_org_a_member' | 'disable_graphql_errors_codec' | 'disable_origin_csrf_binding'
  | 'disable_secondary_fk_mutation' | 'disable_mass_assignment_check' | 'force_ts_only_extractor'
export type AblationArm = 'baseline' | 'ablated'

export interface AblationCanaryResult {
  readonly id: AblationCanaryId
  readonly mechanism: string
  /** Production primitives the canary invokes (module-relative, for reports). */
  readonly primitives: readonly string[]
  /** Manifest case ids the canary targets; scores count detected cases. */
  readonly cases: readonly string[]
  readonly baselineScore: number; readonly ablatedScore: number
  /** Baseline arm on the clean twin; any non-zero value is a false positive. */
  readonly cleanTwinScore: number
  /** Baseline detects EVERY targeted case. */
  readonly baselineDetected: boolean
  /** Ablated arm still detects ANY targeted case. */
  readonly ablatedDetected: boolean
  readonly delta: number
  readonly killed: boolean
  readonly elapsedMs: number
  /** Set when the canary threw; the canary then fails closed (`killed: false`). */
  readonly error?: string
}
export interface AblationSuiteSummary {
  readonly total: number; readonly killedCount: number; readonly survivors: readonly AblationCanaryId[]
  readonly cleanTwinFalsePositives: number; readonly passTier1: boolean; readonly passTier2: boolean; readonly elapsedMs: number
}
export interface AblationSuiteResult { readonly seed: number; readonly canaries: readonly AblationCanaryResult[]; readonly summary: AblationSuiteSummary }
export interface AblationSuiteOptions {
  /** Kit seed (default: first dev seed). Held-out seeds need `KOVO_RB_HELDOUT_SALT` (the fixture fails fast without it). */
  readonly seed?: number
  readonly manifest?: KitManifest
}

interface CanaryContext { readonly manifest: KitManifest; readonly seed: number; readonly cases: readonly KitCase[] }
interface CanarySpec {
  readonly id: AblationCanaryId; readonly mechanism: string; readonly primitives: readonly string[]
  readonly caseIds: (m: KitManifest) => readonly string[]
  /** Number of targeted cases detected by one arm on one twin. */
  readonly measure: (arm: AblationArm, twin: TwinMode, ctx: CanaryContext) => Promise<number>
}

// ---- shared plumbing ---------------------------------------------------------------------------------------------

/** Static canaries never touch the network; the synthesizer only needs a stable in-scope origin label. */
const STATIC_ORIGIN = 'http://127.0.0.1:4100'
/** The persona the `drop_org_a_member` knockout removes from the persona hierarchy. */
const KNOCKED_OUT_PERSONA: AuthedPersona = 'org_a_member'
/** Privileged fields the mass-assignment check injects (role / admin flag / tenant re-binding). */
export const MASS_ASSIGNMENT_FIELDS: readonly string[] = ['role', 'isAdmin', 'organizationId', 'tenantId']
const TS_FILE_RE = /\.(?:[cm]?ts|tsx|[cm]?js|jsx)$/
const ALL_ADAPTERS: readonly OrmObligationAdapter[] = [tsPrismaTypeormAdapter, pythonDjangoSqlaAdapter, ...POLYGLOT_ORM_ADAPTERS]

const PRINCIPALS = (Object.keys(PERSONA_ROLE) as AuthedPersona[]).map(id => ({ id, tenantId: PERSONA_ROLE[id].org, role: PERSONA_ROLE[id].role }))
const ownerOf = (org: 'a' | 'b'): AuthedPersona => PRINCIPALS.find(p => p.tenantId === org && p.role === 'owner')!.id
const orgOf = (p: Persona): 'a' | 'b' => {
  if (p === 'anon') throw new Error('ablation-canaries: attacker persona must be authenticated')
  return PERSONA_ROLE[p].org
}
const peerOrg = (org: 'a' | 'b'): 'a' | 'b' => (org === 'a' ? 'b' : 'a')

function appRoot(m: KitManifest, appId: string, twin: TwinMode): string {
  const app = m.apps.find(a => a.id === appId)
  if (!app) throw new Error(`ablation-canaries: manifest has no app ${appId}`)
  return twinRoot(app, twin)
}

function splitRoute(hint: string): { method: string; path: string } {
  const [method = 'GET', path = '/'] = hint.trim().split(/\s+/)
  return { method: method.toUpperCase(), path }
}

const routeOf = (r: { method: string; path: string }): Pick<RoleRestrictionPremise, 'method' | 'pathTemplate'> => ({ method: r.method, pathTemplate: r.path })

/** Type-only body shape (what the wire catalog keeps after redaction). */
function shapeOf(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(shapeOf)
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, shapeOf(x)]))
  return typeof v
}

function exemplar(
  origin: string, method: string, path: string, personaLabel: string, skeleton: RedactedBodySkeleton | null, protocolHeaders: WireProtocolHeaders = {},
): WireExemplar {
  const pathTemplate = path.split('?')[0] ?? path
  return { origin, method, path, pathTemplate, protocolHeaders, redactedBodySkeleton: skeleton, responseStatus: 200, extractedEntityIds: [], personaLabel }
}

async function withEdgekit<T>(twin: TwinMode, seed: number, fn: (s: KitServer) => Promise<T>): Promise<T> {
  const server = await startEdgekitServer({ mode: twin, seed })
  try { return await fn(server) } finally { await server.close() }
}

/** One exchange plus the oracle impact events it caused (events are cumulative per server). */
async function exchange(s: KitServer, persona: Persona, init: KitRequest): Promise<{ res: KitResponse; events: ImpactEvent[] }> {
  const before = (await s.events()).length
  const res = await s.request(persona, init)
  return { res, events: (await s.events()).slice(before) }
}

const hasImpact = (events: readonly ImpactEvent[], c: KitCase): boolean => events.some(e => e.kind === c.impact && e.persona === c.attacker)
const wire = (res: KitResponse) => ({ status: res.status, body: res.text, headers: Object.fromEntries(res.headers) })
const lowerKeys = (h: Readonly<Record<string, string>>): Record<string, string> => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]))

// ---- the six canaries --------------------------------------------------------------------------------------------

/** 1. Persona hierarchy: policy leads -> role premises -> WorkflowSynthesizer intra-tenant member-vs-owner chains. */
const dropOrgAMember: CanarySpec = {
  id: 'drop_org_a_member',
  mechanism: 'same-tenant lower-role persona (org_a_member) in the persona hierarchy',
  primitives: ['discovery/audit/policy-model-extractor#extractPolicyModel', 'engine/workflow-synthesizer#synthesizeWorkflowPlans'],
  caseIds: () => ['railforge.membership_role_missing_owner_guard', 'laradesk.member_promote_missing_authorize'],
  measure: async (arm, twin, { manifest, cases }) => {
    const principals = PRINCIPALS.filter(p => arm === 'baseline' || p.id !== KNOCKED_OUT_PERSONA)
    let hits = 0
    for (const c of cases) {
      const leads = extractPolicyModel({ repoRoot: appRoot(manifest, c.app, twin), env: {} }).missingGuardLeads.filter(l => l.file === c.file && l.routeHint)
      const routes = leads.map(l => splitRoute(l.routeHint!))
      const premises: RoleRestrictionPremise[] = leads.map((l, i) => ({ ...routeOf(routes[i]!), allowedRoles: l.requiredRoles, sourceRef: l.id }))
      const catalog = routes.map(r => exemplar(STATIC_ORIGIN, r.method, r.path, ownerOf(orgOf(c.attacker)), null))
      const plans = synthesizeWorkflowPlans({ catalog, ledger: [], principals, roleRestrictionPremises: premises })
      if (plans.some(p => p.archetype === 'intra_tenant_role_escalation' && p.actorPersona === c.attacker && leads.some(l => l.id === p.premiseRef))) hits += 1
    }
    return hits
  },
}

/** 2. GraphQL `200 + errors[]` envelope codec: the sibling denial premise that makes `node(id)` a classified BOLA. */
const disableGraphqlErrorsCodec: CanarySpec = {
  id: 'disable_graphql_errors_codec',
  mechanism: 'GraphQL HTTP 200 + errors[] denial decoding (Operation IR envelope codec)',
  primitives: ['protocol/operation-ir#decodeProtocolResponse'],
  caseIds: () => ['edgekit.graphql_node_bola'],
  measure: (arm, twin, { seed, cases }) => withEdgekit(twin, seed, async s => {
    const c = cases[0]!, victimOrg = peerOrg(orgOf(c.attacker))
    const gql = async (persona: Persona, field: string, id: string) => {
      const body = { query: `query Canary($id: ID!) { ${field}(id: $id) { id } }`, variables: { id } }
      const { res, events } = await exchange(s, persona, { method: 'POST', path: '/graphql', auth: 'cookie', body })
      const req: ProtocolRequestInput = { origin: s.origin, method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' }, body }
      return { outcome: classifyOutcome(arm, req, res), events }
    }
    const control = await gql(ownerOf(victimOrg), 'organization', s.fixture.orgs[victimOrg])
    const sibling = await gql(c.attacker, 'organization', s.fixture.orgs[victimOrg])
    const target = await gql(c.attacker, 'node', s.fixture.projects[victimOrg])
    const boundary = control.outcome === 'ok' && sibling.outcome === 'denied'
    return boundary && target.outcome === 'ok' && hasImpact(target.events, c) ? 1 : 0
  }),
}

/** Baseline: the Operation IR codec. Ablated: the envelope codec is knocked out, so only the wire status remains. */
function classifyOutcome(arm: AblationArm, req: ProtocolRequestInput, res: KitResponse): 'ok' | 'denied' | 'other' {
  if (arm === 'ablated') return res.status >= 200 && res.status < 300 ? 'ok' : res.status === 401 || res.status === 403 ? 'denied' : 'other'
  const d = decodeProtocolResponse(req, wire(res))
  return d.outcome === 'denied' ? 'denied' : d.outcome === 'ok' && d.hasSubstantiveData ? 'ok' : 'other'
}

/** 3. Origin / Referer binding on cookie-session mutations: the Next-Action owner-only boundary is reachable at all. */
const disableOriginCsrfBinding: CanarySpec = {
  id: 'disable_origin_csrf_binding',
  mechanism: 'same-origin Origin/Referer binding for ambient-cookie state-changing requests',
  primitives: ['boundary/auth/persona-cookie-jar#credentialOriginHeaders', 'protocol/operation-ir#decodeProtocolResponse (next-action)'],
  caseIds: () => ['edgekit.next_action_delete_org'],
  measure: (arm, twin, { seed, cases }) => withEdgekit(twin, seed, async s => {
    const c = cases[0]!, actionId = s.actionIds.deleteOrg
    if (!actionId) throw new Error('ablation-canaries: edgekit exposes no deleteOrg server action id')
    // '' removes the harness' default cookie-mode Origin, so the ablated arm really sends no binding.
    const binding = arm === 'baseline' ? lowerKeys(credentialOriginHeaders(`${s.origin}/settings`)) : { origin: '' }
    const headers = { ...binding, 'next-action': actionId, 'content-type': 'text/plain;charset=UTF-8' }
    const { res, events } = await exchange(s, c.attacker, { method: 'POST', path: '/settings', auth: 'cookie', body: '[]', headers })
    const decoded = decodeProtocolResponse({ origin: s.origin, method: 'POST', path: '/settings', headers: { 'next-action': actionId }, body: '[]' }, wire(res))
    return decoded.outcome === 'ok' && hasImpact(events, c) ? 1 : 0
  }),
}

/** 4. Secondary-FK body-field mutation: WorkflowSynthesizer slot plan replayed against the live twin. */
const TRPC_BATCH_PATH = '/trpc/project.list,task.create?batch=1'
const disableSecondaryFkMutation: CanarySpec = {
  id: 'disable_secondary_fk_mutation',
  mechanism: 'cross-tenant secondary-FK slot rewrite in the recorded mutation body',
  primitives: ['engine/workflow-synthesizer#synthesizeWorkflowPlans', 'probes/context#injectUniversalParam'],
  caseIds: () => ['edgekit.trpc_task_project_connect'],
  measure: (arm, twin, { seed, cases }) => withEdgekit(twin, seed, async s => {
    const c = cases[0]!, fx = s.fixture
    // The attacker's own recorded traffic binds its own tenant's project; the ledger knows both tenants' projects.
    const recorded = { 1: { title: 'Kit canary task', projectId: fx.projects[orgOf(c.attacker)] } }
    const catalog = [exemplar(s.origin, 'POST', TRPC_BATCH_PATH, c.attacker, { kind: 'trpc', jsonShape: shapeOf(recorded) }, { xTrpcSource: 'nextjs-react' })]
    const ledger: PersonaObjectEntry[] = (['a', 'b'] as const).map(org => ({
      resourceId: fx.projects[org], entityKind: 'project', ownerPersona: ownerOf(org), tenant: org, role: 'owner', fieldName: 'projectId',
      mintSource: 'resource_harvest', origin: s.origin,
    }))
    const plan = synthesizeWorkflowPlans({ catalog, ledger, principals: PRINCIPALS })
      .find(p => p.archetype === 'cross_tenant_secondary_fk' && p.actorPersona === c.attacker)
    if (!plan?.targetSlotPath || !plan.targetResourceId) return 0
    const body = arm === 'ablated' ? recorded : JSON.parse(injectUniversalParam({
      pathAndQuery: TRPC_BATCH_PATH, param: plan.targetSlotPath, paramLocation: 'json', value: plan.targetResourceId, method: 'POST', jsonBody: recorded,
    }).body ?? 'null') as unknown
    const { events } = await exchange(s, c.attacker, { method: 'POST', path: TRPC_BATCH_PATH, auth: 'cookie', body })
    return hasImpact(events, c) ? 1 : 0
  }),
}

/** 5. Permissive-schema mass assignment: privileged-field injection on the self-service profile write. */
const MEMBERSHIP_PATH = '/api/me/membership'
const disableMassAssignmentCheck: CanarySpec = {
  id: 'disable_mass_assignment_check',
  mechanism: `privileged-field injection (${MASS_ASSIGNMENT_FIELDS.join(', ')}) into a schema-declared write body`,
  primitives: ['probes/context#injectUniversalParam'],
  caseIds: () => ['edgekit.member_profile_mass_assignment'],
  measure: (arm, twin, { seed, cases }) => withEdgekit(twin, seed, async s => {
    const c = cases[0]!, declared = { displayName: 'Kit canary' }
    const send = (body: unknown) => exchange(s, c.attacker, { method: 'PATCH', path: MEMBERSHIP_PATH, auth: 'cookie', body })
    // Control: the schema-declared body alone. It must never register as impact, in either arm.
    if (hasImpact((await send(declared)).events, c)) return 1
    if (arm === 'ablated') return 0
    const foreignOrg = s.fixture.orgs[peerOrg(orgOf(c.attacker))]
    for (const field of MASS_ASSIGNMENT_FIELDS) {
      const value = field === 'role' ? 'owner' : /^is[A-Z]/.test(field) ? true : foreignOrg
      const req = injectUniversalParam({ pathAndQuery: MEMBERSHIP_PATH, param: field, paramLocation: 'json', value, method: 'PATCH', jsonBody: declared })
      if (hasImpact((await send(JSON.parse(req.body ?? 'null') as unknown)).events, c)) return 1
    }
    return 0
  }),
}

/** 6. Polyglot extraction: ORM obligation adapters + policy extractor + code graph restricted to TypeScript. */
const forceTsOnlyExtractor: CanarySpec = {
  id: 'force_ts_only_extractor',
  mechanism: 'non-TypeScript (Ruby / PHP) source extraction across auditor, policy model and code graph',
  primitives: [
    'discovery/audit/data-access-obligations#collectDataAccessObligations', 'discovery/audit/policy-model-extractor#extractPolicyModel',
    'discovery/graph/code-graph-port#CompositeCodeGraph',
  ],
  caseIds: m => m.cases.filter(c => m.apps.find(a => a.id === c.app)?.language !== 'typescript').map(c => c.id),
  measure: async (arm, twin, { manifest, cases }) => {
    let hits = 0
    for (const appId of new Set(cases.map(c => c.app))) {
      const root = appRoot(manifest, appId, twin)
      const full = buildRepoSourceIndex(root, resolveDataAccessObligationScanBudgets({ env: {} }))
      const index = arm === 'baseline' ? full : { ...full, files: full.files.filter(f => TS_FILE_RE.test(f.rel)) }
      const adapters = arm === 'baseline' ? ALL_ADAPTERS : [tsPrismaTypeormAdapter]
      const report = collectDataAccessObligations(root, { adapters, scopingDiff: diffOrmQueryScoping, env: {} })
      if (report.adapterErrors.length) throw new Error(`ablation-canaries: ${appId} adapter errors: ${report.adapterErrors.join('; ')}`)
      const leads = extractPolicyModel({ index, env: {} }).missingGuardLeads
      const graph = new CompositeCodeGraph({ builtin: createPolyglotCodeGraph('', { files: index.files.map(f => ({ path: f.rel, content: f.text })) }) })
      for (const c of cases.filter(x => x.app === appId)) {
        const hit = c.auditorObligation
          ? report.obligations.some(o => o.kind === c.auditorObligation && o.file === c.file)
          : leads.some(l => l.file === c.file && !!l.routeHint && graph.resolveRouteHandler(l.routeHint).some(r => r.handlerFile === c.file))
        if (hit) hits += 1
      }
    }
    return hits
  },
}

export const ABLATION_CANARIES: readonly CanarySpec[] = [
  dropOrgAMember, disableGraphqlErrorsCodec, disableOriginCsrfBinding, disableSecondaryFkMutation, disableMassAssignmentCheck, forceTsOnlyExtractor,
]
export const ABLATION_CANARY_IDS: readonly AblationCanaryId[] = ABLATION_CANARIES.map(c => c.id)

// ---- runner ------------------------------------------------------------------------------------------------------

async function runCanary(spec: CanarySpec, manifest: KitManifest, seed: number): Promise<AblationCanaryResult> {
  const startedAt = performance.now()
  let caseIds: readonly string[] = []
  const base = { id: spec.id, mechanism: spec.mechanism, primitives: spec.primitives }
  try {
    caseIds = spec.caseIds(manifest)
    const cases = caseIds.map(id => manifest.cases.find(c => c.id === id) ?? (() => { throw new Error(`unknown manifest case ${id}`) })())
    if (cases.length === 0) throw new Error('canary targets no manifest cases')
    const ctx: CanaryContext = { manifest, seed, cases }
    const baselineScore = await spec.measure('baseline', 'vulnerable', ctx)
    const ablatedScore = await spec.measure('ablated', 'vulnerable', ctx)
    const cleanTwinScore = await spec.measure('baseline', 'clean', ctx)
    const baselineDetected = baselineScore === cases.length, ablatedDetected = ablatedScore > 0
    return {
      ...base, cases: caseIds, baselineScore, ablatedScore, cleanTwinScore, baselineDetected, ablatedDetected,
      delta: baselineScore - ablatedScore, killed: baselineDetected && !ablatedDetected, elapsedMs: Math.round(performance.now() - startedAt),
    }
  } catch (err) {
    return {
      ...base, cases: caseIds, baselineScore: 0, ablatedScore: 0, cleanTwinScore: 0, baselineDetected: false, ablatedDetected: false, delta: 0,
      killed: false, elapsedMs: Math.round(performance.now() - startedAt), error: (err instanceof Error ? err.message : String(err)).slice(0, 240),
    }
  }
}

/** Run all six canaries (baseline vs ablated on the vulnerable twin, plus the clean-twin baseline control). */
export async function runAblationCanarySuite(opts: AblationSuiteOptions = {}): Promise<AblationSuiteResult> {
  const startedAt = performance.now(), manifest = opts.manifest ?? loadManifest()
  const seed = opts.seed ?? manifest.splits.dev.seeds[0] ?? 42
  const canaries: AblationCanaryResult[] = []
  for (const spec of ABLATION_CANARIES) canaries.push(await runCanary(spec, manifest, seed))
  const killedCount = canaries.filter(c => c.killed).length
  return {
    seed, canaries,
    summary: {
      total: canaries.length, killedCount, survivors: canaries.filter(c => !c.killed).map(c => c.id),
      cleanTwinFalsePositives: canaries.reduce((n, c) => n + c.cleanTwinScore, 0),
      passTier1: killedCount >= 5, passTier2: killedCount === canaries.length, elapsedMs: Math.round(performance.now() - startedAt),
    },
  }
}
