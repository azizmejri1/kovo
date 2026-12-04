/**
 * v11 Stage-Ablation seed surface (dev-only `kovo scan --seed-surface <json>` / `--seed-surface-only`).
 *
 * Seeded leads are DISCOVERY HINTS only: they enter the Lead Market as top-priority code-audit hypotheses at T=0 and
 * still need live brokered probing + the untouched confirmation kernel to confirm anything. Nothing here touches
 * verification, scope, or the kernel; origins outside the run's approved set are dropped (fail closed). The CLI arms a
 * run in-process before `Execution.start()`; `runV9EngineBody` (`./index.ts`) applies it.
 */
import type { CodeAuditHypothesis } from './asset-triage.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { HUNTER_ASSET_ID_PREFIX } from './multi-lens-hunters.ts'
import type { Option7EngineDeps, Option7TurnDriver } from './option7-coordinator.ts'

/** DoS bound on one seed surface (the ablation use case is 1-5 routes). */
export const MAX_SEED_SURFACE_LEADS = 32
export interface SeedSurfaceLead {
  readonly method: string; readonly path: string; readonly vulnClass: string
  readonly opId?: string; readonly origin?: string; readonly notes?: string
}
export interface SeedSurfaceConfig { readonly leads: readonly SeedSurfaceLead[]; readonly only: boolean }

const SEED_METHODS: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])
const SEED_KEYS: ReadonlySet<string> = new Set(['method', 'path', 'opId', 'vulnClass', 'origin', 'notes'])
const SEED_PATH_RE = /^\/(?!\/)[A-Za-z0-9._~!$&'()*+,;=:@%{}[\]/-]{0,511}$/
const SEED_CLASS_RE = /^[a-z][a-z0-9_]{1,63}$/
const SEED_OPID_RE = /^[A-Za-z0-9_.:/-]{1,200}$/

/** Strict, fail-closed seed-surface validator (unknown keys, bad paths / origins / classes all throw with the entry index). */
export function parseSeedSurfaceLeads(raw: unknown): SeedSurfaceLead[] {
  if (!Array.isArray(raw)) throw new Error('seed surface must be a JSON array of lead objects')
  if (raw.length === 0 || raw.length > MAX_SEED_SURFACE_LEADS) throw new Error(`seed surface must hold 1..${MAX_SEED_SURFACE_LEADS} leads (got ${raw.length})`)
  return raw.map((entry, i) => {
    const bad = (why: string): never => { throw new Error(`seed surface lead #${i}: ${why}`) }
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return bad('must be an object')
    const rec = entry as Record<string, unknown>
    const unknown = Object.keys(rec).filter(k => !SEED_KEYS.has(k))
    if (unknown.length > 0) bad(`unknown key(s) ${unknown.slice(0, 4).join(', ')} (allowed: ${[...SEED_KEYS].join(', ')})`)
    const str = (k: string, required: boolean): string | undefined => {
      const v = rec[k]
      if (v === undefined && !required) return undefined
      if (typeof v !== 'string' || v.trim().length === 0) return bad(`"${k}" must be a non-empty string`)
      return v.trim()
    }
    const method = str('method', true)!.toUpperCase()
    if (!SEED_METHODS.has(method)) bad(`unsupported method "${method}"`)
    const path = str('path', true)!
    if (!SEED_PATH_RE.test(path) || path.split('/').some(s => s === '.' || s === '..')) bad('"path" must be an origin-relative path template (no scheme, query, fragment, whitespace, or dot segments)')
    const vulnClass = str('vulnClass', true)!.toLowerCase()
    if (!SEED_CLASS_RE.test(vulnClass)) bad('"vulnClass" must be a snake_case class id')
    const opId = str('opId', false)
    if (opId !== undefined && !SEED_OPID_RE.test(opId)) bad('"opId" has unsupported characters')
    const notes = str('notes', false)
    if (notes !== undefined && notes.length > 500) bad('"notes" exceeds 500 characters')
    const originRaw = str('origin', false)
    let origin: string | undefined
    if (originRaw !== undefined) {
      let parsed: URL | null = null
      try { parsed = new URL(originRaw) } catch { /* rejected below */ }
      if (!parsed || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.origin !== originRaw.replace(/\/$/, '').toLowerCase()) bad('"origin" must be a bare http(s) origin')
      origin = parsed!.origin.toLowerCase()
    }
    return { method, path, vulnClass, ...(opId ? { opId } : {}), ...(origin ? { origin } : {}), ...(notes ? { notes } : {}) }
  })
}

const SEED_SURFACE_REGISTRY = new Map<string, SeedSurfaceConfig>()
/** Arm a run's seed surface (in-process, before the engine starts); re-validates so no caller can smuggle an unchecked lead. */
export function armRunSeedSurface(runId: string, config: SeedSurfaceConfig): void {
  SEED_SURFACE_REGISTRY.set(runId, Object.freeze({ leads: Object.freeze(parseSeedSurfaceLeads(config.leads)), only: config.only === true }))
}
export function disarmRunSeedSurface(runId: string): void { SEED_SURFACE_REGISTRY.delete(runId) }
export function armedRunSeedSurface(runId: string): SeedSurfaceConfig | null { return SEED_SURFACE_REGISTRY.get(runId) ?? null }

export interface AppliedSeedSurface {
  readonly only: boolean; readonly routes: Option7EngineDeps['routes']; readonly hypotheses: readonly CodeAuditHypothesis[]
  readonly seededPaths: ReadonlySet<string>; gatedHunterTurns: number
}

/** Bind armed seeds to approved origins, register absent routes, and mint top-priority hypotheses (one event, secret-free). */
export function applySeedSurface(
  storage: { event(runId: string | null, kind: string, message: string, detail?: Record<string, unknown>): unknown },
  runId: string, baseRoutes: Option7EngineDeps['routes'], approved: readonly string[],
): AppliedSeedSurface | null {
  const config = armedRunSeedSurface(runId)
  if (!config) return null
  const routes = config.only ? [] as Option7EngineDeps['routes'][number][] : [...baseRoutes]
  const known = new Set(routes.map(r => r.routeKey)), hypotheses: CodeAuditHypothesis[] = [], seededPaths = new Set<string>()
  const dropped: Array<{ index: number; reason: string }> = []
  let routesAdded = 0
  config.leads.forEach((lead, index) => {
    const origin = lead.origin ?? approved[0]
    if (!origin || !approved.includes(origin)) { dropped.push({ index, reason: origin ? 'origin_not_approved' : 'no_approved_origin' }); return }
    const routeKey = `${origin} ${lead.method} ${lead.path}`
    if (!known.has(routeKey)) {
      known.add(routeKey)
      if (!baseRoutes.some(r => r.routeKey === routeKey)) routesAdded += 1
      routes.push({ routeKey, origin, method: lead.method, pathTemplate: lead.path, authSchemes: [], isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(lead.method), isAuthInfra: false, authoritative: true })
    }
    seededPaths.add(lead.path)
    hypotheses.push({
      id: `seed_surface_${index + 1}`, origin, method: lead.method, pathTemplate: lead.path, category: lead.vulnClass, priority: 100,
      summary: `Operator seed-surface lead (stage ablation hint, unverified): ${lead.vulnClass} on ${lead.method} ${lead.path}${lead.opId ? ` (op ${lead.opId})` : ''}`,
      ...(lead.notes ? { detail: lead.notes } : {}),
    })
  })
  try {
    storage.event(runId, 'v11.seed_surface.applied', `Stage-ablation seed surface: ${hypotheses.length}/${config.leads.length} lead(s) seeded at T=0 (${config.only ? 'seed-surface-only' : 'plus full discovery'}), ${routesAdded} route(s) registered.`, {
      only: config.only, seeded: hypotheses.length, dropped, routesAdded, operations: hypotheses.map(h => `${h.method} ${h.pathTemplate}`),
    })
  } catch { /* telemetry is additive */ }
  return { only: config.only, routes, hypotheses, seededPaths, gatedHunterTurns: 0 }
}

/** The `V9Option7ExecutionSeam` fields `--seed-surface-only` overrides (structural: no import cycle with `./index.ts`). */
interface SeedOnlySeamFields {
  readonly v9TurnDriver?: Option7TurnDriver | null
  readonly routes?: Option7EngineDeps['routes']
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly workflowPlans?: Option7EngineDeps['workflowPlans']
  readonly dataAccessObligations?: Option7EngineDeps['dataAccessObligations']
  readonly runtimeServerActions?: Option7EngineDeps['runtimeServerActions']
  readonly v9RunCodeAudit?: ((signal: AbortSignal) => Promise<unknown>) | null
  readonly matrixSweepEnabled?: Option7EngineDeps['matrixSweepEnabled']
  readonly worldBuilderEnabled?: Option7EngineDeps['worldBuilderEnabled']
  readonly policyLeads?: Option7EngineDeps['policyLeads']
  readonly sdlOperations?: Option7EngineDeps['sdlOperations']
  readonly browser?: Option7EngineDeps['browser']
}

/**
 * `--seed-surface-only` seam: just the seeded routes/leads (no white-box pre-pass, stored hypotheses, matrix sweep,
 * Stage 0.5 World Builder, browser crawl, or policy/SDL route enrichment) and the background multi-lens hunters are settled at the turn driver
 * without an LLM call. Live probing, the corroborated verifier, and the kernel are the run's own, untouched.
 */
export function seedSurfaceOnlySeam<S extends SeedOnlySeamFields>(seam: S, seed: AppliedSeedSurface): S {
  const driver = seam.v9TurnDriver!
  return {
    ...seam, routes: seed.routes, codeAuditHypotheses: [], workflowPlans: [], dataAccessObligations: [], runtimeServerActions: [],
    v9RunCodeAudit: null, matrixSweepEnabled: false, worldBuilderEnabled: false, policyLeads: [], sdlOperations: [], browser: null,
    v9TurnDriver: async req => {
      if (!req.asset.assetId.startsWith(HUNTER_ASSET_ID_PREFIX)) return driver(req)
      seed.gatedHunterTurns += 1
      return [{ tool: 'complete', summary: 'seed-surface-only ablation: background hunters are disabled for this run' }]
    },
  }
}

/** Seed-surface-only: deterministic specialists turn every Auth X-Ray asymmetry into a lead, so scope them to the seeded paths. */
export function scopeAuthXRayToSeedSurface(report: AuthXRayReport, seed: AppliedSeedSurface): AuthXRayReport {
  const asymmetries = report.asymmetries.filter(a => seed.seededPaths.has(a.path))
  return { ...report, asymmetries, summary: { ...report.summary, asymmetryCount: asymmetries.length, highSeverityAsymmetryCount: asymmetries.filter(a => a.severity === 'high').length } }
}
