/**
 * White-box code-guided dossier types + app-unit discovery (WB-1 / WB-2 / WB-2b consumers).
 * Shared `CodeGuidedHypothesis` / `AppAuditUnit` / lead-summary shapes, `discoverAppAuditUnits` origin binding for monorepo
 * `apps/*` and multi-repo layouts, and v11 guard-level recall dossiers. The retired WB-3 sharded LLM auditor lived beside
 * these; the v11 multi-lens hunters now own all LLM white-box reasoning. Strictly defensive QA framing; zero raw `fetch()`.
 */
import { existsSync, lstatSync, readdirSync, realpathSync, statSync } from 'node:fs'
import { basename, join } from 'node:path'
import type {
  ExtractedRolePremise,
  GuardLevelLead,
} from '../discovery/audit/policy-model-extractor.ts'
import type { CodeAuditHypothesis } from './asset-triage.ts'
import {
  detectRepoLayout,
  matchAppToOrigins,
  sharedNameTokens,
  type RepoLayout,
  type RepoOriginBinding,
} from './multirepo-layout.ts'
import { normalizeOrigins, parseRouteToken } from './whitebox-deterministic-promotion.ts'
import { normWorkspaceRel as normRel } from './whitebox-shard-paths.ts'

export {
  parseRouteToken,
  promoteDeterministicHypotheses,
} from './whitebox-deterministic-promotion.ts'
export type HypothesisEvidenceSource =
  | 'static_matrix'
  | 'sibling_diff'
  | 'sca_config'
  | 'llm_audit'
  | 'data_access_obligation'
export type CodeGuidedAuthState = 'anon' | 'self_register' | 'user' | 'cross_tenant' | 'admin'

/** Defensive QA verification guidance attached to a code-guided dossier (zero exploit payloads). */
export interface VerificationHint {
  readonly requiredHeaders?: readonly string[]
  readonly actionId?: string
  readonly selfRegisterEndpoint?: string
  readonly controlVsVariant?: string
  readonly inspectSignal?: string
}
/** Backwards-compatible extension of `CodeAuditHypothesis` carrying rich code-guided dossier fields. */
export interface CodeGuidedHypothesis extends CodeAuditHypothesis {
  readonly appId?: string
  readonly basePath?: string
  readonly anomalyKind?: string
  readonly authStrength?: string
  readonly relatedFiles?: readonly string[]
  readonly evidenceSource: HypothesisEvidenceSource
  readonly authState?: CodeGuidedAuthState
  readonly verificationHint?: VerificationHint
  /** sca_config only (exact `verify_corroborated` args). */ readonly packageName?: string
  readonly advisoryId?: string
  /** v10 P3: explicit role-restriction premise (`intra_tenant_rbac_bfla` sibling RBAC divergence dossiers only). */ readonly rolePremise?: ExtractedRolePremise
}
/** One independently deployable or auditable application/package unit within a workspace. */
export interface AppAuditUnit {
  readonly appId: string
  readonly relRoot: string
  readonly name?: string
  readonly framework?: string
  readonly origins?: readonly string[]
  readonly entryFiles?: readonly string[]
  /** Hostnames / `basePath`s declared by the app's own deploy config (WB-1 origin hints), used for origin binding. */
  readonly hostHints?: readonly string[]
  readonly basePaths?: readonly string[]
  /** Example-env (`.env.template`) origins: weak, never outrank a repo binding. */ readonly envOrigins?: readonly string[]
  /** v10: shared workspace packages this app imports (readable from its shard); `closure_library` units are such packages audited as their own shard. */
  readonly closureRoots?: readonly string[]
  readonly unitKind?: 'app' | 'closure_library'
  /** Logical router kinds (tRPC / GraphQL / server actions / Django / Rails / Spring) the static matrix did not map. */
  readonly unmappedRouters?: readonly string[]
}
/** v10 unsatisfied data-access obligation forwarded to the auditor (see `discovery/audit/data-access-obligations.ts`). */
export interface ObligationLeadSummary {
  readonly id: string
  readonly appId?: string
  readonly kind: string
  readonly language: string
  readonly model: string
  readonly file: string
  readonly line: number
  readonly enclosingSymbol: string
  readonly missingPredicates: readonly string[]
  readonly secondaryFkFields: readonly string[]
  readonly severity: 'high' | 'medium' | 'low'
  readonly summary: string
  readonly siblingScoped?: string
}
/** Optional static route matrix entry (e.g. from Stream WB-1 `static-route-matrix`). */
export interface StaticRouteSummary {
  readonly appId?: string
  readonly method: string
  readonly path: string
  readonly file: string
  readonly line?: number
  readonly handler?: string
  readonly framework?: string
  readonly guards?: readonly string[]
  readonly authStrength?: string
  readonly isServerAction?: boolean
  readonly actionId?: string
  readonly pagePath?: string
  readonly authState?: CodeGuidedAuthState
  readonly relatedFiles?: readonly string[]
}
/** Optional sibling-guard anomaly entry (e.g. from Stream WB-1 `sibling-guard-diff`). */
export interface GuardAnomalySummary {
  readonly id?: string
  readonly appId?: string
  readonly kind: string
  readonly severity: 'high' | 'medium' | 'low'
  readonly confidence?: 'high' | 'medium' | 'low'
  readonly method: string
  readonly path: string
  readonly file: string
  readonly line?: number
  readonly missingGuards: readonly string[]
  readonly peerRoutes?: readonly string[]
  readonly relatedFiles?: readonly string[]
  readonly authState?: CodeGuidedAuthState
  readonly authStrength?: string
  readonly summary?: string
  readonly verificationHint?: VerificationHint
}
/** Optional SCA x configuration lead (e.g. from Stream WB-2 `sca-config-correlator`). */
export interface ScaLeadSummary {
  readonly id?: string
  readonly appId?: string
  readonly basePath?: string
  readonly packageName: string
  readonly version?: string
  readonly advisoryId?: string
  readonly severity: 'critical' | 'high' | 'medium' | 'low'
  readonly matchKind: 'confirmed_config_match' | 'dependency_present' | 'config_heuristic'
  readonly file: string
  readonly line?: number
  readonly relatedFiles?: readonly string[]
  readonly routes?: readonly string[]
  readonly authState?: CodeGuidedAuthState
  readonly summary: string
  readonly verificationHint?: VerificationHint
}

const APP_CONTAINER_DIRS: readonly string[] = ['apps', 'services']
const APP_MANIFEST_FILES: readonly string[] = [
  'package.json',
  'go.mod',
  'pyproject.toml',
  'requirements.txt',
  'Cargo.toml',
  'Gemfile',
  'composer.json',
  'deno.json',
]
const nonEmptyStr = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined

function listWorkspaceSubApps(
  absBase: string,
  relBase: string,
): Array<{ relRoot: string; name: string }> {
  const out: Array<{ relRoot: string; name: string }> = []
  for (const container of APP_CONTAINER_DIRS) {
    const containerAbs = join(absBase, container)
    let names: string[]
    try {
      if (!statSync(containerAbs).isDirectory()) continue
      names = readdirSync(containerAbs).sort()
    } catch {
      continue
    }
    for (const child of names) {
      if (child.startsWith('.') || child === 'node_modules') continue
      const childAbs = join(containerAbs, child)
      try {
        const lst = lstatSync(childAbs)
        if (lst.isSymbolicLink() || !lst.isDirectory()) continue
      } catch {
        continue
      }
      if (!APP_MANIFEST_FILES.some(m => existsSync(join(childAbs, m)))) continue
      out.push({
        relRoot: relBase ? `${relBase}/${container}/${child}` : `${container}/${child}`,
        name: child,
      })
    }
  }
  return out
}

type LiveRouteRef = { readonly origin: string; readonly pathTemplate: string }
type UnitOriginSeed = {
  appId: string
  relRoot: string
  name?: string
  origins?: readonly string[]
  hostHints?: readonly string[]
  basePaths?: readonly string[]
  envOrigins?: readonly string[]
}
const unitTokenName = (u: { appId: string; name?: string }): string =>
  u.name ?? (u.appId.split('/').pop() || u.appId)

function resolveUnitOrigins(
  unit: UnitOriginSeed,
  allowedOrigins: readonly string[],
  bindingsByRepo: ReadonlyMap<string, RepoOriginBinding>,
  serviceOriginMap?: Readonly<Record<string, readonly string[]>>,
  ctx: {
    readonly sharedTokens?: ReadonlySet<string>
    readonly liveRoutes?: readonly LiveRouteRef[]
  } = {},
): string[] {
  const filterAllowed = (list: readonly string[]) =>
    normalizeOrigins(list).filter(o => allowedOrigins.length === 0 || allowedOrigins.includes(o))
  const hintHosts = new Set((unit.hostHints ?? []).map(h => h.trim().toLowerCase()))
  const explicit = filterAllowed([
    ...(unit.origins ?? []),
    ...allowedOrigins.filter(o => {
      try {
        return hintHosts.has(new URL(o).hostname.toLowerCase())
      } catch {
        return false
      }
    }),
  ])
  if (explicit.length > 0) return explicit
  const directSvc = filterAllowed(serviceOriginMap?.[`service:${unit.appId.toLowerCase()}`] ?? [])
  if (directSvc.length > 0) return directSvc
  const repoMatch = [...bindingsByRepo.values()].find(
    b =>
      unit.relRoot === b.relRoot ||
      unit.relRoot.startsWith(`${b.relRoot}/`) ||
      unit.appId === b.repoKey,
  )
  const repoOrigins = repoMatch ? filterAllowed(repoMatch.origins) : []
  // A whole-repo unit keeps its repo binding; a monorepo member prefers its own app-level evidence (name tokens vs
  // subdomains, front-door apex, basePath / path segment) over the repo-wide binding, which it would otherwise inherit.
  if (repoOrigins.length > 0 && unit.relRoot === repoMatch!.relRoot) return repoOrigins
  const appMatch = matchAppToOrigins({
    name: unitTokenName(unit),
    allowedOrigins,
    ...(ctx.sharedTokens ? { sharedTokens: ctx.sharedTokens } : {}),
    ...(unit.basePaths ? { basePaths: unit.basePaths } : {}),
    ...(ctx.liveRoutes ? { liveRoutes: ctx.liveRoutes } : {}),
  })
  const appOrigins = appMatch ? filterAllowed(appMatch.origins) : []
  if (appOrigins.length > 0) return appOrigins
  if (repoOrigins.length > 0) return repoOrigins
  const envOrigins = filterAllowed(unit.envOrigins ?? [])
  if (envOrigins.length > 0) return envOrigins // CA-W1: weakest explicit hint
  const tok = (unit.name ?? unit.appId).toLowerCase()
  const hostMatched = allowedOrigins.filter(o => {
    try {
      return tok.length >= 3 && new URL(o).hostname.toLowerCase().includes(tok)
    } catch {
      return false
    }
  })
  return hostMatched.length > 0 ? hostMatched : [...allowedOrigins]
}

/** Discover or normalize `AppAuditUnit` shards for explicit WB-1 inputs, monorepo `apps/*`, or multi-repo layouts. */
export function discoverAppAuditUnits(input: {
  readonly repoDir: string
  readonly allowedOrigins: readonly string[]
  readonly appUnits?: readonly AppAuditUnit[]
  readonly layout?: RepoLayout
  readonly bindings?: readonly RepoOriginBinding[]
  readonly serviceOriginMap?: Readonly<Record<string, readonly string[]>>
  readonly liveRoutes?: readonly LiveRouteRef[]
}): AppAuditUnit[] {
  const normOrigins = normalizeOrigins(input.allowedOrigins)
  const bindingsByRepo = new Map((input.bindings ?? []).map(b => [b.repoKey, b] as const))
  // Org/product prefix tokens shared across the peer units never decide which host serves an app.
  const bindAll = (
    units: ReadonlyArray<UnitOriginSeed & { framework?: string; entryFiles?: readonly string[] }>,
  ): AppAuditUnit[] => {
    const sharedTokens = sharedNameTokens(units.map(unitTokenName))
    return units.map(u => ({
      appId: u.appId,
      relRoot: u.relRoot,
      ...(u.name ? { name: u.name } : {}),
      ...(u.framework ? { framework: u.framework } : {}),
      origins: resolveUnitOrigins(u, normOrigins, bindingsByRepo, input.serviceOriginMap, {
        sharedTokens,
        ...(input.liveRoutes ? { liveRoutes: input.liveRoutes } : {}),
      }),
      ...(u.entryFiles && u.entryFiles.length > 0
        ? { entryFiles: u.entryFiles.map(normRel).filter(Boolean) }
        : {}),
      ...(u.hostHints && u.hostHints.length > 0 ? { hostHints: u.hostHints } : {}),
      ...(u.basePaths && u.basePaths.length > 0 ? { basePaths: u.basePaths } : {}),
    }))
  }
  if (input.appUnits && input.appUnits.length > 0) {
    const seen = new Set<string>(),
      out: AppAuditUnit[] = []
    for (const raw of input.appUnits) {
      const appId = nonEmptyStr(raw.appId) ?? (normRel(raw.relRoot) || 'root'),
        relRoot = normRel(raw.relRoot)
      const dedupKey = `${appId.toLowerCase()}|${relRoot}`
      if (!seen.has(dedupKey)) {
        seen.add(dedupKey)
        out.push({ ...raw, appId, relRoot })
      }
    }
    if (out.length > 0) return bindAll(out)
  }
  let root: string
  try {
    root = realpathSync(input.repoDir)
    if (!statSync(root).isDirectory()) return []
  } catch {
    return []
  }
  const layout = input.layout ?? detectRepoLayout(root)
  if (layout.kind === 'repo_parent') {
    return bindAll(
      layout.repos.flatMap(repo => {
        const subApps = listWorkspaceSubApps(join(root, repo.relRoot), repo.relRoot)
        return subApps.length >= 2
          ? subApps.map(sub => ({
              appId: `${repo.key}/${sub.name}`,
              relRoot: sub.relRoot,
              name: sub.name,
            }))
          : [{ appId: repo.key, relRoot: repo.relRoot, name: repo.name }]
      }),
    )
  }
  const subApps = listWorkspaceSubApps(root, '')
  if (subApps.length >= 2)
    return bindAll(subApps.map(sub => ({ appId: sub.name, relRoot: sub.relRoot, name: sub.name })))
  const rootId = basename(root) || 'root'
  return [{ appId: rootId, relRoot: '', name: rootId, origins: normOrigins }]
}

/**
 * Recall band (evidence 0.55 / 0.50 / 0.45 in the Lead Market; recall-only categories carry the default class weight):
 * guard-level leads widen the frontier but never outrank role-premise, workflow, obligation, or code-traced leads (the
 * uncapped closed loop still works every one of them).
 */
const GUARD_TIER_PRIORITY: Readonly<Record<string, number>> = {
  none: 55,
  authn_only: 50,
  weak_perm: 45,
}

/**
 * v11 recall-biased guard-level dossiers from the same single policy pass: weakly guarded privileged actions, privileged
 * reads, and mutations. They carry NO `rolePremise`, so the conservative kernel `whitebox_guard` premises are untouched.
 */
export function guardLevelRecallDossiers(
  leads: readonly GuardLevelLead[],
  origins: readonly string[],
): CodeGuidedHypothesis[] {
  return leads.map(l => {
    const route = l.routeHint ? parseRouteToken(l.routeHint) : {}
    return {
      id: l.id,
      ...(route.method ? { method: route.method } : {}),
      ...(route.pathTemplate ? { pathTemplate: route.pathTemplate } : {}),
      ...(route.origin ? { origin: route.origin } : origins[0] ? { origin: origins[0] } : {}),
      routeOrAction: l.operationHint,
      file: l.file,
      line: l.line,
      category: l.sensitivity === 'privileged_read' ? 'privileged_read_bola' : 'weak_guard_bfla',
      evidenceSource: 'static_matrix' as const,
      authCheck: `guard strength ${l.guardStrengthTier}`,
      priority: GUARD_TIER_PRIORITY[l.guardStrengthTier] ?? 45,
      summary: `${l.sensitivity.replace('_', ' ')} ${l.enclosingSymbol} on ${l.resource} is guarded only at '${l.guardStrengthTier}' strength`,
    }
  })
}
