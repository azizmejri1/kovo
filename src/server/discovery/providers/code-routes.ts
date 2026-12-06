/**
 * `code-routes` discovery provider (stage `static`, Council 9 Wave 2A) — always registered when a repository is attached.
 *
 * Thin hook over `extractRouteGuardIR` (`../route-ir/index.ts`): projects the unified `RouteGuardIR` records of
 * the run's repository (in-memory `StaticWorkspaceSnapshot` sources when available, else a bounded walk of the
 * repo root) onto the discovery surface — one `EndpointObservation` per HTTP / server-action operation (with its
 * `file:line` anchor) and one `DiscoveredParamCandidate` per declared parameter slot. tRPC (`#trpc:`) and GraphQL
 * (`#gql:`) operations have no standalone HTTP path and are not projected. Zero network.
 *
 * Origin attribution mirrors `program-graph`: records are attributed only to a single approved origin; multi- or
 * zero-origin targets report the unattributed count as truncation telemetry. A single origin never receives every
 * monorepo sub-app: `resolveWorkspaceRootScope` limits extraction to the deployed app(s) + their workspace deps
 * (undeployed sibling apps are quarantined and reported as `workspaceScope` truncation). Extraction ceilings are forwarded
 * as structured truncation records. Without a repository source (black-box scans), `codeRoutesProviders` returns
 * no provider.
 */
import { dottedModuleSegment } from '../../core/url/dotted-module-path.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { SurfaceParamLocation } from '../../probes/context.ts'
import { extractRouteGuardIR } from '../route-ir/index.ts'
import type { RouteGuardIRRecord, RouteIRResult, RouteIRSourceFile } from '../route-ir/index.ts'
import type { RouteIRParamLocation } from '../route-ir/types.ts'
import { DEFAULT_ROUTE_IR_BUDGET, isPathInRelRoots, walkRouteIRFiles } from '../route-ir/walker.ts'
import { resolveWorkspaceRootScope } from '../workspace-scope.ts'
import type {
  DiscoveredParamCandidate,
  DiscoveryEnv,
  DiscoveryProvider,
  DiscoveryTarget,
  EndpointObservation,
  Phase0TruncationRecord,
  SurfaceDelta,
} from '../spi.ts'
import { canonicalHttpOrigin } from './env.ts'

const CODE_ROUTES_PROVIDER_ID = 'code-routes'

const SLOT_LOCATION: Readonly<Record<RouteIRParamLocation, SurfaceParamLocation>> = { path: 'path', query: 'query', body: 'json', input: 'json' }

export interface CodeRoutesSource {
  /** Repository root (walked only when `files` is absent). */
  readonly root?: string
  /** In-memory repo sources (`StaticWorkspaceSnapshot.sourceByPath`). */
  readonly files?: ReadonlyMap<string, string> | Iterable<RouteIRSourceFile>
}

function projectRecord(origin: string, r: RouteGuardIRRecord): { endpoint: EndpointObservation; params: DiscoveredParamCandidate[] } {
  const method = r.method === 'ALL' ? 'GET' : r.method
  const routeTemplate = normalizeRouteTemplate(r.pathTemplate)
  const params = r.paramSlots.map(s => ({ origin, method, routeTemplate, name: s.name, location: SLOT_LOCATION[s.location], source: CODE_ROUTES_PROVIDER_ID, confidence: r.confidence }))
  return { endpoint: { origin, method, path: r.pathTemplate, routeTemplate, source: CODE_ROUTES_PROVIDER_ID, code: { file: r.sourceFile, line: r.line } }, params }
}

/** Project a `RouteIRResult` onto a `SurfaceDelta` for the target's approved origins (pure, no I/O). */
function routeIRDelta(target: DiscoveryTarget, result: RouteIRResult): SurfaceDelta {
  const origins = [...new Set(target.origins.map(canonicalHttpOrigin).filter((o): o is string => o !== null))]
  const http = result.records.filter(r =>
    (r.protocol === 'http' || r.protocol === 'server_action') && r.pathTemplate.startsWith('/') && !dottedModuleSegment(r.pathTemplate))
  const truncations: Phase0TruncationRecord[] = result.truncated.map(t => ({ providerId: CODE_ROUTES_PROVIDER_ID, budget: t.budget, limit: t.limit, dropped: t.dropped, ...(t.reason ? { reason: t.reason } : {}) }))
  const endpoints: EndpointObservation[] = []
  const params: DiscoveredParamCandidate[] = []
  if (http.length > 0 && origins.length !== 1) {
    truncations.push({
      providerId: CODE_ROUTES_PROVIDER_ID, budget: 'originAttribution', limit: 1, dropped: http.length,
      reason: origins.length === 0 ? 'no approved origin' : 'multi-origin target without a per-route origin mapping',
    })
  } else if (http.length > 0) {
    const seen = new Set<string>()
    for (const r of http) {
      const projected = projectRecord(origins[0]!, r)
      const key = `${projected.endpoint.method} ${projected.endpoint.routeTemplate}`
      if (seen.has(key)) continue
      seen.add(key)
      endpoints.push(projected.endpoint)
      params.push(...projected.params)
    }
  }
  return { providerId: CODE_ROUTES_PROVIDER_ID, endpoints, params, schemas: [], origins: [], graphPatch: null, truncations }
}

interface ScopedExtraction { readonly result: RouteIRResult; readonly extra: readonly Phase0TruncationRecord[] }

/** In-memory sources restricted to the workspace scope (`null` roots keep every file). */
function scopedFiles(files: NonNullable<CodeRoutesSource['files']>, roots: readonly string[] | null): CodeRoutesSource['files'] {
  if (!roots) return files
  const entries: RouteIRSourceFile[] = files instanceof Map
    ? [...(files as ReadonlyMap<string, string>).entries()].map(([path, content]) => ({ path, content }))
    : [...(files as Iterable<RouteIRSourceFile>)]
  return entries.filter(f => isPathInRelRoots(f.path.replace(/\\/g, '/').replace(/^\.\//, ''), roots, false))
}

/**
 * Extract the route IR over the deployed workspace scope. Single-origin monorepo targets walk only the deployed app(s) +
 * workspace deps (sibling apps never consume the file budget nor get stamped onto the origin); others fail open.
 */
function extractScoped(source: CodeRoutesSource, target: DiscoveryTarget, signal: AbortSignal): ScopedExtraction {
  const scope = source.root ? resolveWorkspaceRootScope({ root: source.root, allowedOrigins: target.origins }) : null
  const roots = scope?.allowedRelRoots ?? null
  const extra: Phase0TruncationRecord[] = scope && roots && scope.counts.quarantinedApps > 0
    ? [{
        providerId: CODE_ROUTES_PROVIDER_ID, budget: 'workspaceScope',
        limit: scope.counts.deployedApps, dropped: scope.counts.quarantinedApps,
        reason: 'undeployed sibling workspace apps quarantined',
      }]
    : []
  if (source.files) return { result: extractRouteGuardIR({ files: scopedFiles(source.files, roots)!, signal }), extra }
  if (!roots) return { result: extractRouteGuardIR({ root: source.root, signal }), extra }
  const walk = walkRouteIRFiles(source.root!, DEFAULT_ROUTE_IR_BUDGET, signal, roots)
  const result = extractRouteGuardIR({ files: [...walk.configs, ...walk.files], signal })
  return { result: { ...result, truncated: [...walk.truncated, ...result.truncated] }, extra }
}

/** Build the `code-routes` provider over one repository source (root walk or in-memory snapshot). */
function createCodeRoutesProvider(source: CodeRoutesSource): DiscoveryProvider {
  const discover = async (target: DiscoveryTarget, env: DiscoveryEnv): Promise<SurfaceDelta> => {
    if (env.signal.aborted) throw env.signal.reason ?? new DOMException('discovery aborted', 'AbortError')
    const { result, extra } = extractScoped(source, target, env.signal)
    const delta = routeIRDelta(target, result)
    return extra.length > 0 ? { ...delta, truncations: [...delta.truncations, ...extra] } : delta
  }
  return Object.freeze({ id: CODE_ROUTES_PROVIDER_ID, stage: 'static' as const, requires: Object.freeze(['repo'] as const), discover })
}

/**
 * Extra discovery providers contributed by the route IR: `[code-routes]` whenever a repository source is attached,
 * else `[]` (no repo mounted → nothing to extract).
 */
export function codeRoutesProviders(source: CodeRoutesSource): DiscoveryProvider[] {
  if (!source.files && !source.root) return []
  return [createCodeRoutesProvider(source)]
}

/**
 * Repo-relative code location: `qualifiedFile` is a workspace path under the repos dir (`<owner>/<repo>/apps/…`,
 * e.g. the opaque `local/<hash>/` mount). The longest mounted repo owning it becomes `repo` and is stripped from
 * `file`, so `${repo}/${file}` (reports, SARIF, twin scorers) never doubles the mount prefix. Files outside any
 * mount keep their path and fall back to the first segment as `repo` (legacy attribution).
 */
export function repoRelativeCodeLocation(qualifiedFile: string, mountedRepos: readonly string[]): { repo: string; file: string } {
  const owner = [...mountedRepos].filter(Boolean).sort((a, b) => b.length - a.length).find(m => qualifiedFile.startsWith(`${m}/`))
  if (owner) return { repo: owner, file: qualifiedFile.slice(owner.length + 1) }
  return { repo: qualifiedFile.split('/')[0] || 'repo', file: qualifiedFile }
}

/** Inverse of {@link repoRelativeCodeLocation}: the workspace path (`repo/file`) without doubling a legacy prefix. */
export function repoQualifiedPath(loc: { readonly repo: string; readonly file: string }): string {
  return !loc.repo || loc.file === loc.repo || loc.file.startsWith(`${loc.repo}/`) ? loc.file : `${loc.repo}/${loc.file}`
}
