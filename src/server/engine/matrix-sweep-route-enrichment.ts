/**
 * Shared matrix-sweep route enrichment (split from `matrix-sweep-confirm.ts`): base routes + AuthXRay routes +
 * policy-lead route hints + static route matrix HTTP routes + static `trpc:<proc>` procedures projected onto the
 * resolved live tRPC mount (`resolveTrpcMountPrefix`) + obligation route hints + Server Action shapes. Repo static routes
 * come from the run session's held `StaticRouteProjection` (never a per-call workspace re-walk).
 *
 * The SAME primitive feeds the `--no-llm` / agentic matrix sweep and the Turn-1 App Knowledge Index briefing, so
 * both always show the identical `<mount>/<proc>` wire paths.
 */
import type {
  DataAccessObligation,
  GraphqlSdlOperation,
} from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { analyzeRepoAuthXRay, type AuthXRayReport } from './auth-xray.ts'
import { extractRouteHintsFromObligationFile } from './matrix-sweep-confirm-helpers.ts'
import { attachServerActionShapes } from './next-action-hydrate.ts'
import type { GridRoute } from './proxy-grid.ts'
import { staticRouteProjectionFor } from './static-route-projection.ts'
import { resolveTrpcMountPrefix } from './trpc-mount-prefix.ts'

const ROUTE_HINT_PREFIX_RE = /^(GET|POST|PUT|PATCH|DELETE)\s+(\/\S+)/i
const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export interface EnrichMatrixSweepRoutesInput {
  readonly baseRoutes: readonly GridRoute[]
  readonly primaryOrigin: string | undefined
  readonly repoDir?: string | null
  readonly obligations?: readonly DataAccessObligation[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly precomputedAuthXRay?: AuthXRayReport | null
}

export function enrichMatrixSweepRoutes(input: EnrichMatrixSweepRoutesInput): GridRoute[] {
  const primaryOrigin = input.primaryOrigin?.trim().toLowerCase()
  if (!primaryOrigin) return [...input.baseRoutes]
  const seen = new Set(
    input.baseRoutes.map(
      r => `${r.origin.trim().toLowerCase()} ${r.method.toUpperCase()} ${r.pathTemplate}`,
    ),
  )
  const out: GridRoute[] = [...input.baseRoutes]
  const add = (method: string, pathTemplate: string): void => {
    const m = method.toUpperCase(),
      key = `${primaryOrigin} ${m} ${pathTemplate}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({
      routeKey: key,
      origin: primaryOrigin,
      method: m,
      pathTemplate,
      authSchemes: [],
      isMutation: MUTATION_METHODS.has(m),
      isAuthInfra: false,
      authoritative: true,
    })
  }
  const authXRay =
    input.precomputedAuthXRay ??
    (input.repoDir
      ? (() => {
          try {
            return analyzeRepoAuthXRay(input.repoDir!)
          } catch {
            return null
          }
        })()
      : null)
  for (const r of authXRay?.routes ?? []) if (r.path.startsWith('/')) add(r.method, r.path)
  for (const lead of input.policyLeads ?? []) {
    const m = lead.routeHint ? ROUTE_HINT_PREFIX_RE.exec(lead.routeHint.trim()) : null
    if (m) add(m[1]!, m[2]!.split('#')[0]!)
  }
  if (input.repoDir) {
    // The run session's held static route projection (one workspace walk per run; `static-route-projection.ts`).
    const projection = staticRouteProjectionFor(input.repoDir)
    for (const r of projection.httpRoutes) add(r.method, r.path)
    if (projection.trpcProcedures.length > 0) {
      // Observed mounts (live / static HTTP) win; else repo layout / mount literal / framework convention.
      const { mounts } = resolveTrpcMountPrefix(out, input.repoDir, projection.audit)
      for (const t of projection.trpcProcedures)
        for (const mount of mounts) add(t.method, `${mount}/${t.proc}`)
    }
    for (const obl of input.obligations ?? [])
      for (const h of extractRouteHintsFromObligationFile(input.repoDir, obl.file))
        add(h.method, h.path)
    if (projection.serverActionShapes.length > 0)
      attachServerActionShapes(out, projection.serverActionShapes)
  }
  if ((input.sdlOperations?.length ?? 0) > 0) add('POST', '/graphql')
  return out
}
