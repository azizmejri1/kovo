/**
 * Repo-level static route projection: ONE workspace audit walk (`buildWorkspaceAuditMatrix`, whose per-app matrices
 * already carry every static route) plus the repo Server Action parameter shapes, split into concrete HTTP routes and
 * logical `trpc:<proc>` procedures.
 *
 * The run session (`orchestration/session-static-surface.ts`) builds it once per run and holds it for the session's
 * lifetime, so every consumer that enriches routes from the same repo (the `--no-llm` / agentic matrix sweep and the
 * Turn-1 App Knowledge Index briefing via `enrichMatrixSweepRoutes`) reads the held projection instead of re-walking
 * the workspace. Outside a session (unit harnesses) the same builder runs on demand.
 */
import { buildWorkspaceAuditMatrix, type WorkspaceAuditMatrix } from './multirepo-layout.ts'
import {
  extractServerActionParamShapesFromRepo,
  type ServerActionParamShape,
} from './next-action-hydrate.ts'

export interface StaticRouteProjection {
  /** The workspace audit matrix (tRPC mount resolution reads its app layout); undefined when the walk failed. */
  readonly audit: WorkspaceAuditMatrix | undefined
  readonly httpRoutes: ReadonlyArray<{ readonly method: string; readonly path: string }>
  readonly trpcProcedures: ReadonlyArray<{ readonly method: string; readonly proc: string }>
  readonly serverActionShapes: readonly ServerActionParamShape[]
}

const TRPC_PREFIX = 'trpc:'

/** Build the projection for `repoDir` (advisory: an unreadable workspace degrades to an empty projection). */
function buildStaticRouteProjection(repoDir: string): StaticRouteProjection {
  let audit: WorkspaceAuditMatrix | undefined
  const httpRoutes: Array<{ method: string; path: string }> = []
  const trpcProcedures: Array<{ method: string; proc: string }> = []
  try {
    audit = buildWorkspaceAuditMatrix(repoDir)
    for (const r of audit.routes) {
      if (r.path.startsWith(TRPC_PREFIX))
        trpcProcedures.push({ method: r.method, proc: r.path.slice(TRPC_PREFIX.length) })
      else if (r.path.startsWith('/')) httpRoutes.push({ method: r.method, path: r.path })
    }
  } catch {
    /* advisory: a failed walk contributes no static routes */
  }
  let serverActionShapes: ServerActionParamShape[] = []
  try {
    serverActionShapes = extractServerActionParamShapesFromRepo(repoDir)
  } catch {
    /* advisory */
  }
  return { audit, httpRoutes, trpcProcedures, serverActionShapes }
}

/** Session-held projections by repo dir (ref-counted: concurrent runs over one repo share one projection). */
const held = new Map<string, { readonly projection: StaticRouteProjection; holders: number }>()

/**
 * Acquire the projection for `repoDir` for one session: reuses a projection another open session already holds (one
 * walk per repo), else builds and holds it. `release` (idempotent) drops the hold once the session closes.
 */
export function acquireStaticRouteProjection(repoDir: string): {
  readonly projection: StaticRouteProjection
  readonly release: () => void
} {
  let entry = held.get(repoDir)
  if (entry) entry.holders += 1
  else {
    entry = { projection: buildStaticRouteProjection(repoDir), holders: 1 }
    held.set(repoDir, entry)
  }
  let released = false
  const release = (): void => {
    if (released) return
    released = true
    const cur = held.get(repoDir)
    if (cur && --cur.holders <= 0) held.delete(repoDir)
  }
  return { projection: entry.projection, release }
}

/** The session-held projection for `repoDir`, or a fresh build when no open session holds one. */
export function staticRouteProjectionFor(repoDir: string): StaticRouteProjection {
  return held.get(repoDir)?.projection ?? buildStaticRouteProjection(repoDir)
}
