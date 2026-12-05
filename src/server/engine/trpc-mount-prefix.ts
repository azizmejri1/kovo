/**
 * Shared tRPC mount-prefix resolution (`/api/trpc` vs `/trpc` vs any `<base>/trpc`).
 *
 * Static extraction emits tRPC procedures as `trpc:<proc>` with no HTTP mount. Every consumer that projects them
 * onto the wire (matrix-sweep route enrichment, victim seeding, the protocol cross-tenant read baseline, and the
 * Turn-1 App Knowledge Index briefing) resolves the mount through this ONE primitive, in evidence order:
 *
 *   1. `observed`      — mounts already present on known routes (live traffic or static HTTP routes);
 *   2. `repo_layout`   — standard framework adapter layouts (`pages|app/api/trpc`, flat `api.trpc.*` route files);
 *   3. `repo_literal`  — a quoted `<base>/trpc` mount literal (adapter `endpoint`, `app.use` / `app.route` mount,
 *                        client link URL) in a file the static route matrix already indexed;
 *   4. `framework`     — a full-stack framework whose conventional adapter mount is `/api/trpc`;
 *   5. `fallback`      — the bare `/trpc` mount.
 *
 * Purely structural: path segments, directory layout, and quoted path literals. No app-specific nouns.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { buildWorkspaceAuditMatrix, type WorkspaceAuditMatrix } from './multirepo-layout.ts'
import type { WorkspaceFramework } from './workspace-apps.ts'

export const API_TRPC_MOUNT = '/api/trpc'
export const PLAIN_TRPC_MOUNT = '/trpc'
const TRPC_SEGMENT = 'trpc'
const TRPC_SCHEME = 'trpc:'

export interface TrpcMountResolution {
  /** Mount used to project `trpc:<proc>` procedures (`<mount>/<proc>`). */
  readonly primary: string
  /** Every mount with evidence at the winning tier, primary first (observed traffic may legitimately show >1). */
  readonly mounts: readonly string[]
}

/** Expected filesystem misses (absent, not-a-dir, unreadable); anything else is a real fault and propagates. */
const FS_MISS_CODES: ReadonlySet<string> = new Set(['ENOENT', 'ENOTDIR', 'EACCES', 'EPERM'])
function rethrowUnlessFsMiss(err: unknown): void {
  const code = (err as NodeJS.ErrnoException | null)?.code
  if (!code || !FS_MISS_CODES.has(code)) throw err
}

/** `/api/trpc/a.b` -> `/api/trpc`; `/trpc/x` -> `/trpc`; `trpc:<proc>` and non-tRPC paths -> null. */
export function trpcMountOfPath(path: string): string | null {
  const raw = path.trim()
  if (!raw.startsWith('/')) return null
  const segs = (raw.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
  const idx = segs.findIndex(s => s.toLowerCase() === TRPC_SEGMENT)
  return idx < 0 ? null : `/${segs.slice(0, idx + 1).join('/')}`
}

/** Project a static `trpc:<proc>` (or already-wired path) onto `mount`. */
export function trpcWirePath(pathTemplate: string, mount: string): string {
  const t = pathTemplate.trim()
  return t.startsWith(TRPC_SCHEME) ? `${mount}/${t.slice(TRPC_SCHEME.length)}` : t
}

const rankMounts = (counts: ReadonlyMap<string, number>): string[] =>
  [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([m]) => m)

const bump = (counts: Map<string, number>, mount: string | null): void => {
  if (mount) counts.set(mount, (counts.get(mount) ?? 0) + 1)
}

function observedMounts(routes: readonly { readonly pathTemplate: string }[]): string[] {
  const counts = new Map<string, number>()
  for (const r of routes) bump(counts, trpcMountOfPath(r.pathTemplate))
  return rankMounts(counts)
}

/** Next.js pages/app-router adapter directories (one existence check each, no walk). */
const API_TRPC_LAYOUT_DIRS: readonly string[] = [
  'pages/api/trpc',
  'src/pages/api/trpc',
  'app/api/trpc',
  'src/app/api/trpc',
]
/** Flat file-route directories (Remix / React Router / TanStack): `api.trpc.$.ts` -> `/api/trpc`. */
const FLAT_ROUTE_DIRS: readonly string[] = ['app/routes', 'src/routes', 'src/app/routes']

function layoutMounts(appRoots: readonly string[]): string[] {
  const counts = new Map<string, number>()
  for (const root of appRoots) {
    for (const rel of API_TRPC_LAYOUT_DIRS)
      if (existsSync(join(root, rel))) bump(counts, API_TRPC_MOUNT)
    for (const rel of FLAT_ROUTE_DIRS) {
      let names: string[]
      try {
        names = readdirSync(join(root, rel))
      } catch (err) {
        rethrowUnlessFsMiss(err)
        continue
      }
      for (const name of names) {
        const segs = name
          .replace(/\.[cm]?[jt]sx?$/i, '')
          .split(/[.+]/)
          .filter(Boolean)
        const idx = segs.findIndex(s => s.toLowerCase() === TRPC_SEGMENT)
        if (idx >= 0 && segs.slice(0, idx).every(s => /^[\w-]+$/.test(s))) {
          bump(counts, `/${segs.slice(0, idx + 1).join('/')}`)
        }
      }
    }
  }
  return rankMounts(counts)
}

/** Quoted path literal ending in a `trpc` segment, optionally followed by a wildcard suffix. */
const MOUNT_LITERAL_RE = /['"`]((?:\/[\w.-]+)*\/trpc)(?:\/\*?)?['"`]/gi

function literalMounts(files: readonly string[]): string[] {
  const counts = new Map<string, number>()
  for (const file of files) {
    let text: string
    try {
      // The static route matrix already admitted these files under its own walk budget.
      if (!statSync(file).isFile()) continue
      text = readFileSync(file, 'utf8')
    } catch (err) {
      rethrowUnlessFsMiss(err)
      continue
    }
    for (const m of text.matchAll(MOUNT_LITERAL_RE)) bump(counts, trpcMountOfPath(m[1]!))
  }
  return rankMounts(counts)
}

/** Full-stack frameworks whose conventional tRPC adapter mount lives under the `/api` route tree. */
const API_LAYOUT_FRAMEWORKS: ReadonlySet<WorkspaceFramework> = new Set<WorkspaceFramework>([
  'nextjs-app',
  'nextjs-pages',
  'remix',
  'nuxt',
  'tanstack-start',
])

function repoEvidence(
  repoDir: string,
  audit: WorkspaceAuditMatrix | undefined,
): TrpcMountResolution | null {
  if (!audit && !existsSync(repoDir)) return null
  const matrix = audit ?? buildWorkspaceAuditMatrix(repoDir)
  const roots = matrix.apps.map(a => a.unit.absRoot)
  const layout = layoutMounts(roots)
  if (layout.length > 0) return { primary: layout[0]!, mounts: layout }
  const rootByApp = new Map(matrix.apps.map(a => [a.unit.appId, a.unit.absRoot]))
  const files = new Set<string>()
  for (const r of matrix.routes) {
    if (r.path.startsWith(TRPC_SCHEME)) continue
    const root = rootByApp.get(r.appId) ?? repoDir
    // Matrix paths are workspace-relative (`pathPrefix`) or app-relative; non-existent joins are skipped on read.
    for (const f of [r.file, ...r.relatedFiles]) {
      if (!f) continue
      if (isAbsolute(f)) files.add(f)
      else for (const base of new Set([repoDir, root])) files.add(join(base, f))
    }
  }
  const literal = literalMounts([...files].sort())
  if (literal.length > 0) return { primary: literal[0]!, mounts: literal }
  if (matrix.apps.some(a => a.unit.frameworks.some(f => API_LAYOUT_FRAMEWORKS.has(f)))) {
    return { primary: API_TRPC_MOUNT, mounts: [API_TRPC_MOUNT] }
  }
  return null
}

/**
 * Resolve the live tRPC mount for `routes` (+ optional white-box `repoDir`). Pass a precomputed `audit` matrix to
 * avoid a second workspace walk when the caller already built one.
 */
export function resolveTrpcMountPrefix(
  routes: readonly { readonly pathTemplate: string }[],
  repoDir?: string | null,
  audit?: WorkspaceAuditMatrix,
): TrpcMountResolution {
  const observed = observedMounts(routes)
  if (observed.length > 0) return { primary: observed[0]!, mounts: observed }
  const repo = repoDir ? repoEvidence(repoDir, audit) : null
  return repo ?? { primary: PLAIN_TRPC_MOUNT, mounts: [PLAIN_TRPC_MOUNT] }
}
