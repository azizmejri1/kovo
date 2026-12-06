/**
 * V10 General Header-Carried Tenant Context Discovery (`x-team-id`, `x-org-id`, `x-organization-id`,
 * `x-workspace-id`, `x-tenant-id`, `x-environment-id`, `x-project-id`, `x-account-id`).
 *
 * Bounded static scan of source directories for explicit tenant-context header reads (TS/JS/RB/PY)
 * and adjacent route hints shared by Turn-1 AppKnowledgeIndex and protocol-surface parity checks.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { extname, join, relative } from 'node:path'
import { TENANT_CONTEXT_HEADER_RE } from './persona-object-ledger.ts'

export interface StaticTenantHeaderHint {
  readonly headerName: string
  readonly files: readonly string[]
  readonly routeHints: readonly string[]
}
export interface StaticTenantHeaderScanResult {
  readonly headers: readonly string[]
  readonly hints: readonly StaticTenantHeaderHint[]
  readonly filesScanned: number
}
export interface StaticTenantHeaderSources {
  readonly repoDir?: string | null
  readonly staticHeaders?: readonly string[]
  readonly staticHints?: readonly StaticTenantHeaderHint[]
}

const SCAN_ROOTS: readonly string[] = ['src', 'packages', 'apps']
const SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  'vendor',
  'tmp',
  '__pycache__',
  '.venv',
  'test',
  'tests',
  '__tests__',
  'spec',
  'fixtures',
])
const SCAN_EXTS: ReadonlySet<string> = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.rb',
  '.py',
])
// kovo-cap: physical:TENANT_HEADER_SCAN_OOM_GUARD
const MAX_SCAN_FILES = 10_000
const MAX_SCAN_DEPTH = 8
const MAX_FILE_BYTES = 64 * 1024

const QUICK_TENANT_HDR_RE =
  /(?:x-(?:team|org|organization|organisation|workspace|tenant|environment|project|account)-id|HTTP_X_(?:TEAM|ORG|ORGANIZATION|ORGANISATION|WORKSPACE|TENANT|ENVIRONMENT|PROJECT|ACCOUNT)_ID)/i
const QUOTED_TENANT_HDR_RE =
  /['"`](x-(?:team|org|organization|organisation|workspace|tenant|environment|project|account)-id)['"`]/gi
const CGI_TENANT_HDR_RE =
  /\bHTTP_(X_(?:TEAM|ORG|ORGANIZATION|ORGANISATION|WORKSPACE|TENANT|ENVIRONMENT|PROJECT|ACCOUNT)_ID)\b/g
const ADJACENT_ROUTE_RE =
  /['"`](\/(?:api\/)?(?:trpc\/[A-Za-z0-9_.-]+|[A-Za-z0-9_/:.-]{2,96}))['"`]/g
const AUTH_OR_INFRA_PATH_RE =
  /(?:^|\/)(?:login|signin|sign-in|signup|sign-up|logout|signout|auth|oauth|register|health|healthz|ready|readyz|metrics|favicon|static|_next|assets)(?:\/|$)/i
const STATIC_ASSET_EXT_RE =
  /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|pdf)(?:\?|$)/i

function collectScanFiles(repoDir: string): string[] {
  const roots = SCAN_ROOTS.map(r => join(repoDir, r)).filter(p => existsSync(p))
  if (roots.length === 0) roots.push(repoDir)
  const files: string[] = []
  const visited = new Set<string>()
  const walk = (dir: string, depth: number): void => {
    if (depth > MAX_SCAN_DEPTH || files.length >= MAX_SCAN_FILES) return
    let entries: import('node:fs').Dirent<string>[]
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch {
      return
    }
    const sorted = [...entries].sort((a, b) => a.name.localeCompare(b.name))
    for (const ent of sorted) {
      if (files.length >= MAX_SCAN_FILES) return
      const name = String(ent.name)
      const full = join(dir, name)
      if (visited.has(full)) continue
      visited.add(full)
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(name.toLowerCase()) && !name.startsWith('.')) walk(full, depth + 1)
      } else if (ent.isFile() && SCAN_EXTS.has(extname(name).toLowerCase())) {
        try {
          if (statSync(full).size <= MAX_FILE_BYTES * 2) files.push(full)
        } catch {
          /* skip unreadable */
        }
      }
    }
  }
  for (const root of roots) walk(root, 0)
  return files
}

function extractAdjacentRoutes(text: string): string[] {
  const routes = new Set<string>()
  ADJACENT_ROUTE_RE.lastIndex = 0
  for (let m = ADJACENT_ROUTE_RE.exec(text); m; m = ADJACENT_ROUTE_RE.exec(text)) {
    const p = m[1]!
    if (p.length >= 3 && !AUTH_OR_INFRA_PATH_RE.test(p) && !STATIC_ASSET_EXT_RE.test(p))
      routes.add(p)
  }
  return [...routes].sort()
}

/**
 * Lightweight, bounded static scan of `src/` / `packages/` / `apps/` TS/JS/RB/PY files for explicit
 * tenant-context header reads (`x-team-id`, `x-org-id`, `x-workspace-id`, `x-tenant-id`, etc.).
 */
export function extractStaticTenantHeaders(
  repoDir: string | null | undefined,
): StaticTenantHeaderScanResult {
  if (!repoDir || !repoDir.trim() || !existsSync(repoDir)) {
    return { headers: [], hints: [], filesScanned: 0 }
  }
  const files = collectScanFiles(repoDir)
  const byHeader = new Map<string, { files: Set<string>; routes: Set<string> }>()
  for (const absPath of files) {
    let text: string
    try {
      text = readFileSync(absPath, 'utf8').slice(0, MAX_FILE_BYTES)
    } catch {
      continue
    }
    if (!QUICK_TENANT_HDR_RE.test(text)) continue
    const foundInFile = new Set<string>()
    QUOTED_TENANT_HDR_RE.lastIndex = 0
    for (let m = QUOTED_TENANT_HDR_RE.exec(text); m; m = QUOTED_TENANT_HDR_RE.exec(text)) {
      const h = m[1]!.toLowerCase()
      if (TENANT_CONTEXT_HEADER_RE.test(h)) foundInFile.add(h)
    }
    CGI_TENANT_HDR_RE.lastIndex = 0
    for (let m = CGI_TENANT_HDR_RE.exec(text); m; m = CGI_TENANT_HDR_RE.exec(text)) {
      const h = m[1]!.toLowerCase().replace(/_/g, '-')
      if (TENANT_CONTEXT_HEADER_RE.test(h)) foundInFile.add(h)
    }
    if (foundInFile.size === 0) continue
    const rel = relative(repoDir, absPath).replace(/\\/g, '/')
    const adjacentRoutes = extractAdjacentRoutes(text)
    for (const h of foundInFile) {
      let entry = byHeader.get(h)
      if (!entry) {
        entry = { files: new Set(), routes: new Set() }
        byHeader.set(h, entry)
      }
      if (entry.files.size < 16) entry.files.add(rel)
      for (const r of adjacentRoutes) if (entry.routes.size < 12) entry.routes.add(r)
    }
  }
  const headers = [...byHeader.keys()].sort()
  const hints: StaticTenantHeaderHint[] = headers.map(headerName => {
    const entry = byHeader.get(headerName)!
    return { headerName, files: [...entry.files].sort(), routeHints: [...entry.routes].sort() }
  })
  return { headers, hints, filesScanned: files.length }
}

/**
 * ONE static tenant-header resolver for every mode (explicit static inputs merged with the bounded repo scan).
 */
export function resolveStaticTenantHeaderSurface(
  input: StaticTenantHeaderSources,
): StaticTenantHeaderScanResult {
  const scanned = input.repoDir ? extractStaticTenantHeaders(input.repoDir) : null
  const byHeader = new Map<string, { files: Set<string>; routes: Set<string> }>()
  const entry = (raw: string): { files: Set<string>; routes: Set<string> } | null => {
    const name = raw.trim().toLowerCase()
    if (!TENANT_CONTEXT_HEADER_RE.test(name)) return null
    const cur = byHeader.get(name) ?? { files: new Set<string>(), routes: new Set<string>() }
    byHeader.set(name, cur)
    return cur
  }
  for (const h of [...(input.staticHeaders ?? []), ...(scanned?.headers ?? [])]) entry(h)
  for (const hint of [...(input.staticHints ?? []), ...(scanned?.hints ?? [])]) {
    const cur = entry(hint.headerName)
    if (!cur) continue
    for (const f of hint.files) cur.files.add(f)
    for (const r of hint.routeHints) cur.routes.add(r)
  }
  const headers = [...byHeader.keys()].sort()
  const hints = headers.map(headerName => {
    const cur = byHeader.get(headerName)!
    return { headerName, files: [...cur.files].sort(), routeHints: [...cur.routes].sort() }
  })
  return { headers, hints, filesScanned: scanned?.filesScanned ?? 0 }
}
