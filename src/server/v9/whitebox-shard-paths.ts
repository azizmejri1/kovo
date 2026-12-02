/**
 * WB-4 shard path primitives: workspace-relative re-rooting of file paths cited by per-app auditor shards, and the
 * cross-shard dossier identity key. Kept separate from `whitebox-app-auditor.ts` so every citation (primary file and
 * related files) flows through ONE resolver — never a blind `${relRoot}/${file}` prepend.
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { normalizePathTemplate } from './negative-knowledge.ts'

/** Normalize a repo path to forward-slash, no leading `./`, no trailing `/` (`.` -> ''). */
export const normWorkspaceRel = (raw: string): string => {
  let s = raw.trim().split('\\').join('/')
  while (s.startsWith('./')) s = s.slice(2)
  while (s.endsWith('/')) s = s.slice(0, -1)
  return s === '.' ? '' : s
}

/** Workspace-relative path context for re-rooting shard citations (unit relRoot + every known unit/repo root). */
export interface ShardPathContext { readonly repoRoot: string; readonly knownRoots: readonly string[] }

const isUnderRoot = (rel: string, root: string): boolean => root.length > 0 && (rel === root || rel.startsWith(`${root}/`))
const existsUnder = (base: string, rel: string): boolean => { try { return existsSync(join(base, rel)) } catch { return false } }

/**
 * Re-root a file path cited by an app shard into a workspace-relative path WITHOUT double-prefixing.
 * The shard sees app-relative packed paths, but LLMs also cite workspace-relative paths (incl. sibling repos'
 * `owner/repo/...`) or partially-prefixed ones (`apps/web/...` for unit `org/hub/apps/web`). Resolution order:
 * already under the unit root -> exists under the app root or its nearest ancestor (monorepo/repo/workspace root) ->
 * starts with any known unit/repo root -> default app-relative prepend. Traversal (`..`) citations are dropped.
 */
export function resolveShardFilePath(rawFile: string, unitRelRoot: string, ctx?: ShardPathContext): string | undefined {
  const clean = normWorkspaceRel(rawFile).replace(/^\/+/, '')
  if (!clean || clean.split('/').some(seg => seg === '..')) return undefined
  const root = normWorkspaceRel(unitRelRoot)
  if (!root || isUnderRoot(clean, root)) return clean
  if (ctx) {
    // Nearest-first: app root, then each ancestor (monorepo root, repo root, ...), then the workspace root.
    const segs = root.split('/')
    for (let i = segs.length; i >= 0; i -= 1) {
      const candidate = i > 0 ? `${segs.slice(0, i).join('/')}/${clean}` : clean
      if (existsUnder(ctx.repoRoot, candidate)) return candidate
    }
    if (ctx.knownRoots.some(r => r !== root && isUnderRoot(clean, normWorkspaceRel(r)))) return clean
  }
  return `${root}/${clean}`
}

/** Re-root `relatedFiles` through the same resolver as the primary file (dedup, drop the primary + traversal). */
export function rerootRelatedFiles<T extends { relatedFiles?: readonly string[] }>(fields: T, primaryFile: string | undefined, resolveFile: (f: string) => string | undefined): T {
  if (!fields.relatedFiles || fields.relatedFiles.length === 0) return fields
  const related = [...new Set(fields.relatedFiles.map(resolveFile).filter((f): f is string => Boolean(f) && f !== primaryFile))]
  const { relatedFiles: _drop, ...rest } = fields
  return (related.length > 0 ? { ...rest, relatedFiles: related } : rest) as T
}

/**
 * Cross-shard identity of a dossier: (origin, route, vulnClass, file). Two shards (or a shard + a deterministic lead)
 * citing the same file/route/class collapse into one dossier even when their app ids or titles differ.
 */
export function dossierLocationKey(h: {
  readonly file?: string; readonly origin?: string; readonly method?: string; readonly pathTemplate?: string; readonly routeOrAction?: string
  readonly sinkKind?: string; readonly assetKey?: string; readonly category?: string
}): string | undefined {
  const route = h.pathTemplate ? `${(h.method ?? '').toUpperCase()} ${normalizePathTemplate(h.pathTemplate)}` : h.routeOrAction?.trim().toLowerCase()
  if (!h.file || !route) return undefined
  const vulnClass = (h.sinkKind ?? h.assetKey ?? h.category ?? '').toLowerCase()
  return `${(h.origin ?? '').toLowerCase()}|${route}|${vulnClass}|${h.file}`
}
