/**
 * Optional Next.js build-manifest pairing for Server Actions: when a mounted repo carries a production build
 * (`<appRoot>/.next/server/server-reference-manifest.json`), its `node` / `edge` tables map every live action id to the
 * export that implements it. Browser-observed `Next-Action` header ids and harvester-only ids carry no export name; the
 * manifest names them without any further request. Source-only repos (no `.next/`) are a clean no-op.
 *
 * Bounded by `NEXT_SERVER_REFERENCE_MANIFEST_CEILINGS` (shallow, symlink-free app-root walk; byte-capped manifest read)
 * and the per-origin action ceiling. Every clip is reported (`truncated` + `onTruncated`, ids past the action ceiling
 * counted in `dropped`) and every I/O / parse failure is a structured `warnings` entry, never a silent empty result.
 * The manifest's `encryptionKey` is never read into the result.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { join, relative } from 'node:path'
import {
  NEXT_ACTIONS_PER_ORIGIN_MAX,
  NEXT_SERVER_REFERENCE_MANIFEST_CEILINGS,
} from '../run-safety-budgets.ts'

const {
  manifestBytes: MANIFEST_BYTE_CEILING,
  appRootDepth: APP_ROOT_DEPTH_CEILING,
  walkEntries: WALK_ENTRY_CEILING,
} = NEXT_SERVER_REFERENCE_MANIFEST_CEILINGS
const MANIFEST_REL = ['.next', 'server', 'server-reference-manifest.json'] as const
const WALK_SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  '.git',
  '.next',
  'dist',
  'build',
  'out',
  'coverage',
  'vendor',
])
const ACTION_ID_RE = /^[0-9a-f]{40,42}$/i
const JS_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/

export interface NextManifestActionRef {
  readonly actionId: string
  readonly exportName: string
}

export type NextManifestTruncationCategory =
  | 'next_manifest_bytes'
  | 'next_manifest_walk_depth'
  | 'next_manifest_walk_entries'
  | 'next_manifest_actions'
/** One clipped bound: `cap` is the registered ceiling, `observed` the size seen (a lower bound for walk clips). */
export interface NextManifestTruncation {
  readonly category: NextManifestTruncationCategory
  readonly cap: number
  readonly observed: number
}
export type NextManifestWarningKind =
  | 'repo_realpath_failed'
  | 'walk_readdir_failed'
  | 'manifest_read_failed'
  | 'manifest_parse_failed'
  | 'manifest_not_object'
/** Secret-free failure record: repo-relative `path` and the error `code` (errno / error name), never a message. */
export interface NextManifestWarning {
  readonly kind: NextManifestWarningKind
  readonly path: string
  readonly code: string
}
/** Phase-0 `noteTruncation`-shaped sink. */
export type NextManifestTruncationSink = (
  category: NextManifestTruncationCategory,
  cap: number,
  observed: number,
) => void

type ManifestParseError = {
  readonly kind: 'manifest_parse_failed' | 'manifest_not_object'
  readonly code: string
}

export interface NextManifestDiscovery {
  readonly actions: NextManifestActionRef[]
  readonly truncated: NextManifestTruncation[]
  /** Distinct named action ids past `NEXT_ACTIONS_PER_ORIGIN_MAX` across every manifest read. */
  readonly dropped: number
  readonly warnings: NextManifestWarning[]
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const identOrUndefined = (v: unknown): string | undefined =>
  typeof v === 'string' && JS_IDENT_RE.test(v) ? v : undefined

/** errno code (`ENOENT`, `EACCES`) or error name (`SyntaxError`); never the message (may carry paths / content). */
const errorCode = (err: unknown): string => {
  if (isRecord(err) && typeof err.code === 'string') return err.code
  return err instanceof Error ? err.name : 'unknown'
}

/** Export name of one manifest entry: top-level `exportedName` (Next 15.2+), else the first worker's `exportedName`. */
function entryExportName(entry: Record<string, unknown>): string | undefined {
  const direct = identOrUndefined(entry.exportedName)
  if (direct) return direct
  if (!isRecord(entry.workers)) return undefined
  for (const worker of Object.values(entry.workers)) {
    const name = isRecord(worker) ? identOrUndefined(worker.exportedName) : undefined
    if (name) return name
  }
  return undefined
}

/** Fold one parsed manifest into `out` (`node` then `edge`; first name per id wins); ids past the ceiling join `droppedIds`. */
function collectManifestRefs(
  parsed: Record<string, unknown>,
  out: Map<string, string>,
  droppedIds: Set<string>,
): void {
  for (const runtime of ['node', 'edge'] as const) {
    const table = parsed[runtime]
    if (!isRecord(table)) continue
    for (const [rawId, entry] of Object.entries(table)) {
      const actionId = rawId.toLowerCase()
      if (!ACTION_ID_RE.test(actionId) || out.has(actionId) || !isRecord(entry)) continue
      const exportName = entryExportName(entry)
      if (!exportName) continue
      if (out.size >= NEXT_ACTIONS_PER_ORIGIN_MAX) droppedIds.add(actionId)
      else out.set(actionId, exportName)
    }
  }
}

type ManifestJson =
  | { readonly ok: true; readonly value: Record<string, unknown> }
  | { readonly ok: false; readonly error: ManifestParseError }

function parseManifestJson(text: string): ManifestJson {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch (err) {
    return { ok: false, error: { kind: 'manifest_parse_failed', code: errorCode(err) } }
  }
  if (isRecord(parsed)) return { ok: true, value: parsed }
  return {
    ok: false,
    error: { kind: 'manifest_not_object', code: Array.isArray(parsed) ? 'array' : typeof parsed },
  }
}

interface ManifestWalk {
  readonly manifests: Array<{ readonly path: string; readonly size: number }>
  readonly truncated: NextManifestTruncation[]
  readonly warnings: NextManifestWarning[]
}

/** Built `.next/server/server-reference-manifest.json` files (repo root first, breadth-first), plus walk clips / errors. */
function walkManifests(root: string): ManifestWalk {
  const walk: ManifestWalk = { manifests: [], truncated: [], warnings: [] }
  const queue: Array<{ abs: string; depth: number }> = [{ abs: root, depth: 0 }]
  let entries = 0
  let depthClipped = false
  for (let i = 0; i < queue.length && entries <= WALK_ENTRY_CEILING; i += 1) {
    const dir = queue[i]!
    const manifest = join(dir.abs, ...MANIFEST_REL)
    const st = lstatSync(manifest, { throwIfNoEntry: false })
    if (st?.isFile()) walk.manifests.push({ path: manifest, size: st.size })
    if (dir.depth >= APP_ROOT_DEPTH_CEILING) {
      depthClipped = true
      continue
    }
    let names: string[]
    try {
      names = readdirSync(dir.abs).sort()
    } catch (err) {
      walk.warnings.push({
        kind: 'walk_readdir_failed',
        path: relative(root, dir.abs) || '.',
        code: errorCode(err),
      })
      continue
    }
    for (const name of names) {
      if ((entries += 1) > WALK_ENTRY_CEILING) {
        walk.truncated.push({
          category: 'next_manifest_walk_entries',
          cap: WALK_ENTRY_CEILING,
          observed: entries,
        })
        break
      }
      if (WALK_SKIP_DIRS.has(name) || name.startsWith('.')) continue
      const abs = join(dir.abs, name)
      if (lstatSync(abs, { throwIfNoEntry: false })?.isDirectory())
        queue.push({ abs, depth: dir.depth + 1 })
    }
  }
  if (depthClipped)
    walk.truncated.push({
      category: 'next_manifest_walk_depth',
      cap: APP_ROOT_DEPTH_CEILING,
      observed: APP_ROOT_DEPTH_CEILING + 1,
    })
  return walk
}

const EMPTY_DISCOVERY: NextManifestDiscovery = Object.freeze({
  actions: [],
  truncated: [],
  dropped: 0,
  warnings: [],
})

/**
 * `(actionId, exportName)` pairs from every built Next.js app under `repoDir` (bounded walk + byte-capped reads). Never
 * follows symlinks. An absent `repoDir` / a source-only repo yields no actions and no warnings; an oversized manifest,
 * a walk clip, or ids past the action ceiling are reported in `truncated` (and to `onTruncated`); I/O and parse failures
 * are reported in `warnings`.
 */
export function discoverNextServerReferenceManifestActions(
  repoDir: string | undefined,
  options: { readonly onTruncated?: NextManifestTruncationSink } = {},
): NextManifestDiscovery {
  if (!repoDir) return EMPTY_DISCOVERY
  let root: string
  try {
    root = realpathSync(repoDir)
  } catch (err) {
    return {
      ...EMPTY_DISCOVERY,
      warnings: [{ kind: 'repo_realpath_failed', path: '.', code: errorCode(err) }],
    }
  }
  const { manifests, truncated, warnings } = walkManifests(root)
  const out = new Map<string, string>()
  const droppedIds = new Set<string>()
  for (const { path, size } of manifests) {
    const rel = relative(root, path)
    if (size > MANIFEST_BYTE_CEILING) {
      truncated.push({
        category: 'next_manifest_bytes',
        cap: MANIFEST_BYTE_CEILING,
        observed: size,
      })
      continue
    }
    let text: string
    try {
      text = readFileSync(path, 'utf8')
    } catch (err) {
      warnings.push({ kind: 'manifest_read_failed', path: rel, code: errorCode(err) })
      continue
    }
    const parsed = parseManifestJson(text)
    if (parsed.ok) collectManifestRefs(parsed.value, out, droppedIds)
    else warnings.push({ ...parsed.error, path: rel })
  }
  if (droppedIds.size > 0) {
    const observed = NEXT_ACTIONS_PER_ORIGIN_MAX + droppedIds.size
    truncated.push({
      category: 'next_manifest_actions',
      cap: NEXT_ACTIONS_PER_ORIGIN_MAX,
      observed,
    })
  }
  for (const t of truncated) options.onTruncated?.(t.category, t.cap, t.observed)
  const actions = [...out].map(([actionId, exportName]) => ({ actionId, exportName }))
  return { actions, truncated, dropped: droppedIds.size, warnings }
}
