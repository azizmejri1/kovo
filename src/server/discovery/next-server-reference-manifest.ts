/**
 * Optional Next.js build-manifest pairing for Server Actions: when a mounted repo carries a production build
 * (`<appRoot>/.next/server/server-reference-manifest.json`), its `node` / `edge` tables map every live action id to the
 * export that implements it. Browser-observed `Next-Action` header ids and harvester-only ids carry no export name; the
 * manifest names them without any further request. Source-only repos (no `.next/`) are a clean no-op.
 *
 * Bounded: a shallow, symlink-free directory walk for app roots, a byte-capped manifest read, and the per-origin action
 * ceiling on extracted entries. The manifest's `encryptionKey` is never read into the result.
 */
import { lstatSync, readdirSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { readBoundedText } from './bounded-read.ts'
import { NEXT_ACTIONS_PER_ORIGIN_MAX } from '../run-safety-budgets.ts'

/** Build manifests grow with the action count; past this size the build is not read (bounded JSON parse). */
const MAX_MANIFEST_BYTES = 8_000_000
/** App roots sit at the repo root or a few levels below it (`apps/web`, `<repo>/packages/app`). */
const MAX_APP_ROOT_DEPTH = 4
// kovo-cap: physical:fs-walk-entries (directory entries examined while locating app roots)
const APP_ROOT_WALK_ENTRY_CEILING = 4_000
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

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const identOrUndefined = (v: unknown): string | undefined =>
  typeof v === 'string' && JS_IDENT_RE.test(v) ? v : undefined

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

/** Pure: `(actionId, exportName)` pairs of one parsed manifest (`node` then `edge`; first name per id wins). */
export function parseNextServerReferenceManifest(text: string): NextManifestActionRef[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return []
  }
  if (!isRecord(parsed)) return []
  const out = new Map<string, string>()
  for (const runtime of ['node', 'edge'] as const) {
    const table = parsed[runtime]
    if (!isRecord(table)) continue
    for (const [rawId, entry] of Object.entries(table)) {
      if (out.size >= NEXT_ACTIONS_PER_ORIGIN_MAX) break
      const actionId = rawId.toLowerCase()
      if (!ACTION_ID_RE.test(actionId) || out.has(actionId) || !isRecord(entry)) continue
      const exportName = entryExportName(entry)
      if (exportName) out.set(actionId, exportName)
    }
  }
  return [...out].map(([actionId, exportName]) => ({ actionId, exportName }))
}

/** Directories (repo root first, breadth-first) that hold a built `.next/server/server-reference-manifest.json`. */
function manifestPaths(root: string): string[] {
  const found: string[] = []
  const queue: Array<{ abs: string; depth: number }> = [{ abs: root, depth: 0 }]
  let entries = 0
  for (let i = 0; i < queue.length && entries < APP_ROOT_WALK_ENTRY_CEILING; i += 1) {
    const dir = queue[i]!
    const manifest = join(dir.abs, ...MANIFEST_REL)
    if (lstatSync(manifest, { throwIfNoEntry: false })?.isFile()) found.push(manifest)
    if (dir.depth >= MAX_APP_ROOT_DEPTH) continue
    let names: string[]
    try {
      names = readdirSync(dir.abs).sort()
    } catch {
      continue
    }
    for (const name of names) {
      if ((entries += 1) > APP_ROOT_WALK_ENTRY_CEILING) break
      if (WALK_SKIP_DIRS.has(name) || name.startsWith('.')) continue
      const abs = join(dir.abs, name)
      if (lstatSync(abs, { throwIfNoEntry: false })?.isDirectory())
        queue.push({ abs, depth: dir.depth + 1 })
    }
  }
  return found
}

/**
 * `(actionId, exportName)` pairs from every built Next.js app under `repoDir` (bounded walk + byte-capped reads); `[]`
 * when `repoDir` is absent or carries no build output. Never follows symlinks.
 */
export function discoverNextServerReferenceManifestActions(
  repoDir: string | undefined,
): NextManifestActionRef[] {
  if (!repoDir) return []
  let root: string
  try {
    root = realpathSync(repoDir)
  } catch {
    return []
  }
  const out = new Map<string, string>()
  for (const path of manifestPaths(root)) {
    const text = readBoundedText(path, MAX_MANIFEST_BYTES)
    if (!text) continue
    for (const ref of parseNextServerReferenceManifest(text)) {
      if (out.size >= NEXT_ACTIONS_PER_ORIGIN_MAX) break
      if (!out.has(ref.actionId)) out.set(ref.actionId, ref.exportName)
    }
  }
  return [...out].map(([actionId, exportName]) => ({ actionId, exportName }))
}
