/**
 * Monorepo workspace-package import resolution for the lexical `ImportGraph` (route-IR layer).
 *
 * A bare specifier (`@scope/pkg`, `@scope/pkg/sub`, `pkg`) binds to an in-repo file when an in-repo `package.json`
 * declares that `name`. The entry is read from the manifest's own fields, in order: `exports` (`"."` / `"./sub"` /
 * `"./*"` subpath patterns, any condition leaf), `types` / `typings`, `module`, `main`. Built output usually is not
 * checked in, so each declared entry is also probed with its first directory segment swapped for `src` (and dropped):
 * `./dist/index.js` -> `src/index.ts` / `index.ts`. Conventional `src/index` / `index` roots are the last fallback.
 *
 * Fail closed: a package name declared by more than one manifest never binds, unparseable / nameless manifests are
 * ignored, and an entry that probes to no walked file resolves nothing. Manifests are read only from ancestor
 * directories of already-walked files (so the file count is bounded by the caller's walk budget), under a
 * per-manifest and a total byte budget; skipped manifests are reported (`truncated`), never silently dropped.
 */
import { readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript'
import type { RouteIRSourceFile } from './types.ts'

/** Bytes read per `package.json` (larger manifests are skipped and counted: no binding, fail closed). */
export const MAX_WORKSPACE_MANIFEST_BYTES = 256 * 1024 // kovo-cap: physical:workspace-manifest-read-bytes
/** Total manifest bytes read per resolver build (the remaining manifests are skipped and counted). */
export const MAX_WORKSPACE_MANIFEST_TOTAL_BYTES = 8 * 1024 * 1024 // kovo-cap: physical:workspace-manifest-total-bytes

export const PACKAGE_MANIFEST_NAME = 'package.json'

export interface WorkspaceManifestRead {
  readonly manifests: readonly RouteIRSourceFile[]
  /** Manifests present on disk but skipped by a byte budget (structured truncation telemetry). */
  readonly truncated: number
}

interface WorkspacePackage {
  readonly dir: string
  readonly exportsField: unknown
  readonly entries: readonly string[]
}
export interface WorkspacePackageIndex {
  /** Package name -> its manifest; `null` when several manifests declare the name (ambiguous: never binds). */
  readonly byName: ReadonlyMap<string, WorkspacePackage | null>
}

const dirOf = (p: string): string => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '')
const SRC_ROOT = 'src'
const INDEX_STEM = 'index'

/** Every ancestor directory (repo-relative, `''` = root) of the given repo-relative files. */
export function ancestorDirs(rels: Iterable<string>): Set<string> {
  const dirs = new Set<string>([''])
  for (const rel of rels) for (let d = dirOf(rel); d && !dirs.has(d); d = dirOf(d)) dirs.add(d)
  return dirs
}

/** Read the `package.json` manifests of `dirs` under `repoRoot` within the byte budgets (sorted, deterministic). */
export function readWorkspaceManifests(
  repoRoot: string,
  dirs: Iterable<string>,
): WorkspaceManifestRead {
  const manifests: RouteIRSourceFile[] = []
  let truncated = 0,
    spent = 0
  for (const d of [...dirs].sort()) {
    const rel = d ? `${d}/${PACKAGE_MANIFEST_NAME}` : PACKAGE_MANIFEST_NAME
    const st = statSync(join(repoRoot, rel), { throwIfNoEntry: false })
    if (!st?.isFile()) continue
    if (
      st.size > MAX_WORKSPACE_MANIFEST_BYTES ||
      spent + st.size > MAX_WORKSPACE_MANIFEST_TOTAL_BYTES
    ) {
      truncated += 1
      continue
    }
    spent += st.size
    manifests.push({ path: rel, content: readFileSync(join(repoRoot, rel), 'utf8') })
  }
  return { manifests, truncated }
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** Every string leaf of an `exports` target (condition objects / fallback arrays), in declaration order. */
function targetLeaves(target: unknown, depth = 0): string[] {
  if (typeof target === 'string') return [target]
  if (depth > 8) return []
  if (Array.isArray(target)) return target.flatMap(t => targetLeaves(t, depth + 1))
  return isRecord(target) ? Object.values(target).flatMap(t => targetLeaves(t, depth + 1)) : []
}

/** `exports` targets for one subpath (`.` or `./sub`), honouring `./*` patterns; a sugar string / condition map is `.`. */
function exportTargets(field: unknown, subpath: string): string[] {
  if (field === undefined || field === null) return []
  const keyed = isRecord(field) && Object.keys(field).some(k => k.startsWith('.'))
  if (!keyed) return subpath === '.' ? targetLeaves(field) : []
  const map = field as Record<string, unknown>
  if (Object.hasOwn(map, subpath)) return targetLeaves(map[subpath])
  for (const [pattern, target] of Object.entries(map)) {
    const star = pattern.indexOf('*')
    if (star < 0) continue
    const head = pattern.slice(0, star),
      tail = pattern.slice(star + 1)
    if (
      !subpath.startsWith(head) ||
      !subpath.endsWith(tail) ||
      subpath.length < head.length + tail.length
    )
      continue
    const hole = subpath.slice(head.length, subpath.length - tail.length)
    return targetLeaves(target).map(t => t.split('*').join(hole))
  }
  return []
}

/** Parse workspace manifests into a name index (JSONC-tolerant; duplicate names are ambiguous). */
export function buildWorkspacePackageIndex(
  manifests: readonly RouteIRSourceFile[],
): WorkspacePackageIndex {
  const byName = new Map<string, WorkspacePackage | null>()
  for (const m of manifests) {
    const parsed: unknown = ts.parseConfigFileTextToJson(m.path, m.content).config
    if (!isRecord(parsed) || typeof parsed.name !== 'string' || !parsed.name.trim()) continue
    const fields = [parsed.types, parsed.typings, parsed.module, parsed.main]
    const pkg: WorkspacePackage = {
      dir: dirOf(m.path),
      exportsField: parsed.exports,
      entries: fields.filter((f): f is string => typeof f === 'string' && f.trim().length > 0),
    }
    const name = parsed.name.trim()
    byName.set(name, byName.has(name) ? null : pkg)
  }
  return { byName }
}

/** Candidate repo-relative bases for one declared entry: as written, `src`-rooted, and with the build dir dropped. */
function entryBases(dir: string, entry: string): string[] {
  const rel = entry.replace(/^\.\//, '')
  if (rel.startsWith('/') || rel.split('/').includes('..')) return []
  const segs = rel.split('/').filter(Boolean)
  const join2 = (...parts: string[]): string => parts.filter(Boolean).join('/')
  const out = [join2(dir, rel)]
  if (segs.length > 1 && segs[0] !== SRC_ROOT)
    out.push(join2(dir, SRC_ROOT, ...segs.slice(1)), join2(dir, ...segs.slice(1)))
  return out.map(b => b.replace(/\.d\.[cm]?ts$/, ''))
}

/**
 * Resolve a bare specifier through the workspace package index; `probe` maps a repo-relative base to a walked file
 * (extension / `index.*` probing, owned by the import graph). `null` when no unambiguous workspace package binds it.
 */
export function resolveWorkspacePackageSpec(
  index: WorkspacePackageIndex,
  spec: string,
  probe: (base: string) => string | null,
): string | null {
  if (index.byName.size === 0 || spec.startsWith('.') || spec.startsWith('/')) return null
  let name: string | undefined
  for (const n of index.byName.keys()) {
    if ((spec === n || spec.startsWith(`${n}/`)) && (name === undefined || n.length > name.length))
      name = n
  }
  const pkg = name !== undefined ? index.byName.get(name) : undefined
  if (!pkg || name === undefined) return null
  const sub = spec.slice(name.length + 1)
  const declared = exportTargets(pkg.exportsField, sub ? `./${sub}` : '.')
  const entries = sub ? declared : [...declared, ...pkg.entries]
  const fallbacks = sub ? [`${SRC_ROOT}/${sub}`, sub] : [`${SRC_ROOT}/${INDEX_STEM}`, INDEX_STEM]
  for (const base of [
    ...entries.flatMap(e => entryBases(pkg.dir, e)),
    ...fallbacks.map(f => (pkg.dir ? `${pkg.dir}/${f}` : f)),
  ]) {
    const hit = probe(base)
    if (hit) return hit
  }
  return null
}
