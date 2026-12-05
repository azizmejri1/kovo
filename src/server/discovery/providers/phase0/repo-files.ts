import {
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
} from 'node:fs'
import { extname, isAbsolute, join, relative, sep } from 'node:path'
import type { Phase0TruncationRecord } from './types.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import type { ManifestFile } from '../../../../templates/tech-tags.ts'

export const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  'dist',
  'build',
  'out',
  'coverage',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  '.gradle',
  '.idea',
])

export function lineNumberAt(text: string, index: number): number {
  let line = 1
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1
  }
  return line
}

const NO_FOLLOW = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0

/**
 * True when `candidate` resolves inside `rootReal`. Repo trees may contain directories replaced
 * by links between the lstat and the read; canonicalising each directory keeps the walker contained.
 */
function isRealPathUnder(rootReal: string, candidate: string): boolean {
  try {
    const real = realpathSync(candidate)
    const rel = relative(rootReal, real)
    return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
  } catch {
    return false
  }
}

/**
 * Read a repo file only when it is a regular file that is not a symlink. `O_NOFOLLOW` closes the
 * lstat/read race, so a manifest-shaped link to /etc/passwd is never dereferenced.
 */
export function readRepoRegularFile(path: string, maxBytes = 256 * 1024): string | null {
  let fd: number | undefined
  try {
    const st = lstatSync(path)
    if (!st.isFile() || st.size > maxBytes) return null
    fd = openSync(path, fsConstants.O_RDONLY | NO_FOLLOW)
    return readFileSync(fd, 'utf8')
  } catch {
    return null
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd)
      } catch {
        /* already closed */
      }
    }
  }
}

// Wall-clock / OOM ceiling on the phase-0 repo walk (large TS monorepos exceed 20k files); never a recall cap.
// kovo-cap: physical:PHASE0_REPO_WALK_OOM_GUARD
const PHASE0_REPO_WALK_MAX_FILES = 100_000

export function walkRepoFiles(rootDir: string, maxFiles = PHASE0_REPO_WALK_MAX_FILES): string[] {
  const out: string[] = []
  let rootReal: string
  try {
    rootReal = realpathSync(rootDir)
  } catch {
    return out
  }
  const stack: string[] = [rootReal]
  while (stack.length > 0 && out.length < maxFiles) {
    const dir = stack.pop()!
    let entries: string[]
    try {
      entries = readdirSync(dir)
    } catch {
      continue
    }
    for (const name of entries) {
      if (out.length >= maxFiles) break
      if (SKIP_DIRS.has(name) || name.startsWith('.git')) continue
      const full = join(dir, name)
      let st
      try {
        st = lstatSync(full)
      } catch {
        continue
      }
      // Never traverse or read through a symlink: it can point at host files outside /repos.
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        if (isRealPathUnder(rootReal, full)) stack.push(full)
      } else if (st.isFile() && st.size <= 256 * 1024) {
        const ext = extname(name).toLowerCase()
        if (
          [
            '.ts',
            '.tsx',
            '.js',
            '.jsx',
            '.mjs',
            '.cjs',
            '.py',
            '.java',
            '.kt',
            '.go',
            '.rb',
            '.graphql',
            '.gql',
          ].includes(ext)
        ) {
          out.push(full)
        }
      }
    }
  }
  return out
}

// ============================================================================
// Program Graph ingestion (AST-primary routes, guard chains, hypotheses, origins)
// ============================================================================

export const GRAPH_SOURCE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.java',
  '.kt',
  '.go',
  '.rb',
])

export interface RepoGraphInputs {
  sourceFiles: Array<{ path: string; content: string }>
  dockerfiles: Array<{ path: string; content: string }>
  manifests: Array<{ path: string; content: string }>
  compose?: string
  composeFiles: Array<{ path: string; content: string }>
  ingress?: string
  ingressFiles: Array<{ path: string; content: string }>
  mountedRepos: string[]
  truncations: Phase0TruncationRecord[]
}

export function recordTruncationEntry(
  list: Phase0TruncationRecord[],
  category: string,
  cap: number,
  observed: number,
  origin?: string,
): void {
  if (observed <= cap) return
  const existing = list.find(entry => entry.category === category && entry.origin === origin)
  if (existing) {
    existing.observed = Math.max(existing.observed, observed)
    existing.dropped = Math.max(0, existing.observed - existing.cap)
    return
  }
  list.push({
    category,
    cap,
    observed,
    dropped: observed - cap,
    ...(origin ? { origin } : {}),
  })
}

export const COMPOSE_BASENAME_RE = /^(?:docker-)?compose(?:[._-][^/]*)?\.ya?ml$/i

export const INGRESS_BASENAME_RE = /^ingress[^/]*\.ya?ml$/i

export const isGraphInputFilename = (name: string): boolean =>
  GRAPH_SOURCE_EXTENSIONS.has(extname(name).toLowerCase()) ||
  COMPOSE_BASENAME_RE.test(name) ||
  INGRESS_BASENAME_RE.test(name) ||
  /^(?:dockerfile(?:\.[^/]*)?|package\.json)$/i.test(name) ||
  /\.ya?ml$/i.test(name)

export function repoBasename(path: string): string {
  const parts = path.split('/').filter(Boolean)
  return parts[parts.length - 1] ?? path
}

const MANIFEST_BASENAMES = new Set([
  'package.json',
  'requirements.txt',
  'pyproject.toml',
  'pipfile',
  'go.mod',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'gemfile',
])

function isManifestBasename(name: string): boolean {
  const base = name.toLowerCase()
  return MANIFEST_BASENAMES.has(base) || /^requirements[-.].*\.txt$/.test(base)
}

/** Read dependency manifests from the mounted repo tree (bounded; never executes a package manager). */
export function readRepoManifests(
  reposDir: string,
  maxFiles = 200,
  staticSnapshot?: StaticWorkspaceSnapshot,
): ManifestFile[] {
  if (staticSnapshot) {
    return staticSnapshot.manifests
      .slice(0, maxFiles)
      .map(m => ({ name: m.name, content: m.content }))
  }
  if (!reposDir || !existsSync(reposDir)) return []
  let rootReal: string
  try {
    rootReal = realpathSync(reposDir)
  } catch {
    return []
  }
  const out: ManifestFile[] = []
  const stack: string[] = [rootReal]
  while (stack.length > 0 && out.length < maxFiles) {
    const dir = stack.pop()!
    let entries: string[]
    try {
      entries = readdirSync(dir)
    } catch {
      continue
    }
    for (const name of entries) {
      if (out.length >= maxFiles) break
      if (SKIP_DIRS.has(name) || name.startsWith('.git')) continue
      const full = join(dir, name)
      let st
      try {
        st = lstatSync(full)
      } catch {
        continue
      }
      // Symlinked directories/files are never traversed or read: a link named like a manifest
      // must not make the host parse files outside the mounted repo.
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        if (isRealPathUnder(rootReal, full)) stack.push(full)
        continue
      }
      if (!st.isFile() || st.size > 256 * 1024 || !isManifestBasename(name)) continue
      const content = readRepoRegularFile(full)
      if (content === null) continue
      out.push({
        name: relative(rootReal, full).split(sep).join('/'),
        content,
      })
    }
  }
  return out
}
