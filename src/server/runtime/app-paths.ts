import { existsSync, readFileSync, statSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

/**
 * Single authoritative resolver for on-disk runtime assets (worker-thread `.ts` entrypoints,
 * `worker/kovo_verify`, `worker/ptc_client.ts`, `src/skills`, lab hooks).
 *
 * Module-relative `new URL('../x', import.meta.url)` breaks once Vite bundles the server into
 * `build/server/assets/*.js`: the relative hop then points at non-existent paths such as
 * `/app/build/parser-worker-entry.ts`. Every caller resolves app-root-relative paths through here
 * instead, so source runs, tests, and the bundled Docker image agree.
 *
 * Resolution order for the app root:
 *   1. `KOVO_APP_ROOT` (when set and an existing directory);
 *   2. walk upward from the calling module looking for the Kovo `package.json` (or a directory
 *      holding both `src/server/` and `worker/`);
 *   3. `process.cwd()`.
 */

export const KOVO_APP_PACKAGE_NAME = 'kovo'
export const KOVO_APP_ROOT_ENV = 'KOVO_APP_ROOT'

const MAX_WALK_DEPTH = 64
const walkCache = new Map<string, string | null>()

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory()
  } catch {
    return false
  }
}

function readPackageName(dir: string): string | null {
  const pkgPath = join(dir, 'package.json')
  if (!existsSync(pkgPath)) return null
  try {
    const parsed: unknown = JSON.parse(readFileSync(pkgPath, 'utf8'))
    if (parsed && typeof parsed === 'object' && typeof (parsed as { name?: unknown }).name === 'string') {
      return (parsed as { name: string }).name
    }
  } catch {
    // Malformed package.json is simply not an app-root marker; keep walking.
  }
  return null
}

function looksLikeAppRoot(dir: string): boolean {
  if (readPackageName(dir) === KOVO_APP_PACKAGE_NAME) return true
  return isDirectory(join(dir, 'src', 'server')) && isDirectory(join(dir, 'worker'))
}

function startDirFor(fromModuleUrl: string | undefined): string {
  const url = fromModuleUrl ?? import.meta.url
  const path = url.startsWith('file:') ? fileURLToPath(url) : resolve(url)
  return isDirectory(path) ? path : dirname(path)
}

function walkUpForAppRoot(startDir: string): string | null {
  const cached = walkCache.get(startDir)
  if (cached !== undefined) return cached
  let current = startDir
  let found: string | null = null
  for (let depth = 0; depth < MAX_WALK_DEPTH; depth += 1) {
    if (looksLikeAppRoot(current)) {
      found = current
      break
    }
    const parent = dirname(current)
    if (parent === current) break
    current = parent
  }
  walkCache.set(startDir, found)
  return found
}

/** Resolve the Kovo application root directory (see module docs for resolution order). */
export function resolveAppRoot(fromModuleUrl?: string): string {
  const fromEnv = process.env[KOVO_APP_ROOT_ENV]?.trim()
  if (fromEnv && isDirectory(fromEnv)) return resolve(fromEnv)
  return walkUpForAppRoot(startDirFor(fromModuleUrl)) ?? process.cwd()
}

/**
 * Resolve an app-root-relative asset path (e.g. `worker/kovo_verify`, `src/skills`).
 * Rejects absolute paths, NUL bytes, and any `..` that escapes the app root.
 */
export function resolveAppAsset(relPath: string, fromModuleUrl?: string): string {
  if (typeof relPath !== 'string' || relPath.trim() === '') {
    throw new Error('App asset path must be a non-empty relative path.')
  }
  if (relPath.includes('\0')) throw new Error('App asset path must not contain NUL bytes.')
  if (isAbsolute(relPath)) throw new Error('App asset path must be relative to the app root.')
  const root = resolveAppRoot(fromModuleUrl)
  const full = resolve(root, relPath)
  const rel = relative(root, full)
  if (rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new Error('App asset path escapes the app root.')
  }
  return full
}
