/**
 * Test-only, content-addressed memo for the multi-second confirmation-kernel `ts.Program` scans
 * (`scripts/gen-kernel-manifest.ts`: export scan, manifest freshness, `--check` CLI) over a repo.
 *
 * The key hashes EVERY input those scans can read, so a hit returns exactly what a fresh run would:
 *   - every `src/**` TS source (Program roots + the verdict tripwire walk);
 *   - the transitive relative-import closure out of `src/**` and `scripts/gen-kernel-manifest.ts`
 *     (e.g. `worker/*.ts`, `scripts/lib/path-aliases.ts`); unresolved specifiers are hashed too;
 *   - `scripts/kernel-manifest.json`, `scripts/path-moves.json`, `package-lock.json`;
 *   - the TypeScript and Node versions plus this memo's schema version.
 * Any byte change in any input is a new key (cold recompute), never a stale hit.
 *
 * Entries live in a host cache dir (`$KOVO_KERNEL_SCAN_MEMO_DIR`, else
 * `${XDG_CACHE_HOME:-~/.cache}/kovo/kernel-scan-memo`): the fast-test runner gives every test file
 * its own TMPDIR, so a temp-dir cache would never be hit; content addressing makes sharing safe.
 * Writes are atomic (tmp + rename); unreadable/mismatched entries are recomputed, never trusted.
 * `KOVO_KERNEL_SCAN_MEMO=0` disables the memo (always recompute).
 */
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'

export const KERNEL_SCAN_MEMO_SCHEMA = 'kovo-kernel-scan-memo-v1'
/** Newest entries kept per scan kind (older trees' entries are pruned after each write). */
const ENTRIES_KEPT_PER_KIND = 4
const TS_SOURCE_RE = /\.(?:ts|tsx|mts|cts)$/
const RELATIVE_SPEC_RE = /(?:\bfrom|\bimport)\s*\(?\s*['"](\.{1,2}\/[^'"\n]+)['"]/g
const FIXED_INPUTS = [
  'scripts/kernel-manifest.json',
  'scripts/path-moves.json',
  'package-lock.json',
]
const SCRIPT_SEEDS = ['scripts/gen-kernel-manifest.ts']

function listTsSources(absDir: string, out: string[]): void {
  if (!existsSync(absDir)) return
  for (const entry of readdirSync(absDir, { withFileTypes: true })) {
    const full = join(absDir, entry.name)
    if (entry.isDirectory()) listTsSources(full, out)
    else if (entry.isFile() && TS_SOURCE_RE.test(entry.name)) out.push(full)
  }
}

function resolveSpecifier(fromAbs: string, spec: string): string | null {
  const base = resolve(dirname(fromAbs), spec)
  for (const cand of [base, `${base}.ts`, `${base}.tsx`, join(base, 'index.ts')]) {
    if (existsSync(cand) && statSync(cand).isFile()) return cand
  }
  return null
}

function typescriptVersion(absRoot: string): string {
  try {
    const pkg = join(absRoot, 'node_modules/typescript/package.json')
    return String((JSON.parse(readFileSync(pkg, 'utf8')) as { version?: unknown }).version)
  } catch {
    return 'typescript:missing'
  }
}

const keyCache = new Map<string, string>()

/** Content hash of every input the kernel-manifest scans read under `rootDir` (memoized per process). */
export function kernelScanInputKey(rootDir: string, fresh = false): string {
  const absRoot = resolve(rootDir)
  const cached = fresh ? undefined : keyCache.get(absRoot)
  if (cached) return cached
  const queue: string[] = []
  listTsSources(join(absRoot, 'src'), queue)
  for (const rel of SCRIPT_SEEDS) queue.push(join(absRoot, rel))
  const contents = new Map<string, string>()
  const unresolved = new Set<string>()
  while (queue.length > 0) {
    const abs = queue.pop()!
    if (contents.has(abs) || !existsSync(abs)) continue
    const text = readFileSync(abs, 'utf8')
    contents.set(abs, text)
    for (const m of text.matchAll(RELATIVE_SPEC_RE)) {
      const target = resolveSpecifier(abs, m[1]!)
      if (target && !target.includes('/node_modules/')) queue.push(target)
      else if (!target) unresolved.add(`${relative(absRoot, abs)} -> ${m[1]}`)
    }
  }
  for (const rel of FIXED_INPUTS) {
    const abs = join(absRoot, rel)
    contents.set(abs, existsSync(abs) ? readFileSync(abs, 'utf8') : '\u0000missing')
  }
  const hash = createHash('sha256')
  hash.update(`${KERNEL_SCAN_MEMO_SCHEMA}\0${typescriptVersion(absRoot)}\0${process.version}\0`)
  for (const abs of [...contents.keys()].sort()) {
    hash.update(`${relative(absRoot, abs)}\0${contents.get(abs)}\0`)
  }
  for (const edge of [...unresolved].sort()) hash.update(`unresolved\0${edge}\0`)
  const key = hash.digest('hex')
  keyCache.set(absRoot, key)
  return key
}

/** Memo directory, or null when disabled with `KOVO_KERNEL_SCAN_MEMO=0`. */
export function kernelScanMemoDir(env: NodeJS.ProcessEnv = process.env): string | null {
  if (env.KOVO_KERNEL_SCAN_MEMO === '0') return null
  if (env.KOVO_KERNEL_SCAN_MEMO_DIR) return resolve(env.KOVO_KERNEL_SCAN_MEMO_DIR)
  const cacheHome = env.XDG_CACHE_HOME || join(env.HOME || homedir(), '.cache')
  return join(cacheHome, 'kovo', 'kernel-scan-memo')
}

export interface KernelScanMemoOptions<T, E> {
  /** Value -> JSON-safe form (e.g. Map -> entries). Defaults to identity. */
  readonly encode?: (value: T) => E
  readonly decode?: (encoded: E) => T
  /** Only store results this accepts (e.g. skip signal-killed CLI runs). Defaults to all. */
  readonly cacheIf?: (value: T) => boolean
  /** Override the memo dir (tests); `null` disables. */
  readonly dir?: string | null
}

interface MemoEntry {
  readonly schema: string
  readonly kind: string
  readonly key: string
  readonly value: unknown
}

function readEntry(file: string, kind: string, key: string): { hit: true; value: unknown } | null {
  try {
    const entry = JSON.parse(readFileSync(file, 'utf8')) as MemoEntry
    if (entry.schema === KERNEL_SCAN_MEMO_SCHEMA && entry.kind === kind && entry.key === key) {
      return { hit: true, value: entry.value }
    }
  } catch {
    // Missing, torn, or corrupt entry: recompute below.
  }
  return null
}

function writeEntry(dir: string, file: string, entry: MemoEntry): void {
  try {
    mkdirSync(dir, { recursive: true })
    const tmp = `${file}.tmp.${process.pid}.${Math.random().toString(36).slice(2)}`
    writeFileSync(tmp, JSON.stringify(entry))
    renameSync(tmp, file)
    const siblings = readdirSync(dir)
      .filter(name => name.startsWith(`${entry.kind}-`) && name.endsWith('.json'))
      .map(name => ({ path: join(dir, name), mtimeMs: statSync(join(dir, name)).mtimeMs }))
      .sort((a, b) => b.mtimeMs - a.mtimeMs)
    for (const stale of siblings.slice(ENTRIES_KEPT_PER_KIND)) rmSync(stale.path, { force: true })
  } catch {
    // The memo is an accelerator only: a failed write just means the next run recomputes.
  }
}

/**
 * Return the memoized result of `compute` for `kind` over `rootDir`'s current inputs, or run it
 * (synchronously started on a miss, so callers' queue order is preserved) and store the result.
 */
export function memoKernelScan<T, E = T>(
  rootDir: string,
  kind: string,
  compute: () => Promise<T>,
  options: KernelScanMemoOptions<T, E> = {},
): Promise<T> {
  const dir = options.dir === undefined ? kernelScanMemoDir() : options.dir
  if (!/^[A-Za-z0-9_.-]+$/.test(kind)) throw new Error(`kernel-scan-memo: invalid kind '${kind}'`)
  if (dir === null) return compute()
  const key = kernelScanInputKey(rootDir)
  const file = join(dir, `${kind}-${key}.json`)
  const hit = readEntry(file, kind, key)
  const decode = options.decode ?? ((e: E) => e as unknown as T)
  const encode = options.encode ?? ((v: T) => v as unknown as E)
  if (hit) return Promise.resolve(decode(hit.value as E))
  const result = compute().then(value => {
    // An input edited while the scan ran: the result matches neither key, so do not store it.
    const unchanged = kernelScanInputKey(rootDir, true) === key
    if (unchanged && (!options.cacheIf || options.cacheIf(value))) {
      writeEntry(dir, file, { schema: KERNEL_SCAN_MEMO_SCHEMA, kind, key, value: encode(value) })
    }
    return value
  })
  // Pre-handled like runExportInWorker: the test that awaits it surfaces any rejection.
  result.catch(() => {})
  return result
}
