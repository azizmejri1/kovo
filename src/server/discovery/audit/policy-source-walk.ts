/**
 * Server-first policy source walk for `extractPolicyModel`.
 *
 * The shared `buildRepoSourceIndex` walk is depth-first: it reads files in discovery order until the file / byte
 * budget is exhausted, so on a >20k-file monorepo a frontend / storybook / generated subtree can consume the whole
 * budget before the backend's resolvers, controllers, and guards are ever read. This walk is two-phase:
 *
 *   1. Enumerate (directory listing only, no file reads) every candidate source path, skipping test / story / docs /
 *      fixture / build / vendored subtrees and test / story / declaration files. Enumeration is bounded physically by
 *      the walk's `maxDepth` and by the candidate path bytes (<= the walk's `maxTotalBytes`).
 *   2. Read candidates in structural priority order (handler-shaped files, then server-side paths, then neutral, then
 *      client / UI) until `maxFiles` / `maxTotalBytes` is hit, so the read budget always lands on backend
 *      authorization surface first. Selected files are returned in walk order, so results are identical to the
 *      shared walk whenever nothing is truncated.
 *
 * Truncation (an unread candidate or an enumeration stop) is reported via `truncated`, never silent.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync, type Dirent } from 'node:fs'
import { join } from 'node:path'
import type { DataAccessObligationScanBudgets } from '../../run-safety-budgets.ts'
import { isSecretWorkspacePath } from '../../static-workspace-snapshot.ts'
import {
  orderRepoWalkEntries,
  repoWalkPriority,
  type RepoSourceFile,
  type RepoSourceIndex,
} from './data-access-obligations.ts'

/** Source extensions indexed (same set as the shared repo walk). */
const SOURCE_EXTS: ReadonlySet<string> = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.rb',
  '.go',
  '.java',
  '.kt',
  '.php',
  '.prisma',
  '.graphql',
  '.gql',
])
/** Directories that never hold request handlers (tests, stories, docs, fixtures, build output, vendored code, i18n). */
const POLICY_SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  'coverage',
  'vendor',
  '__pycache__',
  'venv',
  '.venv',
  'target',
  'tmp',
  'log',
  'logs',
  'public',
  'static',
  'assets',
  'test',
  'tests',
  '__tests__',
  'spec',
  'specs',
  'e2e',
  'fixtures',
  '__mocks__',
  'storybook-static',
  '.cache',
  'bin',
  'obj',
  'docs',
  'examples',
  '__fixtures__',
  '__snapshots__',
  'cypress',
  'playwright',
  'storybook',
  '.storybook',
  'stories',
  '__stories__',
  'locales',
  'translations',
  'i18n',
  'migrations',
  'generated',
  '__generated__',
])
/** File-name infixes / suffixes of tests, stories, declarations, and minified bundles (never handlers). */
const NOISE_FILE_INFIXES: readonly string[] = [
  '.test.',
  '.spec.',
  '.stories.',
  '.story.',
  '.cy.',
  '.e2e.',
]
const NOISE_FILE_SUFFIXES: readonly string[] = [
  '_test.go',
  '_test.py',
  '_spec.rb',
  'test.java',
  'test.php',
  '.d.ts',
  '.min.js',
  '.map',
]
/** Extensions of server-only languages: every file is backend code. Schema / SDL files are small and premise-bearing. */
const SERVER_LANG_EXTS: ReadonlySet<string> = new Set([
  '.py',
  '.rb',
  '.go',
  '.java',
  '.kt',
  '.php',
  '.prisma',
  '.graphql',
  '.gql',
])
/** JSX extensions: UI components unless the file name is handler-shaped. */
const UI_EXTS: ReadonlySet<string> = new Set(['.tsx', '.jsx'])
/** Handler-shaped file-name role tokens (`workspace.resolver.ts`, `users_controller.rb`, `route.ts`, `actions.ts`). */
const HANDLER_ROLE_TOKENS: ReadonlySet<string> = new Set([
  'resolver',
  'resolvers',
  'controller',
  'controllers',
  'guard',
  'guards',
  'policy',
  'policies',
  'route',
  'routes',
  'router',
  'routers',
  'action',
  'actions',
  'handler',
  'handlers',
  'endpoint',
  'endpoints',
  'procedure',
  'procedures',
  'urls',
  'views',
  'middleware',
  'interceptor',
  'decorator',
  'decorators',
])

const extOf = (name: string): string => {
  const dot = name.lastIndexOf('.')
  return dot > 0 ? name.slice(dot).toLowerCase() : ''
}

/** Test / story / declaration / minified file names never carry request handlers. */
export function isPolicyNoiseFile(name: string): boolean {
  const n = name.toLowerCase()
  return (
    n.startsWith('test_') ||
    NOISE_FILE_INFIXES.some(s => n.includes(s)) ||
    NOISE_FILE_SUFFIXES.some(s => n.endsWith(s))
  )
}

/** File-name tokens before the extension, split on `.`, `_`, `-`, and camelCase (`workspace.resolver` -> resolver). */
const fileRoleTokens = (name: string): string[] => {
  const base = name.slice(0, name.length - extOf(name).length)
  return base
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
}

/**
 * Read priority (lower first): 0 = handler-shaped file or server-only language, 1 = file under a server-side
 * directory, 2 = neutral, 3 = client / UI (JSX component or under a frontend / docs directory).
 */
export function policyFileReadTier(rel: string): 0 | 1 | 2 | 3 {
  const segs = rel.split('/'),
    name = segs[segs.length - 1] ?? '',
    ext = extOf(name)
  if (SERVER_LANG_EXTS.has(ext) || fileRoleTokens(name).some(t => HANDLER_ROLE_TOKENS.has(t)))
    return 0
  const dirTiers = segs.slice(0, -1).map(repoWalkPriority)
  if (dirTiers.includes(0) && !UI_EXTS.has(ext)) return 1
  return UI_EXTS.has(ext) || dirTiers.includes(2) ? 3 : 2
}

interface Candidate {
  readonly abs: string
  readonly rel: string
  readonly ext: string
  readonly order: number
  readonly tier: number
}

/** Bounded, symlink-free, secret-free, server-first repo-root source walk for the policy-model extractor. */
export function buildPolicySourceIndex(
  repoRoot: string,
  budgets: DataAccessObligationScanBudgets,
): RepoSourceIndex {
  let root: string
  try {
    root = realpathSync(repoRoot)
  } catch {
    return { files: [], truncated: false, bytesRead: 0 }
  }
  const candidates: Candidate[] = []
  let pathBytes = 0,
    truncated = false
  const visit = (abs: string, rel: string, depth: number): void => {
    if (truncated) return
    let entries: Dirent[]
    try {
      entries = readdirSync(abs, { withFileTypes: true })
    } catch {
      return
    }
    const byName = new Map(entries.map(e => [e.name, e]))
    for (const name of orderRepoWalkEntries([...byName.keys()])) {
      if (pathBytes >= budgets.maxTotalBytes) {
        truncated = true
        return
      }
      const e = byName.get(name)!
      if (name.startsWith('.') || e.isSymbolicLink()) continue
      const childAbs = join(abs, name),
        childRel = rel ? `${rel}/${name}` : name
      if (e.isDirectory()) {
        if (depth < budgets.maxDepth && !POLICY_SKIP_DIRS.has(name))
          visit(childAbs, childRel, depth + 1)
        continue
      }
      const ext = extOf(name)
      if (
        !e.isFile() ||
        !SOURCE_EXTS.has(ext) ||
        isPolicyNoiseFile(name) ||
        isSecretWorkspacePath(childRel)
      )
        continue
      pathBytes += childRel.length
      candidates.push({
        abs: childAbs,
        rel: childRel,
        ext,
        order: candidates.length,
        tier: policyFileReadTier(childRel),
      })
    }
  }
  visit(root, '', 0)
  const picked: (RepoSourceFile & { readonly order: number })[] = []
  let bytesRead = 0
  for (const c of [...candidates].sort((a, b) => a.tier - b.tier || a.order - b.order)) {
    if (picked.length >= budgets.maxFiles || bytesRead >= budgets.maxTotalBytes) {
      truncated = true
      break
    }
    const st = lstatSync(c.abs, { throwIfNoEntry: false })
    if (!st || !st.isFile() || st.size > budgets.maxFileBytes) continue
    let text: string
    try {
      text = readFileSync(c.abs, 'utf8')
    } catch {
      continue
    }
    if (text.includes('\u0000')) continue
    bytesRead += text.length
    picked.push({ rel: c.rel, ext: c.ext, text, order: c.order })
  }
  const files = picked
    .sort((a, b) => a.order - b.order)
    .map(({ rel, ext, text }) => ({ rel, ext, text }))
  return { files, truncated, bytesRead }
}
