import { randomUUID } from 'node:crypto'
import { chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { DEFAULT_GITHUB_API_BASE_URL, resolveFreshGithubCredential } from '../github-auth.ts'
import type { CommitDiffSignal } from '../discovery/graph/program-graph.ts'
import { type NamedSecret, redact } from '../redact.ts'
import { runKeyedExclusive } from '../run-safety-budgets.ts'
import {
  DEFAULT_CLONE_DEPTH,
  DEFAULT_MAX_PROJECT_DISK_BYTES,
  DEFAULT_MAX_PROJECT_FILES,
  DEFAULT_MAX_REPO_DEPTH,
  DEFAULT_MAX_REPO_DISK_BYTES,
  DEFAULT_MAX_REPO_FILES,
  type GithubSyncOptions,
  type MeasureDirectoryOptions,
  type OrphanCleanupResult,
  type PreCheckoutTreeSummary,
  type ProjectMountedRepo,
  type RepoDependency,
  RepoDiskQuotaExceededError,
  type RepoWorkspaceManagerOptions,
  type SyncedGithubRepo,
  type SyncedRepoFile,
  type SyncedRepoSpec,
  type UnlinkMountedRepoOptions,
  type UnlinkMountedRepoResult,
} from './github-repo-sync-types.ts'
import {
  buildHardenedGitCloneArgs,
  checkGithubPreflightRepoSize,
  chmodTreeReadable,
  defaultCloneTimeoutMs,
  defaultMaxCommitDiffs,
  inspectGitAttributesBeforeCheckout,
  isSymlinkEscapingRoot,
  readRepoCommitDiffs,
  runGit,
  sanitizeGitMetadata,
  stripStagingRepoSymlinks,
} from './github-repo-sync-git.ts'
import {
  parseRepoFullName,
  withRepoOperationLock,
} from './github-repo-sync-helpers.ts'
import {
  activeStagingDirs,
  cleanupOrphanedRepoDirs,
  listProjectMountedRepos,
  measureDirectoryUsage,
  measureProjectDiskBytes,
  projectReposDir,
  unlinkProjectMountedRepoUnlocked,
} from './github-repo-sync-api.ts'
import {
  inspectGitTreeBeforeCheckout,
  materializeGitTreeBounded,
} from './github-repo-sync-snapshot.ts'

export {
  DEFAULT_CLONE_DEPTH,
  DEFAULT_MAX_PROJECT_DISK_BYTES,
  DEFAULT_MAX_PROJECT_FILES,
  DEFAULT_MAX_REPO_DEPTH,
  DEFAULT_MAX_REPO_DISK_BYTES,
  DEFAULT_MAX_REPO_FILES,
  RepoDepthLimitExceededError,
  RepoDiskQuotaExceededError,
  RepoFileLimitExceededError,
  RepoWorkspaceBusyError,
} from './github-repo-sync-types.ts'
export type {
  DirectoryMeasurement,
  GithubSyncOptions,
  MeasureDirectoryOptions,
  OrphanCleanupResult,
  ProjectMountedRepo,
  RepoCommitDiffMining,
  RepoDependency,
  RepoWorkspaceManagerOptions,
  SyncedGithubRepo,
  SyncedRepoFile,
  SyncedRepoSpec,
  UnlinkMountedRepoOptions,
  UnlinkMountedRepoResult,
} from './github-repo-sync-types.ts'
export {
  buildHardenedGitCloneArgs,
  readRepoCommitDiffs,
  verifyAndStripRepoSymlinks,
} from './github-repo-sync-git.ts'
export {
  isRepoOperationLocked,
  withRepoOperationLock,
} from './github-repo-sync-helpers.ts'
export {
  cleanupOrphanedRepoDirs,
  listMountedRepos,
  listProjectMountedRepos,
  measureDirectoryUsage,
  measureProjectDiskBytes,
  projectReposDir,
  unlinkProjectMountedRepo,
  unlinkProjectMountedRepoLocked,
} from './github-repo-sync-api.ts'

const defaultMaxFilesPerRepo = 40
const defaultMaxFileBytes = 512 * 1024
const defaultMaxRepoBytes = 2 * 1024 * 1024
const defaultHistoryDepth = DEFAULT_CLONE_DEPTH

function isTestRuntime(): boolean {
  if (typeof process === 'undefined') return false
  return Boolean(process.env.NODE_TEST_CONTEXT)
    || process.env.NODE_ENV === 'test'
    || (Array.isArray(process.execArgv) && process.execArgv.includes('--test'))
}

function parsePositiveEnvBytes(name: string): number | undefined {
  if (typeof process === 'undefined' || !process.env) return undefined
  const raw = process.env[name]?.trim()
  if (!raw) return undefined
  const parsed = Number(raw)
  if (!Number.isFinite(parsed) || parsed <= 0) return undefined
  return Math.floor(parsed)
}

/**
 * Asynchronously measure directory disk usage in bytes, failing closed on over-depth
 * directories (`> 32` by default) and file/inode caps.
 */
export async function measureDirectoryBytes(
  dirPath: string,
  options: MeasureDirectoryOptions = {},
): Promise<number> {
  const usage = await measureDirectoryUsage(dirPath, options)
  return usage.bytes
}

function classifyRepoPath(filePath: string): { category: SyncedRepoFile['category']; priority: number } | null {
  const lower = filePath.toLowerCase()
  const base = lower.split('/').pop() ?? lower

  // Skip build output, vendored dependencies, minified assets, and tests
  if (/(?:^|\/)(?:node_modules|dist|build|\.next|\.nuxt|\.vercel|coverage|vendor|__tests__|__mocks__)\//.test(lower)) {
    return null
  }
  if (/\.(?:min\.js|map|png|jpg|jpeg|gif|webp|ico|woff2?|ttf|eot|pdf|zip|tar|gz|mp4|svg)$/i.test(lower)) {
    return null
  }
  if (/\.(?:test|spec)\.[a-z0-9]+$/i.test(lower)) {
    return null
  }

  // Manifests & lockfiles (highest priority for exact CVE correlation)
  if (base === 'package.json') return { category: 'manifest', priority: 100 }
  if (base === 'package-lock.json' || base === 'pnpm-lock.yaml' || base === 'bun.lock' || base === 'yarn.lock') {
    return { category: 'lockfile', priority: 95 }
  }
  if (base === 'go.sum' || base === 'requirements.txt' || base === 'pyproject.toml' || base === 'uv.lock' || base === 'cargo.lock') {
    return { category: 'lockfile', priority: 90 }
  }

  // OpenAPI & GraphQL specs
  if (/(?:openapi|swagger).*\.(?:json|ya?ml)$/i.test(base)) return { category: 'openapi', priority: 88 }
  if (/\.(?:graphql|gql)$/i.test(base)) return { category: 'graphql', priority: 85 }

  // Framework & security configs
  if (/^(?:next\.config|vercel\.json|netlify\.toml|wrangler\.toml|wrangler\.jsonc?|cors\.|security\.)/i.test(base)) {
    return { category: 'config', priority: 80 }
  }

  // High-signal server routes, middleware, auth, upload, webhook, billing, and API handlers
  if (/\.(?:ts|tsx|js|jsx|mts|mjs|cjs|py|go)$/i.test(base)) {
    if (/^middleware\./i.test(base) || /(?:^|\/)middleware\//i.test(lower)) return { category: 'route', priority: 84 }
    if (/(?:^|\/)(?:app\/api|pages\/api|src\/app\/api|src\/pages\/api|routes|api|handlers|controllers|endpoints)\//i.test(lower)) {
      return { category: 'route', priority: 78 }
    }
    if (/(?:auth|oauth|session|jwt|token|rbac|acl|permission|upload|presign|storage|webhook|billing|stripe|proxy|redirect|cors|graphql|trpc|admin|server)/i.test(base)) {
      return { category: 'route', priority: 72 }
    }
  }

  return null
}

const defaultMaxLockfileBytes = 8 * 1024 * 1024

const skippedDirNames = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.vercel',
  'coverage',
  'vendor',
  '__pycache__',
  '.venv',
  'target',
])

const lockfileNames = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'bun.lock',
  'yarn.lock',
  'requirements.txt',
  'pyproject.toml',
  'go.sum',
  'cargo.lock',
  'uv.lock',
])

function cleanSemver(raw: string): string | null {
  const trimmed = raw.trim().replace(/^[~^=<>!\s]+/, '').split(/[\s|,;]/, 1)[0]
  if (!trimmed || !/^\d+\.\d+/.test(trimmed)) return null
  return trimmed.slice(0, 64)
}

export function parseDependenciesFromFile(filePath: string, content: string): RepoDependency[] {
  const base = (filePath.split('/').pop() ?? filePath).toLowerCase()
  const out: RepoDependency[] = []
  const seen = new Set<string>()
  const add = (ecosystem: string, pkg: string, version: string | null) => {
    if (!pkg || !version) return
    const key = `${ecosystem}:${pkg}:${version}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({ ecosystem, package: pkg, version, sourceFile: filePath })
  }

  if (base === 'package.json') {
    try {
      const parsed = JSON.parse(content) as {
        dependencies?: Record<string, string>
        devDependencies?: Record<string, string>
      }
      for (const [pkg, ver] of Object.entries({ ...parsed.dependencies, ...parsed.devDependencies })) {
        add('npm', pkg, cleanSemver(ver))
      }
    } catch { /* ignore malformed JSON */ }
    return out
  }

  if (base === 'package-lock.json') {
    try {
      const parsed = JSON.parse(content) as {
        packages?: Record<string, { version?: string }>
        dependencies?: Record<string, { version?: string }>
      }
      if (parsed.packages) {
        for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
          if (!pkgPath || !meta?.version) continue
          const match = pkgPath.match(/(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/)
          if (match) add('npm', match[1], cleanSemver(meta.version))
        }
      }
      if (parsed.dependencies) {
        for (const [pkg, meta] of Object.entries(parsed.dependencies)) {
          if (meta?.version) add('npm', pkg, cleanSemver(meta.version))
        }
      }
    } catch { /* ignore */ }
    return out.slice(0, 500)
  }

  if (base === 'pnpm-lock.yaml') {
    // Matches both pnpm v9 (`'next@15.1.0':` / `@scope/pkg@1.2.3(...)`) and v6 (`/@scope/pkg@1.2.3:`)
    const lines = content.split('\n')
    let inPackages = false
    for (const line of lines) {
      if (/^packages:\s*$/.test(line)) {
        inPackages = true
        continue
      }
      if (inPackages && /^[a-zA-Z]/.test(line)) {
        inPackages = false
        continue
      }
      if (!inPackages) continue
      const match = line.match(/^\s{2}['"]?\/?((?:@[^/@'"\s]+\/)?[^/@'"\s(]+)[@/]([0-9]+\.[0-9]+\.[0-9A-Za-z.+-]*)/)
      if (match) add('npm', match[1], cleanSemver(match[2]))
    }
    return out.slice(0, 500)
  }

  if (base === 'bun.lock') {
    // bun.lock is JSONC (JSON with trailing commas). Parse package tuples like `"next": ["next@15.1.0", ...]`.
    for (const match of content.matchAll(/"((?:@[^/"\s]+\/)?[a-zA-Z0-9_.-]+)@([0-9]+\.[0-9]+\.[0-9A-Za-z.+-]*)"/g)) {
      add('npm', match[1], cleanSemver(match[2]))
    }
    return out.slice(0, 500)
  }

  if (base === 'yarn.lock') {
    let currentPkg: string | null = null
    for (const line of content.split('\n')) {
      if (!line.startsWith(' ') && !line.startsWith('\t') && line.trimEnd().endsWith(':')) {
        const header = line.trim().replace(/:$/, '').split(',')[0].trim().replace(/^["']|["']$/g, '')
        const atIdx = header.startsWith('@') ? header.indexOf('@', 1) : header.indexOf('@')
        currentPkg = atIdx > 0 ? header.slice(0, atIdx) : null
        continue
      }
      if (currentPkg) {
        const verMatch = line.match(/^\s+version(?::|\s+)\s*["']?([0-9]+\.[0-9]+\.[0-9A-Za-z.+-]*)["']?/)
        if (verMatch) {
          add('npm', currentPkg, cleanSemver(verMatch[1]))
          currentPkg = null
        }
      }
    }
    return out.slice(0, 500)
  }

  if (base === 'requirements.txt') {
    for (const line of content.split('\n')) {
      const m = line.trim().match(/^([a-zA-Z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=|<=)\s*([0-9][0-9a-zA-Z.*+-]*)/)
      if (m) add('PyPI', m[1], cleanSemver(m[2]))
    }
    return out.slice(0, 300)
  }

  if (base === 'pyproject.toml') {
    let section = ''
    let inDepsArray = false
    for (const rawLine of content.split('\n')) {
      const line = rawLine.replace(/#.*$/, '').trim()
      if (!line) continue
      const secMatch = line.match(/^\[([^\]]+)\]$/)
      if (secMatch) {
        section = secMatch[1].trim()
        inDepsArray = false
        continue
      }
      if (section === 'project' || section.startsWith('project.optional-dependencies')) {
        if (/^dependencies\s*=\s*\[/.test(line) || (section.startsWith('project.optional-dependencies') && /=\s*\[/.test(line))) {
          inDepsArray = !line.includes(']')
        }
        if (inDepsArray || /^dependencies\s*=/.test(line) || section.startsWith('project.optional-dependencies')) {
          for (const m of line.matchAll(/["']([a-zA-Z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=|<=|!=)\s*([0-9][0-9a-zA-Z.*+-]*)/g)) {
            add('PyPI', m[1], cleanSemver(m[2]))
          }
          if (line.includes(']')) inDepsArray = false
        }
      } else if (section === 'tool.poetry.dependencies' || section === 'tool.poetry.dev-dependencies' || section.endsWith('.dependencies')) {
        const kv = line.match(/^([a-zA-Z0-9_.-]+)\s*=\s*(?:"([^"]+)"|'([^']+)'|\{[^}]*version\s*=\s*["']([^"']+)["'])/)
        if (kv && kv[1].toLowerCase() !== 'python') {
          add('PyPI', kv[1], cleanSemver(kv[2] ?? kv[3] ?? kv[4] ?? ''))
        }
      }
    }
    return out.slice(0, 300)
  }

  if (base === 'go.sum') {
    for (const line of content.split('\n')) {
      const m = line.trim().match(/^([^\s]+)\s+v([0-9]+\.[0-9]+\.[0-9A-Za-z.+-]*)/)
      if (m) add('Go', m[1], m[2].replace(/\/go\.mod$/, ''))
    }
    return out.slice(0, 300)
  }

  if (base === 'cargo.lock') {
    let inPkg = false
    let pkgName: string | null = null
    let pkgVer: string | null = null
    const flush = () => {
      if (pkgName && pkgVer) add('crates.io', pkgName, cleanSemver(pkgVer))
      pkgName = null
      pkgVer = null
    }
    for (const rawLine of content.split('\n')) {
      const line = rawLine.trim()
      if (line === '[[package]]') {
        flush()
        inPkg = true
        continue
      }
      if (!inPkg) continue
      const nameMatch = line.match(/^name\s*=\s*"([^"]+)"/)
      if (nameMatch) { pkgName = nameMatch[1]; continue }
      const verMatch = line.match(/^version\s*=\s*"([^"]+)"/)
      if (verMatch) { pkgVer = verMatch[1]; continue }
    }
    flush()
    return out.slice(0, 500)
  }

  return out
}

function deduplicateDependencies(allDependencies: readonly RepoDependency[]): RepoDependency[] {
  const depMap = new Map<string, RepoDependency>()
  for (const dep of allDependencies) {
    const key = `${dep.ecosystem}:${dep.package}`
    const existing = depMap.get(key)
    const isManifest = dep.sourceFile.endsWith('package.json') || dep.sourceFile.endsWith('pyproject.toml')
    const existingIsManifest = existing
      ? (existing.sourceFile.endsWith('package.json') || existing.sourceFile.endsWith('pyproject.toml'))
      : false
    if (!existing || (!isManifest && existingIsManifest)) {
      depMap.set(key, dep)
    }
  }
  return [...depMap.values()]
}

function buildDependenciesSpec(fullName: string, dependencies: readonly RepoDependency[]): SyncedRepoSpec | null {
  if (dependencies.length === 0) return null
  const depLines = dependencies
    .slice(0, 600)
    .map(d => `${d.ecosystem}:${d.package}@${d.version} (${d.sourceFile})`)
  return {
    name: `${fullName}:dependencies`.slice(0, 160),
    kind: 'notes',
    content: `# Extracted Dependencies for ${fullName} (${dependencies.length} total)\n\n${depLines.join('\n')}`,
  }
}

function buildRepoSpecs(fullName: string, files: readonly SyncedRepoFile[], dependencies: readonly RepoDependency[]): SyncedRepoSpec[] {
  const specs: SyncedRepoSpec[] = []

  for (const file of files) {
    if (file.category === 'openapi') {
      specs.push({
        name: `${fullName}:${file.path}`.slice(0, 160),
        kind: 'openapi',
        content: file.content.slice(0, 512 * 1024),
      })
    } else if (file.category === 'graphql') {
      specs.push({
        name: `${fullName}:${file.path}`.slice(0, 160),
        kind: 'graphql',
        content: file.content.slice(0, 512 * 1024),
      })
    }
  }

  const routeFiles = files.filter(f => f.category === 'route' || f.category === 'config')
  if (routeFiles.length > 0) {
    const sections: string[] = [`# Read-Only Server Route & Security Handler Context: ${fullName}\n`]
    let total = 0
    for (const f of routeFiles) {
      const chunk = `\n## ${f.path}\n\`\`\`\n${f.content.slice(0, 24 * 1024)}\n\`\`\`\n`
      if (total + chunk.length > 512 * 1024) break
      sections.push(chunk)
      total += chunk.length
    }
    specs.push({
      name: `${fullName}:routes-and-handlers`.slice(0, 160),
      kind: 'routes',
      content: sections.join(''),
    })
  }

  const depSpec = buildDependenciesSpec(fullName, dependencies)
  if (depSpec) specs.push(depSpec)

  return specs
}

function buildClonedRepoSpecs(input: {
  fullName: string
  defaultBranch: string
  commitSha?: string
  mountPath: string
  treeCount: number
  topLevelDirs: readonly string[]
  topLevelFiles: readonly string[]
  manifestPaths: readonly string[]
  schemaFiles: readonly SyncedRepoFile[]
  dependencies: readonly RepoDependency[]
}): SyncedRepoSpec[] {
  const specs: SyncedRepoSpec[] = []

  const inventoryLines = [
    `# Cloned Repository Inventory: ${input.fullName}`,
    '',
    `- Repository: ${input.fullName}`,
    `- Branch: ${input.defaultBranch}${input.commitSha ? ` (${input.commitSha})` : ''}`,
    `- Container Mount Path (read-only): ${input.mountPath}`,
    `- Total Files: ${input.treeCount}`,
    `- Top-Level Directories: ${input.topLevelDirs.length ? input.topLevelDirs.join(', ') : '(none)'}`,
    `- Top-Level Files: ${input.topLevelFiles.length ? input.topLevelFiles.slice(0, 40).join(', ') : '(none)'}`,
    `- Manifests & Lockfiles Scanned (${input.manifestPaths.length}): ${input.manifestPaths.length ? input.manifestPaths.slice(0, 40).join(', ') : '(none)'}`,
    `- Dependencies Extracted: ${input.dependencies.length}`,
    '',
    'Explore this full codebase inside `derive_evidence` using standard bash commands:',
    `- \`find ${input.mountPath} -maxdepth 3\``,
    `- \`grep -rn "pattern" ${input.mountPath}\` or \`rg -n "pattern" ${input.mountPath}\``,
    `- \`sed -n '1,120p' ${input.mountPath}/path/to/file\``,
  ]
  specs.push({
    name: `${input.fullName}:inventory`.slice(0, 160),
    kind: 'notes',
    content: inventoryLines.join('\n'),
  })

  for (const file of input.schemaFiles) {
    if (file.category === 'openapi') {
      specs.push({
        name: `${input.fullName}:${file.path}`.slice(0, 160),
        kind: 'openapi',
        content: file.content.slice(0, 512 * 1024),
      })
    } else if (file.category === 'graphql') {
      specs.push({
        name: `${input.fullName}:${file.path}`.slice(0, 160),
        kind: 'graphql',
        content: file.content.slice(0, 512 * 1024),
      })
    }
  }

  const depSpec = buildDependenciesSpec(input.fullName, input.dependencies)
  if (depSpec) specs.push(depSpec)

  return specs
}

function walkClonedRepo(
  rootDir: string,
  secrets: readonly NamedSecret[],
  maxFileBytes: number,
  warnings: string[],
): {
  treeCount: number
  topLevelDirs: string[]
  topLevelFiles: string[]
  manifestPaths: string[]
  files: SyncedRepoFile[]
  schemaFiles: SyncedRepoFile[]
  dependencies: RepoDependency[]
} {
  const resolvedRoot = realpathSync(rootDir)
  const topLevelDirs: string[] = []
  const topLevelFiles: string[] = []
  const manifestPaths: string[] = []
  const files: SyncedRepoFile[] = []
  const schemaFiles: SyncedRepoFile[] = []
  const allDependencies: RepoDependency[] = []
  let treeCount = 0

  const visit = (currentDir: string, depth: number) => {
    chmodSync(currentDir, 0o755)
    const entries = readdirSync(currentDir, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))

    for (const entry of entries) {
      const fullPath = join(currentDir, entry.name)
      const lstat = lstatSync(fullPath)

      // Strip ALL symlinks unconditionally so mounts and patch tooling never traverse links.
      if (lstat.isSymbolicLink()) {
        const escaped = isSymlinkEscapingRoot(fullPath, resolvedRoot)
        rmSync(fullPath, { force: true })
        warnings.push(
          `${escaped ? 'Removed out-of-tree symlink' : 'Removed in-tree symlink'}: ${relative(rootDir, fullPath).split(sep).join('/')}`,
        )
        continue
      }

      if (lstat.isDirectory()) {
        if (entry.name === '.git') {
          // Preserve bounded history for Stage-3 regression mining; sanitize + make readable.
          sanitizeGitMetadata(fullPath)
          chmodTreeReadable(fullPath)
          continue
        }
        if (depth === 0) topLevelDirs.push(entry.name)
        if (skippedDirNames.has(entry.name)) {
          // Still ensure readable permissions if somehow present in repo, without scanning dependencies inside it
          chmodTreeReadable(fullPath)
          continue
        }
        visit(fullPath, depth + 1)
        continue
      }

      if (!lstat.isFile()) continue
      chmodSync(fullPath, 0o644)
      treeCount += 1
      if (depth === 0) topLevelFiles.push(entry.name)

      const relPath = relative(rootDir, fullPath).split(sep).join('/')
      const lowerBase = entry.name.toLowerCase()
      const isManifest = lowerBase === 'package.json'
      const isLockfile = lockfileNames.has(lowerBase)
      const isOpenApi = /(?:openapi|swagger).*\.(?:json|ya?ml)$/i.test(lowerBase)
      const isGraphql = /\.(?:graphql|gql)$/i.test(lowerBase)

      if (isManifest || isLockfile) {
        manifestPaths.push(relPath)
        if (lstat.size <= defaultMaxLockfileBytes) {
          try {
            const raw = readFileSync(fullPath, 'utf8')
            allDependencies.push(...parseDependenciesFromFile(relPath, raw))
            const truncated = raw.length > maxFileBytes
            files.push({
              path: relPath,
              category: isManifest ? 'manifest' : 'lockfile',
              size: lstat.size,
              truncated,
              content: redact(truncated ? raw.slice(0, maxFileBytes) : raw, secrets),
            })
          } catch (err) {
            warnings.push(`Failed to read ${relPath}: ${redact(err instanceof Error ? err.message : String(err), secrets)}`)
          }
        } else {
          warnings.push(`Skipped oversized lockfile ${relPath} (${lstat.size} bytes).`)
        }
      } else if ((isOpenApi || isGraphql) && schemaFiles.length < 16 && lstat.size <= maxFileBytes * 2) {
        try {
          const raw = readFileSync(fullPath, 'utf8')
          const truncated = raw.length > maxFileBytes
          const item: SyncedRepoFile = {
            path: relPath,
            category: isOpenApi ? 'openapi' : 'graphql',
            size: lstat.size,
            truncated,
            content: redact(truncated ? raw.slice(0, maxFileBytes) : raw, secrets),
          }
          schemaFiles.push(item)
          files.push(item)
        } catch { /* ignore unreadable schema */ }
      }
    }
  }

  visit(rootDir, 0)
  return {
    treeCount,
    topLevelDirs,
    topLevelFiles,
    manifestPaths,
    files,
    schemaFiles,
    dependencies: deduplicateDependencies(allDependencies),
  }
}

export async function cloneGithubRepos(
  repoFullNames: readonly string[],
  targetRootDir: string,
  signal?: AbortSignal,
  options: GithubSyncOptions = {},
): Promise<SyncedGithubRepo[]> {
  signal?.throwIfAborted()
  if (!targetRootDir || /[\0,\r\n]/.test(targetRootDir)) {
    throw new Error('Invalid repository clone root directory.')
  }

  const gitBase = (options.gitBaseUrl ?? 'https://github.com').replace(/\/+$/, '')
  const gitBaseUrl = new URL(gitBase)
  if (!['https:', 'http:', 'file:'].includes(gitBaseUrl.protocol)) {
    throw new Error(`Unsupported Git base protocol: ${gitBaseUrl.protocol}`)
  }
  const allowLocalFileProtocol = gitBaseUrl.protocol === 'file:'
    && (options.allowLocalFileProtocol === true || (options.allowLocalFileProtocol !== false && isTestRuntime()))
  if (gitBaseUrl.protocol === 'file:' && !allowLocalFileProtocol) {
    throw new Error('Git file:// protocol is disabled outside explicit test mode.')
  }

  const maxFileBytes = Math.max(1024, Math.min(options.maxFileBytes ?? defaultMaxFileBytes, 2 * 1024 * 1024))
  const cloneTimeoutMs = Math.max(5_000, Math.min(options.cloneTimeoutMs ?? defaultCloneTimeoutMs, 600_000))
  const historyDepth = Math.max(1, Math.min(Math.floor(options.historyDepth ?? defaultHistoryDepth), 100))
  const stripGitMetadata = options.stripGitMetadata === true
  const maxCommitDiffs = Math.max(0, Math.min(Math.floor(options.maxCommitDiffs ?? defaultMaxCommitDiffs), 200))
  const maxRepoDiskBytes = Math.max(
    1024,
    Math.floor(options.maxRepoDiskBytes ?? parsePositiveEnvBytes('KOVO_MAX_REPO_DISK_BYTES') ?? DEFAULT_MAX_REPO_DISK_BYTES),
  )
  const maxProjectDiskBytes = Math.max(
    1024,
    Math.floor(options.maxProjectDiskBytes ?? parsePositiveEnvBytes('KOVO_MAX_PROJECT_DISK_BYTES') ?? DEFAULT_MAX_PROJECT_DISK_BYTES),
  )
  const maxRepoFiles = Math.max(
    1,
    Math.floor(options.maxRepoFiles ?? parsePositiveEnvBytes('KOVO_MAX_REPO_FILES') ?? DEFAULT_MAX_REPO_FILES),
  )
  const maxProjectFiles = Math.max(DEFAULT_MAX_PROJECT_FILES, maxRepoFiles)
  const maxRepoDepth = Math.max(
    0,
    Math.floor(options.maxRepoDepth ?? parsePositiveEnvBytes('KOVO_MAX_REPO_DEPTH') ?? DEFAULT_MAX_REPO_DEPTH),
  )

  mkdirSync(targetRootDir, { recursive: true, mode: 0o755 })
  chmodSync(targetRootDir, 0o755)
  const resolvedRoot = realpathSync(targetRootDir)

  // Sweep orphaned `.tmp-*` / `.old-*` directories left behind by crashed syncs.
  cleanupOrphanedRepoDirs(resolvedRoot)

  const shouldPreflightSize =
    gitBaseUrl.protocol !== 'file:'
    && options.preflightSizeCheck !== false
    && (Boolean(options.apiBaseUrl) || gitBaseUrl.hostname === 'github.com')
  const apiBase = (options.apiBaseUrl ?? DEFAULT_GITHUB_API_BASE_URL).replace(/\/+$/, '')
  const fetchFn = options.fetchImpl ?? fetch

  const results: SyncedGithubRepo[] = []
  let firstError: unknown = null

  for (const rawName of repoFullNames) {
    signal?.throwIfAborted()
    const { fullName, owner, repo } = parseRepoFullName(rawName)

    const runSingleRepo = async (): Promise<SyncedGithubRepo> => {
      return await withRepoOperationLock(
        resolvedRoot,
        fullName,
        async () => {
          signal?.throwIfAborted()

          // Resolve fresh credentials per repo so long multi-repo batches pick up rotated tokens.
          const cred = await resolveFreshGithubCredential({
            dataDir: options.dataDir,
            patPath: options.patPath,
            githubBaseUrl: options.githubBaseUrl,
            fetchImpl: options.fetchImpl,
            signal,
          })
          const pat = cred.accessToken
          const basicAuth = Buffer.from(`x-access-token:${pat}`, 'utf8').toString('base64')
          const secrets: NamedSecret[] = [
            { value: pat, placeholder: '[redacted]' },
            { value: basicAuth, placeholder: '[redacted]' },
            ...(cred.refreshToken ? [{ value: cred.refreshToken, placeholder: '[redacted]' }] : []),
          ]

          if (shouldPreflightSize) {
            await checkGithubPreflightRepoSize({
              fullName,
              pat,
              apiBase,
              fetchFn,
              maxRepoDiskBytes,
              signal,
            })
          }

          const gitEnv: NodeJS.ProcessEnv = {
            PATH: process.env.PATH,
            HOME: process.env.HOME,
            GIT_TERMINAL_PROMPT: '0',
            GIT_ASKPASS: 'echo',
            GIT_CONFIG_NOSYSTEM: '1',
            GIT_CONFIG_GLOBAL: '/dev/null',
          }
          if (gitBaseUrl.protocol === 'https:' || gitBaseUrl.protocol === 'http:') {
            gitEnv.GIT_CONFIG_COUNT = '2'
            gitEnv.GIT_CONFIG_KEY_0 = `http.${gitBaseUrl.origin}/.extraHeader`
            gitEnv.GIT_CONFIG_VALUE_0 = `Authorization: Basic ${basicAuth}`
            gitEnv.GIT_CONFIG_KEY_1 = 'core.symlinks'
            gitEnv.GIT_CONFIG_VALUE_1 = 'false'
          } else {
            gitEnv.GIT_CONFIG_COUNT = '1'
            gitEnv.GIT_CONFIG_KEY_0 = 'core.symlinks'
            gitEnv.GIT_CONFIG_VALUE_0 = 'false'
          }

          const ownerDir = join(resolvedRoot, owner)
          const finalDir = join(ownerDir, repo)
          if (!resolve(finalDir).startsWith(resolvedRoot + sep)) {
            throw new Error(`Resolved clone path escapes root directory: ${fullName}`)
          }

          mkdirSync(ownerDir, { recursive: true, mode: 0o755 })
          chmodSync(ownerDir, 0o755)

          const stagingDir = join(ownerDir, `.tmp-${repo}-${randomUUID()}`)
          const backupDir = join(ownerDir, `.old-${repo}-${randomUUID()}`)
          const resolvedStaging = resolve(stagingDir)
          const resolvedBackup = resolve(backupDir)
          activeStagingDirs.add(resolvedStaging)
          activeStagingDirs.add(resolvedBackup)

          const repoUrl = `${gitBase}/${owner}/${repo}.git`
          const warnings: string[] = []

          try {
            // 1. Clone with `--no-checkout` so zero working-tree files hit disk before quota inspection.
            const cloneArgs = buildHardenedGitCloneArgs({
              repoUrl,
              stagingDir,
              depth: historyDepth,
              allowLocalFileProtocol,
              noCheckout: true,
            })
            await runGit(cloneArgs, gitEnv, secrets, signal, cloneTimeoutMs)

            let defaultBranch = 'main'
            let commitSha: string | undefined
            let hasHead = false
            const revParsePrefix = [
              '-C', stagingDir,
              '-c', 'core.hooksPath=/dev/null',
              '-c', 'core.fsmonitor=false',
              '-c', 'core.symlinks=false',
              '-c', 'protocol.file.allow=never',
              '-c', 'protocol.ext.allow=never',
              '-c', 'submodule.recurse=false',
            ]
            try {
              const br = await runGit([...revParsePrefix, 'rev-parse', '--abbrev-ref', 'HEAD'], gitEnv, secrets, signal, 10_000)
              if (br.stdout.trim() && br.stdout.trim() !== 'HEAD') defaultBranch = br.stdout.trim()
            } catch { /* fallback to main */ }
            try {
              const sha = await runGit([...revParsePrefix, 'rev-parse', '--short', 'HEAD'], gitEnv, secrets, signal, 10_000)
              if (sha.stdout.trim()) {
                commitSha = sha.stdout.trim()
                hasHead = true
              }
            } catch { /* empty repo / unborn HEAD */ }

            // 2. Sanitize `.git` metadata BEFORE inspecting or checking out anything.
            const gitDirPath = join(stagingDir, '.git')
            sanitizeGitMetadata(gitDirPath)

            // 3. Measure existing project disk usage and `.git` store asynchronously before checkout.
            const existingOtherBytesPre = await measureProjectDiskBytes(resolvedRoot, {
              excludeRepo: fullName,
              maxDepth: maxRepoDepth,
              maxFiles: maxProjectFiles,
              signal,
            })
            const gitDirUsage = await measureDirectoryUsage(gitDirPath, {
              maxDepth: Math.max(maxRepoDepth, 16),
              maxFiles: Math.max(maxRepoFiles, 1000),
              maxBytes: stripGitMetadata ? Math.max(maxRepoDiskBytes, 1024 * 1024) : maxRepoDiskBytes,
              scope: 'repo',
              targetLabel: fullName,
              signal,
            })
            const baseGitBytes = stripGitMetadata ? 0 : gitDirUsage.bytes
            if (baseGitBytes > maxRepoDiskBytes) {
              throw new RepoDiskQuotaExceededError('repo', fullName, baseGitBytes, maxRepoDiskBytes)
            }
            if (existingOtherBytesPre + baseGitBytes > maxProjectDiskBytes) {
              throw new RepoDiskQuotaExceededError('project', fullName, existingOtherBytesPre + baseGitBytes, maxProjectDiskBytes)
            }

            // 4. Stream `git ls-tree -r -t -l -z HEAD` to enforce uncompressed blob bytes, file/inode cap,
            //    and max directory depth, and inspect `.gitattributes` BEFORE writing any working-tree file to disk.
            const treeSummary: PreCheckoutTreeSummary = hasHead
              ? await inspectGitTreeBeforeCheckout({
                  stagingDir,
                  fullName,
                  gitEnv,
                  secrets,
                  maxRepoDiskBytes,
                  maxProjectDiskBytes,
                  existingProjectBytes: existingOtherBytesPre,
                  baseGitBytes,
                  maxRepoFiles,
                  maxRepoDepth,
                  signal,
                  timeoutMs: cloneTimeoutMs,
                })
              : { blobBytes: 0, fileCount: 0, inodeCount: 0, maxDepth: 0, blobs: [], gitattributesBlobs: [] }

            if (hasHead && treeSummary.gitattributesBlobs.length > 0) {
              await inspectGitAttributesBeforeCheckout({
                stagingDir,
                fullName,
                gitEnv,
                secrets,
                gitattributesBlobs: treeSummary.gitattributesBlobs,
                signal,
                timeoutMs: cloneTimeoutMs,
              })
            }

            options.onBeforeCheckout?.({
              stagingDir,
              blobBytes: treeSummary.blobBytes,
              fileCount: treeSummary.fileCount,
              inodeCount: treeSummary.inodeCount,
              maxDepth: treeSummary.maxDepth,
            })

            // 5. Materialize working tree via ONE attribute-neutralized, streaming byte-accounted primitive
            //    after pre-checkout tree quota, `.gitattributes`, file/inode, and depth checks pass.
            if (hasHead) {
              await materializeGitTreeBounded({
                stagingDir,
                fullName,
                gitEnv,
                secrets,
                blobs: treeSummary.blobs,
                maxRepoDiskBytes,
                maxProjectDiskBytes,
                existingProjectBytes: existingOtherBytesPre,
                baseGitBytes,
                signal,
                timeoutMs: cloneTimeoutMs,
              })
            }

            // Strip every OS symlink and escaping git mode-120000 placeholder before walking/indexing or swapping.
            stripStagingRepoSymlinks(stagingDir, warnings)

            // Walk full tree: enforce permissions for uid 10001:10001 and extract dependencies/schemas.
            const walked = walkClonedRepo(stagingDir, secrets, maxFileBytes, warnings)

            // Mine security-relevant diffs from the bounded history before any optional cleanup.
            const mined = maxCommitDiffs > 0
              ? readRepoCommitDiffs(stagingDir, { maxCommits: maxCommitDiffs })
              : { available: false, commitsScanned: 0, commitDiffs: [] as CommitDiffSignal[] }
            if (stripGitMetadata) {
              rmSync(gitDirPath, { recursive: true, force: true })
            }

            // Defense-in-depth async post-checkout enforcement (depth, file/inode cap, per-repo & per-project bytes).
            const postCheckoutMaxFiles = stripGitMetadata
              ? maxRepoFiles
              : maxRepoFiles + Math.min(gitDirUsage.fileCount, 1000)
            const stagedUsage = await measureDirectoryUsage(stagingDir, {
              maxDepth: maxRepoDepth,
              maxFiles: postCheckoutMaxFiles,
              maxBytes: maxRepoDiskBytes,
              scope: 'repo',
              targetLabel: fullName,
              signal,
            })
            if (stagedUsage.bytes > maxRepoDiskBytes) {
              throw new RepoDiskQuotaExceededError('repo', fullName, stagedUsage.bytes, maxRepoDiskBytes)
            }
            // Authoritative project-quota check + swap share one per-root mutex (no stale-quota race across parallel syncs).
            await runKeyedExclusive(`repo-project-quota:${resolvedRoot}`, async () => {
              const existingOtherBytes = await measureProjectDiskBytes(resolvedRoot, {
                excludeRepo: fullName,
                maxDepth: maxRepoDepth,
                maxFiles: maxProjectFiles,
                signal,
              })
              if (existingOtherBytes + stagedUsage.bytes > maxProjectDiskBytes) {
                throw new RepoDiskQuotaExceededError('project', fullName, existingOtherBytes + stagedUsage.bytes, maxProjectDiskBytes)
              }
              // Atomically swap staged directory into final destination
              let movedOld = false
              try {
                if (existsSync(finalDir)) {
                  renameSync(finalDir, backupDir)
                  movedOld = true
                }
                renameSync(stagingDir, finalDir)
                if (movedOld) rmSync(backupDir, { recursive: true, force: true })
              } catch (swapErr) {
                if (movedOld && !existsSync(finalDir) && existsSync(backupDir)) {
                  try { renameSync(backupDir, finalDir) } catch { /* ignore */ }
                }
                throw swapErr
              }
            })

            const mountPath = `/repos/${owner}/${repo}`
            const specs = buildClonedRepoSpecs({
              fullName,
              defaultBranch,
              commitSha,
              mountPath,
              treeCount: walked.treeCount,
              topLevelDirs: walked.topLevelDirs,
              topLevelFiles: walked.topLevelFiles,
              manifestPaths: walked.manifestPaths,
              schemaFiles: walked.schemaFiles,
              dependencies: walked.dependencies,
            })

            return {
              fullName,
              defaultBranch,
              private: true,
              description: null,
              language: null,
              treeCount: walked.treeCount,
              files: walked.files,
              dependencies: walked.dependencies,
              specs,
              warnings,
              mountPath,
              localPath: finalDir,
              commitSha,
              topLevelDirs: walked.topLevelDirs,
              gitHistory: {
                depth: historyDepth,
                commitsScanned: mined.commitsScanned,
                commitDiffs: mined.commitDiffs,
                metadataPreserved: !stripGitMetadata,
              },
            }
          } finally {
            try { rmSync(stagingDir, { recursive: true, force: true }) } catch { /* best-effort */ }
            try { rmSync(backupDir, { recursive: true, force: true }) } catch { /* best-effort */ }
            activeStagingDirs.delete(resolvedStaging)
            activeStagingDirs.delete(resolvedBackup)
          }
        },
        { signal },
      )
    }

    try {
      results.push(await runSingleRepo())
    } catch (err) {
      if (!options.continueOnError || repoFullNames.length <= 1) {
        throw err
      }
      if (!firstError) firstError = err
      options.onRepoError?.(fullName, err instanceof Error ? err : new Error(String(err)))
    }
  }

  if (results.length === 0 && firstError) {
    throw firstError
  }

  return results
}

/**
 * Coordinates repository workspace lifecycle under `repos/<projectId>/<owner>/<repo>`:
 * per-repo operation locks, orphan `.tmp-*`/`.old-*` GC, shallow hardened clones,
 * and per-repo / per-project disk quotas.
 */
export class RepoWorkspaceManager {
  readonly maxRepoDiskBytes: number
  readonly maxProjectDiskBytes: number
  readonly maxRepoFiles: number
  readonly maxRepoDepth: number
  readonly shallowDepth: number

  constructor(options: RepoWorkspaceManagerOptions = {}) {
    this.maxRepoDiskBytes = options.maxRepoDiskBytes ?? DEFAULT_MAX_REPO_DISK_BYTES
    this.maxProjectDiskBytes = options.maxProjectDiskBytes ?? DEFAULT_MAX_PROJECT_DISK_BYTES
    this.maxRepoFiles = options.maxRepoFiles ?? DEFAULT_MAX_REPO_FILES
    this.maxRepoDepth = options.maxRepoDepth ?? DEFAULT_MAX_REPO_DEPTH
    this.shallowDepth = Math.max(1, Math.min(Math.floor(options.shallowDepth ?? DEFAULT_CLONE_DEPTH), 100))
  }

  async withLock<T>(
    dataDir: string,
    projectId: string,
    repoSlug: string,
    fn: () => Promise<T> | T,
    signal?: AbortSignal,
  ): Promise<T> {
    return await withRepoOperationLock(projectReposDir(dataDir, projectId), repoSlug, fn, { signal })
  }

  /**
   * @deprecated No-op: live Docker workers always mount immutable per-run snapshots via
   * `prepareReposMount`, so re-syncing or unlinking a repo never corrupts live worker mounts.
   */
  async assertNoActiveRuns(_projectId: string, _action: 're-sync' | 'unlink', _repoSlug: string): Promise<void> {
    // Intentionally a no-op: per-run immutable repo snapshots decouple host checkout mutations from live runs.
  }

  cleanupOrphans(dataDir: string, projectId: string): OrphanCleanupResult {
    return cleanupOrphanedRepoDirs(projectReposDir(dataDir, projectId))
  }

  listRepos(dataDir: string, projectId: string): ProjectMountedRepo[] {
    return listProjectMountedRepos(dataDir, projectId)
  }

  async measureProjectBytes(dataDir: string, projectId: string): Promise<number> {
    return await measureProjectDiskBytes(projectReposDir(dataDir, projectId), {
      maxDepth: this.maxRepoDepth,
      maxFiles: Math.max(DEFAULT_MAX_PROJECT_FILES, this.maxRepoFiles),
    })
  }

  async syncRepos(
    dataDir: string,
    projectId: string,
    repoFullNames: readonly string[],
    signal?: AbortSignal,
    options: GithubSyncOptions = {},
  ): Promise<SyncedGithubRepo[]> {
    const cloneDir = projectReposDir(dataDir, projectId)
    return await cloneGithubRepos(repoFullNames, cloneDir, signal, {
      dataDir,
      historyDepth: this.shallowDepth,
      maxRepoDiskBytes: this.maxRepoDiskBytes,
      maxProjectDiskBytes: this.maxProjectDiskBytes,
      maxRepoFiles: this.maxRepoFiles,
      maxRepoDepth: this.maxRepoDepth,
      ...options,
    })
  }

  async unlinkRepo(
    dataDir: string,
    projectId: string,
    repoSlug: string,
    options: UnlinkMountedRepoOptions & { signal?: AbortSignal } = {},
  ): Promise<UnlinkMountedRepoResult> {
    const { fullName } = parseRepoFullName(repoSlug)
    return await this.withLock(
      dataDir,
      projectId,
      fullName,
      () => unlinkProjectMountedRepoUnlocked(dataDir, projectId, fullName, options),
      options.signal,
    )
  }
}

let sharedRepoWorkspaceManager: RepoWorkspaceManager | null = null

export function getSharedRepoWorkspaceManager(): RepoWorkspaceManager {
  if (!sharedRepoWorkspaceManager) {
    sharedRepoWorkspaceManager = new RepoWorkspaceManager()
  }
  return sharedRepoWorkspaceManager
}

export async function syncGithubRepos(
  repoFullNames: readonly string[],
  signal?: AbortSignal,
  options: GithubSyncOptions = {},
): Promise<SyncedGithubRepo[]> {
  if (options.cloneDir) {
    return cloneGithubRepos(repoFullNames, options.cloneDir, signal, options)
  }

  signal?.throwIfAborted()
  const apiBase = (options.apiBaseUrl ?? DEFAULT_GITHUB_API_BASE_URL).replace(/\/+$/, '')
  const fetchFn = options.fetchImpl ?? fetch
  const maxFilesPerRepo = Math.max(1, Math.min(options.maxFilesPerRepo ?? defaultMaxFilesPerRepo, 80))
  const maxFileBytes = Math.max(1024, Math.min(options.maxFileBytes ?? defaultMaxFileBytes, 2 * 1024 * 1024))
  const maxRepoBytes = Math.max(4096, Math.min(options.maxRepoBytes ?? defaultMaxRepoBytes, 8 * 1024 * 1024))

  const results: SyncedGithubRepo[] = []

  for (const rawName of repoFullNames) {
    signal?.throwIfAborted()
    const { fullName } = parseRepoFullName(rawName)

    const cred = await resolveFreshGithubCredential({
      dataDir: options.dataDir,
      patPath: options.patPath,
      githubBaseUrl: options.githubBaseUrl,
      fetchImpl: options.fetchImpl,
      signal,
    })
    const pat = cred.accessToken
    const secrets: NamedSecret[] = [
      { value: pat, placeholder: '[redacted]' },
      ...(cred.refreshToken ? [{ value: cred.refreshToken, placeholder: '[redacted]' }] : []),
    ]
    const headers: Record<string, string> = {
      Authorization: `Bearer ${pat}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'Kovo/2 read-only repo connector',
    }

    const githubGetJson = async <T>(path: string): Promise<T> => {
      const reqSignal = signal ? AbortSignal.any([signal, AbortSignal.timeout(20_000)]) : AbortSignal.timeout(20_000)
      const res = await fetchFn(`${apiBase}${path}`, { method: 'GET', headers, signal: reqSignal })
      if (!res.ok) {
        const body = redact(await res.text().catch(() => ''), secrets).slice(0, 240)
        throw new Error(`GitHub API GET ${path} failed (${res.status}): ${body}`)
      }
      return await res.json() as T
    }

    const warnings: string[] = []
    const repoMeta = await githubGetJson<{
      default_branch?: string
      private?: boolean
      description?: string | null
      language?: string | null
    }>(`/repos/${fullName}`)

    const defaultBranch = repoMeta.default_branch || 'main'
    const treeResp = await githubGetJson<{
      truncated?: boolean
      tree?: Array<{ path?: string; type?: string; sha?: string; size?: number }>
    }>(`/repos/${fullName}/git/trees/${encodeURIComponent(defaultBranch)}?recursive=1`)

    if (treeResp.truncated) {
      warnings.push('GitHub git tree response was truncated due to repository size.')
    }

    const candidates: Array<{ path: string; sha: string; size: number; category: SyncedRepoFile['category']; priority: number }> = []
    for (const entry of treeResp.tree ?? []) {
      if (entry.type !== 'blob' || !entry.path || !entry.sha) continue
      const classified = classifyRepoPath(entry.path)
      if (!classified) continue
      candidates.push({
        path: entry.path,
        sha: entry.sha,
        size: entry.size ?? 0,
        category: classified.category,
        priority: classified.priority,
      })
    }

    // Prioritize manifests/lockfiles/schemas first, then shallower route/middleware files.
    candidates.sort((a, b) => {
      if (b.priority !== a.priority) return b.priority - a.priority
      const depthDiff = a.path.split('/').length - b.path.split('/').length
      if (depthDiff !== 0) return depthDiff
      return a.size - b.size
    })

    const files: SyncedRepoFile[] = []
    const allDependencies: RepoDependency[] = []
    let repoBytes = 0

    for (const candidate of candidates.slice(0, maxFilesPerRepo)) {
      signal?.throwIfAborted()
      if (repoBytes >= maxRepoBytes) {
        warnings.push(`Reached bounded repository byte cap (${maxRepoBytes} bytes).`)
        break
      }
      if (candidate.size > maxFileBytes * 4 && candidate.category !== 'lockfile') {
        warnings.push(`Skipped oversized file ${candidate.path} (${candidate.size} bytes).`)
        continue
      }

      try {
        const blob = await githubGetJson<{ content?: string; encoding?: string }>(`/repos/${fullName}/git/blobs/${encodeURIComponent(candidate.sha)}`)
        if (!blob.content) continue
        const decoded = blob.encoding === 'base64'
          ? Buffer.from(blob.content.replace(/\s+/g, ''), 'base64').toString('utf8')
          : blob.content

        // Extract dependencies before truncation/redaction of lockfile preview (lockfiles don't contain PATs, and we never return raw secrets).
        if (candidate.category === 'manifest' || candidate.category === 'lockfile') {
          allDependencies.push(...parseDependenciesFromFile(candidate.path, decoded))
        }

        const remaining = Math.max(0, maxRepoBytes - repoBytes)
        const limit = Math.min(maxFileBytes, remaining)
        const truncated = decoded.length > limit
        const safeContent = redact(truncated ? decoded.slice(0, limit) : decoded, secrets)
        repoBytes += Buffer.byteLength(safeContent)
        files.push({
          path: candidate.path,
          category: candidate.category,
          size: candidate.size,
          truncated,
          content: safeContent,
        })
      } catch (err) {
        warnings.push(`Failed to read ${candidate.path}: ${redact(err instanceof Error ? err.message : String(err), secrets)}`)
      }
    }

    const dependencies = deduplicateDependencies(allDependencies)

    results.push({
      fullName,
      defaultBranch,
      private: Boolean(repoMeta.private),
      description: repoMeta.description ? redact(repoMeta.description, secrets).slice(0, 300) : null,
      language: repoMeta.language ?? null,
      treeCount: treeResp.tree?.length ?? 0,
      files,
      dependencies,
      specs: buildRepoSpecs(fullName, files, dependencies),
      warnings,
    })
  }

  return results
}
