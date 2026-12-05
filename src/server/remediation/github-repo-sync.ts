import type {
  MeasureDirectoryOptions,
  RepoDependency,
  SyncedRepoFile,
  SyncedRepoSpec,
} from './github-repo-sync-types.ts'
import { measureDirectoryUsage } from './github-repo-sync-api.ts'
import { bindGithubRepoSyncHostPort, type ClonedRepoSpecInput } from './github-repo-sync-host.ts'
import { RepoWorkspaceManager } from './github-repo-sync-workspace.ts'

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
export { cloneGithubRepos } from './github-repo-sync-clone.ts'
export { RepoWorkspaceManager, syncGithubRepos } from './github-repo-sync-workspace.ts'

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
function buildClonedRepoSpecs(input: ClonedRepoSpecInput): SyncedRepoSpec[] {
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

let sharedRepoWorkspaceManager: RepoWorkspaceManager | null = null

export function getSharedRepoWorkspaceManager(): RepoWorkspaceManager {
  if (!sharedRepoWorkspaceManager) {
    sharedRepoWorkspaceManager = new RepoWorkspaceManager()
  }
  return sharedRepoWorkspaceManager
}

bindGithubRepoSyncHostPort({
  isTestRuntime,
  parsePositiveEnvBytes,
  gitProcessEnv: () => ({ PATH: process.env.PATH, HOME: process.env.HOME }),
  resolveFetch: fetchImpl => fetchImpl ?? fetch,
  classifyRepoPath,
  parseDependenciesFromFile,
  deduplicateDependencies,
  buildRepoSpecs,
  buildClonedRepoSpecs,
  defaultMaxLockfileBytes,
  skippedDirNames,
  lockfileNames,
})
