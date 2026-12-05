import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { redact } from './redact.ts'
import type { NamedSecret } from './redact.ts'
import {
  pollGithubDeviceFlowWith,
  startGithubDeviceFlowWith,
} from './remediation/github-auth-device-flow.ts'
import {
  clearGithubPatWith,
  getGithubAuthStatusWith,
  getGithubPatStatusWith,
  hasGithubPatWith,
  resolveActiveGithubCredentialPathWith,
  saveGithubVaultCredentialWith,
} from './remediation/github-auth-status.ts'
import { resolveFreshGithubCredentialWith } from './remediation/github-auth-token-refresh.ts'
import type {
  AccessibleGithubRepo,
  GithubAppInstallationSummary,
  GithubAuthHost,
  GithubAuthStatus,
  GithubPatStatus,
  ListAccessibleGithubReposOptions,
  ListAccessibleGithubReposResult,
  PollGithubDeviceFlowOptions,
  PollGithubDeviceFlowResult,
  StartGithubDeviceFlowOptions,
  StartGithubDeviceFlowResult,
  StoredGithubVaultCredential,
} from './remediation/github-auth-types.ts'
import {
  DEFAULT_GITHUB_API_BASE_URL,
  DEFAULT_KOVO_GITHUB_APP_SLUG,
  DEFAULT_KOVO_GITHUB_CLIENT_ID,
  classifyGithubPatKind,
  fingerprintGithubToken,
  githubAppInstallUrl,
  normalizeGithubAppSlug,
  observedGithubInstallations,
  readGithubVaultCredentialAt,
  readVaultGithubAppConfig,
  readVaultGithubClientId,
  validateGithubClientId,
  vaultGithubPatPath,
} from './remediation/github-auth-vault.ts'

// Mechanical split: types, vault I/O, credential status, token refresh, and the device flow
// live in `./remediation/github-auth-*.ts`. This facade keeps every environment read, the
// raw-dialer repo lister, and the bounded constants, and re-exports the identical public API.
export type {
  AccessibleGithubRepo,
  GithubAppInstallationSummary,
  GithubAuthKind,
  GithubAuthStatus,
  GithubPatKind,
  GithubPatSource,
  GithubPatStatus,
  ListAccessibleGithubReposOptions,
  ListAccessibleGithubReposResult,
  PollGithubDeviceFlowOptions,
  PollGithubDeviceFlowResult,
  StartGithubDeviceFlowOptions,
  StartGithubDeviceFlowResult,
  StoredGithubVaultCredential,
} from './remediation/github-auth-types.ts'
export { cancelGithubDeviceFlow } from './remediation/github-auth-device-flow.ts'
export {
  DEFAULT_GITHUB_API_BASE_URL,
  DEFAULT_GITHUB_BASE_URL,
  DEFAULT_KOVO_GITHUB_APP_SLUG,
  DEFAULT_KOVO_GITHUB_CLIENT_ID,
  classifyGithubPatKind,
  githubAppInstallUrl,
  saveGithubClientId,
  saveGithubPat,
} from './remediation/github-auth-vault.ts'

export function getDefaultGithubPatPath(): string {
  if (typeof process === 'undefined' || !process.versions?.node) return ''
  try {
    const override = process.env.KOVO_GITHUB_FIXTURE_PAT_PATH?.trim()
    if (override) return override
    return join(homedir(), '.config', 'kovo-fixtures', 'github.pat')
  } catch {
    return ''
  }
}

export function isLegacyFixtureGithubPatFallbackEnabled(): boolean {
  if (typeof process === 'undefined' || !process.env) return false
  const raw = process.env.KOVO_ALLOW_FIXTURE_GITHUB_PAT?.trim().toLowerCase()
  return raw === '1' || raw === 'true'
}

export const DEFAULT_GITHUB_PAT_PATH =
  typeof process !== 'undefined' && Boolean(process.versions?.node)
    ? join(homedir(), '.config', 'kovo-fixtures', 'github.pat')
    : ''
export const DEFAULT_GITHUB_MAX_AUTO_SELECT = 10
const MAX_PENDING_DEVICE_FLOWS = 32
const repoFullNamePattern = /^[a-zA-Z0-9_.-]{1,100}\/[a-zA-Z0-9_.-]{1,100}$/

/** Facade-bound host port: the sub-modules reach env-dependent lookups only through it. */
const githubAuthHost: GithubAuthHost = Object.freeze({
  getDefaultGithubPatPath,
  isLegacyFixtureGithubPatFallbackEnabled,
  resolveGithubClientId,
  resolveGithubAppSlug,
  readGithubVaultCredential,
  saveGithubVaultCredential,
  getGithubPatStatus,
  getGithubAuthStatus,
  listAccessibleGithubRepos,
  defaultFetch: () => fetch,
  maxPendingDeviceFlows: MAX_PENDING_DEVICE_FLOWS,
})

export function resolveGithubAppSlug(dataDir?: string): string | null {
  const envRaw = process.env.KOVO_GITHUB_APP_SLUG
  if (typeof envRaw === 'string' && envRaw.trim().length > 0) {
    return normalizeGithubAppSlug(envRaw)
  }
  const vaultConfig = readVaultGithubAppConfig(dataDir)
  return vaultConfig.appSlug ?? DEFAULT_KOVO_GITHUB_APP_SLUG
}

export function resolveGithubClientId(
  dataDir?: string,
  explicitClientId?: string,
): { clientId: string | null; source: 'input' | 'env' | 'vault' | 'default' | null } {
  if (typeof explicitClientId === 'string' && explicitClientId.trim()) {
    return { clientId: validateGithubClientId(explicitClientId), source: 'input' }
  }
  const envClientId = process.env.KOVO_GITHUB_CLIENT_ID?.trim()
  if (envClientId) {
    try {
      return { clientId: validateGithubClientId(envClientId), source: 'env' }
    } catch {
      return { clientId: null, source: null }
    }
  }
  const vaultClientId = readVaultGithubClientId(dataDir)
  if (vaultClientId) {
    return { clientId: vaultClientId, source: 'vault' }
  }
  return { clientId: DEFAULT_KOVO_GITHUB_CLIENT_ID, source: 'default' }
}

/**
 * Resolve the active GitHub PAT path: prefers `<dataDir>/credentials/github.pat` when present,
 * falling back to `DEFAULT_GITHUB_PAT_PATH` only when the vault file is absent.
 * Note: production credential readers gate legacy fixture fallback behind `KOVO_ALLOW_FIXTURE_GITHUB_PAT=1`.
 */
export function resolveGithubPatPath(dataDir?: string): string {
  if (dataDir) {
    const vaultPath = vaultGithubPatPath(dataDir)
    if (existsSync(vaultPath)) return vaultPath
  }
  return getDefaultGithubPatPath()
}

export function readGithubVaultCredential(patPath = getDefaultGithubPatPath()): StoredGithubVaultCredential {
  return readGithubVaultCredentialAt(patPath)
}

export function saveGithubVaultCredential(
  dataDir: string,
  credential: StoredGithubVaultCredential,
): GithubAuthStatus {
  return saveGithubVaultCredentialWith(githubAuthHost, dataDir, credential)
}

export function clearGithubPat(dataDir: string): { cleared: boolean; status: GithubPatStatus } {
  return clearGithubPatWith(githubAuthHost, dataDir)
}

export function getGithubPatStatus(dataDir?: string, explicitPatPath?: string): GithubPatStatus {
  return getGithubPatStatusWith(githubAuthHost, dataDir, explicitPatPath)
}

export function getGithubAuthStatus(
  dataDir?: string,
  explicitPatPath?: string,
  githubBaseUrl?: string,
): GithubAuthStatus {
  return getGithubAuthStatusWith(githubAuthHost, dataDir, explicitPatPath, githubBaseUrl)
}

export async function resolveFreshGithubCredential(options: {
  dataDir?: string
  patPath?: string
  githubBaseUrl?: string
  fetchImpl?: typeof fetch
  signal?: AbortSignal
} = {}): Promise<StoredGithubVaultCredential> {
  return await resolveFreshGithubCredentialWith(githubAuthHost, options)
}

export async function startGithubDeviceFlow(
  input: StartGithubDeviceFlowOptions = {},
): Promise<StartGithubDeviceFlowResult> {
  return await startGithubDeviceFlowWith(githubAuthHost, input)
}

export async function pollGithubDeviceFlow(
  flowId: string,
  options: PollGithubDeviceFlowOptions = {},
): Promise<PollGithubDeviceFlowResult> {
  return await pollGithubDeviceFlowWith(githubAuthHost, flowId, options)
}

export function hasGithubPat(patPathOrOptions?: string | { dataDir?: string; patPath?: string }): boolean {
  return hasGithubPatWith(githubAuthHost, patPathOrOptions)
}

/**
 * Pure helper for pre-selecting discovered repositories in the UI:
 * - Fine-grained PATs typically expose <= 10 scoped repos, so all are pre-checked.
 * - Broad classic PATs / large org accounts expose > maxAutoSelect repos, so none are pre-checked.
 */
export function defaultSelectedRepoNames(
  repos: readonly Pick<AccessibleGithubRepo, 'fullName'>[],
  maxAutoSelect = DEFAULT_GITHUB_MAX_AUTO_SELECT,
): string[] {
  const cap = Math.max(0, Math.floor(maxAutoSelect))
  if (repos.length === 0 || repos.length > cap) return []
  return repos.map(repo => repo.fullName)
}

export async function listAccessibleGithubRepos(
  options: ListAccessibleGithubReposOptions = {},
): Promise<ListAccessibleGithubReposResult> {
  options.signal?.throwIfAborted()
  const effectivePath = resolveActiveGithubCredentialPathWith(githubAuthHost, options)
  const cred = await resolveFreshGithubCredential({
    dataDir: options.dataDir,
    patPath: options.patPath,
    githubBaseUrl: options.githubBaseUrl,
    fetchImpl: options.fetchImpl,
    signal: options.signal,
  })
  const pat = cred.accessToken
  const tokenKind = classifyGithubPatKind(pat)
  const isGithubAppToken = cred.authKind === 'github_app_device' || tokenKind === 'github_app'
  const secrets: NamedSecret[] = [
    { value: pat, placeholder: '[redacted]' },
    ...(cred.refreshToken ? [{ value: cred.refreshToken, placeholder: '[redacted]' }] : []),
  ]
  const apiBase = (options.apiBaseUrl ?? DEFAULT_GITHUB_API_BASE_URL).replace(/\/+$/, '')
  const fetchFn = options.fetchImpl ?? fetch
  const maxRepos = Math.max(1, Math.min(Math.floor(options.maxRepos ?? 200), 500))
  const perPage = Math.min(100, maxRepos)
  const maxPages = Math.ceil(maxRepos / perPage)

  const headers: Record<string, string> = {
    Authorization: `Bearer ${pat}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'Kovo/2 read-only repo connector',
  }

  const repos: AccessibleGithubRepo[] = []
  const repoIndexByKey = new Map<string, number>()
  const installations: GithubAppInstallationSummary[] = []
  let truncated = false
  let installationsChecked = false

  type RawRepoItem = {
    full_name?: unknown
    private?: unknown
    default_branch?: unknown
    updated_at?: unknown
    description?: unknown
  }

  const appendRepoBatch = (batch: RawRepoItem[]) => {
    for (const item of batch) {
      const fullName = typeof item.full_name === 'string' ? item.full_name.trim() : ''
      if (!fullName || !repoFullNamePattern.test(fullName)) continue
      const description = typeof item.description === 'string' && item.description.trim()
        ? redact(item.description.trim(), secrets).slice(0, 240)
        : null
      const candidate: AccessibleGithubRepo = {
        fullName,
        private: Boolean(item.private),
        defaultBranch: typeof item.default_branch === 'string' && item.default_branch.trim() ? item.default_branch.trim() : 'main',
        updatedAt: typeof item.updated_at === 'string' && item.updated_at.trim() ? item.updated_at.trim() : null,
        description,
      }
      const key = fullName.toLowerCase()
      const existingIdx = repoIndexByKey.get(key)
      if (existingIdx !== undefined) {
        const existing = repos[existingIdx]!
        if (candidate.private && !existing.private) {
          repos[existingIdx] = {
            fullName: candidate.fullName,
            private: true,
            defaultBranch: candidate.defaultBranch,
            updatedAt: candidate.updatedAt ?? existing.updatedAt,
            description: candidate.description ?? existing.description,
          }
        } else {
          repos[existingIdx] = {
            ...existing,
            description: existing.description ?? candidate.description,
            updatedAt: existing.updatedAt ?? candidate.updatedAt,
          }
        }
        continue
      }
      if (repos.length >= maxRepos) {
        truncated = true
        break
      }
      repoIndexByKey.set(key, repos.length)
      repos.push(candidate)
    }
  }

  const fetchInstallationRepos = async (throwOnAuthFailure: boolean): Promise<void> => {
    installationsChecked = true
    try {
      options.signal?.throwIfAborted()
      const instSignal = options.signal ? AbortSignal.any([options.signal, AbortSignal.timeout(20_000)]) : AbortSignal.timeout(20_000)
      const instRes = await fetchFn(`${apiBase}/user/installations?per_page=100`, {
        method: 'GET',
        headers,
        signal: instSignal,
      })
      if (!instRes.ok) {
        if (throwOnAuthFailure && instRes.status === 401) {
          const body = redact(await instRes.text().catch(() => ''), secrets).slice(0, 240)
          throw new Error(`GitHub rejected the token (HTTP 401): ${body || 'Bad credentials'}`)
        }
        return
      }
      const instPayload = await instRes.json() as {
        installations?: Array<{
          id?: unknown
          account?: { login?: unknown; type?: unknown }
          repository_selection?: unknown
          html_url?: unknown
        }>
      }
      const rawInstallations = Array.isArray(instPayload.installations) ? instPayload.installations : []
      for (const installation of rawInstallations.slice(0, 50)) {
        const instId = typeof installation.id === 'number' && Number.isSafeInteger(installation.id) && installation.id > 0
          ? installation.id
          : null
        if (!instId) continue
        const accountLogin = typeof installation.account?.login === 'string' && installation.account.login.trim()
          ? installation.account.login.trim().slice(0, 100)
          : `installation-${instId}`
        const accountType = typeof installation.account?.type === 'string' && installation.account.type.trim()
          ? installation.account.type.trim().slice(0, 40)
          : 'Unknown'
        const repositorySelection: GithubAppInstallationSummary['repositorySelection'] =
          installation.repository_selection === 'all'
            ? 'all'
            : installation.repository_selection === 'selected'
              ? 'selected'
              : 'unknown'
        const htmlUrl = typeof installation.html_url === 'string' && /^https?:\/\//i.test(installation.html_url.trim())
          ? installation.html_url.trim()
          : undefined
        installations.push({
          id: instId,
          accountLogin,
          accountType,
          repositorySelection,
          ...(htmlUrl ? { htmlUrl } : {}),
        })
      }

      for (const installation of installations.slice(0, 20)) {
        if (repos.length >= maxRepos) {
          truncated = true
          break
        }
        for (let page = 1; page <= maxPages && repos.length < maxRepos; page += 1) {
          options.signal?.throwIfAborted()
          const repoSignal = options.signal ? AbortSignal.any([options.signal, AbortSignal.timeout(20_000)]) : AbortSignal.timeout(20_000)
          const repoRes = await fetchFn(
            `${apiBase}/user/installations/${installation.id}/repositories?per_page=${perPage}${page > 1 ? `&page=${page}` : ''}`,
            { method: 'GET', headers, signal: repoSignal },
          )
          if (!repoRes.ok) break
          const repoPayload = await repoRes.json() as { repositories?: RawRepoItem[] }
          const batch = Array.isArray(repoPayload.repositories) ? repoPayload.repositories : []
          if (batch.length === 0) break
          appendRepoBatch(batch)
          if (batch.length < perPage) break
          if (repos.length >= maxRepos) {
            const linkHeader = repoRes.headers?.get?.('link') ?? ''
            if (linkHeader.includes('rel="next"') || page === maxPages) {
              truncated = true
            }
            break
          }
        }
      }
    } catch (err) {
      if (throwOnAuthFailure && err instanceof Error && err.message.includes('HTTP 401')) {
        throw err
      }
      // Best-effort fallback for GitHub App installations; keep any /user/repos results intact.
    }
  }

  // For GitHub App user-to-server tokens, query /user/installations FIRST so explicitly
  // installed private & org repos are always surfaced ahead of old public /user/repos entries.
  if (isGithubAppToken) {
    await fetchInstallationRepos(true)
  }

  if (repos.length < maxRepos) {
    for (let page = 1; page <= maxPages; page += 1) {
      options.signal?.throwIfAborted()
      const query = `per_page=${perPage}&sort=updated&affiliation=owner,collaborator,organization_member${page > 1 ? `&page=${page}` : ''}`
      const reqSignal = options.signal ? AbortSignal.any([options.signal, AbortSignal.timeout(20_000)]) : AbortSignal.timeout(20_000)
      const res = await fetchFn(`${apiBase}/user/repos?${query}`, { method: 'GET', headers, signal: reqSignal })
      if (!res.ok) {
        if (isGithubAppToken && repos.length > 0 && res.status !== 401) {
          break
        }
        const body = redact(await res.text().catch(() => ''), secrets).slice(0, 240)
        if (res.status === 401) {
          throw new Error(`GitHub rejected the token (HTTP 401): ${body || 'Bad credentials'}`)
        }
        if (res.status === 403) {
          throw new Error(`GitHub denied repository access (HTTP 403): ${body || 'Insufficient permissions'}`)
        }
        throw new Error(`GitHub API GET /user/repos failed (${res.status}): ${body}`)
      }
      const batch = await res.json() as RawRepoItem[]
      if (!Array.isArray(batch) || batch.length === 0) break

      appendRepoBatch(batch)

      if (batch.length < perPage) break
      if (repos.length >= maxRepos) {
        const linkHeader = res.headers?.get?.('link') ?? ''
        if (linkHeader.includes('rel="next"') || page === maxPages) {
          truncated = true
        }
        break
      }
    }
  }

  if (!installationsChecked && repos.length === 0 && repos.length < maxRepos) {
    await fetchInstallationRepos(false)
  }

  const installUrl = githubAppInstallUrl(resolveGithubAppSlug(options.dataDir), options.githubBaseUrl)
  const needsAppInstall = isGithubAppToken && installations.length === 0
  const privateRepoCount = repos.reduce((count, repo) => count + (repo.private ? 1 : 0), 0)

  observedGithubInstallations.set(resolve(effectivePath), {
    tokenFingerprint: fingerprintGithubToken(pat),
    installations: installations.map(item => ({ ...item })),
    needsAppInstall,
    privateRepoCount,
  })

  return {
    repos,
    tokenKind,
    truncated,
    installations,
    installUrl,
    needsAppInstall,
    privateRepoCount,
  }
}
