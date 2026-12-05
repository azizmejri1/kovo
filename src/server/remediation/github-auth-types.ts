/**
 * GitHub auth public types (split from `src/server/github-auth.ts`, which re-exports them verbatim).
 */
export type GithubPatSource = 'vault' | 'fixture'
export type GithubPatKind = 'fine_grained' | 'classic' | 'github_app' | 'unknown'
export type GithubAuthKind = 'github_app_device' | 'pat'

export interface GithubPatStatus {
  configured: boolean
  source: GithubPatSource | null
  tokenKind: GithubPatKind | null
}

export interface GithubAppInstallationSummary {
  id: number
  accountLogin: string
  accountType: string
  repositorySelection: 'all' | 'selected' | 'unknown'
  htmlUrl?: string
}

export interface GithubAuthStatus extends GithubPatStatus {
  authKind: GithubAuthKind | null
  login: string | null
  expiresAt: string | null
  githubDeviceFlowConfigured: boolean
  clientIdSource: 'env' | 'vault' | null
  appSlug: string | null
  installUrl: string | null
  installations?: GithubAppInstallationSummary[]
  needsAppInstall?: boolean
  privateRepoCount?: number
}

export interface StoredGithubVaultCredential {
  accessToken: string
  refreshToken?: string
  expiresAt?: string
  refreshTokenExpiresAt?: string
  clientId?: string
  login?: string
  authKind: GithubAuthKind
}

export interface StartGithubDeviceFlowOptions {
  dataDir?: string
  clientId?: string
  githubBaseUrl?: string
  apiBaseUrl?: string
  fetchImpl?: typeof fetch
  signal?: AbortSignal
}

export interface StartGithubDeviceFlowResult {
  flowId: string
  userCode: string
  verificationUri: string
  expiresIn: number
  intervalSec: number
}

export interface PollGithubDeviceFlowOptions {
  dataDir?: string
  githubBaseUrl?: string
  apiBaseUrl?: string
  fetchImpl?: typeof fetch
  signal?: AbortSignal
}

export type PollGithubDeviceFlowResult =
  | { status: 'pending'; intervalSec: number }
  | { status: 'slow_down'; intervalSec: number }
  | { status: 'expired'; error: string }
  | { status: 'denied'; error: string }
  | { status: 'error'; error: string }
  | {
      status: 'authorized'
      login: string | null
      authKind: 'github_app_device'
      repoCount: number
      expiresAt: string | null
      accountStatus: GithubAuthStatus
    }

export interface AccessibleGithubRepo {
  fullName: string
  private: boolean
  defaultBranch: string
  updatedAt: string | null
  description: string | null
}

export interface ListAccessibleGithubReposOptions {
  dataDir?: string
  patPath?: string
  apiBaseUrl?: string
  githubBaseUrl?: string
  fetchImpl?: typeof fetch
  maxRepos?: number
  signal?: AbortSignal
}

export interface ListAccessibleGithubReposResult {
  repos: AccessibleGithubRepo[]
  tokenKind: GithubPatKind
  truncated: boolean
  installations: GithubAppInstallationSummary[]
  installUrl: string | null
  needsAppInstall: boolean
  privateRepoCount: number
}

/**
 * Host port bound once by the `github-auth.ts` facade. It carries the facade-owned
 * environment readers, the bounded pending-flow ceiling, the repo lister, and the public
 * credential/status entry points, so sibling sub-modules call back through the same exported
 * functions as before the split without ever importing the facade at runtime.
 */
export interface GithubAuthHost {
  readonly getDefaultGithubPatPath: () => string
  readonly isLegacyFixtureGithubPatFallbackEnabled: () => boolean
  readonly resolveGithubClientId: (
    dataDir?: string,
    explicitClientId?: string,
  ) => { clientId: string | null; source: 'input' | 'env' | 'vault' | 'default' | null }
  readonly resolveGithubAppSlug: (dataDir?: string) => string | null
  readonly readGithubVaultCredential: (patPath?: string) => StoredGithubVaultCredential
  readonly saveGithubVaultCredential: (
    dataDir: string,
    credential: StoredGithubVaultCredential,
  ) => GithubAuthStatus
  readonly getGithubPatStatus: (dataDir?: string, explicitPatPath?: string) => GithubPatStatus
  readonly getGithubAuthStatus: (
    dataDir?: string,
    explicitPatPath?: string,
    githubBaseUrl?: string,
  ) => GithubAuthStatus
  readonly listAccessibleGithubRepos: (
    options?: ListAccessibleGithubReposOptions,
  ) => Promise<ListAccessibleGithubReposResult>
  readonly defaultFetch: () => typeof fetch
  readonly maxPendingDeviceFlows: number
}
