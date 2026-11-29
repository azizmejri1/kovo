/**
 * Isomorphic GitHub connector DTOs (`D3=A`) consumed by UI components without importing `src/server/**`.
 *
 * Type-only mirrors of the server-owned definitions:
 *  - `GithubPatKind`, `GithubAuthKind`, `GithubAppInstallationSummary` → `src/server/github-auth.ts`
 *    (re-exported by `src/server/github-connector.ts`)
 *  - `ProjectMountedRepo` → `src/server/github-repo-sync.ts`
 *
 * Structural parity with the server types is enforced at compile time by
 * `tests/golden-run-event-dto.test.ts`; change both sides together.
 */

export type GithubPatKind = 'fine_grained' | 'classic' | 'github_app' | 'unknown'
export type GithubAuthKind = 'github_app_device' | 'pat'

export interface GithubAppInstallationSummary {
  id: number
  accountLogin: string
  accountType: string
  repositorySelection: 'all' | 'selected' | 'unknown'
  htmlUrl?: string
}

export interface ProjectMountedRepo {
  fullName: string
  mountPath: string
  branch: string | null
  commitSha: string | null
  sizeBytes: number
  updatedAt: number
}
