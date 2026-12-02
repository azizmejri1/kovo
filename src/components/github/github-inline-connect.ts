/** Pure helpers for the inline GitHub connect card (plain `.ts` so node tests can import them). */
import type { GithubPatStatusSummary } from '../project/CreateProjectGithubBlock.tsx'

/** Same floor the `saveGithubToken` validator and Settings enforce. */
export const MIN_GITHUB_TOKEN_LENGTH = 10

/**
 * Primary-CTA mode: one-click Device Flow when a GitHub App Client ID is available
 * (the default Kovo app), otherwise straight to the read-only token field.
 */
export function inlineConnectMode(deviceFlowConfigured: boolean | undefined): 'device' | 'pat' {
  return deviceFlowConfigured === false ? 'pat' : 'device'
}

/** Token input is usable once it clears the server-side minimum (whitespace trimmed). */
export function canSubmitGithubToken(value: string): boolean {
  return value.trim().length >= MIN_GITHUB_TOKEN_LENGTH
}

/**
 * Adopts a (re)loaded route status without discarding installation details fetched
 * in place: the workspace loader only carries `authStatus`, so after an inline connect
 * a loader refresh for the same account keeps the richer repo-listing fields.
 */
export function adoptLoaderStatus(prev: GithubPatStatusSummary, next: GithubPatStatusSummary): GithubPatStatusSummary {
  const sameAccount = prev.configured && next.configured && (prev.login ?? null) === (next.login ?? null)
  if (!sameAccount || next.installations !== undefined || prev.installations === undefined) return next
  return {
    ...next,
    installations: prev.installations,
    ...(prev.privateRepoCount !== undefined ? { privateRepoCount: prev.privateRepoCount } : {}),
    ...(prev.needsAppInstall !== undefined ? { needsAppInstall: prev.needsAppInstall } : {}),
  }
}
