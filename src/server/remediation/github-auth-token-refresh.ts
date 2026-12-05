/**
 * Single-flight GitHub App user-token refresh (split from `src/server/github-auth.ts`).
 */
import { resolve } from 'node:path'
import { redact } from '../redact.ts'
import type { NamedSecret } from '../redact.ts'
import type { GithubAuthHost, StoredGithubVaultCredential } from './github-auth-types.ts'
import {
  DEFAULT_GITHUB_BASE_URL,
  clearObservedGithubInstallations,
  validateTokenString,
  writeAtomic0600,
} from './github-auth-vault.ts'
import { resolveActiveGithubCredentialPathWith } from './github-auth-status.ts'

const GITHUB_REFRESH_LEEWAY_MS = 5 * 60 * 1000
const inFlightTokenRefreshes = new Map<string, Promise<StoredGithubVaultCredential>>()

function raceWithAbortSignal<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise
  if (signal.aborted) {
    return Promise.reject(
      signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'),
    )
  }
  return new Promise<T>((resolvePromise, rejectPromise) => {
    const onAbort = () => {
      rejectPromise(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'))
    }
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(
      value => {
        signal.removeEventListener('abort', onAbort)
        resolvePromise(value)
      },
      err => {
        signal.removeEventListener('abort', onAbort)
        rejectPromise(err)
      },
    )
  })
}

export async function resolveFreshGithubCredentialWith(
  host: GithubAuthHost,
  options: {
    dataDir?: string
    patPath?: string
    githubBaseUrl?: string
    fetchImpl?: typeof fetch
    signal?: AbortSignal
  } = {},
): Promise<StoredGithubVaultCredential> {
  options.signal?.throwIfAborted()
  const effectivePath = resolveActiveGithubCredentialPathWith(host, options)
  const cred = host.readGithubVaultCredential(effectivePath)
  if (!cred.expiresAt) {
    return cred
  }
  const expiresAtMs = Date.parse(cred.expiresAt)
  if (!Number.isFinite(expiresAtMs)) {
    return cred
  }
  const remainingMs = expiresAtMs - Date.now()
  if (remainingMs > GITHUB_REFRESH_LEEWAY_MS) {
    return cred
  }
  if (!cred.refreshToken) {
    if (remainingMs <= 0) {
      throw new Error(
        'GitHub access token has expired and cannot be refreshed automatically. Please sign in with GitHub again.',
      )
    }
    return cred
  }

  const clientId = cred.clientId ?? host.resolveGithubClientId(options.dataDir).clientId
  if (!clientId) {
    if (remainingMs <= 0) {
      throw new Error(
        'GitHub access token has expired and no GitHub App Client ID is available to refresh it. Please sign in with GitHub again.',
      )
    }
    return cred
  }

  const refreshKey = resolve(effectivePath)
  let sharedRefresh = inFlightTokenRefreshes.get(refreshKey)
  if (!sharedRefresh) {
    const createdRefresh = (async (): Promise<StoredGithubVaultCredential> => {
      const nowMs = Date.now()
      if (cred.refreshTokenExpiresAt) {
        const refreshExpMs = Date.parse(cred.refreshTokenExpiresAt)
        if (Number.isFinite(refreshExpMs) && refreshExpMs <= nowMs) {
          throw new Error('GitHub session refresh token expired. Please sign in with GitHub again.')
        }
      }

      const secrets: NamedSecret[] = [
        { value: cred.accessToken, placeholder: '[redacted]' },
        { value: cred.refreshToken!, placeholder: '[redacted]' },
      ]
      const githubBase = (options.githubBaseUrl ?? DEFAULT_GITHUB_BASE_URL).replace(/\/+$/, '')
      const fetchFn = options.fetchImpl ?? host.defaultFetch()

      // Isolate the shared single-flight refresh fetch from any individual caller's AbortSignal
      // so one cancelled request cannot abort-poison an in-flight refresh for concurrent callers.
      const res = await fetchFn(`${githubBase}/login/oauth/access_token`, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/x-www-form-urlencoded',
          'User-Agent': 'Kovo/2 read-only repo connector',
        },
        body: new URLSearchParams({
          client_id: clientId,
          grant_type: 'refresh_token',
          refresh_token: cred.refreshToken!,
        }).toString(),
        signal: AbortSignal.timeout(20_000),
      })

      const rawText = await res.text().catch(() => '')
      let parsed: Record<string, unknown> = {}
      try {
        parsed = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {}
      } catch {
        parsed = {}
      }

      if (typeof parsed.access_token === 'string') {
        secrets.push({ value: parsed.access_token, placeholder: '[redacted]' })
      }
      if (typeof parsed.refresh_token === 'string') {
        secrets.push({ value: parsed.refresh_token, placeholder: '[redacted]' })
      }

      if (!res.ok || typeof parsed.error === 'string') {
        const detail = redact(
          String(parsed.error_description || parsed.error || rawText || `HTTP ${res.status}`),
          secrets,
        ).slice(0, 240)
        throw new Error(
          `GitHub token refresh failed (${res.status}): ${detail}. Please sign in with GitHub again.`,
        )
      }

      if (typeof parsed.access_token !== 'string' || parsed.access_token.trim().length < 10) {
        throw new Error('GitHub token refresh response did not include a valid access token.')
      }

      const refreshedNowMs = Date.now()
      const newAccessToken = validateTokenString(parsed.access_token, 'GitHub access token')
      const newRefreshToken =
        typeof parsed.refresh_token === 'string' && parsed.refresh_token.trim()
          ? validateTokenString(parsed.refresh_token, 'GitHub refresh token')
          : cred.refreshToken
      const newExpiresAt =
        typeof parsed.expires_in === 'number' &&
        Number.isFinite(parsed.expires_in) &&
        parsed.expires_in > 0
          ? new Date(refreshedNowMs + parsed.expires_in * 1000).toISOString()
          : cred.expiresAt
      const newRefreshExpiresAt =
        typeof parsed.refresh_token_expires_in === 'number' &&
        Number.isFinite(parsed.refresh_token_expires_in) &&
        parsed.refresh_token_expires_in > 0
          ? new Date(refreshedNowMs + parsed.refresh_token_expires_in * 1000).toISOString()
          : cred.refreshTokenExpiresAt

      const updated: StoredGithubVaultCredential = {
        accessToken: newAccessToken,
        ...(newRefreshToken ? { refreshToken: newRefreshToken } : {}),
        ...(newExpiresAt ? { expiresAt: newExpiresAt } : {}),
        ...(newRefreshExpiresAt ? { refreshTokenExpiresAt: newRefreshExpiresAt } : {}),
        clientId,
        ...(cred.login ? { login: cred.login } : {}),
        authKind: cred.authKind,
      }

      clearObservedGithubInstallations(effectivePath)
      writeAtomic0600(effectivePath, `${JSON.stringify(updated, null, 2)}\n`)
      return updated
    })()

    inFlightTokenRefreshes.set(refreshKey, createdRefresh)
    // Detach cleanup and guard against unhandled rejections if all callers abort before settlement.
    createdRefresh
      .finally(() => {
        if (inFlightTokenRefreshes.get(refreshKey) === createdRefresh) {
          inFlightTokenRefreshes.delete(refreshKey)
        }
      })
      .catch(() => undefined)

    sharedRefresh = createdRefresh
  }

  return await raceWithAbortSignal(sharedRefresh, options.signal)
}
