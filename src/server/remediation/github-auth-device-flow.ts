/**
 * GitHub App OAuth device-flow state machine (split from `src/server/github-auth.ts`).
 */
import { randomUUID } from 'node:crypto'
import { redact } from '../redact.ts'
import type { NamedSecret } from '../redact.ts'
import type {
  GithubAuthHost,
  PollGithubDeviceFlowOptions,
  PollGithubDeviceFlowResult,
  StartGithubDeviceFlowOptions,
  StartGithubDeviceFlowResult,
} from './github-auth-types.ts'
import {
  DEFAULT_GITHUB_API_BASE_URL,
  DEFAULT_GITHUB_BASE_URL,
  DEFAULT_KOVO_GITHUB_CLIENT_ID,
  saveGithubClientId,
  validateTokenString,
} from './github-auth-vault.ts'

interface PendingDeviceFlow {
  flowId: string
  deviceCode: string
  clientId: string
  intervalSec: number
  expiresAtMs: number
  createdAtMs: number
  githubBaseUrl: string
  apiBaseUrl: string
  dataDir?: string
}

const pendingDeviceFlows = new Map<string, PendingDeviceFlow>()

function prunePendingDeviceFlows(host: GithubAuthHost, nowMs = Date.now()): void {
  for (const [id, flow] of pendingDeviceFlows) {
    if (flow.expiresAtMs <= nowMs) {
      pendingDeviceFlows.delete(id)
    }
  }
  while (pendingDeviceFlows.size >= host.maxPendingDeviceFlows) {
    let oldestId: string | undefined
    let oldestTime = Infinity
    for (const [id, flow] of pendingDeviceFlows) {
      if (flow.createdAtMs < oldestTime) {
        oldestTime = flow.createdAtMs
        oldestId = id
      }
    }
    if (!oldestId) break
    pendingDeviceFlows.delete(oldestId)
  }
}

export async function startGithubDeviceFlowWith(
  host: GithubAuthHost,
  input: StartGithubDeviceFlowOptions = {},
): Promise<StartGithubDeviceFlowResult> {
  input.signal?.throwIfAborted()
  const resolved = host.resolveGithubClientId(input.dataDir, input.clientId)
  if (!resolved.clientId) {
    throw new Error(
      'GitHub App Client ID is required. Set KOVO_GITHUB_CLIENT_ID or enter your GitHub App Client ID.',
    )
  }
  const clientId = resolved.clientId
  if (input.clientId && input.dataDir && clientId !== DEFAULT_KOVO_GITHUB_CLIENT_ID) {
    saveGithubClientId(input.dataDir, clientId)
  }

  const githubBase = (input.githubBaseUrl ?? DEFAULT_GITHUB_BASE_URL).replace(/\/+$/, '')
  const apiBase = (input.apiBaseUrl ?? DEFAULT_GITHUB_API_BASE_URL).replace(/\/+$/, '')
  const fetchFn = input.fetchImpl ?? host.defaultFetch()
  const reqSignal = input.signal
    ? AbortSignal.any([input.signal, AbortSignal.timeout(20_000)])
    : AbortSignal.timeout(20_000)

  const res = await fetchFn(`${githubBase}/login/device/code`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/x-www-form-urlencoded',
      'User-Agent': 'Kovo/2 read-only repo connector',
    },
    body: new URLSearchParams({ client_id: clientId }).toString(),
    signal: reqSignal,
  })

  const rawText = await res.text().catch(() => '')
  let parsed: Record<string, unknown> = {}
  try {
    parsed = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {}
  } catch {
    parsed = {}
  }

  const secrets: NamedSecret[] =
    typeof parsed.device_code === 'string' && parsed.device_code
      ? [{ value: parsed.device_code, placeholder: '[redacted]' }]
      : []

  if (!res.ok || typeof parsed.error === 'string') {
    const detail = redact(
      String(parsed.error_description || parsed.error || rawText || `HTTP ${res.status}`),
      secrets,
    ).slice(0, 240)
    throw new Error(`GitHub device authorization failed to start (${res.status}): ${detail}`)
  }

  const deviceCode = typeof parsed.device_code === 'string' ? parsed.device_code.trim() : ''
  const userCode = typeof parsed.user_code === 'string' ? parsed.user_code.trim() : ''
  const verificationUri =
    typeof parsed.verification_uri === 'string' ? parsed.verification_uri.trim() : ''
  if (!deviceCode || !userCode || !verificationUri) {
    throw new Error('GitHub device authorization response was missing required fields.')
  }

  const expiresIn =
    typeof parsed.expires_in === 'number' &&
    Number.isFinite(parsed.expires_in) &&
    parsed.expires_in > 0
      ? Math.floor(parsed.expires_in)
      : 900
  const intervalSec =
    typeof parsed.interval === 'number' && Number.isFinite(parsed.interval) && parsed.interval >= 1
      ? Math.ceil(parsed.interval)
      : 5

  const nowMs = Date.now()
  prunePendingDeviceFlows(host, nowMs)
  const flowId = randomUUID()
  pendingDeviceFlows.set(flowId, {
    flowId,
    deviceCode,
    clientId,
    intervalSec,
    expiresAtMs: nowMs + expiresIn * 1000,
    createdAtMs: nowMs,
    githubBaseUrl: githubBase,
    apiBaseUrl: apiBase,
    dataDir: input.dataDir,
  })

  return {
    flowId,
    userCode,
    verificationUri,
    expiresIn,
    intervalSec,
  }
}

export async function pollGithubDeviceFlowWith(
  host: GithubAuthHost,
  flowId: string,
  options: PollGithubDeviceFlowOptions = {},
): Promise<PollGithubDeviceFlowResult> {
  options.signal?.throwIfAborted()
  const flow = pendingDeviceFlows.get(flowId)
  if (!flow) {
    return { status: 'expired', error: 'GitHub sign-in session expired or was cancelled.' }
  }
  const nowMs = Date.now()
  if (nowMs >= flow.expiresAtMs) {
    pendingDeviceFlows.delete(flowId)
    return { status: 'expired', error: 'GitHub device code expired. Start sign-in again.' }
  }

  const githubBase = (options.githubBaseUrl ?? flow.githubBaseUrl).replace(/\/+$/, '')
  const apiBase = (options.apiBaseUrl ?? flow.apiBaseUrl).replace(/\/+$/, '')
  const fetchFn = options.fetchImpl ?? host.defaultFetch()
  const reqSignal = options.signal
    ? AbortSignal.any([options.signal, AbortSignal.timeout(20_000)])
    : AbortSignal.timeout(20_000)

  const secrets: NamedSecret[] = [{ value: flow.deviceCode, placeholder: '[redacted]' }]

  const res = await fetchFn(`${githubBase}/login/oauth/access_token`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/x-www-form-urlencoded',
      'User-Agent': 'Kovo/2 read-only repo connector',
    },
    body: new URLSearchParams({
      client_id: flow.clientId,
      device_code: flow.deviceCode,
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    }).toString(),
    signal: reqSignal,
  })

  const rawText = await res.text().catch(() => '')
  let parsed: Record<string, unknown> = {}
  try {
    parsed = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {}
  } catch {
    parsed = {}
  }

  if (typeof parsed.access_token === 'string' && parsed.access_token) {
    secrets.push({ value: parsed.access_token, placeholder: '[redacted]' })
  }
  if (typeof parsed.refresh_token === 'string' && parsed.refresh_token) {
    secrets.push({ value: parsed.refresh_token, placeholder: '[redacted]' })
  }

  if (!res.ok) {
    const detail = redact(
      String(parsed.error_description || parsed.error || rawText || `HTTP ${res.status}`),
      secrets,
    ).slice(0, 240)
    return { status: 'error', error: `GitHub token polling failed (${res.status}): ${detail}` }
  }

  const errCode = typeof parsed.error === 'string' ? parsed.error : ''
  if (errCode === 'authorization_pending') {
    return { status: 'pending', intervalSec: flow.intervalSec }
  }
  if (errCode === 'slow_down') {
    const suggested =
      typeof parsed.interval === 'number' && Number.isFinite(parsed.interval)
        ? Math.ceil(parsed.interval)
        : flow.intervalSec + 5
    flow.intervalSec = Math.max(flow.intervalSec + 1, suggested)
    return { status: 'slow_down', intervalSec: flow.intervalSec }
  }
  if (errCode === 'expired_token') {
    pendingDeviceFlows.delete(flowId)
    return {
      status: 'expired',
      error: redact(
        String(parsed.error_description || 'GitHub device code expired. Start sign-in again.'),
        secrets,
      ).slice(0, 240),
    }
  }
  if (errCode === 'access_denied') {
    pendingDeviceFlows.delete(flowId)
    return {
      status: 'denied',
      error: redact(
        String(parsed.error_description || 'GitHub authorization was denied.'),
        secrets,
      ).slice(0, 240),
    }
  }
  if (errCode) {
    pendingDeviceFlows.delete(flowId)
    return {
      status: 'error',
      error: redact(String(parsed.error_description || errCode), secrets).slice(0, 240),
    }
  }

  if (typeof parsed.access_token !== 'string' || parsed.access_token.trim().length < 10) {
    pendingDeviceFlows.delete(flowId)
    return { status: 'error', error: 'GitHub did not return a valid access token.' }
  }

  const accessToken = validateTokenString(parsed.access_token, 'GitHub access token')
  const refreshToken =
    typeof parsed.refresh_token === 'string' && parsed.refresh_token.trim()
      ? validateTokenString(parsed.refresh_token, 'GitHub refresh token')
      : undefined
  const authNowMs = Date.now()
  const expiresAt =
    typeof parsed.expires_in === 'number' &&
    Number.isFinite(parsed.expires_in) &&
    parsed.expires_in > 0
      ? new Date(authNowMs + parsed.expires_in * 1000).toISOString()
      : undefined
  const refreshTokenExpiresAt =
    typeof parsed.refresh_token_expires_in === 'number' &&
    Number.isFinite(parsed.refresh_token_expires_in) &&
    parsed.refresh_token_expires_in > 0
      ? new Date(authNowMs + parsed.refresh_token_expires_in * 1000).toISOString()
      : undefined

  // Best-effort lookup of GitHub username for UI badge
  let login: string | null = null
  try {
    const userRes = await fetchFn(`${apiBase}/user`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'Kovo/2 read-only repo connector',
      },
      signal: options.signal
        ? AbortSignal.any([options.signal, AbortSignal.timeout(10_000)])
        : AbortSignal.timeout(10_000),
    })
    if (userRes.ok) {
      const userJson = (await userRes.json()) as { login?: unknown }
      if (typeof userJson.login === 'string' && userJson.login.trim()) {
        login = userJson.login.trim().slice(0, 100)
      }
    }
  } catch {
    // Non-fatal: login badge is optional
  }

  const effectiveDataDir = options.dataDir ?? flow.dataDir
  if (!effectiveDataDir) {
    pendingDeviceFlows.delete(flowId)
    throw new Error('Workspace data directory is required to store GitHub credentials.')
  }

  let accountStatus = host.saveGithubVaultCredential(effectiveDataDir, {
    accessToken,
    ...(refreshToken ? { refreshToken } : {}),
    ...(expiresAt ? { expiresAt } : {}),
    ...(refreshTokenExpiresAt ? { refreshTokenExpiresAt } : {}),
    clientId: flow.clientId,
    ...(login ? { login } : {}),
    authKind: 'github_app_device',
  })

  pendingDeviceFlows.delete(flowId)

  let repoCount = 0
  try {
    const listed = await host.listAccessibleGithubRepos({
      dataDir: effectiveDataDir,
      apiBaseUrl: apiBase,
      githubBaseUrl: githubBase,
      fetchImpl: fetchFn,
      signal: options.signal,
    })
    repoCount = listed.repos.length
    accountStatus = host.getGithubAuthStatus(effectiveDataDir, undefined, githubBase)
  } catch {
    // Non-fatal: token is stored; caller can refresh repo list separately
  }

  return {
    status: 'authorized',
    login,
    authKind: 'github_app_device',
    repoCount,
    expiresAt: expiresAt ?? null,
    accountStatus,
  }
}

export function cancelGithubDeviceFlow(flowId: string): { cancelled: boolean } {
  return { cancelled: pendingDeviceFlows.delete(flowId) }
}
