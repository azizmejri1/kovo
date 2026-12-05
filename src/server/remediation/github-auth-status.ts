/**
 * GitHub credential status and vault-mutation paths (split from `src/server/github-auth.ts`).
 * Environment-dependent lookups are reached through the facade-bound `GithubAuthHost`.
 */
import { existsSync, lstatSync, rmSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import type {
  GithubAuthHost,
  GithubAuthStatus,
  GithubPatSource,
  GithubPatStatus,
  StoredGithubVaultCredential,
} from './github-auth-types.ts'
import {
  DEFAULT_KOVO_GITHUB_CLIENT_ID,
  classifyGithubPatKind,
  clearObservedGithubInstallations,
  fingerprintGithubToken,
  githubAppInstallUrl,
  observedGithubInstallations,
  readGithubPat,
  saveGithubClientId,
  validateGithubClientId,
  validateTokenString,
  vaultGithubPatPath,
  writeAtomic0600,
} from './github-auth-vault.ts'

export function resolveActiveGithubCredentialPathWith(
  host: GithubAuthHost,
  options: { dataDir?: string; patPath?: string },
): string {
  if (options.patPath) {
    return options.patPath
  }
  if (options.dataDir) {
    const vaultPath = vaultGithubPatPath(options.dataDir)
    if (existsSync(vaultPath)) return vaultPath
    if (host.isLegacyFixtureGithubPatFallbackEnabled()) {
      const fixturePath = host.getDefaultGithubPatPath()
      if (fixturePath) return fixturePath
    }
    throw new Error(
      'GitHub is not connected for this workspace. Connect GitHub or save a PAT in Project Sources.',
    )
  }
  if (host.isLegacyFixtureGithubPatFallbackEnabled()) {
    const fixturePath = host.getDefaultGithubPatPath()
    if (fixturePath) return fixturePath
  }
  throw new Error('GitHub credential path or workspace data directory is required.')
}

export function saveGithubVaultCredentialWith(
  host: GithubAuthHost,
  dataDir: string,
  credential: StoredGithubVaultCredential,
): GithubAuthStatus {
  const accessToken = validateTokenString(credential.accessToken, 'GitHub access token')
  const normalized: StoredGithubVaultCredential = {
    accessToken,
    ...(credential.refreshToken
      ? { refreshToken: validateTokenString(credential.refreshToken, 'GitHub refresh token') }
      : {}),
    ...(credential.expiresAt && Number.isFinite(Date.parse(credential.expiresAt))
      ? { expiresAt: credential.expiresAt }
      : {}),
    ...(credential.refreshTokenExpiresAt &&
    Number.isFinite(Date.parse(credential.refreshTokenExpiresAt))
      ? { refreshTokenExpiresAt: credential.refreshTokenExpiresAt }
      : {}),
    ...(credential.clientId ? { clientId: validateGithubClientId(credential.clientId) } : {}),
    ...(credential.login && credential.login.trim()
      ? { login: credential.login.trim().slice(0, 100) }
      : {}),
    authKind: credential.authKind === 'github_app_device' ? 'github_app_device' : 'pat',
  }
  const patPath = vaultGithubPatPath(dataDir)
  clearObservedGithubInstallations(patPath)
  writeAtomic0600(patPath, `${JSON.stringify(normalized, null, 2)}\n`)
  if (normalized.clientId && normalized.clientId !== DEFAULT_KOVO_GITHUB_CLIENT_ID) {
    saveGithubClientId(dataDir, normalized.clientId)
  }
  return getGithubAuthStatusWith(host, dataDir)
}

export function clearGithubPatWith(
  host: GithubAuthHost,
  dataDir: string,
): { cleared: boolean; status: GithubPatStatus } {
  const patPath = vaultGithubPatPath(dataDir)
  clearObservedGithubInstallations(patPath)
  let cleared = false
  try {
    lstatSync(patPath)
    rmSync(patPath, { force: true })
    cleared = true
  } catch {
    cleared = false
  }
  return { cleared, status: host.getGithubPatStatus(dataDir) }
}

export function getGithubPatStatusWith(
  host: GithubAuthHost,
  dataDir?: string,
  explicitPatPath?: string,
): GithubPatStatus {
  const fixturePath = host.getDefaultGithubPatPath()
  if (explicitPatPath) {
    try {
      const pat = readGithubPat(explicitPatPath)
      const source: GithubPatSource =
        fixturePath && resolve(explicitPatPath) === resolve(fixturePath) ? 'fixture' : 'vault'
      return { configured: true, source, tokenKind: classifyGithubPatKind(pat) }
    } catch {
      return { configured: false, source: null, tokenKind: null }
    }
  }
  if (dataDir) {
    const vaultPath = vaultGithubPatPath(dataDir)
    if (existsSync(vaultPath)) {
      try {
        const pat = readGithubPat(vaultPath)
        return { configured: true, source: 'vault', tokenKind: classifyGithubPatKind(pat) }
      } catch {
        return { configured: false, source: null, tokenKind: null }
      }
    }
  }
  if (!host.isLegacyFixtureGithubPatFallbackEnabled() || !fixturePath) {
    return { configured: false, source: null, tokenKind: null }
  }
  try {
    const pat = readGithubPat(fixturePath)
    return { configured: true, source: 'fixture', tokenKind: classifyGithubPatKind(pat) }
  } catch {
    return { configured: false, source: null, tokenKind: null }
  }
}

export function getGithubAuthStatusWith(
  host: GithubAuthHost,
  dataDir?: string,
  explicitPatPath?: string,
  githubBaseUrl?: string,
): GithubAuthStatus {
  const resolvedClient = host.resolveGithubClientId(dataDir)
  const clientIdSource =
    resolvedClient.source === 'env' || resolvedClient.source === 'vault'
      ? resolvedClient.source
      : null
  const appSlug = host.resolveGithubAppSlug(dataDir)
  const installUrl = githubAppInstallUrl(appSlug, githubBaseUrl)
  const baseUnconfigured: GithubAuthStatus = {
    configured: false,
    source: null,
    tokenKind: null,
    authKind: null,
    login: null,
    expiresAt: null,
    githubDeviceFlowConfigured: Boolean(resolvedClient.clientId),
    clientIdSource,
    appSlug,
    installUrl,
  }

  const readStatusFromPath = (targetPath: string, source: GithubPatSource): GithubAuthStatus => {
    const cred = host.readGithubVaultCredential(targetPath)
    const effectiveClient = cred.clientId
      ? {
          clientId: cred.clientId,
          source:
            cred.clientId === DEFAULT_KOVO_GITHUB_CLIENT_ID
              ? clientIdSource
              : ((clientIdSource ?? 'vault') as 'env' | 'vault'),
        }
      : { clientId: resolvedClient.clientId, source: clientIdSource }
    const observed = observedGithubInstallations.get(resolve(targetPath))
    const observedMatch =
      observed && observed.tokenFingerprint === fingerprintGithubToken(cred.accessToken)
        ? observed
        : null
    return {
      configured: true,
      source,
      tokenKind: classifyGithubPatKind(cred.accessToken),
      authKind: cred.authKind,
      login: cred.login ?? null,
      expiresAt: cred.expiresAt ?? null,
      githubDeviceFlowConfigured: Boolean(effectiveClient.clientId),
      clientIdSource: effectiveClient.source,
      appSlug,
      installUrl,
      ...(observedMatch
        ? {
            installations: observedMatch.installations.map(item => ({ ...item })),
            needsAppInstall: observedMatch.needsAppInstall,
            privateRepoCount: observedMatch.privateRepoCount,
          }
        : {}),
    }
  }

  const fixturePath = host.getDefaultGithubPatPath()
  if (explicitPatPath) {
    try {
      const source: GithubPatSource =
        fixturePath && resolve(explicitPatPath) === resolve(fixturePath) ? 'fixture' : 'vault'
      return readStatusFromPath(explicitPatPath, source)
    } catch {
      return baseUnconfigured
    }
  }
  if (dataDir) {
    const vaultPath = vaultGithubPatPath(dataDir)
    if (existsSync(vaultPath)) {
      try {
        return readStatusFromPath(vaultPath, 'vault')
      } catch {
        return baseUnconfigured
      }
    }
  }
  if (!host.isLegacyFixtureGithubPatFallbackEnabled() || !fixturePath) {
    return baseUnconfigured
  }
  try {
    return readStatusFromPath(fixturePath, 'fixture')
  } catch {
    return baseUnconfigured
  }
}

export function hasGithubPatWith(
  host: GithubAuthHost,
  patPathOrOptions?: string | { dataDir?: string; patPath?: string },
): boolean {
  if (typeof patPathOrOptions === 'object' && patPathOrOptions !== null) {
    return host.getGithubPatStatus(patPathOrOptions.dataDir, patPathOrOptions.patPath).configured
  }
  if (typeof patPathOrOptions === 'string') {
    try {
      if (statSync(patPathOrOptions).isDirectory()) {
        return host.getGithubPatStatus(patPathOrOptions).configured
      }
    } catch {
      // May be a nonexistent dataDir or file path; try direct file read below.
    }
    try {
      readGithubPat(patPathOrOptions)
      return true
    } catch {
      return false
    }
  }
  return host.getGithubPatStatus().configured
}
