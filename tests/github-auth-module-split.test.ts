/**
 * `src/server/github-auth.ts` is a facade over cohesive `remediation/github-auth-*.ts` sub-modules
 * (types, vault I/O, credential status, single-flight token refresh, OAuth device flow). This suite
 * locks the facade's runtime surface and drives the vault, device-flow, refresh, and repo-listing
 * paths end to end through the facade with a hermetic fake `fetchImpl`, so the host-port seams stay
 * behavior-preserving.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, test } from 'node:test'

import * as facade from '../src/server/github-auth.ts'
import * as deviceFlow from '../src/server/remediation/github-auth-device-flow.ts'
import * as vault from '../src/server/remediation/github-auth-vault.ts'

const FACADE_RUNTIME_EXPORTS = [
  'DEFAULT_GITHUB_API_BASE_URL',
  'DEFAULT_GITHUB_BASE_URL',
  'DEFAULT_GITHUB_MAX_AUTO_SELECT',
  'DEFAULT_GITHUB_PAT_PATH',
  'DEFAULT_KOVO_GITHUB_APP_SLUG',
  'DEFAULT_KOVO_GITHUB_CLIENT_ID',
  'cancelGithubDeviceFlow',
  'classifyGithubPatKind',
  'clearGithubPat',
  'defaultSelectedRepoNames',
  'getDefaultGithubPatPath',
  'getGithubAuthStatus',
  'getGithubPatStatus',
  'githubAppInstallUrl',
  'hasGithubPat',
  'isLegacyFixtureGithubPatFallbackEnabled',
  'listAccessibleGithubRepos',
  'pollGithubDeviceFlow',
  'readGithubVaultCredential',
  'resolveFreshGithubCredential',
  'resolveGithubAppSlug',
  'resolveGithubClientId',
  'resolveGithubPatPath',
  'saveGithubClientId',
  'saveGithubPat',
  'saveGithubVaultCredential',
  'startGithubDeviceFlow',
]

const API = 'https://api.github.test'
const WEB = 'https://github.test'
const fakeToken = (prefix: string): string => `${prefix}${randomBytes(16).toString('hex')}`

type Route = (url: string, init: RequestInit | undefined) => Response
function fakeFetch(route: Route): { fetchImpl: typeof fetch; calls: string[] } {
  const calls: string[] = []
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input)
    calls.push(`${init?.method ?? 'GET'} ${url.replace(/\?.*$/, '')}`)
    return route(url, init)
  }) as typeof fetch
  return { fetchImpl, calls }
}
const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

describe('github-auth module split', () => {
  let dataDir = ''
  beforeEach(() => {
    dataDir = mkdtempSync(join(tmpdir(), 'kovo-gh-split-'))
  })
  afterEach(() => {
    rmSync(dataDir, { recursive: true, force: true })
  })

  test('facade exposes exactly the pre-split runtime surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
    assert.strictEqual(facade.classifyGithubPatKind, vault.classifyGithubPatKind)
    assert.strictEqual(facade.saveGithubPat, vault.saveGithubPat)
    assert.strictEqual(facade.cancelGithubDeviceFlow, deviceFlow.cancelGithubDeviceFlow)
    assert.equal(facade.DEFAULT_GITHUB_BASE_URL, vault.DEFAULT_GITHUB_BASE_URL)
    assert.deepEqual(facade.defaultSelectedRepoNames([{ fullName: 'o/r' }]), ['o/r'])
  })

  test('PAT vault round-trip crosses the status seam with owner-only perms', () => {
    const pat = fakeToken('github_pat_')
    assert.deepEqual(facade.saveGithubPat(dataDir, pat), {
      configured: true,
      source: 'vault',
      tokenKind: 'fine_grained',
    })
    const patPath = facade.resolveGithubPatPath(dataDir)
    assert.equal(statSync(patPath).mode & 0o777, 0o600)
    assert.equal(facade.readGithubVaultCredential(patPath).accessToken, pat)
    assert.equal(facade.hasGithubPat({ dataDir }), true)
    const status = facade.getGithubAuthStatus(dataDir, undefined, WEB)
    assert.equal(status.configured, true)
    assert.equal(status.authKind, 'pat')
    assert.equal(
      status.installUrl,
      facade.githubAppInstallUrl(facade.resolveGithubAppSlug(dataDir), WEB),
    )
    const cleared = facade.clearGithubPat(dataDir)
    assert.equal(cleared.cleared, true)
    assert.equal(cleared.status.configured, false)
  })

  test('device flow authorizes, stores the credential, and lists repos via the host port', async () => {
    const accessToken = fakeToken('ghu_')
    const { fetchImpl, calls } = fakeFetch(url => {
      if (url.endsWith('/login/device/code')) {
        return json({
          device_code: 'dev-code-1',
          user_code: 'ABCD-1234',
          verification_uri: `${WEB}/login/device`,
          interval: 1,
        })
      }
      if (url.endsWith('/login/oauth/access_token')) {
        return json({
          access_token: accessToken,
          refresh_token: fakeToken('ghr_'),
          expires_in: 28_800,
        })
      }
      if (url === `${API}/user`) return json({ login: 'octo' })
      if (url.startsWith(`${API}/user/installations?`)) {
        return json({
          installations: [
            { id: 7, account: { login: 'octo', type: 'User' }, repository_selection: 'selected' },
          ],
        })
      }
      if (url.startsWith(`${API}/user/installations/7/repositories`)) {
        return json({
          repositories: [{ full_name: 'octo/app', private: true, default_branch: 'main' }],
        })
      }
      if (url.startsWith(`${API}/user/repos`)) return json([])
      return json({ message: 'unexpected' }, 404)
    })
    const started = await facade.startGithubDeviceFlow({
      dataDir,
      githubBaseUrl: WEB,
      apiBaseUrl: API,
      fetchImpl,
    })
    assert.equal(started.userCode, 'ABCD-1234')
    const polled = await facade.pollGithubDeviceFlow(started.flowId, { fetchImpl })
    assert.equal(polled.status, 'authorized')
    if (polled.status !== 'authorized') return
    assert.equal(polled.login, 'octo')
    assert.equal(polled.repoCount, 1)
    assert.equal(polled.accountStatus.authKind, 'github_app_device')
    assert.equal(polled.accountStatus.privateRepoCount, 1)
    assert.equal(polled.accountStatus.installations?.[0]?.id, 7)
    assert.ok(calls.includes(`GET ${API}/user/installations`))
    assert.equal(facade.cancelGithubDeviceFlow(started.flowId).cancelled, false)
  })

  test('expiring credential refreshes once through the single-flight seam', async () => {
    const credPath = join(dataDir, 'credentials', 'github.pat')
    facade.saveGithubVaultCredential(dataDir, {
      accessToken: fakeToken('ghu_'),
      refreshToken: fakeToken('ghr_'),
      expiresAt: new Date(Date.now() + 1_000).toISOString(),
      clientId: facade.DEFAULT_KOVO_GITHUB_CLIENT_ID,
      authKind: 'github_app_device',
    })
    const refreshed = fakeToken('ghu_')
    const { fetchImpl, calls } = fakeFetch(() =>
      json({ access_token: refreshed, expires_in: 28_800 }),
    )
    const [a, b] = await Promise.all([
      facade.resolveFreshGithubCredential({ dataDir, githubBaseUrl: WEB, fetchImpl }),
      facade.resolveFreshGithubCredential({ dataDir, githubBaseUrl: WEB, fetchImpl }),
    ])
    assert.equal(a.accessToken, refreshed)
    assert.equal(b.accessToken, refreshed)
    assert.deepEqual(calls, [`POST ${WEB}/login/oauth/access_token`])
    assert.equal(facade.readGithubVaultCredential(credPath).accessToken, refreshed)
  })

  test('unconnected workspace fails closed without falling back to the fixture PAT', async () => {
    const prior = process.env.KOVO_ALLOW_FIXTURE_GITHUB_PAT
    delete process.env.KOVO_ALLOW_FIXTURE_GITHUB_PAT
    try {
      const { fetchImpl, calls } = fakeFetch(() => json({}))
      await assert.rejects(
        facade.listAccessibleGithubRepos({ dataDir, apiBaseUrl: API, fetchImpl }),
        /GitHub is not connected for this workspace/,
      )
      assert.deepEqual(calls, [])
      assert.equal(facade.hasGithubPat({ dataDir }), false)
    } finally {
      if (prior !== undefined) process.env.KOVO_ALLOW_FIXTURE_GITHUB_PAT = prior
    }
  })
})
