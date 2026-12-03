/**
 * Pack suite: GitHub connection UX (device flow + PAT) and worker device pairing.
 *
 * Test-Suite v2 Phase 2 consolidation: folds these legacy ticket-named suites (one `describe`
 * block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v7-github-device-flow.test.ts
 *   - tests/v7-github-pat-ux.test.ts
 *   - tests/v7-device-pairing.test.ts
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from 'node:http'
import { type AddressInfo, createServer as netCreateServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { createKovoLocalServer } from '../scripts/serve.ts'
import {
  cancelGithubDeviceFlow,
  clearGithubPat,
  DEFAULT_GITHUB_PAT_PATH,
  defaultSelectedRepoNames,
  getGithubAuthStatus,
  getGithubPatStatus,
  hasGithubPat,
  listAccessibleGithubRepos,
  pollGithubDeviceFlow,
  readGithubVaultCredential,
  resolveGithubPatPath,
  saveGithubPat,
  saveGithubVaultCredential,
  startGithubDeviceFlow,
  syncGithubRepos,
} from '../src/server/remediation/github-connector.ts'
import { withEnv } from './helpers/with-env.ts'

describe('GitHub device-flow connection (formerly v7-github-device-flow)', () => {
  function tempDataDir(prefix: string): string {
    return mkdtempSync(join(tmpdir(), prefix))
  }

  async function readRequestBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = []
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
    }
    return Buffer.concat(chunks).toString('utf8')
  }

  async function startMockGithubServer(handler: (
    req: IncomingMessage,
    body: string,
    res: ServerResponse,
  ) => void | Promise<void>): Promise<{ baseUrl: string; close: () => Promise<void> }> {
    const server = createServer((req, res) => {
      void readRequestBody(req).then(body => handler(req, body, res))
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()))
    const port = (server.address() as AddressInfo).port
    return {
      baseUrl: `http://127.0.0.1:${port}`,
      close: () => new Promise<void>((resolve, reject) => server.close(err => (err ? reject(err) : resolve()))),
    }
  }

  test('GitHub App Device Flow end-to-end: start -> pending -> slow_down -> authorized -> 0600 vault -> repo discovery', async () => {
    const dataDir = tempDataDir('kovo-gh-device-')
    const clientIdEnv = withEnv({ KOVO_GITHUB_CLIENT_ID: undefined })

    const testClientId = 'Iv23liTESTCLIENTID001'
    const secretDeviceCode = 'dc_super_secret_device_code_never_expose_998877'
    const userCode = 'WDJB-MJHT'
    const accessToken = 'ghu_11DEVICE_FLOW_ACCESS_TOKEN_SECRET_11223344'
    const refreshToken = 'ghr_11DEVICE_FLOW_REFRESH_TOKEN_SECRET_55667788'

    let pollAttempts = 0
    const seenDeviceStartParams: URLSearchParams[] = []
    const seenPollParams: URLSearchParams[] = []
    const seenApiPaths: string[] = []

    const server = await startMockGithubServer((req, body, res) => {
      const url = req.url ?? '/'
      res.setHeader('content-type', 'application/json')

      if (req.method === 'POST' && url === '/login/device/code') {
        const params = new URLSearchParams(body)
        seenDeviceStartParams.push(params)
        res.end(JSON.stringify({
          device_code: secretDeviceCode,
          user_code: userCode,
          verification_uri: 'https://github.com/login/device',
          expires_in: 900,
          interval: 5,
        }))
        return
      }

      if (req.method === 'POST' && url === '/login/oauth/access_token') {
        const params = new URLSearchParams(body)
        seenPollParams.push(params)
        assert.equal(params.get('grant_type'), 'urn:ietf:params:oauth:grant-type:device_code')
        assert.equal(params.get('client_id'), testClientId)
        assert.equal(params.get('device_code'), secretDeviceCode)

        pollAttempts += 1
        if (pollAttempts === 1) {
          res.end(JSON.stringify({ error: 'authorization_pending' }))
          return
        }
        if (pollAttempts === 2) {
          res.end(JSON.stringify({ error: 'slow_down', interval: 10 }))
          return
        }
        res.end(JSON.stringify({
          access_token: accessToken,
          token_type: 'bearer',
          expires_in: 28800,
          refresh_token: refreshToken,
          refresh_token_expires_in: 15897600,
        }))
        return
      }

      if (req.method === 'GET' && url === '/user') {
        seenApiPaths.push(url)
        assert.equal(req.headers.authorization, `Bearer ${accessToken}`)
        res.end(JSON.stringify({ login: 'octo-researcher' }))
        return
      }

      if (req.method === 'GET' && url.startsWith('/user/repos')) {
        seenApiPaths.push(url)
        assert.equal(req.headers.authorization, `Bearer ${accessToken}`)
        // Empty /user/repos to exercise /user/installations merge for GitHub App tokens
        res.end(JSON.stringify([]))
        return
      }

      if (req.method === 'GET' && url.startsWith('/user/installations/4242/repositories')) {
        seenApiPaths.push(url)
        assert.equal(req.headers.authorization, `Bearer ${accessToken}`)
        res.end(JSON.stringify({
          total_count: 2,
          repositories: [
            {
              full_name: 'acme/api-gateway',
              private: true,
              default_branch: 'main',
              updated_at: '2026-11-24T12:00:00Z',
              description: 'Gateway service',
            },
            {
              full_name: 'acme/web-portal',
              private: false,
              default_branch: 'develop',
              updated_at: '2026-11-23T12:00:00Z',
              description: null,
            },
          ],
        }))
        return
      }

      if (req.method === 'GET' && url.startsWith('/user/installations')) {
        seenApiPaths.push(url)
        assert.equal(req.headers.authorization, `Bearer ${accessToken}`)
        res.end(JSON.stringify({
          total_count: 1,
          installations: [{ id: 4242 }],
        }))
        return
      }

      res.statusCode = 404
      res.end(JSON.stringify({ message: 'Not Found' }))
    })

    try {
      // Initially env is unset and vault has no custom clientId (built-in Kovo Security default is active)
      const before = getGithubAuthStatus(dataDir)
      assert.equal(before.githubDeviceFlowConfigured, true)
      assert.equal(before.clientIdSource, null)

      // Start device flow with explicit clientId (persisted to 0600 vault config)
      const started = await startGithubDeviceFlow({
        dataDir,
        clientId: testClientId,
        githubBaseUrl: server.baseUrl,
        apiBaseUrl: server.baseUrl,
      })

      assert.ok(started.flowId.length >= 16)
      assert.equal(started.userCode, userCode)
      assert.equal(started.verificationUri, 'https://github.com/login/device')
      assert.equal(started.expiresIn, 900)
      assert.equal(started.intervalSec, 5)

      // CRITICAL: device_code must NEVER appear in client-facing response
      const serializedStart = JSON.stringify(started)
      assert.equal(serializedStart.includes(secretDeviceCode), false)
      assert.equal('device_code' in started, false)
      assert.equal('deviceCode' in started, false)

      // Verify no scope was sent to /login/device/code for GitHub App
      assert.equal(seenDeviceStartParams.length, 1)
      assert.equal(seenDeviceStartParams[0]!.get('client_id'), testClientId)
      assert.equal(seenDeviceStartParams[0]!.get('scope'), null)

      // Poll 1: authorization_pending
      const poll1 = await pollGithubDeviceFlow(started.flowId, {
        dataDir,
        githubBaseUrl: server.baseUrl,
        apiBaseUrl: server.baseUrl,
      })
      assert.deepEqual(poll1, { status: 'pending', intervalSec: 5 })

      // Poll 2: slow_down increments intervalSec
      const poll2 = await pollGithubDeviceFlow(started.flowId, {
        dataDir,
        githubBaseUrl: server.baseUrl,
        apiBaseUrl: server.baseUrl,
      })
      assert.deepEqual(poll2, { status: 'slow_down', intervalSec: 10 })

      // Poll 3: authorized -> stores 0600 vault JSON, deletes flowId, discovers installed repos
      const poll3 = await pollGithubDeviceFlow(started.flowId, {
        dataDir,
        githubBaseUrl: server.baseUrl,
        apiBaseUrl: server.baseUrl,
      })
      assert.equal(poll3.status, 'authorized')
      assert.equal(poll3.login, 'octo-researcher')
      assert.equal(poll3.authKind, 'github_app_device')
      assert.equal(poll3.repoCount, 2)
      assert.ok(poll3.expiresAt)
      assert.equal(poll3.accountStatus.configured, true)
      assert.equal(poll3.accountStatus.authKind, 'github_app_device')
      assert.equal(poll3.accountStatus.login, 'octo-researcher')
      assert.equal(poll3.accountStatus.tokenKind, 'github_app')
      assert.equal(poll3.accountStatus.githubDeviceFlowConfigured, true)

      // Neither accessToken nor refreshToken nor deviceCode leaks in poll result
      const serializedPoll3 = JSON.stringify(poll3)
      assert.equal(serializedPoll3.includes(accessToken), false)
      assert.equal(serializedPoll3.includes(refreshToken), false)
      assert.equal(serializedPoll3.includes(secretDeviceCode), false)

      // Verify vault files exist with strict 0700 dir and 0600 file permissions
      const credDir = join(dataDir, 'credentials')
      const patPath = join(credDir, 'github.pat')
      const appCfgPath = join(credDir, 'github-app.json')
      assert.equal(existsSync(patPath), true)
      assert.equal(existsSync(appCfgPath), true)
      assert.equal(statSync(credDir).mode & 0o777, 0o700)
      assert.equal(statSync(patPath).mode & 0o777, 0o600)
      assert.equal(statSync(appCfgPath).mode & 0o777, 0o600)

      const stored = readGithubVaultCredential(patPath)
      assert.equal(stored.accessToken, accessToken)
      assert.equal(stored.refreshToken, refreshToken)
      assert.equal(stored.clientId, testClientId)
      assert.equal(stored.login, 'octo-researcher')
      assert.equal(stored.authKind, 'github_app_device')
      assert.ok(stored.expiresAt)
      assert.ok(stored.refreshTokenExpiresAt)

      // flowId must be removed from memory after completion
      const pollAfterComplete = await pollGithubDeviceFlow(started.flowId, {
        dataDir,
        githubBaseUrl: server.baseUrl,
        apiBaseUrl: server.baseUrl,
      })
      assert.equal(pollAfterComplete.status, 'expired')

      // Repo discovery via listAccessibleGithubRepos merges /user/installations repos
      const listed = await listAccessibleGithubRepos({
        dataDir,
        apiBaseUrl: server.baseUrl,
        githubBaseUrl: server.baseUrl,
      })
      assert.equal(listed.tokenKind, 'github_app')
      assert.deepEqual(listed.repos.map(r => r.fullName), ['acme/api-gateway', 'acme/web-portal'])
      assert.ok(seenApiPaths.some(p => p.startsWith('/user/installations')))
      assert.ok(seenApiPaths.some(p => p.includes('/user/installations/4242/repositories')))

      // Disconnecting clears github.pat while retaining vault clientId for 1-click reconnect
      clearGithubPat(dataDir)
      const afterClear = getGithubAuthStatus(dataDir)
      assert.equal(afterClear.githubDeviceFlowConfigured, true)
      assert.equal(afterClear.clientIdSource, 'vault')
    } finally {
      await server.close()
      clientIdEnv[Symbol.dispose]()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('automatic silent refresh rotates near-expiry token via grant_type=refresh_token and persists 0600 vault', async () => {
    const dataDir = tempDataDir('kovo-gh-refresh-')
    const testClientId = 'Iv23liREFRESHCLIENT02'
    const oldAccess = 'ghu_11OLD_EXPIRING_ACCESS_TOKEN_AAAAAA'
    const oldRefresh = 'ghr_11OLD_REFRESH_TOKEN_BBBBBBBBBBBB'
    const newAccess = 'ghu_11ROTATED_FRESH_ACCESS_TOKEN_CCCCC'
    const newRefresh = 'ghr_11ROTATED_FRESH_REFRESH_TOKEN_DDDD'

    let refreshCalls = 0
    const seenApiTokens: string[] = []

    const server = await startMockGithubServer((req, body, res) => {
      const url = req.url ?? '/'
      res.setHeader('content-type', 'application/json')

      if (req.method === 'POST' && url === '/login/oauth/access_token') {
        refreshCalls += 1
        const params = new URLSearchParams(body)
        assert.equal(params.get('grant_type'), 'refresh_token')
        assert.equal(params.get('client_id'), testClientId)
        assert.equal(params.get('refresh_token'), oldRefresh)
        res.end(JSON.stringify({
          access_token: newAccess,
          refresh_token: newRefresh,
          expires_in: 28800,
          refresh_token_expires_in: 15897600,
        }))
        return
      }

      if (req.method === 'GET' && url.startsWith('/user/repos')) {
        seenApiTokens.push(String(req.headers.authorization ?? ''))
        res.end(JSON.stringify([
          {
            full_name: 'acme/refreshed-app',
            private: true,
            default_branch: 'main',
            updated_at: '2026-11-24T12:00:00Z',
            description: 'Synced after silent refresh',
          },
        ]))
        return
      }

      if (req.method === 'GET' && url.startsWith('/user/installations')) {
        res.end(JSON.stringify({ installations: [] }))
        return
      }

      if (req.method === 'GET' && url === '/repos/acme/refreshed-app') {
        seenApiTokens.push(String(req.headers.authorization ?? ''))
        res.end(JSON.stringify({ default_branch: 'main', private: true, description: 'App', language: 'TypeScript' }))
        return
      }

      if (req.method === 'GET' && url.includes('/git/trees/')) {
        seenApiTokens.push(String(req.headers.authorization ?? ''))
        res.end(JSON.stringify({ truncated: false, tree: [] }))
        return
      }

      res.statusCode = 404
      res.end(JSON.stringify({ message: 'Not Found' }))
    })

    try {
      // Store token expiring in 2 minutes (inside the 5-minute silent refresh leeway)
      saveGithubVaultCredential(dataDir, {
        accessToken: oldAccess,
        refreshToken: oldRefresh,
        expiresAt: new Date(Date.now() + 2 * 60 * 1000).toISOString(),
        refreshTokenExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(),
        clientId: testClientId,
        login: 'octo-refresh',
        authKind: 'github_app_device',
      })

      const listed = await listAccessibleGithubRepos({
        dataDir,
        apiBaseUrl: server.baseUrl,
        githubBaseUrl: server.baseUrl,
      })

      assert.equal(refreshCalls, 1)
      assert.equal(listed.repos.length, 1)
      assert.equal(listed.repos[0]!.fullName, 'acme/refreshed-app')
      assert.equal(seenApiTokens[0], `Bearer ${newAccess}`)

      // Vault file must contain rotated tokens with 0600 permissions
      const patPath = join(dataDir, 'credentials', 'github.pat')
      assert.equal(statSync(patPath).mode & 0o777, 0o600)
      const rotated = readGithubVaultCredential(patPath)
      assert.equal(rotated.accessToken, newAccess)
      assert.equal(rotated.refreshToken, newRefresh)
      assert.equal(rotated.login, 'octo-refresh')
      assert.equal(rotated.authKind, 'github_app_device')
      assert.ok(Date.parse(rotated.expiresAt!) > Date.now() + 60 * 60 * 1000)

      // Subsequent syncGithubRepos uses the rotated token WITHOUT refreshing again
      const synced = await syncGithubRepos(['acme/refreshed-app'], undefined, {
        dataDir,
        apiBaseUrl: server.baseUrl,
        githubBaseUrl: server.baseUrl,
      })
      assert.equal(refreshCalls, 1)
      assert.equal(synced.length, 1)
      assert.equal(seenApiTokens.every(auth => auth === `Bearer ${newAccess}`), true)
    } finally {
      await server.close()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('device flow handles expired_token, access_denied, cancellation, and KOVO_GITHUB_CLIENT_ID env var', async () => {
    const dataDir = tempDataDir('kovo-gh-edge-')
    const clientIdEnv = withEnv({ KOVO_GITHUB_CLIENT_ID: 'Iv23liENVCLIENTID99' })

    let mode: 'expired' | 'denied' = 'expired'
    const server = await startMockGithubServer((req, body, res) => {
      const url = req.url ?? '/'
      res.setHeader('content-type', 'application/json')
      if (req.method === 'POST' && url === '/login/device/code') {
        const params = new URLSearchParams(body)
        assert.equal(params.get('client_id'), 'Iv23liENVCLIENTID99')
        res.end(JSON.stringify({
          device_code: `dc_${mode}_secret_value`,
          user_code: 'ABCD-EFGH',
          verification_uri: 'https://github.com/login/device',
          expires_in: 600,
          interval: 5,
        }))
        return
      }
      if (req.method === 'POST' && url === '/login/oauth/access_token') {
        res.end(JSON.stringify(
          mode === 'expired'
            ? { error: 'expired_token', error_description: 'The device code has expired.' }
            : { error: 'access_denied', error_description: 'The user denied authorization.' },
        ))
        return
      }
      res.statusCode = 404
      res.end(JSON.stringify({}))
    })

    try {
      const status = getGithubAuthStatus(dataDir)
      assert.equal(status.githubDeviceFlowConfigured, true)
      assert.equal(status.clientIdSource, 'env')

      // Expired token
      mode = 'expired'
      const flow1 = await startGithubDeviceFlow({ dataDir, githubBaseUrl: server.baseUrl, apiBaseUrl: server.baseUrl })
      const res1 = await pollGithubDeviceFlow(flow1.flowId, { dataDir, githubBaseUrl: server.baseUrl, apiBaseUrl: server.baseUrl })
      assert.equal(res1.status, 'expired')

      // Access denied
      mode = 'denied'
      const flow2 = await startGithubDeviceFlow({ dataDir, githubBaseUrl: server.baseUrl, apiBaseUrl: server.baseUrl })
      const res2 = await pollGithubDeviceFlow(flow2.flowId, { dataDir, githubBaseUrl: server.baseUrl, apiBaseUrl: server.baseUrl })
      assert.equal(res2.status, 'denied')

      // Explicit cancel
      const flow3 = await startGithubDeviceFlow({ dataDir, githubBaseUrl: server.baseUrl, apiBaseUrl: server.baseUrl })
      assert.deepEqual(cancelGithubDeviceFlow(flow3.flowId), { cancelled: true })
      assert.deepEqual(cancelGithubDeviceFlow(flow3.flowId), { cancelled: false })
      const res3 = await pollGithubDeviceFlow(flow3.flowId, { dataDir, githubBaseUrl: server.baseUrl, apiBaseUrl: server.baseUrl })
      assert.equal(res3.status, 'expired')
    } finally {
      await server.close()
      clientIdEnv[Symbol.dispose]()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('plain Fine-Grained PAT vault files remain 100% backward compatible alongside Device Flow', async () => {
    const dataDir = tempDataDir('kovo-gh-pat-compat-')
    const plainPat = 'github_pat_11PLAIN_COMPAT_TOKEN_9876543210'

    const server = await startMockGithubServer((req, _body, res) => {
      const url = req.url ?? '/'
      res.setHeader('content-type', 'application/json')
      if (req.method === 'GET' && url.startsWith('/user/repos')) {
        assert.equal(req.headers.authorization, `Bearer ${plainPat}`)
        res.end(JSON.stringify([
          {
            full_name: 'acme/legacy-pat-repo',
            private: true,
            default_branch: 'main',
            updated_at: '2026-11-24T12:00:00Z',
            description: 'Plain PAT repo',
          },
        ]))
        return
      }
      res.statusCode = 404
      res.end(JSON.stringify({}))
    })

    try {
      saveGithubPat(dataDir, plainPat)
      const patPath = join(dataDir, 'credentials', 'github.pat')
      assert.equal(statSync(patPath).mode & 0o777, 0o600)
      assert.equal(readFileSync(patPath, 'utf8').trim(), plainPat)

      const authStatus = getGithubAuthStatus(dataDir)
      assert.equal(authStatus.configured, true)
      assert.equal(authStatus.source, 'vault')
      assert.equal(authStatus.tokenKind, 'fine_grained')
      assert.equal(authStatus.authKind, 'pat')
      assert.equal(authStatus.login, null)

      const listed = await listAccessibleGithubRepos({
        dataDir,
        apiBaseUrl: server.baseUrl,
        githubBaseUrl: server.baseUrl,
      })
      assert.equal(listed.tokenKind, 'fine_grained')
      assert.deepEqual(listed.repos.map(r => r.fullName), ['acme/legacy-pat-repo'])
    } finally {
      await server.close()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

describe('GitHub PAT connection UX (formerly v7-github-pat-ux)', () => {
  function tempDataDir(prefix: string): string {
    return mkdtempSync(join(tmpdir(), prefix))
  }

  test('vault GitHub PAT lifecycle: 0700 dir, 0600 file, status, clear, and fallback only when absent', () => {
    const dataDir = tempDataDir('kovo-gh-pat-')
    const rawToken = 'github_pat_11EXAMPLE_VAULT_TOKEN_SECRET_9876543210'
    try {
      // Before save: resolve falls back to DEFAULT_GITHUB_PAT_PATH
      assert.equal(resolveGithubPatPath(dataDir), DEFAULT_GITHUB_PAT_PATH)

      // Save writes <dataDir>/credentials/github.pat with 0700 dir and 0600 file
      const saved = saveGithubPat(dataDir, `  ${rawToken}\n`)
      assert.deepEqual(saved, {
        configured: true,
        source: 'vault',
        tokenKind: 'fine_grained',
      })
      assert.equal(JSON.stringify(saved).includes(rawToken), false)

      const credDir = join(dataDir, 'credentials')
      const patPath = join(credDir, 'github.pat')
      assert.equal(existsSync(patPath), true)
      assert.equal(statSync(credDir).mode & 0o777, 0o700)
      assert.equal(statSync(patPath).mode & 0o777, 0o600)

      // Resolution & status prefer vault over fixture
      assert.equal(resolveGithubPatPath(dataDir), patPath)
      assert.deepEqual(getGithubPatStatus(dataDir), {
        configured: true,
        source: 'vault',
        tokenKind: 'fine_grained',
      })
      assert.equal(hasGithubPat({ dataDir }), true)
      assert.equal(hasGithubPat(dataDir), true)
      assert.equal(hasGithubPat(patPath), true)

      // If vault file exists with bad permissions, do NOT silently fall back to fixture
      chmodSync(patPath, 0o644)
      assert.equal(resolveGithubPatPath(dataDir), patPath)
      assert.deepEqual(getGithubPatStatus(dataDir), {
        configured: false,
        source: null,
        tokenKind: null,
      })
      assert.equal(hasGithubPat({ dataDir }), false)

      // Overwriting with a classic PAT restores 0600 and classifies as classic
      const classicToken = 'ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD'
      const updated = saveGithubPat(dataDir, classicToken)
      assert.deepEqual(updated, {
        configured: true,
        source: 'vault',
        tokenKind: 'classic',
      })
      assert.equal(statSync(patPath).mode & 0o777, 0o600)
      assert.equal(JSON.stringify(updated).includes(classicToken), false)

      // Clearing removes the vault file and falls back to fixture only when absent
      const cleared = clearGithubPat(dataDir)
      assert.equal(cleared.cleared, true)
      assert.equal(existsSync(patPath), false)
      assert.equal(resolveGithubPatPath(dataDir), DEFAULT_GITHUB_PAT_PATH)
      assert.equal(JSON.stringify(cleared).includes(classicToken), false)
      assert.equal(cleared.status.source === 'vault', false)

      // Second clear is a safe no-op
      const clearedAgain = clearGithubPat(dataDir)
      assert.equal(clearedAgain.cleared, false)
    } finally {
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('saveGithubPat rejects malformed tokens without echoing raw input', () => {
    const dataDir = tempDataDir('kovo-gh-invalid-')
    const badToken = 'github_pat_with space_SECRET_DO_NOT_ECHO'
    try {
      assert.throws(
        () => saveGithubPat(dataDir, badToken),
        err => {
          assert.ok(err instanceof Error)
          assert.equal(err.message.includes(badToken), false)
          assert.equal(err.message.includes('SECRET_DO_NOT_ECHO'), false)
          return true
        },
      )
      assert.throws(() => saveGithubPat(dataDir, 'short'))
    } finally {
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('listAccessibleGithubRepos paginates up to maxRepos, classifies tokenKind, and redacts secrets', async () => {
    const dataDir = tempDataDir('kovo-gh-list-')
    const rawToken = 'github_pat_11LIST_TOKEN_SECRET_XYZ987654321'
    try {
      saveGithubPat(dataDir, rawToken)

      const seenUrls: string[] = []
      const seenAuth: string[] = []
      const page1 = Array.from({ length: 100 }, (_, i) => ({
        full_name: `acme/repo-${String(i + 1).padStart(3, '0')}`,
        private: i % 2 === 0,
        default_branch: i === 0 ? 'develop' : 'main',
        updated_at: '2026-11-24T12:00:00Z',
        description: i === 0 ? `Contains accidental ${rawToken} text` : `Service ${i + 1}`,
      }))
      const page2 = Array.from({ length: 60 }, (_, i) => ({
        full_name: `acme/repo-${String(i + 101).padStart(3, '0')}`,
        private: true,
        default_branch: 'main',
        updated_at: '2026-11-20T12:00:00Z',
        description: null,
      }))

      const stubFetch: typeof fetch = async (input, init) => {
        const url = String(input)
        seenUrls.push(url)
        const hdrs = init?.headers as Record<string, string> | undefined
        seenAuth.push(hdrs?.Authorization ?? '')
        const isPage2 = url.includes('page=2')
        const body = isPage2 ? page2 : page1
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            ...(isPage2 ? {} : { link: '<https://api.github.com/user/repos?page=2>; rel="next"' }),
          },
        })
      }

      const res = await listAccessibleGithubRepos({ dataDir, fetchImpl: stubFetch, maxRepos: 150 })
      assert.equal(res.tokenKind, 'fine_grained')
      assert.equal(res.repos.length, 150)
      assert.equal(res.truncated, true)
      assert.equal(seenUrls.length, 2)
      assert.ok(seenUrls[0]!.includes('/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator,organization_member'))
      assert.ok(seenUrls[1]!.includes('&page=2'))
      assert.deepEqual(seenAuth, [`Bearer ${rawToken}`, `Bearer ${rawToken}`])

      // Raw token never leaks into returned repo metadata
      assert.equal(res.repos[0]!.fullName, 'acme/repo-001')
      assert.equal(res.repos[0]!.defaultBranch, 'develop')
      assert.equal(res.repos[0]!.private, true)
      assert.equal(res.repos[0]!.description?.includes(rawToken), false)
      assert.ok(res.repos[0]!.description?.includes('[redacted]'))

      // 401 error redacts any echoed token in error response
      const badFetch: typeof fetch = async () => new Response(`Invalid token: ${rawToken}`, { status: 401 })
      await assert.rejects(
        () => listAccessibleGithubRepos({ dataDir, fetchImpl: badFetch }),
        err => {
          assert.ok(err instanceof Error)
          assert.ok(err.message.includes('HTTP 401'))
          assert.equal(err.message.includes(rawToken), false)
          return true
        },
      )
    } finally {
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('listAccessibleGithubRepos classifies unknown and classic token kinds via explicit patPath', async () => {
    const dir = tempDataDir('kovo-gh-kind-')
    const patPath = join(dir, 'custom.pat')
    try {
      writeFileSync(patPath, 'custom_token_without_prefix_123456\n', { mode: 0o600 })
      chmodSync(patPath, 0o600)
      const stubFetch: typeof fetch = async () => new Response(JSON.stringify([
        { full_name: 'org/app', private: false, default_branch: 'main', updated_at: null, description: 'App' },
      ]), { status: 200, headers: { 'content-type': 'application/json' } })

      const res = await listAccessibleGithubRepos({ patPath, fetchImpl: stubFetch })
      assert.equal(res.tokenKind, 'unknown')
      assert.equal(res.truncated, false)
      assert.deepEqual(res.repos, [{
        fullName: 'org/app',
        private: false,
        defaultBranch: 'main',
        updatedAt: null,
        description: 'App',
      }])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('defaultSelectedRepoNames selects all when <= maxAutoSelect and none when > maxAutoSelect', () => {
    const makeRepos = (n: number) => Array.from({ length: n }, (_, i) => ({ fullName: `org/repo-${i + 1}` }))

    assert.deepEqual(defaultSelectedRepoNames([]), [])
    assert.deepEqual(defaultSelectedRepoNames(makeRepos(1)), ['org/repo-1'])
    assert.equal(defaultSelectedRepoNames(makeRepos(10)).length, 10)
    assert.deepEqual(defaultSelectedRepoNames(makeRepos(11)), [])
    assert.equal(defaultSelectedRepoNames(makeRepos(5), 5).length, 5)
    assert.deepEqual(defaultSelectedRepoNames(makeRepos(6), 5), [])
  })

  test('syncGithubRepos uses vault PAT via dataDir option', async () => {
    const dataDir = tempDataDir('kovo-gh-sync-')
    const rawToken = 'github_pat_11SYNC_VAULT_TOKEN_999888777666'
    try {
      mkdirSync(dataDir, { recursive: true })
      saveGithubPat(dataDir, rawToken)

      let sawBearer = false
      const stubFetch: typeof fetch = async (input, init) => {
        const url = String(input)
        const auth = (init?.headers as Record<string, string> | undefined)?.Authorization
        if (auth === `Bearer ${rawToken}`) sawBearer = true
        if (url.endsWith('/repos/acme/demo')) {
          return new Response(JSON.stringify({ default_branch: 'main', private: true, description: 'Demo', language: 'TypeScript' }), { status: 200 })
        }
        if (url.includes('/git/trees/')) {
          return new Response(JSON.stringify({ truncated: false, tree: [] }), { status: 200 })
        }
        return new Response('Not Found', { status: 404 })
      }

      const synced = await syncGithubRepos(['acme/demo'], undefined, { dataDir, fetchImpl: stubFetch })
      assert.equal(sawBearer, true)
      assert.equal(synced.length, 1)
      assert.equal(synced[0]!.fullName, 'acme/demo')
    } finally {
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

describe('worker device pairing (formerly v7-device-pairing)', () => {
  const createServer = netCreateServer

  async function availablePort(): Promise<number> {
    const probe = createServer().listen(0, '127.0.0.1')
    await once(probe, 'listening')
    const address = probe.address()
    if (!address || typeof address === 'string') throw new Error('Could not allocate a port.')
    await new Promise<void>(resolve => probe.close(() => resolve()))
    return address.port
  }

  async function startLocalServer(
    directory: string,
    extra: { publicOrigin?: string; pairingTtlMs?: number; now?: () => number } = {},
  ) {
    const port = await availablePort()
    let appFetches = 0
    const local = createKovoLocalServer({
      app: {
        fetch: async () => {
          appFetches += 1
          return new Response('<html><body>kovo app</body></html>', {
            headers: { 'content-type': 'text/html; charset=utf-8' },
          })
        },
      },
      directory,
      port,
      ...extra,
    })
    local.server.listen(port, '127.0.0.1')
    await once(local.server, 'listening')
    return {
      port,
      local,
      origin: `http://127.0.0.1:${port}`,
      appFetches: () => appFetches,
      close: async () => {
        local.server.closeAllConnections()
        await new Promise<void>(resolve => local.server.close(() => resolve()))
      },
    }
  }

  async function bootstrapSession(origin: string, secret: string): Promise<string> {
    const res = await fetch(`${origin}/?bootstrap=${secret}`, { redirect: 'manual' })
    assert.equal(res.status, 303)
    const setCookie = res.headers.get('set-cookie') ?? ''
    const cookie = setCookie.split(';')[0]
    assert.match(cookie, /^kovo_local=[a-f0-9]{64}$/)
    return cookie
  }

  async function rawRequest(
    port: number,
    options: { method: string; path: string; headers?: Record<string, string> },
  ): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }> {
    return new Promise((resolve, reject) => {
      const req = httpRequest(
        { host: '127.0.0.1', port, method: options.method, path: options.path, headers: options.headers },
        res => {
          const chunks: Buffer[] = []
          res.on('data', chunk => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)))
          res.on('end', () => resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          }))
        },
      )
      req.on('error', reject)
      req.end()
    })
  }

  test('unauthenticated POST /_kovo/auth/* is rejected with 401 and origin mismatch is rejected with 403', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-device-pairing-unauth-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const app = await startLocalServer(dir)
    t.after(() => app.close())

    for (const endpoint of ['/_kovo/auth/pairing-link', '/_kovo/auth/rotate-session']) {
      const unauth = await fetch(`${app.origin}${endpoint}`, {
        method: 'POST',
        headers: { Origin: app.origin },
      })
      assert.equal(unauth.status, 401, `${endpoint} must reject unauthenticated callers with 401`)
      assert.equal(unauth.headers.get('set-cookie'), null)
      assert.equal(unauth.headers.get('cache-control'), 'no-store')

      const badCookie = await fetch(`${app.origin}${endpoint}`, {
        method: 'POST',
        headers: { Origin: app.origin, Cookie: `kovo_local=${'0'.repeat(64)}` },
      })
      assert.equal(badCookie.status, 401)
      assert.equal(badCookie.headers.get('set-cookie'), null)
    }

    // Authenticated caller still requires exact matching Origin header
    const cookie = await bootstrapSession(app.origin, app.local.bootstrapSecret)
    for (const endpoint of ['/_kovo/auth/pairing-link', '/_kovo/auth/rotate-session']) {
      const missingOrigin = await fetch(`${app.origin}${endpoint}`, {
        method: 'POST',
        headers: { Cookie: cookie },
      })
      assert.equal(missingOrigin.status, 403, `${endpoint} must reject missing Origin`)

      const wrongOrigin = await fetch(`${app.origin}${endpoint}`, {
        method: 'POST',
        headers: { Origin: 'https://evil.example', Cookie: cookie },
      })
      assert.equal(wrongOrigin.status, 403, `${endpoint} must reject mismatched Origin`)

      const wrongMethod = await fetch(`${app.origin}${endpoint}`, {
        method: 'GET',
        headers: { Cookie: cookie },
      })
      assert.equal(wrongMethod.status, 405, `${endpoint} must reject GET with 405`)
    }

    assert.equal(app.appFetches(), 0, 'Local auth endpoints must never reach the application handler')
  })

  test('authenticated mint returns a single-use pairing link consumed by a second browser and rejected on replay', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-device-pairing-mint-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    let nowMs = 1_770_000_000_000
    const app = await startLocalServer(dir, { now: () => nowMs })
    t.after(() => app.close())

    // Browser 1 authenticates via startup bootstrap secret (still works identically)
    const browser1Cookie = await bootstrapSession(app.origin, app.local.bootstrapSecret)
    assert.equal(existsSync(join(dir, 'bootstrap')), false, 'Startup bootstrap file must be consumed once')
    const replayStartup = await fetch(`${app.origin}/?bootstrap=${app.local.bootstrapSecret}`, { redirect: 'manual' })
    assert.equal(replayStartup.status, 401)

    // Browser 1 mints an ephemeral pairing link
    const mintRes = await fetch(`${app.origin}/_kovo/auth/pairing-link`, {
      method: 'POST',
      headers: { Origin: app.origin, Cookie: browser1Cookie },
    })
    assert.equal(mintRes.status, 200)
    assert.equal(mintRes.headers.get('cache-control'), 'no-store')
    const minted = await mintRes.json() as { url: string; expiresAt: string; ttlSeconds: number }
    assert.equal(minted.ttlSeconds, 300)
    assert.equal(minted.expiresAt, new Date(nowMs + 300_000).toISOString())
    assert.match(minted.url, new RegExp(`^${app.origin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/\\?bootstrap=[a-f0-9]{64}$`))

    // Pairing token must never equal the long-lived session token
    const pairingToken = new URL(minted.url).searchParams.get('bootstrap')!
    assert.notEqual(pairingToken, app.local.token)

    // Browser 2 exchanges the pairing link for a session cookie
    const exchange = await fetch(minted.url, { redirect: 'manual' })
    assert.equal(exchange.status, 303)
    assert.equal(exchange.headers.get('location'), '/')
    const setCookie2 = exchange.headers.get('set-cookie') ?? ''
    assert.match(setCookie2, /^kovo_local=[a-f0-9]{64}; Path=\/; HttpOnly; SameSite=Strict/)
    const browser2Cookie = setCookie2.split(';')[0]
    assert.equal(browser2Cookie, browser1Cookie)

    // Browser 2 can now access the app
    const page = await fetch(`${app.origin}/`, { headers: { Cookie: browser2Cookie } })
    assert.equal(page.status, 200)
    assert.match(await page.text(), /kovo app/)
    assert.equal(app.appFetches(), 1)

    // Replaying the same pairing link a second time must fail with 401
    const replay = await fetch(minted.url, { redirect: 'manual' })
    assert.equal(replay.status, 401)
    assert.equal(replay.headers.get('set-cookie'), null)
  })

  test('expired pairing tokens are rejected with 401 and active token cap evicts the oldest token beyond 10', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-device-pairing-expiry-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    let nowMs = 1_770_000_000_000
    const app = await startLocalServer(dir, { now: () => nowMs })
    t.after(() => app.close())

    const cookie = await bootstrapSession(app.origin, app.local.bootstrapSecret)

    // Mint token that will expire after 5 minutes
    const expMint = await fetch(`${app.origin}/_kovo/auth/pairing-link`, {
      method: 'POST',
      headers: { Origin: app.origin, Cookie: cookie },
    })
    assert.equal(expMint.status, 200)
    const { url: expUrl } = await expMint.json() as { url: string }

    // Advance clock exactly 5 minutes -> token is expired and rejected
    nowMs += 5 * 60 * 1000
    const expiredExchange = await fetch(expUrl, { redirect: 'manual' })
    assert.equal(expiredExchange.status, 401)
    assert.equal(expiredExchange.headers.get('set-cookie'), null)

    // Mint 11 active tokens -> cap of 10 evicts the 1st token while keeping tokens 2..11 valid
    const urls: string[] = []
    for (let i = 0; i < 11; i += 1) {
      nowMs += 100
      const res = await fetch(`${app.origin}/_kovo/auth/pairing-link`, {
        method: 'POST',
        headers: { Origin: app.origin, Cookie: cookie },
      })
      assert.equal(res.status, 200)
      urls.push(((await res.json()) as { url: string }).url)
    }

    const evicted = await fetch(urls[0], { redirect: 'manual' })
    assert.equal(evicted.status, 401, '1st token must be evicted once 11th active token is minted')

    const newest = await fetch(urls[10], { redirect: 'manual' })
    assert.equal(newest.status, 303, '11th token must remain valid')

    const second = await fetch(urls[1], { redirect: 'manual' })
    assert.equal(second.status, 303, '2nd token must remain within the 10-token cap')
  })

  test('rotate-session atomically rotates local-session (0600), clears pending links, invalidates old cookies, and keeps caller signed in', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-device-pairing-rotate-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const app = await startLocalServer(dir)
    t.after(() => app.close())

    const originalToken = app.local.token
    const callerCookie = await bootstrapSession(app.origin, app.local.bootstrapSecret)

    // Pair a second browser AND leave a third pending pairing link unused
    const mintA = await fetch(`${app.origin}/_kovo/auth/pairing-link`, {
      method: 'POST',
      headers: { Origin: app.origin, Cookie: callerCookie },
    })
    const { url: pairUrlA } = await mintA.json() as { url: string }
    const pairResA = await fetch(pairUrlA, { redirect: 'manual' })
    assert.equal(pairResA.status, 303)
    const otherDeviceCookie = (pairResA.headers.get('set-cookie') ?? '').split(';')[0]

    const mintPending = await fetch(`${app.origin}/_kovo/auth/pairing-link`, {
      method: 'POST',
      headers: { Origin: app.origin, Cookie: callerCookie },
    })
    const { url: pendingUrl } = await mintPending.json() as { url: string }

    // Caller rotates the session
    const rotateRes = await fetch(`${app.origin}/_kovo/auth/rotate-session`, {
      method: 'POST',
      headers: { Origin: app.origin, Cookie: callerCookie },
    })
    assert.equal(rotateRes.status, 200)
    assert.equal(rotateRes.headers.get('cache-control'), 'no-store')
    assert.deepEqual(await rotateRes.json(), { rotated: true })

    const freshSetCookie = rotateRes.headers.get('set-cookie') ?? ''
    assert.match(freshSetCookie, /^kovo_local=[a-f0-9]{64}; Path=\/; HttpOnly; SameSite=Strict/)
    const freshCookie = freshSetCookie.split(';')[0]
    assert.notEqual(freshCookie, callerCookie, 'Rotated cookie must contain a brand-new session token')

    // Verify on-disk local-session was atomically rotated with 0600 permissions and matches live token
    const sessionFile = join(dir, 'local-session')
    const onDisk = readFileSync(sessionFile, 'utf8')
    assert.match(onDisk, /^[a-f0-9]{64}$/)
    assert.notEqual(onDisk, originalToken)
    assert.equal(onDisk, app.local.token)
    assert.equal(freshCookie, `kovo_local=${onDisk}`)
    assert.equal(statSync(sessionFile).mode & 0o077, 0, 'Rotated local-session must stay mode 0600')
    assert.equal(readdirSync(dir).some(f => f.endsWith('.tmp')), false, 'No temp files should remain after atomic rename')

    // Caller stays signed in with the newly issued cookie
    const callerOk = await fetch(`${app.origin}/`, { headers: { Cookie: freshCookie } })
    assert.equal(callerOk.status, 200)

    // Other device with old cookie is immediately signed out (401)
    const otherBlocked = await fetch(`${app.origin}/`, { headers: { Cookie: otherDeviceCookie } })
    assert.equal(otherBlocked.status, 401)
    const otherApiBlocked = await fetch(`${app.origin}/_kovo/auth/pairing-link`, {
      method: 'POST',
      headers: { Origin: app.origin, Cookie: otherDeviceCookie },
    })
    assert.equal(otherApiBlocked.status, 401)

    // Pending pairing link minted before rotation was cleared and is rejected
    const stalePair = await fetch(pendingUrl, { redirect: 'manual' })
    assert.equal(stalePair.status, 401)
    assert.equal(stalePair.headers.get('set-cookie'), null)
  })

  test('HTTPS publicOrigin mints HTTPS pairing links and sets Secure cookies on exchange and rotation', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-device-pairing-https-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const publicOrigin = 'https://kovo.local.example'
    const app = await startLocalServer(dir, { publicOrigin })
    t.after(() => app.close())

    // Bootstrap via the configured HTTPS proxy origin
    const boot = await rawRequest(app.port, {
      method: 'GET',
      path: `/?bootstrap=${app.local.bootstrapSecret}`,
      headers: { Host: 'kovo.local.example' },
    })
    assert.equal(boot.status, 303)
    const bootCookieHeader = String(boot.headers['set-cookie'] ?? '')
    assert.match(bootCookieHeader, /; Secure$/)
    const cookie = bootCookieHeader.split(';')[0]

    // Mint via HTTPS origin
    const mint = await rawRequest(app.port, {
      method: 'POST',
      path: '/_kovo/auth/pairing-link',
      headers: { Host: 'kovo.local.example', Origin: publicOrigin, Cookie: cookie },
    })
    assert.equal(mint.status, 200)
    const minted = JSON.parse(mint.body) as { url: string }
    assert.ok(minted.url.startsWith(`${publicOrigin}/?bootstrap=`))

    // Rotate via HTTPS origin sets Secure cookie
    const rot = await rawRequest(app.port, {
      method: 'POST',
      path: '/_kovo/auth/rotate-session',
      headers: { Host: 'kovo.local.example', Origin: publicOrigin, Cookie: cookie },
    })
    assert.equal(rot.status, 200)
    assert.match(String(rot.headers['set-cookie'] ?? ''), /; Secure$/)
  })
})
