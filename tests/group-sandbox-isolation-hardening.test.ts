// @fixes R2-C-1, R2-H-20, H-24, C-8, H-8
/**
 * Group suite: worker repos mount permissions under umask 0077, lab compose image hardening, and scoped-browser isolation.
 *
 * Test-Suite v2 Phase 2 consolidation (wave 5d): folds these legacy ticket-named suites (one
 * `describe` block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v8-repos-eacces.test.ts
 *   - tests/r2-ws1-compose-rce.test.ts
 *   - tests/r2-ws17-browser-iso.test.ts
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import {
  createServer as createHttpServer,
  type IncomingHttpHeaders,
  request as nodeHttpRequest,
  type RequestListener,
} from 'node:http'
import { type AddressInfo, createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import {
  BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX,
  BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX,
  type BrowserSessionBundle,
  BrowserWirePlaceholderVault,
  buildVerifiedTraceSinks,
  createHostExecutionAttestor,
  KOVO_EXECUTION_ATTESTATION_BINDING,
  mintExecutionAttestationNonce,
  type PlaywrightBindingSource,
  type PlaywrightBrowserLike,
  type PlaywrightCdpSession,
  ScopedBrowser,
} from '../src/server/boundary/browser/scoped-browser.ts'
import {
  BrokerDenied,
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type Grant,
  type RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import {
  ComposeParseError,
  isValidOciImageReference,
  parseComposeDocument,
  type ParsedComposeDocument,
  validateOciImageReference,
} from '../src/server/compose-parse.ts'
import {
  assertSafeLabImageReference,
  buildLabContainerRunArgs,
  buildLabProxyRunArgs,
  DEFAULT_UNPRIVILEGED_LAB_USER,
  LAB_LABELS,
  LAB_PROXY_IMAGE_ENV,
  parseAndSanitizeComposeYaml,
  resolveLabContainerUser,
  resolveLabServiceContainerUser,
  resolveLabStackServices,
  resolveStartCommand,
  sanitizeParsedComposeDocument,
  validateRawServiceObject,
} from '../src/server/lab-proxy.ts'
import { type DockerRunner, LabRunner } from '../src/server/lab-runner.ts'
import {
  closeSharedUntrustedComputePool,
  parseComposeInWorker,
} from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import { LinuxWorkerBackend, prepareReposMount } from '../src/server/runtime/sandbox/worker-backend.ts'
import { generateDomainVariant } from './fixtures/multihop-compat/lib/domain-variant.ts'
import { materialize } from './fixtures/multihop-compat/lib/materialize.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

describe('non-root Docker worker repos mount under umask 0077 (formerly v8-repos-eacces)', () => {
  // Regression tests for non-root Docker worker `/repos` EACCES under restrictive host umask (0077).
  // Verifies both white-box materialization permissions and worker-backend repo mount staging without Docker.

  function walkTree(dir: string): { dirs: string[]; files: string[] } {
    const dirs: string[] = [dir]
    const files: string[] = []
    const visit = (current: string) => {
      for (const entry of readdirSync(current, { withFileTypes: true })) {
        const full = join(current, entry.name)
        const st = lstatSync(full)
        if (st.isSymbolicLink()) continue
        if (st.isDirectory()) {
          dirs.push(full)
          visit(full)
        } else if (st.isFile()) {
          files.push(full)
        }
      }
    }
    visit(dir)
    return { dirs, files }
  }

  function withUmask077<T>(fn: () => T): T {
    const prev = process.umask(0o077)
    try {
      return fn()
    } finally {
      process.umask(prev)
    }
  }

  async function withUmask077Async<T>(fn: () => Promise<T>): Promise<T> {
    const prev = process.umask(0o077)
    try {
      return await fn()
    } finally {
      process.umask(prev)
    }
  }

  test('materialize sets explicit 0o755 dirs (including created ancestors) and 0o644 files under umask 0077', () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-mat-umask-'))
    try {
      withUmask077(() => {
        const outRoot = join(scratch, 'nested-out-root')
        const plan = generateDomainVariant('paygrid', 42)
        const mat = materialize({ app: 'paygrid', plan, outRoot })
        try {
          assert.equal(statSync(outRoot).mode & 0o777, 0o755, 'created outRoot ancestor must be 0o755')
          assert.equal(
            statSync(join(outRoot, 'multihop-saas')).mode & 0o777,
            0o755,
            'multihop-saas parent dir must be 0o755',
          )

          const { dirs, files } = walkTree(mat.root)
          assert.ok(dirs.length >= 4, 'materialized tree should include root, apps/<app>/src, and lib')
          assert.ok(files.length >= 5, 'materialized tree should include source files, runtime helpers, and metadata')

          for (const dir of dirs) {
            assert.equal(statSync(dir).mode & 0o777, 0o755, `dir must be 0o755: ${dir}`)
          }
          for (const file of files) {
            assert.equal(statSync(file).mode & 0o777, 0o644, `file must be 0o644: ${file}`)
          }

          // Also ensure pre-existing 0o700 suiteRoot is repaired to 0o755 on subsequent materialize calls.
          chmodSync(join(outRoot, 'multihop-saas'), 0o700)
          const mat2 = materialize({ app: 'paygrid', plan, outRoot })
          try {
            assert.equal(statSync(join(outRoot, 'multihop-saas')).mode & 0o777, 0o755)
            assert.equal(statSync(mat2.root).mode & 0o777, 0o755)
          } finally {
            mat2.cleanup()
          }
        } finally {
          mat.cleanup()
        }
      })
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('prepareReposMount stages 0o700/0o600 repos into container-readable 0o755/0o644 copy under umask 0077 while excluding secrets', () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-repos-eacces-'))
    try {
      withUmask077(() => {
        // Simulate host umask 0077 + locked-down /repos/bench/<app> layout.
        const reposDir = join(scratch, 'repos-root')
        const appDir = join(reposDir, 'bench', 'sample-app')
        const srcDir = join(appDir, 'src')
        const srcCredsDir = join(srcDir, 'credentials')
        const gitDir = join(appDir, '.git')
        const gitHooksDir = join(gitDir, 'hooks')
        const vaultCredsDir = join(appDir, 'credentials')

        mkdirSync(srcCredsDir, { recursive: true })
        mkdirSync(gitHooksDir, { recursive: true })
        mkdirSync(vaultCredsDir, { recursive: true })

        const serverFile = join(srcDir, 'server.ts')
        const credHandlerFile = join(srcCredsDir, 'handler.ts')
        const envExampleFile = join(appDir, '.env.example')
        const gitConfigFile = join(gitDir, 'config')
        const gitHookFile = join(gitHooksDir, 'post-checkout')
        const envFile = join(appDir, '.env')
        const keyFile = join(appDir, 'tls.key')
        const patFile = join(vaultCredsDir, 'github.pat')
        const modelCredFile = join(vaultCredsDir, 'model-12345')
        const escapeLink = join(appDir, 'escape-link')

        writeFileSync(serverFile, 'export const ok = true\n')
        writeFileSync(credHandlerFile, 'export function checkAuth() { return true }\n')
        writeFileSync(envExampleFile, 'PORT=3000\n')
        writeFileSync(gitConfigFile, '[remote "origin"]\n\turl = https://x-access-token:tok_unit_test@github.com/org/repo.git\n')
        writeFileSync(gitHookFile, '#!/bin/sh\necho hook\n')
        writeFileSync(envFile, 'API_SECRET=unit_test_secret_value\n')
        writeFileSync(keyFile, 'unit-test-key-material\n')
        writeFileSync(patFile, 'unit_test_pat_value\n')
        writeFileSync(modelCredFile, 'unit_test_model_credential\n')
        symlinkSync('/etc/passwd', escapeLink)

        // Confirm restrictive host permissions were applied under umask 0077.
        assert.equal(statSync(reposDir).mode & 0o777, 0o700)
        assert.equal(statSync(serverFile).mode & 0o777, 0o600)
        assert.equal(statSync(envFile).mode & 0o777, 0o600)
        assert.equal(statSync(patFile).mode & 0o777, 0o600)
        assert.equal(statSync(modelCredFile).mode & 0o777, 0o600)
        assert.equal(statSync(gitConfigFile).mode & 0o777, 0o600)

        const prepared = prepareReposMount(reposDir)
        assert.ok(prepared, 'prepareReposMount must return a prepared mount')
        try {
          assert.equal(prepared.staged, true, '0o700/0o600 tree must be staged for UID 10001 readability')
          assert.notEqual(prepared.mountDir, realpathSync(reposDir))
          assert.ok(prepared.excludedCount >= 7, `expected sensitive/symlink entries excluded, got ${prepared.excludedCount}`)

          // Every directory and regular file in the staged mount must be readable/traversable by UID 10001.
          const { dirs, files } = walkTree(prepared.mountDir)
          for (const dir of dirs) {
            const mode = statSync(dir).mode & 0o777
            assert.equal(mode, 0o755, `staged dir must be 0o755: ${dir}`)
            assert.equal(mode & 0o005, 0o005, `staged dir must have o+rx: ${dir}`)
          }
          for (const file of files) {
            const mode = statSync(file).mode & 0o777
            assert.equal(mode, 0o644, `staged file must be 0o644: ${file}`)
            assert.equal(mode & 0o004, 0o004, `staged file must have o+r: ${file}`)
          }

          // Source files (including source code under src/credentials/) and .env.example are preserved.
          assert.equal(
            readFileSync(join(prepared.mountDir, 'bench', 'sample-app', 'src', 'server.ts'), 'utf8'),
            'export const ok = true\n',
          )
          assert.equal(
            readFileSync(join(prepared.mountDir, 'bench', 'sample-app', 'src', 'credentials', 'handler.ts'), 'utf8'),
            'export function checkAuth() { return true }\n',
          )
          assert.equal(
            readFileSync(join(prepared.mountDir, 'bench', 'sample-app', '.env.example'), 'utf8'),
            'PORT=3000\n',
          )

          // Secret/credential/token files, git hooks, and symlinks must NOT exist in the staged tree.
          assert.equal(existsSync(join(prepared.mountDir, 'bench', 'sample-app', '.git', 'config')), false)
          assert.equal(existsSync(join(prepared.mountDir, 'bench', 'sample-app', '.git', 'hooks')), false)
          assert.equal(existsSync(join(prepared.mountDir, 'bench', 'sample-app', '.env')), false)
          assert.equal(existsSync(join(prepared.mountDir, 'bench', 'sample-app', 'tls.key')), false)
          assert.equal(existsSync(join(prepared.mountDir, 'bench', 'sample-app', 'credentials', 'github.pat')), false)
          assert.equal(existsSync(join(prepared.mountDir, 'bench', 'sample-app', 'credentials', 'model-12345')), false)
          assert.equal(existsSync(join(prepared.mountDir, 'bench', 'sample-app', 'escape-link')), false)

          // Original host files MUST keep their exact permissions (0600 secrets stay strictly 0600).
          assert.equal(statSync(reposDir).mode & 0o777, 0o700)
          assert.equal(statSync(gitConfigFile).mode & 0o777, 0o600)
          assert.equal(statSync(envFile).mode & 0o777, 0o600)
          assert.equal(statSync(keyFile).mode & 0o777, 0o600)
          assert.equal(statSync(patFile).mode & 0o777, 0o600)
          assert.equal(statSync(modelCredFile).mode & 0o777, 0o600)
        } finally {
          const stagedPath = prepared.mountDir
          prepared.cleanup()
          prepared.cleanup() // idempotent
          assert.equal(existsSync(stagedPath), false, 'cleanup must remove staged directory')
        }
      })
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('prepareReposMount always stages an immutable snapshot even when tree is already 0o755/0o644 and strips .git', () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-repos-clean-'))
    try {
      const reposDir = join(scratch, 'clean-repos')
      const appDir = join(reposDir, 'acme', 'demo')
      const gitDir = join(appDir, '.git')
      mkdirSync(gitDir, { recursive: true })
      const srcFile = join(appDir, 'index.ts')
      const gitConfig = join(gitDir, 'config')
      writeFileSync(srcFile, 'export const v = 1\n')
      writeFileSync(gitConfig, '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://github.com/acme/demo.git\n')

      chmodSync(reposDir, 0o755)
      chmodSync(join(reposDir, 'acme'), 0o755)
      chmodSync(appDir, 0o755)
      chmodSync(gitDir, 0o755)
      chmodSync(srcFile, 0o644)
      chmodSync(gitConfig, 0o644)

      const snapshot = prepareReposMount(reposDir)
      assert.ok(snapshot)
      const snapshotDir = snapshot.mountDir
      try {
        assert.equal(snapshot.staged, true, 'world-readable repo must still stage an immutable snapshot')
        assert.notEqual(snapshot.mountDir, realpathSync(reposDir))
        assert.ok(snapshot.excludedCount >= 1, '.git directory must be excluded from snapshot')
        assert.equal(existsSync(join(snapshot.mountDir, 'acme', 'demo', '.git')), false)
        assert.equal(readFileSync(join(snapshot.mountDir, 'acme', 'demo', 'index.ts'), 'utf8'), 'export const v = 1\n')
      } finally {
        snapshot.cleanup()
      }
      assert.equal(existsSync(snapshotDir), false, 'cleanup must remove staged snapshot directory')
      assert.equal(existsSync(reposDir), true, 'snapshot cleanup must never delete caller reposDir')

      // Adding an auth header to a world-readable .git/config also stages cleanly with .git stripped.
      writeFileSync(gitConfig, '[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic dGVzdA==\n')
      chmodSync(gitConfig, 0o644)
      const staged = prepareReposMount(reposDir)
      assert.ok(staged)
      try {
        assert.equal(staged.staged, true)
        assert.equal(existsSync(join(staged.mountDir, 'acme', 'demo', '.git', 'config')), false)
        assert.equal(existsSync(join(staged.mountDir, 'acme', 'demo', 'index.ts')), true)
      } finally {
        staged.cleanup()
      }
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('LinuxWorkerBackend run() and verifyStaticAst() mount staged readable /repos and clean up afterwards', async () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-repos-backend-'))
    try {
      await withUmask077Async(async () => {
        const reposDir = join(scratch, 'restricted-repos')
        const appDir = join(reposDir, 'bench', 'app')
        mkdirSync(appDir, { recursive: true })
        const sourceFile = join(appDir, 'app.ts')
        const secretFile = join(appDir, 'github.pat')
        writeFileSync(sourceFile, 'export const answer = 42\n')
        writeFileSync(secretFile, 'top-secret-token\n')

        let observedMountDir = ''
        const runner = async (args: string[]) => {
          if (args[0] === 'container' && args[1] === 'ls') return ''
          if (args[0] === 'container' && args[1] === 'create') {
            const mountIdx = args.findIndex((a, i) => i > 0 && args[i - 1] === '--mount' && a.includes('target=/repos,readonly'))
            assert.ok(mountIdx !== -1, 'container create must include readonly /repos bind mount')
            const match = /^type=bind,source=([^,]+),target=\/repos,readonly$/.exec(args[mountIdx]!)
            assert.ok(match, `unexpected mount spec: ${args[mountIdx]}`)
            observedMountDir = match[1]!
            assert.notEqual(observedMountDir, realpathSync(reposDir))
            assert.equal(statSync(observedMountDir).mode & 0o777, 0o755)
            assert.equal(statSync(join(observedMountDir, 'bench', 'app', 'app.ts')).mode & 0o777, 0o644)
            assert.equal(existsSync(join(observedMountDir, 'bench', 'app', 'github.pat')), false)
            return 'created'
          }
          if (args[0] === 'container' && args[1] === 'start') {
            return JSON.stringify({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} })
          }
          return ''
        }

        const backend = new LinuxWorkerBackend({ dockerRunner: runner })
        const res = await backend.run(
          { assignmentId: randomUUID(), files: [], command: 'true', outputs: [] },
          AbortSignal.timeout(5_000),
          { reposDir },
        )
        assert.equal(res.exitCode, 0)
        assert.ok(observedMountDir, 'mount dir should have been captured during create')
        assert.equal(existsSync(observedMountDir), false, 'staged mount dir must be cleaned up after run()')
        assert.equal(statSync(secretFile).mode & 0o777, 0o600, 'original secret file mode must remain 0o600')

        // Verify cleanup also runs on container start failure during verifyStaticAst().
        let astMountDir = ''
        const failingRunner = async (args: string[]) => {
          if (args[0] === 'container' && args[1] === 'ls') return ''
          if (args[0] === 'container' && args[1] === 'create') {
            const mountArg = args.find(a => a.includes('target=/repos,readonly')) ?? ''
            astMountDir = /^type=bind,source=([^,]+),target=\/repos,readonly$/.exec(mountArg)?.[1] ?? ''
            assert.ok(astMountDir && existsSync(astMountDir))
            return 'created'
          }
          if (args[0] === 'container' && args[1] === 'start') {
            throw new Error('simulated start failure')
          }
          return ''
        }
        const failingBackend = new LinuxWorkerBackend({ dockerRunner: failingRunner })
        await assert.rejects(
          () => failingBackend.verifyStaticAst(
            randomUUID(),
            { repo: 'bench/app', file: 'app.ts', startLine: 1, endLine: 1, engine: 'ast-grep', ruleOrPattern: 'const $X = 42' },
            AbortSignal.timeout(5_000),
            { reposDir },
          ),
          /simulated start failure/,
        )
        assert.ok(astMountDir)
        assert.equal(existsSync(astMountDir), false, 'staged mount dir must be cleaned up on verifyStaticAst() failure')
      })
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  })
})

describe('R2-C-1 compose image option injection hardening (formerly r2-ws1-compose-rce)', () => {
  /**
   * Regression suite for R2-C-1 (Critical):
   *   Compose `image:` value becomes an injected `docker run` option (host bind mount / privilege escalation).
   *
   * Verifies:
   *   1. Strict OCI `[registry/]repo[:tag][@digest]` image validation rejects leading `-`, whitespace,
   *      control chars, `=`, traversal (`..`), and malformed refs at compose-parse, sanitizer,
   *      LabConfig, and `docker run` argv builder boundaries.
   *   2. `--` is placed strictly before the image positional (and `--pull=never` before `--`) in
   *      both `buildLabContainerRunArgs` and `buildLabProxyRunArgs`.
   *   3. Untrusted lab service containers (compose primary without IAST, all sidecars, and patch
   *      rebuilds) run as dedicated unprivileged uid:gid `65534:65534` (not Kovo's uid) while keeping
   *      non-root numeric validation enforced in every `docker run` argv builder.
   */

  const SHA256_SAMPLE = '0123456789abcdef'.repeat(4)
  const SHA384_SAMPLE = 'a1b2c3d4'.repeat(12)
  const SHA512_SAMPLE = 'fedcba9876543210'.repeat(8)

  const MALICIOUS_IMAGE_STRINGS = [
    '--volume=/:/host:rw',
    '--volume=/etc:/host',
    '-v',
    '-v /:/host',
    '--privileged',
    '--user=0:0',
    '--network=host',
    '--cap-add=SYS_ADMIN',
    '--label=kovo.test=1',
    '-',
    'node:24 --privileged',
    ' node:24',
    'node:24 ',
    'node:24\t--privileged',
    'node:24\n--privileged',
    'node:24\r',
    'node:24\x00',
    'node:24\x1b',
    'node:24\x7f',
    'node:tag=val',
    'foo=bar/app:1',
    'volume=/:/host',
    '../etc/passwd',
    'foo..bar/app:1',
    '/etc/passwd',
    'node:24:extra',
    'Node:24',
    'node:-badtag',
    'node:.badtag',
    'node:24@sha256:deadbeef',
    `node:24@md5:${'a'.repeat(32)}`,
    `node:24@sha256:${'A'.repeat(64)}`,
    'registry.example.com:99999/app:1',
    'registry.example.com:0/app:1',
    'foo:bar/app:1',
    'ghcr.io/org:123/app:1',
    '',
    'a'.repeat(256),
  ] as const

  const VALID_IMAGE_STRINGS = [
    'node:24-bookworm-slim',
    'postgres:16-alpine',
    'redis:7',
    'ubuntu',
    'kovo-worker:local',
    'kovo-lab-img-app-0123456789:local',
    'docker.io/library/postgres:16',
    'ghcr.io/org/sub_repo/my-app.v2:1.2.3-rc.1',
    'localhost:5000/my-app:latest',
    'registry.example.com:5000/team/svc:v1',
    `ubuntu@sha256:${SHA256_SAMPLE}`,
    `ghcr.io/org/app:v1.0@sha256:${SHA256_SAMPLE}`,
    `app@sha384:${SHA384_SAMPLE}`,
    `app@sha512:${SHA512_SAMPLE}`,
  ] as const

  function createFakeLabDocker() {
    const calls: string[][] = []
    const runCalls: Array<{ name: string; args: string[] }> = []
    const live = new Map<string, { id: string; runId: string }>()
    const servers: Array<{ close: (cb: () => void) => void }> = []
    let seq = 0

    const docker: DockerRunner = async args => {
      calls.push(args)
      if (args[0] === 'network' || args[0] === 'volume' || args[0] === 'build' || args[0] === 'exec' || args[0] === 'image') {
        return ''
      }
      if (args[0] === 'run') {
        const name = args[args.indexOf('--name') + 1] ?? ''
        runCalls.push({ name, args })
        if (name.includes('-proxy-')) {
          const mountArg = args.find(arg => arg.startsWith('type=bind,source=')) ?? ''
          const dir = mountArg.slice('type=bind,source='.length, mountArg.indexOf(',target='))
          const server = createServer(socket => {
            socket.once('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'))
            socket.on('error', () => undefined)
          })
          await new Promise<void>(resolvePromise => server.listen(join(dir, 'proxy.sock'), resolvePromise))
          servers.push(server)
        }
        seq += 1
        let runId = ''
        for (let i = 0; i < args.length; i += 1) {
          if (args[i] === '--label') {
            const val = args[i + 1] ?? ''
            if (val.startsWith(`${LAB_LABELS.run}=`)) runId = val.slice(LAB_LABELS.run.length + 1)
          }
        }
        live.set(name, { id: `c${String(seq).padStart(11, '0')}`, runId })
        return ''
      }
      if (args[0] === 'inspect') {
        const format = args[2] ?? ''
        const name = args[args.length - 1] ?? ''
        const entry = live.get(name)
        if (!entry) throw new Error(`Error: No such container: ${name}`)
        if (format === '{{.Id}}') return entry.id
        if (format.includes('NetworkSettings')) return '172.18.0.10'
        if (format.includes('Labels')) return entry.runId
        return 'running exit=0'
      }
      if (args[0] === 'container' && args[1] === 'rm') {
        for (const target of args.slice(3)) live.delete(target)
        return ''
      }
      return ''
    }

    return {
      docker,
      calls,
      runCalls,
      live,
      async close() {
        await Promise.all(servers.map(s => new Promise<void>(r => s.close(() => r()))))
      },
    }
  }

  // ============================================================================
  // 1. Strict OCI image reference grammar
  // ============================================================================

  test('R2-C-1: strict OCI image validator accepts valid [registry/]repo[:tag][@digest] references', () => {
    for (const valid of VALID_IMAGE_STRINGS) {
      const res = validateOciImageReference(valid)
      assert.equal(res.ok, true, `expected valid OCI image "${valid}" to pass, got: ${!res.ok ? res.reason : ''}`)
      assert.equal(isValidOciImageReference(valid), true)
      assert.equal(assertSafeLabImageReference(valid), valid)
    }
  })

  test('R2-C-1: strict OCI image validator rejects leading dashes, whitespace, control chars, =, and malformed refs', () => {
    for (const bad of MALICIOUS_IMAGE_STRINGS) {
      const res = validateOciImageReference(bad)
      assert.equal(res.ok, false, `expected malicious/malformed image ${JSON.stringify(bad)} to be rejected`)
      assert.equal(isValidOciImageReference(bad), false)
      assert.throws(
        () => assertSafeLabImageReference(bad),
        /Unsafe .* image reference .* rejected/i,
        `assertSafeLabImageReference must reject ${JSON.stringify(bad)}`,
      )
    }
    for (const nonString of [123, true, {}, [], null, undefined]) {
      assert.equal(validateOciImageReference(nonString).ok, false)
      assert.throws(() => assertSafeLabImageReference(nonString), /Unsafe .* image reference/i)
    }
  })

  // ============================================================================
  // 2. Compose parse & sanitizer boundary
  // ============================================================================

  test('R2-C-1: compose parser and sanitizer reject leading-dash, whitespace, control-char, and "=" image values', async t => {
    t.after(() => closeSharedUntrustedComputePool())

    // Exact R2-C-1 exploit shape: quoted flag in `image:` + array `command:` providing the real image
    const exploitCases = [
      {
        label: 'quoted --volume bind mount option',
        yaml: 'services:\n  app:\n    image: "--volume=/:/host:rw"\n    command: ["node:24-bookworm-slim", "node", "-e", "1"]\n',
      },
      {
        label: 'short -v option with whitespace',
        yaml: 'services:\n  app:\n    image: "-v /:/host"\n    command: ["node:24-bookworm-slim"]\n',
      },
      {
        label: 'leading-dash --privileged flag',
        yaml: 'services:\n  app:\n    image: "--privileged"\n    command: ["node:24-bookworm-slim"]\n',
      },
      {
        label: 'leading-dash --user override',
        yaml: 'services:\n  app:\n    image: "--user=0:0"\n    command: ["node:24-bookworm-slim"]\n',
      },
      {
        label: 'whitespace inside image string',
        yaml: 'services:\n  app:\n    image: "node:24 --privileged"\n',
      },
      {
        label: 'leading whitespace in quoted image string',
        yaml: 'services:\n  app:\n    image: " node:24"\n',
      },
      {
        label: 'equals sign in image string',
        yaml: 'services:\n  app:\n    image: "node:tag=evil"\n',
      },
      {
        label: 'control char in double-quoted image string',
        yaml: 'services:\n  app:\n    image: "node:24\\n--privileged"\n',
      },
      {
        label: 'anchor merge carrying flag-injected image',
        yaml: 'x-base: &base\n  image: "--volume=/etc:/host"\nservices:\n  app:\n    <<: *base\n    command: ["node:24-bookworm-slim"]\n',
      },
      {
        label: 'sidecar service carrying flag-injected image',
        yaml: 'services:\n  app:\n    image: node:24-bookworm-slim\n  db:\n    image: "--volume=/:/host:rw"\n    command: ["postgres:16"]\n',
      },
    ]

    for (const entry of exploitCases) {
      assert.throws(
        () => parseComposeDocument(entry.yaml, { env: {} }),
        err => err instanceof ComposeParseError && /invalid image reference/i.test(err.message),
        `parseComposeDocument must reject ${entry.label}`,
      )
      assert.throws(
        () => parseAndSanitizeComposeYaml(entry.yaml, { env: {} }),
        /invalid image reference/i,
        `parseAndSanitizeComposeYaml must reject ${entry.label}`,
      )
    }

    // Variable interpolation injecting a leading-dash option must also be rejected
    assert.throws(
      () => parseComposeDocument('services:\n  app:\n    image: "${EVIL_IMG}"\n', { env: { EVIL_IMG: '--volume=/:/host:rw' } }),
      err => err instanceof ComposeParseError && /invalid image reference/i.test(err.message),
    )

    // Worker-thread compose parser must reject the same exploit
    await assert.rejects(
      () => parseComposeInWorker(exploitCases[0].yaml, { env: {} }),
      err => err instanceof ComposeParseError && /invalid image reference/i.test(err.message),
    )

    // Defense-in-depth: even a forged ParsedComposeDocument bypassing parseComposeDocument is rejected by sanitizeParsedComposeDocument
    const forgedDoc: ParsedComposeDocument = {
      services: [{
        name: 'app',
        config: { image: '--volume=/:/host:rw' },
        normalized: {
          name: 'app',
          image: '--volume=/:/host:rw',
          command: ['node:24-bookworm-slim'],
          expose: [],
          ports: [],
          dependsOn: [],
          volumes: [],
          networks: [],
          networkAliases: [],
        },
      }],
    }
    assert.throws(
      () => sanitizeParsedComposeDocument(forgedDoc),
      /Unsafe compose service "app" image reference/i,
    )

    // Leading-zero root user forms in compose are also rejected
    for (const badUser of ['00:00', '1000:0', '1000:00', '1000:root', 'ROOT']) {
      assert.throws(
        () => parseAndSanitizeComposeYaml(`services:\n  app:\n    image: node:24-bookworm-slim\n    user: "${badUser}"\n`, { env: {} }),
        /root user/i,
        `compose user "${badUser}" must be rejected`,
      )
    }
  })

  test('R2-C-1: validateRawServiceObject, resolveLabStackServices, and resolveStartCommand reject unsafe image strings', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r2c1-start-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    writeFileSync(join(dir, 'server.js'), 'console.log("ok")\n')

    for (const bad of ['--volume=/:/host', '-v /:/host', 'node:24 --privileged', 'node:tag=1', ' node:24', 'node:24\n']) {
      assert.throws(
        () => validateRawServiceObject({ name: 'app', image: bad }),
        /Unsafe .* image reference/i,
        `validateRawServiceObject must reject ${JSON.stringify(bad)}`,
      )
      assert.throws(
        () => resolveLabStackServices({ labConfig: { enabled: true, image: bad } }),
        /Unsafe .* image reference/i,
        `resolveLabStackServices(labConfig.image) must reject ${JSON.stringify(bad)}`,
      )
      assert.throws(
        () => resolveLabStackServices({ labConfig: { enabled: true, services: [{ name: 'app', image: bad }] } }),
        /Unsafe .* image reference/i,
        `resolveLabStackServices(services[].image) must reject ${JSON.stringify(bad)}`,
      )
      assert.throws(
        () => resolveStartCommand(dir, { image: bad }),
        /Unsafe .* image reference/i,
        `resolveStartCommand must reject ${JSON.stringify(bad)}`,
      )
    }
  })

  // ============================================================================
  // 3. Docker argv construction (`--` separator, `--pull=never`, image & user guards)
  // ============================================================================

  test('R2-C-1: buildLabContainerRunArgs and buildLabProxyRunArgs place "--" before image, enforce "--pull=never", and reject injected images/users', () => {
    const baseRunInput = {
      containerName: 'kovo-lab-app-1234',
      networkName: 'kovo-lab-net-1234',
      runId: 'run-r2c1',
      serviceName: 'app',
      imageName: 'node:24-bookworm-slim',
      cmd: ['node', '/app/server.js'],
      internalPort: 8080,
      mountArgs: ['--mount', 'type=bind,source=/tmp/repo,target=/app,readonly', '--workdir', '/app'],
      env: {},
      extraEnv: {},
      memoryLimit: '512m',
      cpus: '1.0',
      pidsLimit: 128,
      user: DEFAULT_UNPRIVILEGED_LAB_USER,
    }

    const runArgs = buildLabContainerRunArgs(baseRunInput)
    const sepIdx = runArgs.indexOf('--')
    const pullIdx = runArgs.indexOf('--pull=never')
    assert.ok(pullIdx > 0, 'docker run argv must include --pull=never')
    assert.ok(sepIdx > pullIdx, '"--" must come after --pull=never and all docker run options')
    assert.equal(runArgs[sepIdx + 1], 'node:24-bookworm-slim', 'image must immediately follow "--"')
    assert.deepEqual(runArgs.slice(sepIdx + 2), ['node', '/app/server.js'], 'command must immediately follow image')
    assert.equal(runArgs[runArgs.indexOf('--user') + 1], '65534:65534')

    for (const bad of ['--volume=/:/host', '-v /:/host', '--privileged', 'node:24 --privileged', 'node:tag=1', 'node:24\n']) {
      assert.throws(
        () => buildLabContainerRunArgs({ ...baseRunInput, imageName: bad }),
        /Unsafe .* image reference/i,
        `buildLabContainerRunArgs must reject ${JSON.stringify(bad)}`,
      )
    }

    for (const badUser of ['0:0', '00:00', '1000:0', 'root:root', '--privileged']) {
      assert.throws(
        () => buildLabContainerRunArgs({ ...baseRunInput, user: badUser }),
        /non-root|numeric|rejected/i,
        `buildLabContainerRunArgs must reject user ${JSON.stringify(badUser)}`,
      )
    }

    const baseProxyInput = {
      containerName: 'kovo-lab-proxy-1234',
      networkName: 'kovo-lab-net-1234',
      runId: 'run-r2c1',
      proxyDir: '/tmp/kovo-lab-proxy-1234',
      image: 'node:24-bookworm-slim',
      user: '1000:1000',
      targetHost: 'kovo-lab-app-1234',
      targetPort: 8080,
      socketMode: '600' as const,
    }
    const proxyArgs = buildLabProxyRunArgs(baseProxyInput)
    const proxySepIdx = proxyArgs.indexOf('--')
    const proxyPullIdx = proxyArgs.indexOf('--pull=never')
    assert.ok(proxyPullIdx > 0, 'proxy docker run argv must include --pull=never')
    assert.ok(proxySepIdx > proxyPullIdx, 'proxy "--" must come after all docker run options')
    assert.equal(proxyArgs[proxySepIdx + 1], 'node:24-bookworm-slim', 'proxy image must immediately follow "--"')
    assert.equal(proxyArgs[proxySepIdx + 2], 'node')

    for (const bad of ['--volume=/:/host', '-v /:/host', 'node:24 --privileged', 'node:tag=1', ' node:24', 'node:24\n']) {
      assert.throws(
        () => buildLabProxyRunArgs({ ...baseProxyInput, image: bad }),
        /Unsafe lab proxy image reference/i,
        `buildLabProxyRunArgs must reject ${JSON.stringify(bad)}`,
      )
    }
    for (const badUser of ['0:0', '00:00', 'root']) {
      assert.throws(
        () => buildLabProxyRunArgs({ ...baseProxyInput, user: badUser }),
        /non-root|numeric|rejected/i,
        `buildLabProxyRunArgs must reject user ${JSON.stringify(badUser)}`,
      )
    }
  })

  // ============================================================================
  // 4. End-to-end LabRunner isolation: zero Docker calls on attack, unprivileged uid + `--` on valid stack
  // ============================================================================

  test('R2-C-1: LabRunner blocks hostile compose image before Docker, runs valid services as 65534:65534 with -- and --pull=never', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r2c1-runner-'))
    const stateDir = join(dir, 'state')
    const repoDir = join(dir, 'repo')
    mkdirSync(repoDir, { recursive: true })
    writeFileSync(join(repoDir, 'server.js'), 'require("http").createServer((_, r) => r.end("ok")).listen(8080)\n')

    const fake = createFakeLabDocker()
    t.after(async () => {
      await fake.close()
      await closeSharedUntrustedComputePool()
      rmSync(dir, { recursive: true, force: true })
    })

    const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    try {
      // 1. Hostile compose file with injected `--volume=...` fails BEFORE any Docker CLI call
      writeFileSync(
        join(repoDir, 'docker-compose.attack.yml'),
        [
          'services:',
          '  app:',
          '    image: "--volume=/:/host:rw"',
          '    command: ["node:24-bookworm-slim", "node", "/app/server.js"]',
        ].join('\n') + '\n',
      )
      const runner = new LabRunner({ docker: fake.docker, stateDir, env: {} })
      await assert.rejects(
        () => runner.startLabTarget({
          runId: 'run-r2c1-attack',
          environment: 'local-lab',
          repoDir,
          labConfig: { enabled: true, dockerComposeFile: 'docker-compose.attack.yml' },
        }),
        /invalid image reference/i,
      )
      assert.equal(fake.calls.length, 0, 'hostile compose image must be rejected before invoking Docker')

      // 2. Hostile sidecar compose image also fails BEFORE any Docker CLI call
      writeFileSync(
        join(repoDir, 'docker-compose.sidecar-attack.yml'),
        [
          'services:',
          '  app:',
          '    image: node:24-bookworm-slim',
          '  sidecar:',
          '    image: "-v /:/host"',
          '    command: ["redis:7"]',
        ].join('\n') + '\n',
      )
      await assert.rejects(
        () => runner.startLabTarget({
          runId: 'run-r2c1-sidecar-attack',
          environment: 'local-lab',
          repoDir,
          labConfig: { enabled: true, dockerComposeFile: 'docker-compose.sidecar-attack.yml' },
        }),
        /invalid image reference/i,
      )
      assert.equal(fake.calls.length, 0, 'hostile sidecar image must be rejected before invoking Docker')

      // 3. Hostile KOVO_LAB_PROXY_IMAGE env override is rejected
      const badProxyRunner = new LabRunner({
        docker: fake.docker,
        stateDir,
        env: { [LAB_PROXY_IMAGE_ENV]: '--privileged' },
      })
      await assert.rejects(
        () => badProxyRunner.startLabTarget({
          runId: 'run-r2c1-bad-proxy',
          environment: 'local-lab',
          repoDir,
          labConfig: { enabled: true, image: 'node:24-bookworm-slim', startCommand: 'node /app/server.js' },
        }),
        /Unsafe lab proxy image reference/i,
      )

      // 4. Valid compose stack (primary + sidecar) launches with `--pull=never`, `--` before image,
      //    and dedicated non-Kovo user `65534:65534` on every untrusted service container (plus Gate-6 rebuild).
      fake.calls.length = 0
      fake.runCalls.length = 0
      writeFileSync(
        join(repoDir, 'docker-compose.valid.yml'),
        [
          'services:',
          '  app:',
          '    image: node:24-bookworm-slim',
          '    command: ["node", "/app/server.js"]',
          '    expose: ["8080"]',
          '  cache:',
          '    image: redis:7',
          '    expose: ["6379"]',
        ].join('\n') + '\n',
      )
      await runner.startLabTarget({
        runId: 'run-r2c1-valid',
        environment: 'local-lab',
        repoDir,
        labConfig: { enabled: true, dockerComposeFile: 'docker-compose.valid.yml', healthTimeoutMs: 5_000 },
        signal: AbortSignal.timeout(15_000),
      })

      const serviceRuns = fake.runCalls.filter(c => !c.name.includes('-proxy-'))
      const proxyRuns = fake.runCalls.filter(c => c.name.includes('-proxy-'))
      assert.equal(serviceRuns.length, 2, 'expected primary + sidecar docker run invocations')
      assert.equal(proxyRuns.length, 1, 'expected 1 proxy docker run invocation')

      for (const call of [...serviceRuns, ...proxyRuns]) {
        const sepIdx = call.args.indexOf('--')
        assert.ok(call.args.includes('--pull=never'), `${call.name} must pass --pull=never`)
        assert.ok(sepIdx > call.args.indexOf('--pull=never'), `${call.name} must place "--" before image`)
        assert.equal(isValidOciImageReference(call.args[sepIdx + 1]), true, `${call.name} image after "--" must be valid OCI ref`)
      }
      for (const call of serviceRuns) {
        assert.equal(
          call.args[call.args.indexOf('--user') + 1],
          DEFAULT_UNPRIVILEGED_LAB_USER,
          `${call.name} must run as dedicated unprivileged non-Kovo uid:gid (${DEFAULT_UNPRIVILEGED_LAB_USER})`,
        )
      }

      // Gate-6 rebuildWithPatch also keeps `--pull=never`, `--` before image, and `65534:65534`
      const patchDiff = [
        '--- a/server.js',
        '+++ b/server.js',
        '@@ -1 +1 @@',
        '-require("http").createServer((_, r) => r.end("ok")).listen(8080)',
        '+require("http").createServer((_, r) => r.end("patched")).listen(8080)',
        '',
      ].join('\n')
      const beforeRebuildCount = fake.runCalls.length
      await runner.rebuildWithPatch('run-r2c1-valid', patchDiff, AbortSignal.timeout(15_000))
      const rebuildRun = fake.runCalls[beforeRebuildCount]
      assert.ok(rebuildRun, 'rebuildWithPatch must launch a replacement service container')
      assert.ok(rebuildRun.args.includes('--pull=never'))
      const rebuildSep = rebuildRun.args.indexOf('--')
      assert.ok(rebuildSep > 0)
      assert.equal(rebuildRun.args[rebuildSep + 1], 'node:24-bookworm-slim')
      assert.equal(rebuildRun.args[rebuildRun.args.indexOf('--user') + 1], DEFAULT_UNPRIVILEGED_LAB_USER)

      await runner.stopLabTarget('run-r2c1-valid')
    } finally {
      labEnv[Symbol.dispose]()
    }
  })

  test('R2-C-1: resolveLabServiceContainerUser defaults to 65534:65534 and honors KOVO_LAB_USER / IAST mount needs', () => {
    assert.equal(resolveLabServiceContainerUser({}), DEFAULT_UNPRIVILEGED_LAB_USER)
    assert.equal(resolveLabServiceContainerUser({}, { needsHostWritableMount: false }), DEFAULT_UNPRIVILEGED_LAB_USER)
    assert.equal(resolveLabServiceContainerUser({}, { needsHostWritableMount: true }), resolveLabContainerUser({}))
    assert.equal(resolveLabServiceContainerUser({ KOVO_LAB_USER: '2001:2001' }), '2001:2001')
    assert.throws(() => resolveLabServiceContainerUser({ KOVO_LAB_USER: '0:0' }), /non-root|rejected/i)
    assert.throws(() => resolveLabServiceContainerUser({ KOVO_LAB_USER: '00:00' }), /non-root|rejected/i)
  })
})

describe('WS-17 scoped-browser pool, attestation, and wire placeholder isolation (formerly r2-ws17-browser-iso)', () => {
  /**
   * WS-17 regression suite for R2-H-20 / H-24, C-8, and H-8 in `src/server/scoped-browser.ts`:
   *   - R2-H-20 / H-24: Per-run leased browser pool (concurrent runs never close each other's active
   *     contexts, `releaseRun(runId)` closes only that run's contexts, LRU skips active entries,
   *     concurrent first use dedupes context creation + serializes via per-runtime lease, and crawl
   *     failures propagate cleanly instead of being swallowed).
   *   - C-8: Host-minted isolated-world callback attestation via `page.exposeBinding` (accepts valid
   *     host-minted nonces, rejects unattested title/console/global/DOM sentinels and cross-origin
   *     frames, and never maps unverified `executedSentinels` into `trace.sinks`).
   *   - H-8: SPA-compatible HttpOnly cookie & `Authorization` wire placeholder substitution inside
   *     the loopback proxy strictly for allowlisted origins, zero off-origin leaks, while preserving
   *     client-readable SPA JS tokens (`localStorage` and non-HttpOnly SDK cookies).
   */

  // ---------------------------------------------------------------------------
  // Helpers & Fakes
  // ---------------------------------------------------------------------------

  type BindingFn = (source: PlaywrightBindingSource, ...args: unknown[]) => unknown

  class FakeCdp implements PlaywrightCdpSession {
    async send(): Promise<unknown> { return undefined }
    on(): void { /* no-op */ }
    async detach(): Promise<void> { /* no-op */ }
  }

  class FakeRoute {
    readonly reqUrl: string
    readonly reqMethod: string
    readonly reqResourceType: string
    readonly reqHeaders: Record<string, string>
    private readonly ctx: FakeContext
    constructor(
      ctx: FakeContext,
      spec: { url: string; method?: string; resourceType?: string; headers?: Record<string, string> },
    ) {
      this.ctx = ctx
      this.reqUrl = spec.url
      this.reqMethod = spec.method ?? 'GET'
      this.reqResourceType = spec.resourceType ?? 'document'
      this.reqHeaders = spec.headers ?? {}
    }
    request() {
      return {
        url: () => this.reqUrl,
        method: () => this.reqMethod,
        headers: () => this.reqHeaders,
        postData: () => null,
        resourceType: () => this.reqResourceType,
      }
    }
    async abort(errorCode?: string): Promise<void> {
      this.ctx.aborted.push({ url: this.reqUrl, errorCode: errorCode ?? null })
    }
    async fulfill(response: { status?: number }): Promise<void> {
      this.ctx.fulfilled.push({ url: this.reqUrl, status: response.status })
    }
  }

  class FakePage {
    urlValue = 'about:blank'
    titleValue = 'ws17-fixture'
    closed = false
    readonly bindings = new Map<string, BindingFn>()
    readonly ctx: FakeContext
    private readonly hooks: FakeBrowserHooks

    constructor(ctx: FakeContext, hooks: FakeBrowserHooks) {
      this.ctx = ctx
      this.hooks = hooks
    }

    on(): void { /* no-op */ }

    async exposeBinding(name: string, callback: BindingFn): Promise<void> {
      if (this.bindings.has(name)) {
        throw new Error(`Function "${name}" has been already registered`)
      }
      this.bindings.set(name, callback)
    }

    invokeBinding(name: string, source: PlaywrightBindingSource, ...args: unknown[]): unknown {
      const fn = this.bindings.get(name)
      if (!fn) throw new Error(`Binding "${name}" not registered`)
      return fn(source, ...args)
    }

    async goto(url: string): Promise<{ status(): number }> {
      if (this.closed || this.ctx.closed) {
        throw new Error('Target page, context or browser has been closed')
      }
      this.urlValue = url
      if (this.ctx.routeHandler) {
        await this.ctx.routeHandler(new FakeRoute(this.ctx, { url, method: 'GET', resourceType: 'document' }))
      }
      if (this.hooks.onGoto) {
        await this.hooks.onGoto(this, url)
      }
      if (this.closed || this.ctx.closed) {
        throw new Error('Target page, context or browser has been closed mid-navigation')
      }
      const lastFulfilled = this.ctx.fulfilled.at(-1)
      const status = lastFulfilled && lastFulfilled.url === url ? (lastFulfilled.status ?? 200) : 0
      return { status: () => status }
    }

    async waitForTimeout(): Promise<void> { /* no-op */ }
    async waitForLoadState(): Promise<void> { /* no-op */ }
    url(): string { return this.urlValue }
    async title(): Promise<string> { return this.titleValue }

    async evaluate<T>(fn: (...args: unknown[]) => T): Promise<T> {
      if (this.closed || this.ctx.closed) {
        throw new Error('Target page, context or browser has been closed')
      }
      const src = fn.toString()
      if (src.includes('MutationObserver')) return undefined as T
      const override = this.hooks.snapshotOverride?.(this)
      return {
        domHtml: override?.domHtml ?? '<html><body>ok</body></html>',
        links: [],
        forms: [],
        cookieNames: [],
        localStorageKeys: override?.localStorageKeys ?? [],
        sessionStorageKeys: [],
        postMessageListeners: {
          count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false,
        },
        canaryTriggered: false,
        canaryDetail: null,
        sinkTraces: override?.sinkTraces ?? [],
        selectorResult: null,
        fetchResult: null,
      } as T
    }

    async close(): Promise<void> {
      this.closed = true
    }
  }

  class FakeContext {
    readonly id: number
    readonly options: Record<string, unknown>
    readonly initScripts: string[] = []
    readonly cookies: Array<Record<string, unknown>> = []
    readonly extraHeaders: Record<string, string> = {}
    readonly fulfilled: Array<{ url: string; status?: number }> = []
    readonly aborted: Array<{ url: string; errorCode: string | null }> = []
    readonly pages: FakePage[] = []
    closed = false
    routeHandler: ((route: FakeRoute) => Promise<void> | void) | null = null
    private readonly hooks: FakeBrowserHooks

    constructor(id: number, options: Record<string, unknown>, hooks: FakeBrowserHooks) {
      this.id = id
      this.options = options
      this.hooks = hooks
    }

    async addInitScript(script: string | (() => void)): Promise<void> {
      this.initScripts.push(typeof script === 'string' ? script : script.toString())
    }
    async addCookies(cookies: Array<Record<string, unknown>>): Promise<void> {
      for (const c of cookies) this.cookies.push({ ...c })
    }
    async setExtraHTTPHeaders(headers: Record<string, string>): Promise<void> {
      Object.assign(this.extraHeaders, headers)
    }
    async route(_pattern: string, handler: (route: FakeRoute) => Promise<void> | void): Promise<void> {
      this.routeHandler = handler
    }
    async routeWebSocket(): Promise<void> { /* no-op */ }
    async newPage(): Promise<FakePage> {
      const page = new FakePage(this, this.hooks)
      this.pages.push(page)
      return page
    }
    async newCDPSession(): Promise<FakeCdp> { return new FakeCdp() }
    async close(): Promise<void> { this.closed = true }
  }

  interface FakeBrowserHooks {
    onGoto?: (page: FakePage, url: string) => Promise<void> | void
    onNewContext?: (ctx: FakeContext) => Promise<void> | void
    snapshotOverride?: (page: FakePage) => {
      domHtml?: string
      localStorageKeys?: string[]
      sinkTraces?: Array<{ sink: string; preview: string; containsCanary: boolean; timestamp: number }>
    }
  }

  class FakeBrowser {
    readonly contexts: FakeContext[] = []
    readonly hooks: FakeBrowserHooks
    closed = false
    constructor(hooks: FakeBrowserHooks = {}) {
      this.hooks = hooks
    }
    async newContext(options: Record<string, unknown> = {}): Promise<FakeContext> {
      const ctx = new FakeContext(this.contexts.length + 1, options, this.hooks)
      this.contexts.push(ctx)
      if (this.hooks.onNewContext) await this.hooks.onNewContext(ctx)
      return ctx
    }
    async close(): Promise<void> { this.closed = true }
    asPlaywright(): PlaywrightBrowserLike { return this as unknown as PlaywrightBrowserLike }
  }

  function fakeExchange(req: BrokerHttpRequest): BrokerExchangeResult {
    return {
      origin: req.origin,
      finalOrigin: req.origin,
      redirectOrigins: [req.origin],
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      personaHandle: req.persona ?? null,
      status: 200,
      mediaType: 'text/html',
      reqHeaders: {},
      respHeaders: {},
      setCookies: [],
      bodyPreview: '',
      body: '<html><body>ok</body></html>',
      bodySha256: '0'.repeat(64),
      bodyBytes: 26,
      bodyTruncated: false,
      durationMs: 1,
      observation: { source: 'ws17-fixture' },
    } as unknown as BrokerExchangeResult
  }

  function makeFakeBroker(
    handler?: (req: BrokerHttpRequest, grant: Grant) => Promise<BrokerExchangeResult> | BrokerExchangeResult,
  ): RequestBroker {
    return {
      executeHttp: async (req: BrokerHttpRequest, grant: Grant) =>
        handler ? await handler(req, grant) : fakeExchange(req),
      sessionCookiesForBrowser: () => [],
      getRegisteredSecrets: () => [],
      getStorage: () => undefined,
    } as unknown as RequestBroker
  }

  async function startEchoServer(
    t: TestContext,
  ): Promise<{ port: number; received: Array<{ path: string; headers: IncomingHttpHeaders }> }> {
    const received: Array<{ path: string; headers: IncomingHttpHeaders }> = []
    const listener: RequestListener = (req, res) => {
      received.push({ path: req.url ?? '/', headers: { ...req.headers } })
      req.resume()
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true, cookie: req.headers.cookie ?? null, authorization: req.headers.authorization ?? null }))
    }
    const server = createHttpServer(listener)
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => new Promise<void>(r => {
      server.closeAllConnections?.()
      server.close(() => r())
    }))
    return { port: (server.address() as AddressInfo).port, received }
  }

  function sendProxyHttpRequest(
    proxyPort: number,
    targetUrl: string,
    headers: Record<string, string>,
  ): Promise<{ status: number; body: string }> {
    return new Promise((resolvePromise, reject) => {
      const req = nodeHttpRequest({
        host: '127.0.0.1',
        port: proxyPort,
        path: targetUrl,
        method: 'GET',
        headers,
      }, res => {
        const chunks: Buffer[] = []
        res.on('data', chunk => chunks.push(Buffer.from(chunk)))
        res.on('end', () => resolvePromise({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }))
      })
      req.once('error', reject)
      req.end()
    })
  }

  function basicAuthHeader(username: string, password: string): string {
    return `Basic ${Buffer.from(`${username}:${password}`, 'utf8').toString('base64')}`
  }

  // ---------------------------------------------------------------------------
  // 1. R2-H-20 / H-24: Per-run leased browser pool
  // ---------------------------------------------------------------------------

  describe('WS-17 R2-H-20 / H-24: per-run leased browser pool', () => {
    test('concurrent Run A and Run B visits never close each other, and releaseRun(runA) closes only Run A contexts', async (t: TestContext) => {
      const originA = 'https://tenant-a.fixture.test'
      const originB = 'https://tenant-b.fixture.test'

      let runAActive!: () => void
      const runAReady = new Promise<void>(resolve => { runAActive = resolve })
      let releaseRunAVisit!: () => void
      const runAGate = new Promise<void>(resolve => { releaseRunAVisit = resolve })

      const fake = new FakeBrowser({
        onGoto: async (_page, url) => {
          if (url.includes('tenant-a.fixture.test/hold')) {
            runAActive()
            await runAGate
          }
        },
      })

      const browser = new ScopedBrowser(makeFakeBroker(), { launchBrowser: async () => fake.asPlaywright() })
      t.after(() => browser.close())

      const grantA = makeLabGrant(originA, { tier: 2, allowLocalLab: false })
      const grantB = makeLabGrant(originB, { tier: 2, allowLocalLab: false })

      // Start Run A and hold it active mid-visit.
      const visitAPromise = browser.visitPages(
        [{ origin: originA, pathAndQuery: '/hold', runId: 'run-a', persona: 'admin' }],
        grantA,
        AbortSignal.timeout(10_000),
      )
      await runAReady
      assert.equal(browser.getRunActiveLeases('run-a'), 1, 'Run A must hold an active lease while in flight')

      // While Run A is active, Run B runs and completes on its own context.
      const [resB] = await browser.visitPages(
        [{ origin: originB, pathAndQuery: '/dashboard', runId: 'run-b', persona: 'viewer' }],
        grantB,
        AbortSignal.timeout(10_000),
      )
      assert.equal(resB?.status, 200)
      assert.equal(fake.contexts.length, 2)
      const ctxA = fake.contexts[0]!
      const ctxB = fake.contexts[1]!
      assert.equal(ctxA.closed, false, 'Run B visit MUST NEVER close Run A active context')
      assert.equal(ctxA.pages[0]!.closed, false, 'Run B visit MUST NEVER close Run A active page')
      assert.equal(browser.getRunActiveLeases('run-a'), 1)
      assert.equal(browser.getRunActiveLeases('run-b'), 0)

      // Calling releaseRun('run-a') while Run A is still active must NOT kill it mid-visit;
      // it defers closure until Run A's active lease completes.
      const immediateClosed = await browser.releaseRun('run-a')
      assert.equal(immediateClosed, 0, 'releaseRun must not tear down an in-flight leased context mid-visit')
      assert.equal(ctxA.closed, false, 'in-flight Run A context must stay open until its visit finishes')
      assert.equal(ctxB.closed, false, 'Run B context must remain untouched')

      // Now finish Run A's visit -> Run A completes cleanly AND closes automatically on release.
      releaseRunAVisit()
      const [resA] = await visitAPromise
      assert.equal(resA?.status, 200, 'Run A visit must complete cleanly without being destroyed by Run B')
      assert.equal(browser.getRunActiveLeases('run-a'), 0)
      assert.equal(ctxA.closed, true, 'Run A context must close cleanly once its deferred release completes')
      assert.equal(ctxB.closed, false, 'Run B context must still be open after Run A disposal')
      assert.equal(browser.getPoolStats().activeContexts, 1)

      // Now start another Run A visit (idle after completion) and verify direct releaseRun('run-a') closes ONLY Run A.
      await browser.visitPages(
        [{ origin: originA, pathAndQuery: '/done', runId: 'run-a', persona: 'admin' }],
        grantA,
        AbortSignal.timeout(10_000),
      )
      assert.equal(browser.getPoolStats().activeContexts, 2)
      const ctxA2 = fake.contexts[2]!
      const closedA = await browser.releaseRun('run-a')
      assert.equal(closedA, 1)
      assert.equal(ctxA2.closed, true, 'releaseRun(run-a) must close idle Run A context')
      assert.equal(ctxB.closed, false, 'releaseRun(run-a) must NOT close Run B context')
      assert.equal(browser.getPoolStats().activeContexts, 1)
    })

    test('automatic LRU eviction strictly skips active entries (active > 0) and only evicts idle entries', async (t: TestContext) => {
      const origins = [
        'https://lru-1.fixture.test',
        'https://lru-2.fixture.test',
        'https://lru-3.fixture.test',
        'https://lru-4.fixture.test',
      ]
      let ready1!: () => void
      const pReady1 = new Promise<void>(r => { ready1 = r })
      let release1!: () => void
      const pGate1 = new Promise<void>(r => { release1 = r })

      let ready2!: () => void
      const pReady2 = new Promise<void>(r => { ready2 = r })
      let release2!: () => void
      const pGate2 = new Promise<void>(r => { release2 = r })

      const fake = new FakeBrowser({
        onGoto: async (_page, url) => {
          if (url.includes('lru-1.fixture.test')) { ready1(); await pGate1 }
          if (url.includes('lru-2.fixture.test')) { ready2(); await pGate2 }
        },
      })

      const browser = new ScopedBrowser(makeFakeBroker(), {
        launchBrowser: async () => fake.asPlaywright(),
        maxPooledContexts: 2,
      })
      t.after(() => browser.close())

      const v1 = browser.visitPages(
        [{ origin: origins[0]!, pathAndQuery: '/', runId: 'run-1' }],
        makeLabGrant(origins[0]!, { tier: 2, allowLocalLab: false }),
        AbortSignal.timeout(10_000),
      )
      const v2 = browser.visitPages(
        [{ origin: origins[1]!, pathAndQuery: '/', runId: 'run-2' }],
        makeLabGrant(origins[1]!, { tier: 2, allowLocalLab: false }),
        AbortSignal.timeout(10_000),
      )
      await Promise.all([pReady1, pReady2])

      // Both pooled slots are active (size == maxPooledContexts == 2). Run 3 MUST NOT evict either active context.
      await browser.visitPages(
        [{ origin: origins[2]!, pathAndQuery: '/', runId: 'run-3' }],
        makeLabGrant(origins[2]!, { tier: 2, allowLocalLab: false }),
        AbortSignal.timeout(10_000),
      )
      assert.equal(fake.contexts[0]!.closed, false, 'active context 1 must NEVER be LRU-evicted')
      assert.equal(fake.contexts[1]!.closed, false, 'active context 2 must NEVER be LRU-evicted')

      // Release context 2 (now idle) while context 1 stays active; creating context 4 must evict idle entries only.
      release2()
      await v2
      await browser.visitPages(
        [{ origin: origins[3]!, pathAndQuery: '/', runId: 'run-4' }],
        makeLabGrant(origins[3]!, { tier: 2, allowLocalLab: false }),
        AbortSignal.timeout(10_000),
      )
      assert.equal(fake.contexts[0]!.closed, false, 'active context 1 must still be spared by LRU eviction')
      assert.ok(
        fake.contexts[1]!.closed || fake.contexts[2]!.closed,
        'idle contexts must be reclaimed by LRU eviction once active === 0',
      )

      release1()
      const [res1] = await v1
      assert.equal(res1?.status, 200)
    })

    test('concurrent same-key first use creates 1 context, serializes visits via lease, and propagates crawl failures', async (t: TestContext) => {
      const origin = 'https://serial.fixture.test'
      let inFlight = 0
      let maxConcurrent = 0
      const order: string[] = []
      const seenAssignments: Array<{ path: string; assignmentId?: string }> = []

      const broker = makeFakeBroker(async req => {
        seenAssignments.push({ path: req.pathAndQuery, assignmentId: req.assignmentId })
        if (req.pathAndQuery === '/denied') {
          throw new BrokerDenied('Explicit broker denial for /denied')
        }
        return fakeExchange(req)
      })

      const fake = new FakeBrowser({
        onNewContext: async () => {
          // Yield across microtasks/timers to expose any concurrent first-use race.
          await new Promise(resolve => setTimeout(resolve, 20))
        },
        onGoto: async (_page, url) => {
          inFlight += 1
          maxConcurrent = Math.max(maxConcurrent, inFlight)
          order.push(`start:${new URL(url).pathname}`)
          await new Promise(resolve => setTimeout(resolve, 25))
          order.push(`end:${new URL(url).pathname}`)
          inFlight -= 1
        },
      })

      const browser = new ScopedBrowser(broker, { launchBrowser: async () => fake.asPlaywright() })
      t.after(() => browser.close())

      const grant = makeLabGrant(origin, { tier: 2, allowLocalLab: false })
      const [res1, res2] = await Promise.all([
        browser.visitPages([{ origin, pathAndQuery: '/first', runId: 'run-serial', persona: 'admin', assignmentId: 'a-1' }], grant, AbortSignal.timeout(10_000)),
        browser.visitPages([{ origin, pathAndQuery: '/second', runId: 'run-serial', persona: 'admin', assignmentId: 'a-2' }], grant, AbortSignal.timeout(10_000)),
      ])

      assert.equal(browser.getPoolStats().contextsCreated, 1, 'concurrent first use must create exactly 1 BrowserContext')
      assert.equal(maxConcurrent, 1, 'per-runtime lease must serialize concurrent visits on the same context')
      assert.equal(res1[0]?.status, 200)
      assert.equal(res2[0]?.status, 200)
      assert.deepEqual(
        seenAssignments.sort((a, b) => a.path.localeCompare(b.path)),
        [
          { path: '/first', assignmentId: 'a-1' },
          { path: '/second', assignmentId: 'a-2' },
        ],
      )
      assert.equal(order[0]!.replace('start:', ''), order[1]!.replace('end:', ''), 'first leased visit must finish before second starts')
      assert.equal(browser.getRunActiveLeases('run-serial'), 0)

      // Crawl failure propagation: BrokerDenied on primary navigation must reject cleanly (never swallowed)
      // and release the lease so subsequent visits succeed.
      await assert.rejects(
        () => browser.visitPages(
          [{ origin, pathAndQuery: '/denied', runId: 'run-serial', persona: 'admin', assignmentId: 'a-fail' }],
          grant,
          AbortSignal.timeout(10_000),
        ),
        /Explicit broker denial for \/denied/,
      )
      assert.equal(browser.getRunActiveLeases('run-serial'), 0, 'failed visit must still release its runtime lease')

      const [recovered] = await browser.visitPages(
        [{ origin, pathAndQuery: '/after-error', runId: 'run-serial', persona: 'admin', assignmentId: 'a-ok' }],
        grant,
        AbortSignal.timeout(10_000),
      )
      assert.equal(recovered?.status, 200)
    })
  })

  // ---------------------------------------------------------------------------
  // 2. C-8: Host-minted isolated-world callback attestation
  // ---------------------------------------------------------------------------

  describe('WS-17 C-8: host-minted isolated-world callback attestation', () => {
    test('accepts valid host-minted exposeBinding nonce and rejects unattested title/global/marker/cross-origin sentinels', async (t: TestContext) => {
      const origin = 'https://xss-target.fixture.test'
      const canaryToken = 'kovo-canary-sentinel-42'

      // 1) Unattested page: forges title, DOM marker, DOM sink trace, wrong binding nonce, AND cross-origin frame call.
      const forgedNonce = mintExecutionAttestationNonce()
      const validNonce = mintExecutionAttestationNonce()
      assert.notEqual(forgedNonce, validNonce, 'host nonces must be random per probe')

      const forgedFake = new FakeBrowser({
        onGoto: (page) => {
          page.titleValue = canaryToken
          // Wrong nonce attempt -> rejected
          const wrong = page.invokeBinding(
            KOVO_EXECUTION_ATTESTATION_BINDING,
            { frame: { url: () => `${origin}/page` } },
            'forged-wrong-nonce-0000',
            'dom_xss:innerHTML',
          ) as { attested: boolean }
          assert.equal(wrong.attested, false)

          // Right nonce from cross-origin frame -> rejected
          const crossOrigin = page.invokeBinding(
            KOVO_EXECUTION_ATTESTATION_BINDING,
            { frame: { url: () => 'https://evil-iframe.fixture.test/embed' } },
            forgedNonce,
            'dom_xss:eval',
          ) as { attested: boolean }
          assert.equal(crossOrigin.attested, false)
        },
        snapshotOverride: () => ({
          domHtml: `<html><head><title>${canaryToken}</title></head><body><div data-kovo-canary="${canaryToken}"></div></body></html>`,
          sinkTraces: [{ sink: 'innerHTML', preview: canaryToken, containsCanary: true, timestamp: Date.now() }],
        }),
      })

      const browser1 = new ScopedBrowser(makeFakeBroker(), { launchBrowser: async () => forgedFake.asPlaywright() })
      t.after(() => browser1.close())
      const grant = makeLabGrant(origin, { tier: 2, allowLocalLab: false })

      const forgedVisit = await browser1.visitPage({
        origin,
        pathAndQuery: '/search?q=test',
        canaryToken,
        attestationNonce: forgedNonce,
        checkKind: 'dom_xss',
        enableSinkHook: true,
      }, grant, AbortSignal.timeout(10_000))

      assert.equal(forgedVisit.attestation?.verified, false)
      assert.equal(forgedVisit.attestation?.rejectedAttempts, 2)
      assert.equal(forgedVisit.canaryCheck.triggered, false, 'unattested title/marker/sink/wrong-nonce must NOT trigger canaryCheck')
      assert.equal(forgedVisit.canaryCheck.attested, false)
      assert.deepEqual(forgedVisit.attestedSinks, [], 'unattested visit must produce zero attestedSinks')

      // 2) Valid host-minted binding callback from the target origin -> verified!
      const validFake = new FakeBrowser({
        onGoto: (page) => {
          const res = page.invokeBinding(
            KOVO_EXECUTION_ATTESTATION_BINDING,
            { frame: { url: () => `${origin}/search?q=probe` } },
            validNonce,
            'dom_xss:eval',
          ) as { attested: boolean }
          assert.equal(res.attested, true)
        },
      })

      const browser2 = new ScopedBrowser(makeFakeBroker(), { launchBrowser: async () => validFake.asPlaywright() })
      t.after(() => browser2.close())

      const validVisit = await browser2.visitPage({
        origin,
        pathAndQuery: '/search?q=probe',
        canaryToken,
        attestationNonce: validNonce,
        checkKind: 'dom_xss',
      }, grant, AbortSignal.timeout(10_000))

      assert.equal(validVisit.attestation?.verified, true)
      assert.equal(validVisit.attestation?.callbackCount, 1)
      assert.equal(validVisit.attestation?.frameOrigin, origin)
      assert.equal(validVisit.canaryCheck.triggered, true)
      assert.equal(validVisit.canaryCheck.attested, true)
      assert.deepEqual(validVisit.attestedSinks, ['dom_xss:eval'])
    })

    test('buildVerifiedTraceSinks never maps unverified executedSentinels into trace.sinks, and runBrowserSession rotates nonces per step', async (t: TestContext) => {
      const attestor = createHostExecutionAttestor({ expectedOrigin: 'https://app.fixture.test' })

      // Before host binding verification: arbitrary sentinels / title / sink traces produce ZERO sinks.
      const unverifiedSinks = buildVerifiedTraceSinks({
        attestation: attestor.snapshot(),
        executedSentinels: ['alert:1', 'title:canary', `exec:${attestor.nonce}`],
        title: 'canary',
        domSinkTraces: [{ sink: 'innerHTML', preview: 'canary', containsCanary: true, timestamp: 1 }],
      })
      assert.deepEqual(unverifiedSinks, [], 'unverified attestation must never map sentinels into trace.sinks')

      // After valid host binding verification: only binding-attested tags and nonce-matched sentinels enter sinks.
      const call = attestor.handleBindingCall(
        { frame: { url: () => 'https://app.fixture.test/view' } },
        attestor.nonce,
        'binding:dom_exec',
      )
      assert.equal(call.attested, true)
      const verifiedSinks = buildVerifiedTraceSinks({
        attestation: attestor.snapshot(),
        executedSentinels: ['alert:unverified', 'console:spoof', `exec:${attestor.nonce}`],
      })
      assert.deepEqual(verifiedSinks, ['binding:dom_exec', 'sentinel:exec'])
      assert.ok(!verifiedSinks.some(s => s.includes('alert') || s.includes('console')))

      // Multi-step runBrowserSession with reusePage=true mints distinct nonces per step.
      const origin = 'https://session-xss.fixture.test'
      const nonceStep1 = mintExecutionAttestationNonce()
      const nonceStep2 = mintExecutionAttestationNonce()
      let stepIndex = 0
      const fake = new FakeBrowser({
        onGoto: (page) => {
          stepIndex += 1
          if (stepIndex === 2) {
            // Attempting to replay Step 1's nonce during Step 2 MUST be rejected!
            const replay = page.invokeBinding(
              KOVO_EXECUTION_ATTESTATION_BINDING,
              { frame: { url: () => `${origin}/probe` } },
              nonceStep1,
              'dom_xss:replay',
            ) as { attested: boolean }
            assert.equal(replay.attested, false, 'previous step nonce must not satisfy a subsequent step')
          }
        },
      })
      const browser = new ScopedBrowser(makeFakeBroker(), { launchBrowser: async () => fake.asPlaywright() })
      t.after(() => browser.close())
      const grant = makeLabGrant(origin, { tier: 2, allowLocalLab: false })

      const results = await browser.runBrowserSession([
        { id: 'c1', role: 'control', origin, pathAndQuery: '/control', attestationNonce: nonceStep1 },
        { id: 'p1', role: 'probe', origin, pathAndQuery: '/probe', reusePage: true, attestationNonce: nonceStep2 },
      ], grant, AbortSignal.timeout(10_000))

      assert.equal(results.length, 2)
      assert.equal(results[0]!.attestation?.nonce, nonceStep1)
      assert.equal(results[1]!.attestation?.nonce, nonceStep2)
      assert.equal(results[1]!.attestation?.verified, false)
      assert.equal(results[1]!.attestation?.rejectedAttempts, 1)
      assert.equal(results[1]!.canaryCheck.triggered, false)
    })
  })

  // ---------------------------------------------------------------------------
  // 3. H-8: SPA-compatible HttpOnly cookie & Authorization wire placeholder support
  // ---------------------------------------------------------------------------

  describe('WS-17 H-8: SPA-compatible HttpOnly cookie and Authorization wire placeholder substitution', () => {
    test('BrowserWirePlaceholderVault swaps HttpOnly cookies & Authorization strictly on allowlisted origins and preserves SPA JS tokens', () => {
      const allowedOrigin = 'https://spa.fixture.test'
      const offOrigin = 'https://offsite.fixture.test'
      const vault = new BrowserWirePlaceholderVault()

      const bundle: BrowserSessionBundle = {
        cookies: [
          {
            name: 'sid',
            value: 'real-httponly-session-secret-xyz',
            domain: 'spa.fixture.test',
            path: '/',
            secure: true,
            httpOnly: true,
          },
          {
            name: 'xsrf_sdk',
            value: 'client-readable-xsrf-token',
            domain: 'spa.fixture.test',
            path: '/',
            secure: true,
            httpOnly: false,
          },
        ],
        headers: {
          Authorization: 'Bearer real-wire-jwt-secret-abc',
        },
        localStorage: {
          spa_access_token: 'spa-rotatable-client-jwt',
        },
      }

      const prepared = vault.prepareSeedBundle(bundle, allowedOrigin, [allowedOrigin])
      const sidCookie = prepared.cookies.find(c => c.name === 'sid')!
      const xsrfCookie = prepared.cookies.find(c => c.name === 'xsrf_sdk')!

      assert.ok(sidCookie.value.startsWith(BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX), 'HttpOnly cookie must use opaque placeholder in browser')
      assert.notEqual(sidCookie.value, 'real-httponly-session-secret-xyz')
      assert.equal(xsrfCookie.value, 'client-readable-xsrf-token', 'non-HttpOnly SDK cookie must stay readable for SPA JS')

      const authPlaceholder = prepared.placeholderHeaders.authorization!
      assert.ok(authPlaceholder.startsWith(`Bearer ${BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX}`), 'Authorization header must use opaque placeholder preserving scheme')
      assert.ok(!authPlaceholder.includes('real-wire-jwt-secret-abc'))

      // Allowlisted origin -> real HttpOnly cookie and real Authorization header swapped on the wire!
      const onOriginHeaders = vault.substituteWireHeaders(new URL(`${allowedOrigin}/api/profile`), {
        cookie: `sid=${sidCookie.value}; xsrf_sdk=${xsrfCookie.value}`,
        authorization: authPlaceholder,
      })
      assert.equal(onOriginHeaders.cookie, 'sid=real-httponly-session-secret-xyz; xsrf_sdk=client-readable-xsrf-token')
      assert.equal(onOriginHeaders.authorization, 'Bearer real-wire-jwt-secret-abc')

      // Off-origin host -> real secrets NEVER swapped AND placeholders stripped fail-closed; non-HttpOnly preserved.
      const offOriginHeaders = vault.substituteWireHeaders(new URL(`${offOrigin}/collect`), {
        cookie: `sid=${sidCookie.value}; xsrf_sdk=${xsrfCookie.value}`,
        authorization: authPlaceholder,
        'x-exfil': `${sidCookie.value}|${authPlaceholder}`,
      })
      assert.equal(offOriginHeaders.cookie, 'xsrf_sdk=client-readable-xsrf-token')
      assert.equal(offOriginHeaders.authorization, undefined, 'off-origin placeholder Authorization must be stripped')
      assert.ok(!JSON.stringify(offOriginHeaders).includes('real-httponly-session-secret-xyz'))
      assert.ok(!JSON.stringify(offOriginHeaders).includes('real-wire-jwt-secret-abc'))
      assert.ok(!String(offOriginHeaders['x-exfil']).includes(sidCookie.value))

      // SPA-rotated client Authorization header (non-placeholder) passes through untouched!
      const rotatedHeaders = vault.substituteWireHeaders(new URL(`${allowedOrigin}/api/refresh`), {
        authorization: 'Bearer spa-rotated-fresh-jwt',
      })
      assert.equal(rotatedHeaders.authorization, 'Bearer spa-rotated-fresh-jwt')
    })

    test('loopback proxy swaps HttpOnly cookie & Authorization placeholders strictly for allowlisted origins end-to-end', async (t: TestContext) => {
      const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
      t.after(() => env[Symbol.dispose]())

      const allowedSrv = await startEchoServer(t)
      const offSrv = await startEchoServer(t)
      const allowedOrigin = `http://allowed.fixture.test:${allowedSrv.port}`
      const offOrigin = `http://off.fixture.test:${offSrv.port}`

      const captured: { proxyConfig: { server: string; username: string; password: string } | null } = {
        proxyConfig: null,
      }
      let hydratedCookies: Array<Record<string, unknown>> = []
      let hydratedExtraHeaders: Record<string, string> = {}
      let hydratedInitScripts: string[] = []
      let visitActive!: () => void
      const visitReady = new Promise<void>(r => { visitActive = r })
      let releaseVisit!: () => void
      const visitGate = new Promise<void>(r => { releaseVisit = r })

      const fake = new FakeBrowser({
        onNewContext: (ctx) => {
          captured.proxyConfig = ctx.options.proxy as { server: string; username: string; password: string }
        },
        onGoto: async (page) => {
          hydratedCookies = [...page.ctx.cookies]
          hydratedExtraHeaders = { ...page.ctx.extraHeaders }
          hydratedInitScripts = [...page.ctx.initScripts]
          visitActive()
          await visitGate
        },
      })

      const browser = new ScopedBrowser(makeFakeBroker(), {
        launchBrowser: async () => fake.asPlaywright(),
        proxyResolveHost: async () => ['127.0.0.1'],
      })
      t.after(() => browser.close())

      // Grant permits reading BOTH origins (simulating a multi-origin app scope), while the session
      // bundle is strictly scoped to `allowedOrigin` ONLY — so `offOrigin` must NEVER receive swapped secrets!
      const grant: Grant = {
        canRead: o => o === allowedOrigin || o === offOrigin,
        audit: () => undefined,
        allowLocalLab: true,
        tier: 2,
      }

      const bundle: BrowserSessionBundle = {
        cookies: [
          {
            name: 'session_id',
            value: 'wire-secret-httponly-token-777',
            domain: 'allowed.fixture.test',
            path: '/',
            secure: false,
            httpOnly: true,
          },
          {
            name: 'sdk_csrf',
            value: 'spa-readable-csrf-token-555',
            domain: 'allowed.fixture.test',
            path: '/',
            secure: false,
            httpOnly: false,
          },
        ],
        localStorage: {
          spa_token: 'spa-localstorage-token-333',
        },
        headers: {
          Authorization: 'Bearer wire-secret-bearer-token-999',
        },
      }

      const visitPromise = browser.visitPages(
        [{ origin: allowedOrigin, pathAndQuery: '/app', runId: 'run-h8', persona: 'admin', sessionBundle: bundle }],
        grant,
        AbortSignal.timeout(15_000),
      )
      await visitReady

      assert.ok(captured.proxyConfig, 'pooled context must receive per-context loopback proxy config')
      const proxyConfig = captured.proxyConfig!
      const sidInBrowser = hydratedCookies.find(c => c.name === 'session_id')
      const csrfInBrowser = hydratedCookies.find(c => c.name === 'sdk_csrf')
      assert.ok(sidInBrowser, 'HttpOnly cookie must be hydrated into context')
      assert.equal(sidInBrowser!.httpOnly, true)
      assert.ok(
        String(sidInBrowser!.value).startsWith(BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX),
        'browser context must hold opaque placeholder instead of raw HttpOnly cookie value',
      )
      assert.notEqual(sidInBrowser!.value, 'wire-secret-httponly-token-777')
      assert.equal(csrfInBrowser?.value, 'spa-readable-csrf-token-555', 'non-HttpOnly SDK cookie value must be preserved')
      assert.ok(
        hydratedInitScripts.join('\n').includes('spa-localstorage-token-333'),
        'localStorage SPA JS token must be preserved',
      )

      const authInBrowser = hydratedExtraHeaders.Authorization
      assert.ok(authInBrowser, 'Authorization placeholder must be attached to browser context')
      assert.ok(
        authInBrowser!.startsWith(`Bearer ${BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX}`),
        'browser context must hold opaque Authorization placeholder instead of raw Bearer secret',
      )
      assert.ok(!authInBrowser!.includes('wire-secret-bearer-token-999'))

      const proxyPort = Number(new URL(proxyConfig!.server).port)
      const proxyAuth = basicAuthHeader(proxyConfig!.username, proxyConfig!.password)

      // 1) Request through loopback proxy to allowlisted origin -> HttpOnly cookie & Authorization swapped on wire!
      const allowedRes = await sendProxyHttpRequest(proxyPort, `${allowedOrigin}/api/me`, {
        'proxy-authorization': proxyAuth,
        cookie: `session_id=${String(sidInBrowser!.value)}; sdk_csrf=spa-readable-csrf-token-555`,
        authorization: authInBrowser!,
      })
      assert.equal(allowedRes.status, 200)
      assert.equal(allowedSrv.received.length, 1)
      assert.equal(
        allowedSrv.received[0]!.headers.cookie,
        'session_id=wire-secret-httponly-token-777; sdk_csrf=spa-readable-csrf-token-555',
        'loopback proxy must substitute HttpOnly cookie placeholder with real value on allowlisted origin',
      )
      assert.equal(
        allowedSrv.received[0]!.headers.authorization,
        'Bearer wire-secret-bearer-token-999',
        'loopback proxy must substitute Authorization placeholder with real value on allowlisted origin',
      )

      // 2) Request through loopback proxy to off-origin host -> real secrets NEVER swapped and placeholders stripped!
      const offRes = await sendProxyHttpRequest(proxyPort, `${offOrigin}/api/leak`, {
        'proxy-authorization': proxyAuth,
        cookie: `session_id=${String(sidInBrowser!.value)}; sdk_csrf=spa-readable-csrf-token-555`,
        authorization: authInBrowser!,
      })
      assert.equal(offRes.status, 200)
      assert.equal(offSrv.received.length, 1)
      assert.equal(
        offSrv.received[0]!.headers.cookie,
        'sdk_csrf=spa-readable-csrf-token-555',
        'off-origin host must NEVER receive real HttpOnly secret or its placeholder',
      )
      assert.equal(
        offSrv.received[0]!.headers.authorization,
        undefined,
        'off-origin host must NEVER receive real Authorization secret or its placeholder',
      )
      assert.ok(!String(offSrv.received[0]!.headers.cookie ?? '').includes('wire-secret-httponly-token-777'))
      assert.ok(!String(offSrv.received[0]!.headers.cookie ?? '').includes(String(sidInBrowser!.value)))

      releaseVisit()
      const [visitRes] = await visitPromise
      assert.equal(visitRes?.status, 200)
    })
  })
})
