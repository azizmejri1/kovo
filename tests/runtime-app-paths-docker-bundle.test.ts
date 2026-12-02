/**
 * Runtime app-path resolution under a Vite-bundled server (`build/server/assets/*.js`).
 *
 * Inside the production Docker image the server code runs from `/app/build/server/assets/*.js`, so
 * module-relative `new URL('../x', import.meta.url)` hops land on non-existent paths. These
 * behavioral tests simulate that bundle location and prove every critical runtime asset resolves
 * to an existing file via `resolveAppAsset`, that the `KOVO_APP_ROOT` override wins, that a real
 * worker round-trip and SDK read succeed from the simulated bundle URL, and that startup failures
 * are surfaced (never erased) by `verifyScript` and phase-0 graph extraction.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { resolveAppAsset, resolveAppRoot } from '../src/server/runtime/app-paths.ts'
import {
  UntrustedComputePool,
  closeSharedUntrustedComputePool,
} from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import { prepareVerifySdkMount, readVerifySdkFiles } from '../src/server/runtime/sandbox/worker-backend.ts'
import { readPtcClientSource } from '../src/server/runtime/tools/ptc-rpc.ts'
import { listSkills } from '../src/server/runtime/tools/skills.ts'
import { verifyScript } from '../src/server/verify/script/verify-runner.ts'
import { makeLabGrant, makeStore, setupApprovedRun, withEnv } from './v4-tier-helpers.ts'

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const bundleChunkUrl = pathToFileURL(join(repoRoot, 'build/server/assets/chunk-abc123.js')).href
const nestedBundleChunkUrl = pathToFileURL(join(repoRoot, 'build/server/assets/nested/deep/chunk-def456.js')).href

const CRITICAL_RUNTIME_ASSETS: ReadonlyArray<{ rel: string; kind: 'file' | 'dir' }> = [
  { rel: 'src/server/parser-worker-entry.ts', kind: 'file' },
  { rel: 'src/server/runtime/sandbox/untrusted-compute-pool.ts', kind: 'file' },
  { rel: 'worker/kovo_verify', kind: 'dir' },
  { rel: 'worker/kovo_verify/kovo_verify.ts', kind: 'file' },
  { rel: 'worker/ptc_client.ts', kind: 'file' },
  { rel: 'worker/analyzers.ts', kind: 'file' },
  { rel: 'src/skills', kind: 'dir' },
]

function withoutAppRootEnv<T>(fn: () => T): T {
  const prev = process.env.KOVO_APP_ROOT
  delete process.env.KOVO_APP_ROOT
  try {
    return fn()
  } finally {
    if (prev === undefined) delete process.env.KOVO_APP_ROOT
    else process.env.KOVO_APP_ROOT = prev
  }
}

describe('resolveAppAsset from a simulated Vite bundle chunk', () => {
  test('resolves the app root by walking up from build/server/assets', () => {
    withoutAppRootEnv(() => {
      assert.equal(resolveAppRoot(bundleChunkUrl), repoRoot)
      assert.equal(resolveAppRoot(nestedBundleChunkUrl), repoRoot)
      assert.equal(resolveAppRoot(), repoRoot)
    })
  })

  for (const asset of CRITICAL_RUNTIME_ASSETS) {
    test(`critical runtime asset exists: ${asset.rel}`, () => {
      withoutAppRootEnv(() => {
          const resolved = resolveAppAsset(asset.rel, bundleChunkUrl)
        assert.equal(resolved, join(repoRoot, asset.rel))
        assert.ok(existsSync(resolved), `${asset.rel} must exist when resolved from a bundle chunk`)
        const st = statSync(resolved)
        assert.equal(asset.kind === 'dir' ? st.isDirectory() : st.isFile(), true)
      })
    })
  }

  test('rejects absolute, NUL-bearing, empty, and root-escaping paths', () => {
    assert.throws(() => resolveAppAsset('../outside', bundleChunkUrl), /escapes the app root/)
    assert.throws(() => resolveAppAsset('worker/../../outside', bundleChunkUrl), /escapes the app root/)
    assert.throws(() => resolveAppAsset('/etc/passwd', bundleChunkUrl), /relative/)
    assert.throws(() => resolveAppAsset('src\0x', bundleChunkUrl), /NUL/)
    assert.throws(() => resolveAppAsset('  ', bundleChunkUrl), /non-empty/)
    // Inner `..` that stays inside the root is normalized, not rejected.
    assert.equal(resolveAppAsset('worker/../src/skills', bundleChunkUrl), join(repoRoot, 'src/skills'))
  })

  test('recognizes an app root by src/server + worker markers when package.json is absent', t => {
    const fakeRoot = mkdtempSync(join(tmpdir(), 'kovo-app-root-marker-'))
    t.after(() => rmSync(fakeRoot, { recursive: true, force: true }))
    mkdirSync(join(fakeRoot, 'src', 'server'), { recursive: true })
    mkdirSync(join(fakeRoot, 'worker', 'kovo_verify'), { recursive: true })
    mkdirSync(join(fakeRoot, 'build', 'server', 'assets'), { recursive: true })
    const chunk = pathToFileURL(join(fakeRoot, 'build/server/assets/chunk-zzz.js')).href
    withoutAppRootEnv(() => {
      assert.equal(resolveAppRoot(chunk), fakeRoot)
      assert.equal(resolveAppAsset('worker/kovo_verify', chunk), join(fakeRoot, 'worker/kovo_verify'))
    })
  })
})

describe('KOVO_APP_ROOT override', () => {
  test('an existing KOVO_APP_ROOT directory wins over the upward walk', async t => {
    const override = mkdtempSync(join(tmpdir(), 'kovo-app-root-env-'))
    t.after(() => rmSync(override, { recursive: true, force: true }))
    await withEnv({ KOVO_APP_ROOT: override }, () => {
      assert.equal(resolveAppRoot(bundleChunkUrl), override)
      assert.equal(resolveAppAsset('worker/kovo_verify', bundleChunkUrl), join(override, 'worker/kovo_verify'))
    })
  })

  test('a non-existent KOVO_APP_ROOT falls back to the upward walk', async () => {
    await withEnv({ KOVO_APP_ROOT: join(tmpdir(), 'kovo-app-root-does-not-exist-9f3c') }, () => {
      assert.equal(resolveAppRoot(bundleChunkUrl), repoRoot)
    })
  })
})

describe('runtime consumers succeed from the simulated bundle location', () => {
  test('parse_json round-trips through an UntrustedComputePool worker resolved from a bundle chunk', async t => {
    const workerEntry = withoutAppRootEnv(() => resolveAppAsset('src/server/parser-worker-entry.ts', bundleChunkUrl))
    const pool = new UntrustedComputePool({ isolation: 'thread', maxConcurrency: 1, workerEntry })
    t.after(() => pool.close())
    const parsed = await pool.run<{ ok: boolean; n: number }>('parse_json', { text: '{"ok":true,"n":3}' })
    assert.deepEqual(parsed, { ok: true, n: 3 })
  })

  test('default UntrustedComputePool (no explicit workerEntry) round-trips parse_json', async t => {
    const pool = new UntrustedComputePool({ isolation: 'thread', maxConcurrency: 1 })
    t.after(() => pool.close())
    assert.deepEqual(await pool.run('parse_json', { text: '[1,2]' }), [1, 2])
  })

  test('kovo_verify SDK files and PTC client load from bundle-resolved paths', async () => {
    const sdkDir = withoutAppRootEnv(() => resolveAppAsset('worker/kovo_verify', bundleChunkUrl))
    const files = readVerifySdkFiles(sdkDir)
    assert.ok(files.some(file => file.name === 'kovo_verify.ts' && file.content.length > 0))
    const mount = prepareVerifySdkMount(sdkDir)
    try {
      assert.ok(existsSync(join(mount.mountDir, 'kovo_verify.ts')))
    } finally {
      mount.cleanup()
    }
    const ptcPath = withoutAppRootEnv(() => resolveAppAsset('worker/ptc_client.ts', bundleChunkUrl))
    assert.ok(readPtcClientSource(ptcPath).length > 0)
  })

  test('default SDK/PTC/skills resolution works with KOVO_APP_ROOT pointing at the app root (Docker ENV)', async () => {
    await withEnv({ KOVO_APP_ROOT: repoRoot, KOVO_VERIFY_SDK_DIR: undefined, KOVO_PTC_CLIENT_PATH: undefined }, () => {
      assert.ok(readVerifySdkFiles().some(file => file.name === 'kovo_verify.ts'))
      assert.ok(readPtcClientSource().length > 0)
      assert.ok(listSkills().length > 0, 'skills directory must resolve to bundled markdown skills')
    })
  })
})

describe('startup failures are surfaced, not erased', () => {
  test('verifyScript preserves the attempt-start error in stderr and the verdict detail', async () => {
    const startupError = 'kovo_verify SDK files are unavailable on this host.'
    const verdict = await verifyScript({
      candidate: { name: 'candidate.ts', runtime: 'ts', code: 'export {}' },
      openAttempt: async () => { throw new Error(startupError) },
    })
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.attempts.length, 1)
    const attempt = verdict.attempts[0]!
    assert.equal(attempt.rejectedBy, 'execution')
    assert.ok(attempt.stderr && attempt.stderr.includes(startupError), 'stderr must carry the startup cause')
    assert.ok(attempt.failures.some(item => item.includes(startupError)))
    assert.ok(verdict.detail.includes(startupError), `verdict detail must name the cause: ${verdict.detail}`)
    assert.ok(verdict.stderrPreview?.includes(startupError))
  })

  test('verifyScript surfaces non-Error throws too', async () => {
    const verdict = await verifyScript({
      candidate: { name: 'candidate.ts', runtime: 'ts', code: 'export {}' },
      openAttempt: async () => { throw 'container launch refused' },
    })
    assert.ok(verdict.attempts[0]!.stderr?.includes('container launch refused'))
  })

  test('phase-0 emits phase0.graph_extraction_failed when worker entrypoints are missing', async t => {
    // Reproduce the bundled-image failure: the app root lacks the `.ts` worker entrypoints.
    const emptyRoot = mkdtempSync(join(tmpdir(), 'kovo-app-root-empty-'))
    const reposDir = mkdtempSync(join(tmpdir(), 'kovo-app-paths-repo-'))
    t.after(() => {
      rmSync(emptyRoot, { recursive: true, force: true })
      rmSync(reposDir, { recursive: true, force: true })
    })
    mkdirSync(join(reposDir, 'acme', 'svc'), { recursive: true })
    writeFileSync(join(reposDir, 'acme', 'svc', 'package.json'), JSON.stringify({ name: 'svc', dependencies: { express: '4' } }))
    writeFileSync(join(reposDir, 'acme', 'svc', 'routes.ts'), "const app = express()\napp.get('/items', listItems)\n")

    const { storage } = makeStore(t, 'kovo-app-paths-phase0-')
    const origin = 'https://svc.example.test'
    const setup = await setupApprovedRun(storage, { seeds: [origin] })
    await closeSharedUntrustedComputePool()
    t.after(() => closeSharedUntrustedComputePool())
    await withEnv({ KOVO_APP_ROOT: emptyRoot }, async () => {
      await runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 0,
        origins: [origin],
        reposDir,
        broker: new RequestBroker({ rejectUnauthorized: false }),
        grant: makeLabGrant(origin, { tier: 0 }),
        signal: AbortSignal.timeout(15_000),
      })
      await closeSharedUntrustedComputePool()
    })
    const events = storage.eventsAfter(setup.runId, 0, 500)
    const failed = events.filter(ev => ev.kind === 'phase0.graph_extraction_failed')
    assert.equal(failed.length, 1, 'graph extraction failure must be reported as a structured event')
    const detail = failed[0]!.detail as { reason?: string; regexFallback?: boolean }
    assert.ok(typeof detail.reason === 'string' && detail.reason.length > 0)
    assert.equal(detail.regexFallback, true)
    const slices = events.find(ev => ev.kind === 'phase0.code_slices')
    assert.ok(slices, 'code slice telemetry is still emitted')
    assert.equal((slices.detail as { graph_extraction_failed?: boolean }).graph_extraction_failed, true)
  })
})
