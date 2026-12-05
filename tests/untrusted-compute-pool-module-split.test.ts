/**
 * `untrusted-compute-pool.ts` module split: the facade keeps re-exporting the exact same bindings
 * from its sub-modules, and the moved pool, parser, and repo-scan code still behaves the same
 * through the facade.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import * as facade from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import * as contract from '../src/server/runtime/sandbox/untrusted-compute-pool-contract.ts'
import * as core from '../src/server/runtime/sandbox/untrusted-compute-pool-core.ts'
import * as searchRepo from '../src/server/runtime/sandbox/untrusted-compute-pool-search-repo.ts'
import * as parsers from '../src/server/discovery/providers/phase0/surface-parsers.ts'

test('facade re-exports the identical sub-module bindings', () => {
  const modules: ReadonlyArray<Record<string, unknown>> = [contract, core, searchRepo]
  let reexported = 0
  for (const mod of modules) {
    for (const [name, value] of Object.entries(mod)) {
      if (!(name in facade)) continue
      assert.equal(
        (facade as Record<string, unknown>)[name],
        value,
        `facade.${name} must be the sub-module binding`,
      )
      reexported += 1
    }
  }
  assert.equal(reexported, 13)
  // The pure surface parsers moved to discovery (`phase0/surface-parsers.ts`); runtime no longer re-exports them.
  for (const name of Object.keys(parsers))
    assert.equal(name in facade, false, `facade must not re-export ${name}`)
  assert.equal(facade.UntrustedComputePool, core.UntrustedComputePool)
  assert.equal(facade.executeSearchRepoScan, searchRepo.executeSearchRepoScan)
  assert.equal(facade.DEFAULT_UNTRUSTED_MAX_QUEUE_SIZE, 64)
  assert.equal(facade.MAX_UNTRUSTED_PAYLOAD_BYTES_CAP, 32 * 1024 * 1024)
})

test('moved pool admission control rejects before any worker is spawned', async () => {
  const pool = new facade.UntrustedComputePool({ maxPayloadBytes: 1024 })
  await assert.rejects(
    pool.run('parse_json', 'x'.repeat(4096)),
    facade.UntrustedComputePayloadTooLargeError,
  )
  const aborted = new AbortController()
  aborted.abort()
  await assert.rejects(
    pool.run('parse_json', '{}', { signal: aborted.signal }),
    facade.UntrustedComputeAbortedError,
  )
  assert.equal(pool.stats().totalWorkers, 0)
  await pool.close()
  await assert.rejects(pool.run('parse_json', '{}'), facade.UntrustedComputeWorkerError)
  assert.equal(pool.stats().closed, true)
})

test('moved pure parsers keep their bounded behavior', () => {
  assert.deepEqual(parsers.parseJsonOrYaml('openapi: 3.0.0\npaths:\n  /a:\n    get: {}\n'), {
    openapi: '3.0.0',
    paths: { '/a': { get: {} } },
  })
  assert.equal(
    parsers.sanitizeSameOriginPath('#/admin/users', 'https://app.test'),
    '/#/admin/users',
  )
  assert.equal(parsers.sanitizeSameOriginPath('https://other.test/x', 'https://app.test'), null)
  const surface = parsers.extractHtmlLinksAndScripts(
    '<a href="/docs">d</a><a href="/logo.png">l</a><form method="post"><input name="q"></form>',
    'https://app.test',
  )
  assert.deepEqual(surface.links, ['/docs'])
  assert.equal(surface.forms[0]?.method, 'POST')
  assert.deepEqual(
    surface.inputs.map(i => i.name),
    ['q'],
  )
})

test('moved repo scanner keeps skip-list hygiene and match bounds', () => {
  const root = mkdtempSync(join(tmpdir(), 'ucp-split-'))
  try {
    mkdirSync(join(root, 'src'))
    mkdirSync(join(root, 'node_modules'))
    writeFileSync(join(root, 'src', 'a.ts'), 'const needle = 1\nconst other = 2\nneedle()\n')
    writeFileSync(join(root, 'node_modules', 'b.ts'), 'needle\n')
    writeFileSync(join(root, '.env'), 'needle=1\n')
    const result = facade.executeSearchRepoScan({
      realTarget: root,
      relPosix: '',
      query: 'needle',
      regex: false,
      caseSensitive: true,
      maxMatches: 1,
    })
    assert.equal(result.mode, 'literal')
    assert.equal(result.pathPrefix, '/repos')
    assert.deepEqual(result.matches, [
      { path: '/repos/src/a.ts', line: 1, text: 'const needle = 1' },
    ])
    assert.equal(result.truncated, true)
    assert.equal(result.truncationReason, 'max_matches')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
