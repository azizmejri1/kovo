/**
 * Runtime <-> discovery compute seam: discovery submits sandboxed parsing through the core
 * `ComputePoolPort` (registered by the runtime pool facade) and owns its own worker entry, so no
 * runtime file imports discovery and no discovery file imports runtime or remediation.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import {
  runComputeTask,
  UntrustedComputeAbortedError,
} from '../src/server/core/ports/runtime-discovery.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const DISCOVERY_ENTRY = 'src/server/discovery/providers/phase0/untrusted-task-worker-entry.ts'

const RUNTIME_SIDE = [
  'src/server/parser-worker-entry.ts',
  ...readdirSync(join(REPO_ROOT, 'src/server/runtime/sandbox'))
    .filter(name => name.startsWith('untrusted-compute-pool'))
    .map(name => `src/server/runtime/sandbox/${name}`),
]
const DISCOVERY_SIDE = [
  'src/server/static-workspace-snapshot.ts',
  'src/server/discovery/providers/phase0-recon.ts',
  ...readdirSync(join(REPO_ROOT, 'src/server/discovery/providers/phase0'), { recursive: true })
    .map(String)
    .filter(name => name.endsWith('.ts'))
    .map(name => `src/server/discovery/providers/phase0/${name}`),
]
const DISCOVERY_FLAT_FILES = new Set([
  'src/server/static-workspace-snapshot.ts',
  'src/server/invariant-synthesizer.ts',
])

function importTargets(files: readonly string[]): Array<{ from: string; to: string }> {
  const config = loadResolverConfig(REPO_ROOT)
  return files.flatMap(from =>
    extractResolvedImports(from, config).flatMap(edge =>
      edge.resolved ? [{ from, to: edge.resolved }] : [],
    ),
  )
}

after(async () => {
  const { closeSharedUntrustedComputePool } =
    await import('../src/server/runtime/sandbox/untrusted-compute-pool.ts')
  await closeSharedUntrustedComputePool()
})

test('runtime compute files never import discovery; discovery compute files never import runtime or remediation', () => {
  const upward = importTargets(RUNTIME_SIDE).filter(
    e => e.to.startsWith('src/server/discovery/') || DISCOVERY_FLAT_FILES.has(e.to),
  )
  assert.deepEqual(upward, [])
  const sideways = importTargets(DISCOVERY_SIDE).filter(
    e => e.to.startsWith('src/server/runtime/') || e.to.startsWith('src/server/remediation/'),
  )
  assert.deepEqual(sideways, [])
})

test('an unregistered compute pool fails closed as an abort instead of degrading to an empty parse', async () => {
  await assert.rejects(
    runComputeTask(
      'extract_html',
      { html: '<a href="/x">x</a>', origin: 'https://app.test' },
      {},
      {
        lane: 'thread',
        workerEntry: DISCOVERY_ENTRY,
      },
    ),
    (err: unknown) =>
      err instanceof UntrustedComputeAbortedError &&
      /No untrusted compute pool registered/.test(err.message),
  )
})

test('the runtime pool serves discovery tasks from the discovery worker entry and refuses foreign entries', async () => {
  await import('../src/server/runtime/sandbox/untrusted-compute-pool.ts')
  const { extractHtmlLinksAndScriptsInWorker } =
    await import('../src/server/discovery/providers/phase0/untrusted-tasks.ts')
  const surface = await extractHtmlLinksAndScriptsInWorker(
    '<a href="/docs">d</a><a href="/logo.png?v=1">l</a><script src="/app.js"></script>',
    'https://app.test',
    { timeoutMs: 5_000 },
  )
  assert.deepEqual(surface.links, ['/docs'])
  assert.deepEqual(surface.scripts, ['/app.js'])

  for (const workerEntry of [
    'src/server/../../evil-worker-entry.ts',
    'worker/analyzers.ts',
    'src/server/store.ts',
  ]) {
    await assert.rejects(
      runComputeTask('extract_html', {}, {}, { lane: 'thread', workerEntry }),
      /Refusing untrusted compute worker entry/,
    )
  }
})
