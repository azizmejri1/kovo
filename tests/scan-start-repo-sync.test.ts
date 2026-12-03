/**
 * REPO-SYNC-DESIGN (a): automatic bounded shallow re-sync of linked GitHub repos at scan start, with the
 * scanned HEAD SHA pinned on the run (`repo.scan_synced`) and graceful cached-clone fallback.
 * Hermetic: real temp Store + real `file://` bare origins (no network), injectable syncer for failure modes.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import { resyncProjectRepoInStore } from '../src/server/app/rpc/sources.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync.ts'
import {
  syncLinkedReposAtScanStart,
  type ScanStartResyncFn,
} from '../src/server/remediation/scan-start-repo-sync.ts'
import { Store } from '../src/server/store.ts'

function git(cwd: string, args: string[]): string {
  return execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}

interface Fixture {
  dir: string
  store: Store
  projectId: string
  runId: string
  patPath: string
  originRoot: string
  sourcePath: string
  barePath: string
}

function setup(t: test.TestContext): Fixture {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-scan-sync-'))
  const store = new Store(dir, { ftsMode: 'preview' })
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject(newProject.parse({
    requestId: randomUUID(),
    name: 'Scan Start Sync Project',
    seeds: ['https://app.example.test'],
  }))
  const run = store.createRun(newRun.parse({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Verify scan-start repo sync pins the scanned commit',
  }))
  const patPath = join(dir, 'test-github.pat')
  writeFileSync(patPath, 'github_pat_11TEST_SCAN_START_SYNC_0123456789\n', { mode: 0o600 })
  chmodSync(patPath, 0o600)

  const originRoot = join(dir, 'git-origin')
  const sourcePath = join(dir, 'src-acme-demo-app')
  const barePath = join(originRoot, 'acme', 'demo-app.git')
  mkdirSync(sourcePath, { recursive: true })
  mkdirSync(join(originRoot, 'acme'), { recursive: true })
  execFileSync('git', ['init', '-b', 'main', sourcePath], { stdio: 'ignore' })
  git(sourcePath, ['config', 'user.email', 'qa@example.test'])
  git(sourcePath, ['config', 'user.name', 'QA Bot'])
  writeFileSync(join(sourcePath, 'package.json'), JSON.stringify({ name: 'demo-app', dependencies: { express: '^4.19.0' } }))
  writeFileSync(join(sourcePath, 'openapi.yaml'), 'openapi: 3.1.0\ninfo:\n  title: Demo\n  version: 1.0.0\npaths: {}\n')
  git(sourcePath, ['add', '-A'])
  git(sourcePath, ['commit', '-m', 'initial'])
  execFileSync('git', ['clone', '--bare', sourcePath, barePath], { stdio: 'ignore' })
  return { dir, store, projectId: project.id, runId: run.id, patPath, originRoot, sourcePath, barePath }
}

function pushNewCommit(f: Fixture, file: string, content: string): string {
  writeFileSync(join(f.sourcePath, file), content)
  git(f.sourcePath, ['add', '-A'])
  git(f.sourcePath, ['commit', '-m', `update ${file}`])
  git(f.sourcePath, ['push', f.barePath, 'main'])
  return git(f.sourcePath, ['rev-parse', '--short', 'HEAD'])
}

function syncOptions(f: Fixture, originRoot = f.originRoot) {
  return { patPath: f.patPath, gitBaseUrl: `file://${originRoot}`, allowLocalFileProtocol: true }
}

function runEvents(f: Fixture, runId = f.runId): Array<{ kind: string; detail: Record<string, unknown> }> {
  const rows = f.store.client
    .prepare('SELECT kind, detail FROM events WHERE run_id = ? ORDER BY id')
    .all(runId) as Array<{ kind: string; detail: string }>
  return rows.map(r => ({ kind: r.kind, detail: JSON.parse(r.detail) as Record<string, unknown> }))
}

function newRunFor(f: Fixture): string {
  return f.store.createRun(newRun.parse({ requestId: randomUUID(), projectId: f.projectId, goal: 'Follow-up scan' })).id
}

/** Link the repo exactly as the link-time / manual Re-sync path does (real shallow clone). */
async function linkRepo(f: Fixture): Promise<string> {
  const linked = await resyncProjectRepoInStore(f.store, f.projectId, 'acme/demo-app', syncOptions(f))
  assert.ok(linked.commitSha)
  return linked.commitSha
}

function countingSyncer(impl?: ScanStartResyncFn): { fn: ScanStartResyncFn; calls: string[] } {
  const calls: string[] = []
  const fn: ScanStartResyncFn = async (projectId, fullName, opts) => {
    calls.push(fullName)
    if (impl) return impl(projectId, fullName, opts)
    return { fullName, commitSha: 'abc1234', defaultBranch: 'main', warnings: [], specsUnchanged: false }
  }
  return { fn, calls }
}

test('project with zero linked GitHub repos is a no-op (benchmark/local-lab mounts without a GitHub origin are ignored)', async t => {
  const f = setup(t)
  const syncer = countingSyncer()
  const none = await syncLinkedReposAtScanStart(f.store, { id: f.runId, projectId: f.projectId }, {
    resync: syncer.fn,
    hasCredential: () => true,
    env: {},
  })
  assert.equal(none.status, 'skipped_no_repos')

  // A benchmark-style white-box mount (no `.git`) must never be "re-synced" from GitHub.
  const benchDir = join(projectReposDir(f.dir, f.projectId), 'bench', 'forgecloud')
  mkdirSync(benchDir, { recursive: true })
  writeFileSync(join(benchDir, 'app.ts'), 'export const x = 1\n')
  const bench = await syncLinkedReposAtScanStart(f.store, { id: f.runId, projectId: f.projectId }, {
    resync: syncer.fn,
    hasCredential: () => true,
    env: {},
  })
  assert.equal(bench.status, 'skipped_no_repos')
  assert.equal(syncer.calls.length, 0)
  assert.deepEqual(runEvents(f).filter(e => e.kind.startsWith('repo.scan_')), [])
})

test('linked repo is shallow-synced at scan start and the exact refreshed HEAD SHA is pinned on the run', async t => {
  const f = setup(t)
  const initialSha = await linkRepo(f)
  const specsBefore = f.store.listProjectSpecs(f.projectId).map(s => s.name)
  assert.ok(specsBefore.some(n => n.startsWith('acme/demo-app:')), 'link-time sync imports repo-derived specs')

  // Upstream moves on after linking: the scan must refresh and pin the NEW commit, not the cached one.
  const newSha = pushNewCommit(f, 'schema.graphql', 'type Query { ping: String }\n')
  assert.notEqual(newSha, initialSha)
  f.store.upsertProjectSpecRaw(f.projectId, { name: 'acme/demo-app:removed-file.yaml', kind: 'openapi', content: 'openapi: 3.0.0\npaths: {}\n' })

  const out = await syncLinkedReposAtScanStart(f.store, { id: f.runId, projectId: f.projectId }, {
    syncOptions: syncOptions(f),
    env: {},
  })
  assert.equal(out.status, 'synced')
  assert.deepEqual(out.warnings, [])
  assert.equal(out.repos.length, 1)
  assert.equal(out.repos[0]!.fullName, 'acme/demo-app')
  assert.equal(out.repos[0]!.commitSha, newSha)
  assert.equal(out.repos[0]!.branch, 'main')
  assert.equal(out.repos[0]!.source, 'synced')
  assert.equal(out.repos[0]!.specsUnchanged, false)

  const pinned = runEvents(f).filter(e => e.kind === 'repo.scan_synced')
  assert.equal(pinned.length, 1)
  const pinnedRepos = pinned[0]!.detail.repos as Array<{ fullName: string; commitSha: string; warningsCount: number }>
  assert.deepEqual(pinnedRepos.map(r => [r.fullName, r.commitSha]), [['acme/demo-app', newSha]])
  assert.equal(typeof pinned[0]!.detail.elapsedMs, 'number')

  // SHA changed ⇒ stale repo-derived specs invalidated (same behavior as the manual Re-sync button).
  const specsAfter = f.store.listProjectSpecs(f.projectId).map(s => s.name)
  assert.equal(specsAfter.includes('acme/demo-app:removed-file.yaml'), false)

  // Resumes of the same run never re-sync; a new run with an unchanged HEAD skips spec re-extraction.
  const resumed = await syncLinkedReposAtScanStart(f.store, { id: f.runId, projectId: f.projectId }, { syncOptions: syncOptions(f), env: {} })
  assert.equal(resumed.status, 'already_recorded')
  f.store.upsertProjectSpecRaw(f.projectId, { name: 'acme/demo-app:operator-kept.yaml', kind: 'notes', content: 'kept' })
  const nextRun = newRunFor(f)
  const unchanged = await syncLinkedReposAtScanStart(f.store, { id: nextRun, projectId: f.projectId }, { syncOptions: syncOptions(f), env: {} })
  assert.equal(unchanged.repos[0]!.commitSha, newSha)
  assert.equal(unchanged.repos[0]!.specsUnchanged, true)
  assert.equal(f.store.listProjectSpecs(f.projectId).some(s => s.name === 'acme/demo-app:operator-kept.yaml'), true)
})

test('sync failure (offline origin / expired token / timeout) falls back to the cached clone with a warning and never throws', async t => {
  const f = setup(t)
  const cachedSha = await linkRepo(f)

  // Offline: origin unreachable through the real sync path.
  const offline = await syncLinkedReposAtScanStart(f.store, { id: f.runId, projectId: f.projectId }, {
    syncOptions: syncOptions(f, join(f.dir, 'offline-origin-does-not-exist')),
    env: {},
  })
  assert.equal(offline.status, 'synced')
  assert.equal(offline.warnings.length, 1)
  assert.equal(offline.warnings[0]!.fallbackCommitSha, cachedSha)
  assert.deepEqual(offline.repos.map(r => [r.fullName, r.commitSha, r.source]), [['acme/demo-app', cachedSha, 'cached']])
  const events = runEvents(f)
  const warning = events.find(e => e.kind === 'repo.scan_sync_warning')
  assert.ok(warning, 'repo.scan_sync_warning emitted')
  assert.equal(warning.detail.fullName, 'acme/demo-app')
  assert.equal(warning.detail.fallbackCommitSha, cachedSha)
  assert.equal(typeof warning.detail.reason, 'string')
  const pinned = events.find(e => e.kind === 'repo.scan_synced')
  assert.deepEqual((pinned?.detail.repos as Array<{ commitSha: string }>).map(r => r.commitSha), [cachedSha])
  assert.equal(events.findIndex(e => e.kind === 'repo.scan_sync_warning') < events.findIndex(e => e.kind === 'repo.scan_synced'), true)

  // Expired PAT: classified as auth, token never echoed.
  const expired = countingSyncer(async () => {
    throw new Error('GitHub access token has expired and cannot be refreshed automatically. Please sign in with GitHub again.')
  })
  const authOut = await syncLinkedReposAtScanStart(f.store, { id: newRunFor(f), projectId: f.projectId }, {
    resync: expired.fn, hasCredential: () => true, env: {},
  })
  assert.equal(expired.calls.length, 1)
  assert.equal(authOut.warnings[0]!.reasonCode, 'auth')
  assert.equal(authOut.warnings[0]!.fallbackCommitSha, cachedSha)

  // Hung GitHub: bounded by the per-repo timeout (the syncer honours the abort signal).
  const hung = countingSyncer((_p, _n, opts) => new Promise((_, reject) => {
    opts.signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true })
  }))
  const started = Date.now()
  const timeoutOut = await syncLinkedReposAtScanStart(f.store, { id: newRunFor(f), projectId: f.projectId }, {
    resync: hung.fn, hasCredential: () => true, env: {}, perRepoTimeoutMs: 80, totalTimeoutMs: 500,
  })
  assert.ok(Date.now() - started < 2_000, 'timeout bounds the scan-start sync')
  assert.equal(timeoutOut.warnings[0]!.reasonCode, 'timeout')
  assert.equal(timeoutOut.repos[0]!.commitSha, cachedSha)

  // Clock-skew guard: libuv's monotonic timer and Date.now() truncate to ms at different phases, so the
  // abort can land at 79ms wall-clock for an 80ms budget (observed as 'error' under CPU load). Freeze the
  // wall clock so it never "sees" the budget elapse: the abort signal alone must classify the timeout.
  const frozenNow = Date.now()
  const clock = t.mock.method(Date, 'now', () => frozenNow)
  const skewOut = await syncLinkedReposAtScanStart(f.store, { id: newRunFor(f), projectId: f.projectId }, {
    resync: hung.fn, hasCredential: () => true, env: {}, perRepoTimeoutMs: 80, totalTimeoutMs: 500,
  })
  clock.mock.restore()
  assert.equal(skewOut.warnings[0]!.reasonCode, 'timeout')
  assert.equal(skewOut.warnings[0]!.fallbackCommitSha, cachedSha)
  assert.equal(skewOut.repos[0]!.commitSha, cachedSha)

  // No credential at all: quiet notice, cached SHA still pinned, syncer never called.
  const noCred = countingSyncer()
  const noCredRun = newRunFor(f)
  const quiet = await syncLinkedReposAtScanStart(f.store, { id: noCredRun, projectId: f.projectId }, {
    resync: noCred.fn,
    syncOptions: { patPath: join(f.dir, 'missing.pat') },
    env: {},
  })
  assert.equal(quiet.status, 'skipped_no_credential')
  assert.equal(noCred.calls.length, 0)
  const notice = runEvents(f, noCredRun).find(e => e.kind === 'repo.scan_sync_notice')
  assert.deepEqual((notice?.detail.repos as Array<{ commitSha: string }>).map(r => r.commitSha), [cachedSha])
})

test('KOVO_SKIP_SCAN_REPO_SYNC=1 opts out cleanly', async t => {
  const f = setup(t)
  await linkRepo(f)
  const syncer = countingSyncer()
  const out = await syncLinkedReposAtScanStart(f.store, { id: f.runId, projectId: f.projectId }, {
    resync: syncer.fn,
    hasCredential: () => true,
    env: { KOVO_SKIP_SCAN_REPO_SYNC: '1' },
  })
  assert.equal(out.status, 'skipped_opt_out')
  assert.equal(syncer.calls.length, 0)
  assert.deepEqual(runEvents(f).filter(e => e.kind.startsWith('repo.scan_')), [])
})

test('run-level abort propagates instead of being reported as a sync warning', async t => {
  const f = setup(t)
  await linkRepo(f)
  const controller = new AbortController()
  const syncer = countingSyncer(async () => {
    controller.abort(new Error('run canceled'))
    throw new Error('aborted')
  })
  await assert.rejects(
    syncLinkedReposAtScanStart(f.store, { id: f.runId, projectId: f.projectId }, {
      resync: syncer.fn, hasCredential: () => true, env: {}, signal: controller.signal,
    }),
    /run canceled/,
  )
  assert.equal(runEvents(f).some(e => e.kind === 'repo.scan_sync_warning'), false)
})

test('unexpected failures (e.g. unusable workspace directory) fail open with a structured warning instead of crashing the scan', async t => {
  const f = setup(t)
  const broken = Object.create(f.store, { directory: { value: '' } }) as Store
  const out = await syncLinkedReposAtScanStart(broken, { id: f.runId, projectId: f.projectId }, { env: {} })
  assert.equal(out.status, 'failed_open')
  assert.equal(out.warnings[0]!.reasonCode, 'error')
  const warning = runEvents(f).find(e => e.kind === 'repo.scan_sync_warning')
  assert.equal(warning?.detail.fullName, null)
})
