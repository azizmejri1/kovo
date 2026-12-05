/**
 * Org-in-a-Box Layer-2 white-box static index (C21): the run session's single `SessionStaticSurface` built over the
 * seeded 16-repo AcmeCloud org reports counts-only multi-repo coverage on `session.static_surface.built`, and that
 * detail clears the Layer-2 white-box scorecard's `>= 3 repos` static-index bar (hermetic, $0, no Docker).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { after } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import type { Run } from '../src/server/store.ts'

const DIR = join(fileURLToPath(new URL('..', import.meta.url)), 'scripts', 'org-in-a-box')
interface SeedModule {
  ALL_REPOS: readonly string[]
  CODE_ONLY_REPOS: readonly string[]
  seedAcmeRepos(outDir: string, o?: { port?: number }): { totalFiles: number }
}
interface ScorecardModule {
  MIN_WB_REPOS: number
  whiteBoxCoverageCheck(inspect: unknown, llm: unknown): [string, boolean, string]
}
// Computed specifiers keep the zero-dependency `.mjs` modules out of the TS module graph (no allowJs needed).
const load = async <T>(file: string): Promise<T> =>
  (await import(pathToFileURL(join(DIR, file)).href)) as T
const seed = await load<SeedModule>('seed-acme-repos.mjs')
const card = await load<ScorecardModule>('whitebox-scorecard.mjs')

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

const HOSTS = ['portal', 'upload', 'edge-wall', 'tarpit', 'flaky-auth', 'api', 'billing', 'docs']

test('session.static_surface.built indexes >= 3 seeded org repos and clears the Layer-2 white-box bar', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-org-surface-'))
  roots.push(root)
  seed.seedAcmeRepos(root)
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const storage = {
    event: (_runId: string, kind: string, _message: string, detail: Record<string, unknown>) => {
      events.push({ kind, detail })
    },
  }
  const graph = { signal: new AbortController().signal, storage } as unknown as LiveRunGraph
  const surface = buildSessionStaticSurface({
    graph,
    run: { id: 'run_org_surface' } as Run,
    assignmentId: 'asg_org',
    repoDir: root,
    approvedOrigins: HOSTS.map(h => `http://${h}.acme.test:8080`),
    livePaths: [],
    runtimeServerActions: [],
  })
  try {
    const built = events.find(e => e.kind === 'session.static_surface.built')?.detail
    assert.ok(built, 'session.static_surface.built emitted')
    assert.equal(built.reposDetected, seed.ALL_REPOS.length, 'every mounted org repo detected')
    assert.ok(
      Number(built.reposIndexed) >= card.MIN_WB_REPOS,
      `reposIndexed=${String(built.reposIndexed)}`,
    )
    // Multi-repo starvation resistance: every route-bearing repo is indexed (only the code-only repos are not).
    assert.equal(built.reposIndexed, seed.ALL_REPOS.length - seed.CODE_ONLY_REPOS.length)
    // Counts-only telemetry: no repo names or paths leak into the event detail.
    const json = JSON.stringify(built)
    for (const repo of seed.ALL_REPOS)
      assert.ok(!json.includes(repo), `no repo name (${repo}) in telemetry`)
    // The driver's `inspect.staticSurface` projection of this detail passes the scorecard's static-index half.
    const inspect = {
      staticSurface: {
        reposIndexed: built.reposIndexed,
        reposDetected: built.reposDetected,
        routeIrRecords: built.routeIrRecords,
      },
      wbPlan: { packedFiles: 0 },
    }
    const llm = {
      byKind: { swarm: 1 },
      toolCalls: { read_source: 3 },
      swarmReposRead: ['portal-web', 'upload-svc', 'customer-hub'],
    }
    const [, pass, detail] = card.whiteBoxCoverageCheck(inspect, llm)
    assert.equal(pass, true, detail)
  } finally {
    surface.release()
  }
})

test('a single (non-org) repo mount reports one detected repo', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-org-surface-single-'))
  roots.push(root)
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const storage = {
    event: (_r: string, kind: string, _m: string, detail: Record<string, unknown>) =>
      events.push({ kind, detail }),
  }
  const surface = buildSessionStaticSurface({
    graph: { signal: new AbortController().signal, storage } as unknown as LiveRunGraph,
    run: { id: 'run_single' } as Run,
    assignmentId: 'asg_single',
    repoDir: root,
    approvedOrigins: [],
    livePaths: [],
    runtimeServerActions: [],
  })
  try {
    const built = events.find(e => e.kind === 'session.static_surface.built')?.detail
    assert.equal(built?.reposDetected, 1)
    assert.equal(built?.reposIndexed, 0, 'an empty repo indexes no routes')
  } finally {
    surface.release()
  }
})
