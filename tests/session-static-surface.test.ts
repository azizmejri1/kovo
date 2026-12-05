/**
 * Run-session static surface: ONE static white-box pass per run (deployed workspace scope -> scoped route IR ->
 * AST Server Actions incl. source-only exports -> sink hypotheses), structured counts-only telemetry, and the held
 * repo static route projection every route-enrichment consumer reads instead of re-walking the workspace.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after, describe } from 'node:test'
import { enrichMatrixSweepRoutes } from '../src/server/engine/matrix-sweep-route-enrichment.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { staticRouteProjectionFor } from '../src/server/engine/static-route-projection.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import type { Run } from '../src/server/store.ts'

const ORIGIN = 'https://app.example.test'
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function fixture(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-session-surface-'))
  roots.push(root)
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  return root
}

const pkg = (name: string, dependencies: Record<string, string> = {}): string =>
  JSON.stringify({ name, dependencies })

/** Deployed Next.js app (Server Actions + an Express API) beside an undeployed Next.js docs app. */
const MONOREPO: Record<string, string> = {
  'package.json': JSON.stringify({ name: 'fx', private: true, workspaces: ['apps/*'] }),
  Dockerfile: 'FROM node:22\nCOPY apps/web ./apps/web\nCMD ["node","apps/web/server.js"]\n',
  'apps/web/package.json': pkg('@fx/web', { next: '15', react: '19', express: '4' }),
  'apps/web/app/projects/actions.ts':
    "'use server'\nexport async function archiveProject(projectId: string) {\n  return projectId\n}\n",
  'apps/web/app/projects/page.tsx':
    "import { archiveProject } from './actions'\nexport default function P() {\n  return archiveProject\n}\n",
  'apps/web/server.ts':
    "import express from 'express'\nconst app = express()\n" +
    "app.get('/api/projects/:id', (req, res) => res.json({}))\napp.listen(3000)\n",
  'apps/docs/package.json': pkg('@fx/docs', { next: '15', react: '19' }),
  'apps/docs/app/api/search/route.ts':
    'export async function GET() {\n  return Response.json({})\n}\n',
}

interface RecordedEvent {
  readonly kind: string
  readonly detail: Record<string, unknown>
}

function fakeGraph(signal = new AbortController().signal): {
  graph: LiveRunGraph
  events: RecordedEvent[]
} {
  const events: RecordedEvent[] = []
  const storage = {
    event: (_runId: string, kind: string, _message: string, detail: Record<string, unknown>) => {
      events.push({ kind, detail })
    },
  }
  return { graph: { signal, storage } as unknown as LiveRunGraph, events }
}

const RUN = { id: 'run_session_surface' } as Run

describe('session static surface', () => {
  test('one scoped pass: route IR + Server Actions stay inside the deployed app; counts-only telemetry', () => {
    const root = fixture(MONOREPO)
    const { graph, events } = fakeGraph()
    const surface = buildSessionStaticSurface({
      graph,
      run: RUN,
      assignmentId: 'asg_1',
      repoDir: root,
      approvedOrigins: [ORIGIN],
      livePaths: ['/api/projects/7'],
      runtimeServerActions: [],
    })
    try {
      assert.deepEqual(surface.workspaceScope?.allowedRelRoots, ['apps/web'])
      assert.ok(surface.routeIr.length > 0, 'route IR extracted')
      assert.ok(
        surface.routeIr.every(r => !r.sourceFile.startsWith('apps/docs/')),
        'zero route IR records from the undeployed sibling app',
      )
      assert.deepEqual(
        surface.serverActions.sourceOnly.map(a => a.symbol),
        ['archiveProject'],
        'the AST `use server` export is a source-only action (no live Next-Action id harvested)',
      )
      const kinds = events.map(e => e.kind)
      for (const kind of [
        'phase0.workspace_scope.resolved',
        'session.sink_compiler.hypotheses_bound',
        'session.static_surface.built',
      ])
        assert.equal(kinds.filter(k => k === kind).length, 1, `${kind} emitted exactly once`)
      const scope = events.find(e => e.kind === 'phase0.workspace_scope.resolved')!.detail
      assert.equal(scope.scoped, true)
      assert.equal(scope.source, 'run_session')
      assert.equal(scope.quarantinedApps, 1)
      const built = events.find(e => e.kind === 'session.static_surface.built')!.detail
      assert.equal(built.serverActionsSourceOnly, 1)
      assert.ok(Number(built.staticRoutes) >= 1, 'the repo static route projection is held')
      // Secret-free, counts-only telemetry: no repo paths or source text in any event detail.
      assert.ok(!JSON.stringify(events).includes('apps/'), 'no repo paths in telemetry')
      assert.equal(kinds.includes('session.advisory_stage.degraded'), false)
    } finally {
      surface.release()
    }
  })

  test('route enrichment reads the session-held projection (no re-walk) until the session releases it', () => {
    const root = fixture(MONOREPO)
    const { graph } = fakeGraph()
    const surface = buildSessionStaticSurface({
      graph,
      run: RUN,
      assignmentId: 'asg_2',
      repoDir: root,
      approvedOrigins: [ORIGIN],
      livePaths: [],
      runtimeServerActions: [],
    })
    const held = staticRouteProjectionFor(root)
    assert.equal(staticRouteProjectionFor(root), held, 'one projection per held repo')
    const enriched = enrichMatrixSweepRoutes({
      baseRoutes: [],
      primaryOrigin: ORIGIN,
      repoDir: root,
    })
    assert.ok(
      enriched.some(r => r.method === 'GET' && r.pathTemplate.startsWith('/api/projects/')),
      'held static routes reach the enrichment',
    )
    surface.release()
    surface.release()
    assert.notEqual(
      staticRouteProjectionFor(root),
      held,
      'released: an unheld repo is built on demand',
    )
  })

  test('black-box and aborted runs produce an empty surface with zero events', () => {
    const blackBox = fakeGraph()
    const empty = buildSessionStaticSurface({
      graph: blackBox.graph,
      run: RUN,
      assignmentId: 'asg_3',
      repoDir: null,
      approvedOrigins: [ORIGIN],
      livePaths: [],
      runtimeServerActions: [],
    })
    assert.equal(empty.workspaceScope, null)
    assert.equal(empty.routeIr.length + empty.sinkHypotheses.length + empty.obligations.length, 0)
    assert.equal(blackBox.events.length, 0)
    const controller = new AbortController()
    controller.abort()
    const aborted = fakeGraph(controller.signal)
    const none = buildSessionStaticSurface({
      graph: aborted.graph,
      run: RUN,
      assignmentId: 'asg_4',
      repoDir: fixture(MONOREPO),
      approvedOrigins: [ORIGIN],
      livePaths: [],
      runtimeServerActions: [],
    })
    assert.equal(none.routeIr.length, 0)
    assert.equal(aborted.events.length, 0)
  })
})
