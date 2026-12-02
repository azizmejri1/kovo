/**
 * Regression tests for Architectural Move P1:
 * ProgramGraph-backed Stage-2 call graph + taint-qualified sink filtering.
 *
 * Strictly synthetic fixtures (zero benchmark literals).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'
import { analyzeSinkBackwardPaths, buildRepoCallGraph, inferProjectSecuritySpecDeterministic } from '../src/server/discovery/audit/semantic-audit.ts'
import type { WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'

function makeWorkspace(t: { after: (fn: () => void) => void }, repo: string, files: Record<string, string>): {
  reposDir: string
} {
  const root = mkdtempSync(join(tmpdir(), 'kovo-arch-p1-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const reposDir = join(root, 'repos')
  const repoRoot = join(reposDir, repo)
  for (const [rel, content] of Object.entries(files)) {
    const full = join(repoRoot, rel)
    mkdirSync(join(full, '..'), { recursive: true })
    writeFileSync(full, content, 'utf8')
  }
  return { reposDir }
}


function makeNoScriptSession(): { session: WorkerSession; runScriptCalls: () => number } {
  let calls = 0
  const session = {
    id: 'mock-p1-session',
    async runScript() {
      calls += 1
      throw new Error('runScript must not be called for Stage-2 call-graph extraction')
    },
    async close() {},
  } as unknown as WorkerSession
  return { session, runScriptCalls: () => calls }
}


describe('Move P1: ProgramGraph + taint-qualified Stage-2 filtering', () => {

  test('worker AST callGraph analyzer is never silently bypassed when staticSnapshot/ProgramGraph is present', async t => {
    const { reposDir } = makeWorkspace(t, 'acme/hybrid', {
      'src/app.ts': [
        "import express from 'express'",
        'const app = express()',
        "app.get('/api/items/:id', (req: any, res: any) => res.json(db.query('SELECT * FROM items WHERE id = ' + req.params.id)))",
      ].join('\n'),
    })
    const snapshot = buildStaticWorkspaceSnapshot(reposDir)
    const spec = inferProjectSecuritySpecDeterministic('acme/hybrid', {
      repo: 'acme/hybrid',
      filesScanned: 1,
      languages: ['typescript'],
      frameworks: ['express'],
      ormLibraries: [],
      authLibraries: [],
      snippets: [],
    }).spec

    let workerCallGraphCalls = 0
    let runScriptCalls = 0
    const workerSession = {
      id: 'worker-spy',
      async callGraph() {
        workerCallGraphCalls += 1
        return {
          filesScanned: 1,
          nodes: [
            { id: 'w-ep', file: 'src/extra.ts', line: 1, symbol: 'GET /api/worker-only', kind: 'entrypoint' as const, httpMethod: 'GET', routePath: '/api/worker-only', guards: [], sanitizers: [], calls: ['wSink'] },
            { id: 'w-sink', file: 'src/extra.ts', line: 5, symbol: 'wSink', kind: 'sink' as const, sinkKind: 'db_query' as const, guards: [], sanitizers: [], calls: [] },
          ],
          edges: [{ fromId: 'w-ep', toId: 'w-sink', file: 'src/extra.ts', line: 2 }],
          taintPaths: [],
        }
      },
      async runScript() {
        runScriptCalls += 1
        throw new Error('regex fallback script must never run')
      },
      async close() {},
    } as unknown as WorkerSession

    const cg = await buildRepoCallGraph(workerSession, 'acme/hybrid', spec, new AbortController().signal, snapshot)
    assert.equal(workerCallGraphCalls, 1, 'session.callGraph must be invoked even when staticSnapshot is present')
    assert.equal(runScriptCalls, 0)
    assert.equal(cg.analyzerSource, 'worker_analyzer')
    assert.ok(cg.nodes.some(n => n.id === 'w-ep'), 'worker AST nodes must be preserved')
    assert.ok(cg.nodes.some(n => n.routePath === '/api/items/:id'), 'ProgramGraph nodes must also be merged')
  })

  test('repos/languages without ProgramGraph or worker AST coverage return cleanly without regex noise', async t => {
    const { reposDir } = makeWorkspace(t, 'acme/php-only', {
      'public/index.php': [
        '<?php',
        'function getUser($pdo, $id) {',
        '  return $pdo->query("SELECT * FROM users WHERE id = 1");',
        '}',
      ].join('\n'),
    })
    const snapshot = buildStaticWorkspaceSnapshot(reposDir)
    const { session, runScriptCalls } = makeNoScriptSession()
    const spec = inferProjectSecuritySpecDeterministic('acme/php-only', {
      repo: 'acme/php-only',
      filesScanned: 1,
      languages: ['php'],
      frameworks: [],
      ormLibraries: [],
      authLibraries: [],
      snippets: [],
    }).spec

    const cg = await buildRepoCallGraph(session, 'acme/php-only', spec, new AbortController().signal, snapshot)
    assert.equal(runScriptCalls(), 0, 'must not invoke brittle regex runScript fallback for uncovered languages')
    assert.equal(cg.nodes.length, 0)
    assert.equal(cg.edges.length, 0)
    assert.equal(analyzeSinkBackwardPaths(cg, spec, { sourceByPath: snapshot.sourceByPath }).length, 0)
  })
})
