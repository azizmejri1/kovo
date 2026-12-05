/**
 * Composition-root contract (Council 15 C15-2A, blueprint G2/G3):
 *   1. `RunGraph` (core port) declares every required run service and has ZERO optional `?` members.
 *   2. The legacy dual paths are gone: `orchestration/v9-cutover-helper.ts`, the `V9LiveSeamHost` bag, and the
 *      `Object.assign(verifier, { credentialProvenance })` smuggling.
 *   3. `composeRun` builds ONE frozen graph per run: one credential-provenance store, a canary registry bound to the
 *      run id, one breaker / ledger / frontier descriptor, a once-only `FindingSink` slot, and fail-fast composition.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import ts from 'typescript'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ROOT = join(import.meta.dirname, '..')
const REQUIRED_SERVICES = [
  'config',
  'storage',
  'broker',
  'canaryRegistry',
  'credentialProvenance',
  'originBudgetBreaker',
  'frontierStore',
  'findingSink',
  'exchangeRecorder',
  'tenantCustodyLease',
  'scope',
  'trace',
]

function parse(rel: string): ts.SourceFile {
  return ts.createSourceFile(
    rel,
    readFileSync(join(ROOT, rel), 'utf8'),
    ts.ScriptTarget.Latest,
    false,
  )
}

function walk(node: ts.Node, visit: (n: ts.Node) => void): void {
  visit(node)
  ts.forEachChild(node, child => walk(child, visit))
}

function serverSources(dir = join(ROOT, 'src/server')): string[] {
  const out: string[] = []
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const abs = join(dir, ent.name)
    if (ent.isDirectory()) out.push(...serverSources(abs))
    else if (ent.name.endsWith('.ts') && !ent.name.endsWith('.d.ts'))
      out.push(abs.slice(ROOT.length + 1))
  }
  return out
}

test('RunGraph declares every required run service with zero optional members', () => {
  const members = new Map<string, boolean>()
  walk(parse('src/server/core/ports/run-graph.ts'), n => {
    if (!ts.isInterfaceDeclaration(n) || n.name.text !== 'RunGraph') return
    for (const m of n.members)
      if (m.name && ts.isIdentifier(m.name)) members.set(m.name.text, m.questionToken !== undefined)
  })
  assert.ok(members.size > 0, 'RunGraph interface found')
  assert.deepEqual(
    [...members].filter(([, optional]) => optional).map(([name]) => name),
    [],
    'RunGraph has 0 optional `?` members',
  )
  for (const name of REQUIRED_SERVICES)
    assert.equal(members.get(name), false, `RunGraph.${name} is a required member`)
})

test('legacy dual paths are deleted: cutover helper, V9LiveSeamHost, verifier credential smuggling', () => {
  assert.equal(
    existsSync(join(ROOT, 'src/server/orchestration/v9-cutover-helper.ts')),
    false,
    'v9-cutover-helper.ts is gone',
  )
  const hostRefs: string[] = []
  const smuggled: string[] = []
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, true)
  for (const rel of serverSources()) {
    scanner.setText(readFileSync(join(ROOT, rel), 'utf8'))
    for (let tok = scanner.scan(); tok !== ts.SyntaxKind.EndOfFileToken; tok = scanner.scan()) {
      if (tok === ts.SyntaxKind.Identifier && scanner.getTokenValue() === 'V9LiveSeamHost')
        hostRefs.push(rel)
    }
  }
  for (const rel of serverSources(join(ROOT, 'src/server/engine'))) {
    walk(parse(rel), n => {
      if (!ts.isCallExpression(n) || !ts.isPropertyAccessExpression(n.expression)) return
      const callee = n.expression
      if (
        !ts.isIdentifier(callee.expression) ||
        callee.expression.text !== 'Object' ||
        callee.name.text !== 'assign'
      )
        return
      for (const arg of n.arguments) {
        if (!ts.isObjectLiteralExpression(arg)) continue
        for (const p of arg.properties)
          if (p.name && ts.isIdentifier(p.name) && p.name.text === 'credentialProvenance')
            smuggled.push(rel)
      }
    })
  }
  assert.deepEqual(hostRefs, [], 'no V9LiveSeamHost references remain in src/server')
  assert.deepEqual(
    smuggled,
    [],
    'no Object.assign(..., { credentialProvenance }) smuggling remains',
  )
})

test('composeRun builds one frozen graph per run and fails fast instead of detaching', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-graph-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: ['https://app.example.test'],
    tier: 2,
  })
  const deps = {
    storage,
    broker: new RequestBroker(),
    personaAuth: new PersonaAuthManager(),
    canaryBroker: new CanaryBroker({ storage }),
    profiles: [],
    signal: new AbortController().signal,
    maxDurationMs: 60_000,
    permitted: () => true,
  }
  const graph = composeRun(deps, run)
  t.after(() => disposeRunScope(run.id))
  assert.ok(Object.isFrozen(graph), 'RunGraph is frozen')
  for (const name of REQUIRED_SERVICES)
    assert.notEqual(
      (graph as unknown as Record<string, unknown>)[name],
      undefined,
      `${name} composed`,
    )
  assert.equal(
    graph.canaryRegistry.runId,
    run.id,
    'canary registry bound to the run id (never detached)',
  )
  assert.equal(graph.frontierStore.runId, run.id)
  assert.equal(graph.frontierStore.db, storage.client, 'frontier persists on the run DB handle')
  assert.equal(graph.config.browserDiscovery, true)
  assert.equal(graph.backend, null, 'absent backend is an explicit null, not an optional field')
  assert.equal(graph.trace.get('seam.compose.run'), 1)
  assert.equal(graph.trace.get('seam.credprov.instances'), 1)
  assert.equal(graph.trace.get('seam.canary.detached'), 0)
  assert.notEqual(
    composeRun(deps, run).credentialProvenance,
    graph.credentialProvenance,
    'each composed run owns its own store',
  )
  assert.notEqual(
    composeRun(deps, run).tenantCustodyLease,
    graph.tenantCustodyLease,
    'each composed run owns its own tenant custody lease',
  )
  const fresh = await Promise.race([
    graph.tenantCustodyLease.acquire(['tenant-a']).then(release => (release(), true)),
    new Promise<boolean>(resolve => setImmediate(() => resolve(false))),
  ])
  assert.equal(fresh, true, 'a fresh run holds no tenant custody')

  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'graph', 'test')
  const sink = graph.findingSink.bind({ assignment, secrets: [] })
  assert.equal(graph.findingSink.bound, sink)
  assert.throws(
    () => graph.findingSink.bind({ assignment, secrets: [] }),
    /already bound/,
    'a second FindingSink fails fast',
  )

  let disposed = 0
  graph.scope.defer('probe', () => {
    disposed += 1
  })
  const report = await graph.scope.drainAndDispose()
  assert.deepEqual(
    { registered: report.registered, disposed: report.disposed, errors: report.errors.length },
    { registered: 1, disposed: 1, errors: 0 },
  )
  assert.equal(disposed, 1)
  assert.equal(graph.trace.get('seam.scope.disposed'), graph.trace.get('seam.scope.registered'))

  assert.throws(
    () => composeRun(deps, { ...run, id: '  ' }),
    /non-empty id/,
    'a blank run id never composes a detached graph',
  )
})
