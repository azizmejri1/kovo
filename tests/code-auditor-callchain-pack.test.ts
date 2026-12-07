/**
 * `read_call_chain` context pack (TS sink-graph reach, polyglot import-closure fallback, repo jail, byte budget) and the
 * off-event-loop `grep_source` scan on the `host-compute` worker lane.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { buildSinkCallGraph } from '../src/server/discovery/audit/sink-callgraph-binder.ts'
import {
  createPolyglotCodeGraph,
  type CodeGraphPort,
} from '../src/server/discovery/graph/code-graph-port.ts'
import { extractRouteGuardIR } from '../src/server/discovery/route-ir/index.ts'
import {
  executeReadCallChain,
  READ_CALL_CHAIN_TOOL,
  type ReadCallChainContext,
} from '../src/server/engine/code-auditor-callchain-pack.ts'
import { executeGrepSource, executeGrepSourceAsync } from '../src/server/engine/source-tools.ts'

const roots: string[] = []
after(async () => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
  const { closeSharedUntrustedComputePool } =
    await import('../src/server/runtime/sandbox/untrusted-compute-pool.ts')
  await closeSharedUntrustedComputePool()
})

function repo(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-callchain-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

type Pack = {
  ok: boolean
  errorCode?: string
  filesRead: string[]
  handler: { file: string; startLine: number; endLine: number; text: string; name: string }
  guards: Array<{ label: string; file: string; startLine: number; text: string }>
  callees?: Array<{
    name: string
    file: string
    hop: number
    startLine: number
    endLine: number
    text: string
    via?: string
    params?: Array<{ name: string; tainted: boolean }>
    args?: Array<{ pos: number; fromCallerParam: boolean }>
  }>
  callers?: Array<{ name: string; file: string; hop: number; via?: string }>
  siblingSignatures: Array<{ name: string; guards: string[]; route?: string }>
  graph: string
  truncated?: boolean
  totalBytes?: number
  shownBytes?: number
}
const run = (ctx: ReadCallChainContext, args: Record<string, unknown>): Pack =>
  JSON.parse(executeReadCallChain(ctx, args)) as Pack

const TS_REPO: Record<string, string> = {
  'package.json': '{ "name": "svc" }\n',
  'src/routes/admin.ts': [
    "import { Router } from 'express'",
    "import { requireAdmin } from '../middleware/auth'",
    "import { disableUser, listUsers } from '../services/user-service'",
    'const router = Router()',
    "router.post('/admin/users/:id/disable', requireAdmin, async (req, res) => {",
    '  const out = await disableUser(req.params.id)',
    '  res.json(out)',
    '})',
    "router.get('/admin/users', requireAdmin, async (req, res) => {",
    '  res.json(await listUsers())',
    '})',
    'export default router',
    '',
  ].join('\n'),
  'src/middleware/auth.ts': [
    'export function requireAdmin(req: any, res: any, next: () => void) {',
    "  if (req.user?.role !== 'admin') return res.status(403).end()",
    '  next()',
    '}',
    '',
  ].join('\n'),
  'src/services/user-service.ts': [
    "import { markDisabled, allUsers } from '../repo/user-repo'",
    'export async function disableUser(id: string) {',
    '  return markDisabled(id)',
    '}',
    'export async function listUsers() {',
    '  return allUsers()',
    '}',
    '',
  ].join('\n'),
  'src/repo/user-repo.ts': [
    'declare const db: { run(op: string, args: unknown[]): Promise<unknown> }',
    'export async function markDisabled(userId: string) {',
    "  return db.run('users.disable', [userId])",
    '}',
    'export async function allUsers() {',
    "  return db.run('users.list', [])",
    '}',
    '',
  ].join('\n'),
}

function tsContext(root: string, extra: Partial<ReadCallChainContext> = {}): ReadCallChainContext {
  const files = Object.entries(TS_REPO)
    .filter(([rel]) => rel.endsWith('.ts'))
    .map(([rel, text]) => ({ rel, text }))
  return {
    repoDir: root,
    sinkGraph: buildSinkCallGraph(root, files),
    codeGraph: createPolyglotCodeGraph(root),
    routeGuards: extractRouteGuardIR({ root }).records,
    ...extra,
  }
}

describe('read_call_chain context pack', () => {
  test('tool schema bounds depth to 1..4 and direction to callees / callers / both', () => {
    const schema = JSON.stringify(READ_CALL_CHAIN_TOOL.parameters)
    assert.equal(READ_CALL_CHAIN_TOOL.name, 'read_call_chain')
    for (const key of [
      'file',
      'line',
      'symbol',
      'direction',
      'depth',
      'callees',
      'callers',
      'both',
    ])
      assert.ok(schema.includes(key), key)
    assert.match(schema, /"maximum":4/)
  })

  test('TS route -> middleware guard -> service -> repo pack returns handler, guards, callees, siblings, filesRead', () => {
    const root = repo(TS_REPO)
    const pack = run(tsContext(root), { file: 'src/routes/admin.ts', line: 5, depth: 3 })
    assert.equal(pack.ok, true)
    assert.equal(pack.graph, 'sink-call-graph')
    assert.equal(pack.handler.file, 'src/routes/admin.ts')
    assert.ok(
      pack.handler.startLine <= 5 && pack.handler.endLine >= 7,
      JSON.stringify(pack.handler),
    )
    assert.match(pack.handler.text, /disableUser\(req\.params\.id\)/)
    const guard = pack.guards.find(g => g.label === 'requireAdmin')
    assert.ok(guard, JSON.stringify(pack.guards))
    assert.equal(guard.file, 'src/middleware/auth.ts')
    assert.match(guard.text, /403/)
    const svc = pack.callees!.find(c => c.name === 'disableUser')
    const repoFn = pack.callees!.find(c => c.name === 'markDisabled')
    assert.ok(svc && repoFn, JSON.stringify(pack.callees))
    assert.equal(svc.hop, 1)
    assert.equal(repoFn.hop, 2)
    assert.equal(svc.file, 'src/services/user-service.ts')
    assert.equal(repoFn.file, 'src/repo/user-repo.ts')
    assert.deepEqual(svc.params, [{ name: 'id', tainted: true }])
    assert.deepEqual(repoFn.params, [{ name: 'userId', tainted: true }])
    assert.ok(
      !pack.callees!.some(c => c.name === 'listUsers'),
      'sibling handler callees never leak into the pack',
    )
    const routes = pack.siblingSignatures.map(s => s.route).sort()
    assert.deepEqual(routes, ['GET /admin/users', 'POST /admin/users/:id/disable'])
    assert.ok(pack.siblingSignatures.every(s => s.guards.includes('requireAdmin')))
    assert.deepEqual(pack.filesRead, [
      'src/middleware/auth.ts',
      'src/repo/user-repo.ts',
      'src/routes/admin.ts',
      'src/services/user-service.ts',
    ])
  })

  test('callers direction walks back from a repo function to the service and route handler', () => {
    const root = repo(TS_REPO)
    const pack = run(tsContext(root), {
      file: 'src/repo/user-repo.ts',
      symbol: 'markDisabled',
      direction: 'callers',
      depth: 2,
    })
    assert.equal(pack.ok, true)
    assert.equal(pack.callees, undefined)
    const names = pack.callers!.map(c => `${c.hop}:${c.name}:${c.file}`)
    assert.ok(names.includes('1:disableUser:src/services/user-service.ts'), names.join(', '))
    assert.ok(
      pack.callers!.some(c => c.hop === 2 && c.file === 'src/routes/admin.ts'),
      names.join(', '),
    )
    assert.ok(pack.filesRead.includes('src/services/user-service.ts'))
  })

  test('Python import-closure fallback (no run graphs) returns valid decorator guard and callee slices', () => {
    const root = repo({
      'pyproject.toml': '[project]\nname = "svc"\n',
      'app/__init__.py': '',
      'app/auth.py': [
        'def login_required(fn):',
        '    def wrapper(*a, **k):',
        '        if not current_user():',
        '            abort(401)',
        '        return fn(*a, **k)',
        '    return wrapper',
        '',
      ].join('\n'),
      'app/routes.py': [
        'from app.services.users import load_profile',
        'from app.auth import login_required',
        '',
        "@app.get('/profile/<uid>')",
        '@login_required',
        'def profile(uid):',
        '    data = load_profile(uid)',
        '    return data',
        '',
        "@app.get('/health')",
        'def health():',
        "    return 'ok'",
        '',
      ].join('\n'),
      'app/services/__init__.py': '',
      'app/services/users.py':
        'from app.repo import fetch_user\n\ndef load_profile(uid):\n    row = fetch_user(uid)\n    return row\n',
      'app/repo.py': 'def fetch_user(uid):\n    return db.find(uid)\n',
      'app/unrelated/billing.py': 'def fetch_user(uid):\n    return None\n',
    })
    const pack = run({ repoDir: root }, { file: 'app/routes.py', symbol: 'profile', depth: 3 })
    assert.equal(pack.ok, true, JSON.stringify(pack))
    assert.equal(pack.graph, 'import-closure')
    assert.equal(pack.handler.startLine, 6)
    assert.equal(pack.handler.endLine, 8)
    const load = pack.callees!.find(c => c.name === 'load_profile')
    const fetch = pack.callees!.find(c => c.name === 'fetch_user')
    assert.ok(load && fetch, JSON.stringify(pack.callees))
    assert.equal(load.file, 'app/services/users.py')
    assert.equal(load.hop, 1)
    assert.equal(load.via, 'app/routes.py:7')
    assert.deepEqual(load.args, [{ pos: 0, text: 'uid', fromCallerParam: true }])
    assert.equal(
      fetch.file,
      'app/repo.py',
      'the import closure resolves the imported definition, not a same-named stranger',
    )
    assert.equal(fetch.hop, 2)
    assert.match(fetch.text, /db\.find/)
    assert.ok(
      pack.guards.some(g => g.label.includes('login_required') && g.file === 'app/auth.py'),
      JSON.stringify(pack.guards),
    )
    assert.ok(!pack.filesRead.includes('app/unrelated/billing.py'))
  })

  test('Go import-closure fallback resolves package-qualified callees and callers', () => {
    const root = repo({
      'go.mod': 'module example.com/shop\n',
      'handlers/orders.go': [
        'package handlers',
        '',
        'import (',
        '\t"net/http"',
        '\t"example.com/shop/store"',
        ')',
        '',
        'func GetOrder(w http.ResponseWriter, r *http.Request) {',
        '\tid := r.URL.Query().Get("id")',
        '\torder := store.LoadOrder(id)',
        '\twriteJSON(w, order)',
        '}',
        '',
      ].join('\n'),
      'store/orders.go': [
        'package store',
        '',
        'func LoadOrder(id string) *Order {',
        '\treturn queryOrder(id)',
        '}',
        '',
        'func queryOrder(id string) *Order {',
        '\treturn nil',
        '}',
        '',
      ].join('\n'),
    })
    const pack = run(
      { repoDir: root },
      { file: 'handlers/orders.go', line: 8, depth: 2, direction: 'both' },
    )
    assert.equal(pack.ok, true, JSON.stringify(pack))
    assert.equal(pack.handler.name, 'GetOrder')
    assert.deepEqual(
      pack.callees!.map(c => `${c.hop}:${c.name}:${c.file}`),
      ['1:LoadOrder:store/orders.go', '2:queryOrder:store/orders.go'],
    )
    assert.equal(pack.callees![0]!.startLine, 3)
    assert.equal(pack.callees![0]!.endLine, 5)
    const back = run(
      { repoDir: root },
      { file: 'store/orders.go', symbol: 'LoadOrder', direction: 'callers', depth: 1 },
    )
    assert.deepEqual(
      back.callers!.map(c => `${c.name}:${c.file}`),
      ['GetOrder:handlers/orders.go'],
    )
    assert.deepEqual(back.filesRead, ['handlers/orders.go', 'store/orders.go'])
  })

  test('repo jail: traversal, absolute, symlink escapes and secret paths are rejected; escaping graph hits are dropped', () => {
    const outside = repo({ 'secret.ts': 'export function leaked() {\n  return 1\n}\n' })
    const root = repo({
      ...TS_REPO,
      '.env.production': 'TOKEN=redacted\n',
      'src/uses-outside.ts': 'export function caller() {\n  return leaked()\n}\n',
    })
    symlinkSync(join(outside, 'secret.ts'), join(root, 'src/linked.ts'))
    const codes = ['../etc/passwd', '/etc/passwd', 'src/linked.ts', '.env.production'].map(
      file => run({ repoDir: root }, { file, line: 1 }).errorCode,
    )
    assert.deepEqual(codes, [
      'PATH_TRAVERSAL',
      'PATH_OUTSIDE_REPO',
      'SYMLINK_ESCAPE',
      'SECRET_PATH',
    ])
    const hostile: CodeGraphPort = {
      findDefinitions: symbol =>
        symbol === 'leaked'
          ? [
              {
                symbol,
                kind: 'function',
                language: 'typescript',
                file: '../' + outside.split('/').at(-1) + '/secret.ts',
                line: 1,
              },
            ]
          : [],
      findCallers: () => [],
      resolveRouteHandler: () => [],
      traceMiddlewareChain: () => [],
      stats: () => ({ filesIndexed: 0, symbolsIndexed: 0, languages: [], truncated: false }),
    }
    const pack = run(
      { repoDir: root, codeGraph: hostile },
      { file: 'src/uses-outside.ts', symbol: 'caller' },
    )
    assert.equal(pack.ok, true)
    assert.deepEqual(pack.callees, [])
    assert.deepEqual(pack.filesRead, ['src/uses-outside.ts'])
    assert.ok(
      !executeReadCallChain(
        { repoDir: root, codeGraph: hostile },
        { file: 'src/uses-outside.ts', symbol: 'caller' },
      ).includes('return 1'),
    )
  })

  test('fitPagedToolResult enforces the tool-result byte budget with structured truncation metadata', () => {
    const body = (): string =>
      Array.from({ length: 30 }, (_, j) => `  const x${j} = '${'y'.repeat(60)}'`).join('\n')
    const steps = Array.from({ length: 12 }, (_, i) => {
      return `export async function step${i}(id: string) {\n${body()}\n  return id\n}\n`
    })
    const imports = steps.map((_, i) => `import { step${i} } from './s${i}'`).join('\n')
    const calls = steps.map((_, i) => `  const v${i} = await step${i}(id)`).join('\n')
    const handlerText = `${imports}\nexport async function handler(id: string) {\n${calls}\n}\n`
    const sources = {
      'src/h.ts': handlerText,
      ...Object.fromEntries(steps.map((s, i) => [`src/s${i}.ts`, s])),
    }
    const root = repo(sources)
    const files = Object.entries(sources).map(([rel, text]) => ({ rel, text }))
    const ctx: ReadCallChainContext = {
      repoDir: root,
      sinkGraph: buildSinkCallGraph(root, files),
      toolResultBytes: 6000,
    }
    const full = run(
      { ...ctx, toolResultBytes: 64_000 },
      { file: 'src/h.ts', symbol: 'handler', depth: 1 },
    )
    assert.ok(full.callees!.length >= 8, `${full.callees!.length}`)
    const raw = executeReadCallChain(ctx, { file: 'src/h.ts', symbol: 'handler', depth: 1 })
    const pack = JSON.parse(raw) as Pack
    assert.ok(Buffer.byteLength(raw, 'utf8') <= 6000, `${Buffer.byteLength(raw, 'utf8')} bytes`)
    assert.equal(pack.truncated, true)
    assert.ok(pack.shownBytes! <= 6000 && pack.totalBytes! > pack.shownBytes!)
    assert.ok(pack.callees!.length < full.callees!.length)
    assert.deepEqual(
      pack.filesRead,
      ['src/h.ts', ...pack.callees!.map(c => c.file)].sort(),
      'filesRead lists exactly the returned files',
    )
  })
})

describe('grep_source off the event loop (host-compute lane)', () => {
  const grepRepo = (): string =>
    repo(
      Object.fromEntries(
        Array.from({ length: 400 }, (_, i) => [
          `pkg${i % 8}/routes/r${i}.ts`,
          `export const r${i} = 1\n// needle-${i % 3}\nconst NeedleCase = ${i}\n`,
        ]),
      ),
    )

  test('without a registered compute pool the bounded in-process scan answers identically', async () => {
    const root = grepRepo()
    const args = { query: 'needle-1', pageSize: 10 }
    assert.equal(await executeGrepSourceAsync(root, args), executeGrepSource(root, args))
  })

  test('literal scans run on the worker lane without blocking the event loop and match the sync result', async () => {
    await import('../src/server/runtime/sandbox/untrusted-compute-pool.ts')
    const root = grepRepo()
    let ticks = 0
    const ticker = setInterval(() => {
      ticks += 1
    }, 1)
    try {
      const args = { query: 'needle-2', pageSize: 7, cursor: 'grep:3' }
      const viaWorker = await executeGrepSourceAsync(root, args, { toolResultBytes: 4096 })
      assert.ok(ticks > 0, 'the host event loop kept turning while the worker scanned')
      assert.equal(viaWorker, executeGrepSource(root, args, { toolResultBytes: 4096 }))
      const parsed = JSON.parse(viaWorker) as {
        matches: string[]
        totalMatches: number
        filesScanned: number
        nextCursor: string
      }
      assert.equal(parsed.filesScanned, 400)
      assert.equal(parsed.totalMatches, 133)
      assert.equal(parsed.matches.length, 7)
      assert.equal(parsed.nextCursor, 'grep:10')
      const regexArgs = { query: 'needlecase = 1\\d\\b', regex: true }
      assert.equal(
        await executeGrepSourceAsync(root, regexArgs),
        executeGrepSource(root, regexArgs),
      )
      const escapes = JSON.parse(
        await executeGrepSourceAsync(root, { query: 'x', pathPrefix: '../' }),
      ) as { errorCode: string }
      assert.equal(escapes.errorCode, 'PATH_TRAVERSAL')
    } finally {
      clearInterval(ticker)
    }
  })

  test('concurrent auditors share the lane: 6 parallel scans all complete with identical results', async () => {
    const root = grepRepo()
    const args = { query: 'needle-0', pageSize: 5 }
    const expected = executeGrepSource(root, args)
    const results = await Promise.all(
      Array.from({ length: 6 }, () => executeGrepSourceAsync(root, args)),
    )
    for (const r of results) assert.equal(r, expected)
  })

  test('an aborted signal surfaces a structured ABORTED tool error', async () => {
    const root = grepRepo()
    const ac = new AbortController()
    ac.abort()
    const out = JSON.parse(
      await executeGrepSourceAsync(root, { query: 'needle' }, { signal: ac.signal }),
    ) as { ok: boolean; errorCode: string }
    assert.deepEqual([out.ok, out.errorCode], [false, 'ABORTED'])
  })
})
