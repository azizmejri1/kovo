/**
 * Stream 15 — sandboxed `repo_bash` over the read-only `/repos` worker mount.
 *
 *  1. One lazily opened worker session is shared by every call (concurrent first calls coalesce), recovers after a
 *     mid-command session failure, and `close()` is idempotent and tears down a session that finishes opening late.
 *  2. `cwd` must stay a relative path inside /repos (absolute, traversal, NUL, backslash, and overlong input are
 *     rejected before any container starts); valid paths are POSIX single-quoted.
 *  3. Timeouts clamp to [1s, 30s] and combined output caps at 16 KiB.
 *  4. Only `LinuxWorkerBackend` gets the tool; `local-jq` / fake backends do not, and unwired runs never list it.
 *  5. The sharded white-box auditor runs `repo_bash` follow-ups with paired tool-call / tool-result history.
 *  6. The Option 7 investigator runs `repo_bash`, counts it, and charges the per-asset source budget.
 *  7. `maybeRunV9Option7Engine` forwards `repoBash` and ALWAYS awaits `closeRepoBash()`, even when the run throws.
 *
 * Hermetic: fake worker sessions + scripted turn drivers; zero Docker, zero network, zero LLM.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { LinuxWorkerBackend, type WorkerBackend, type WorkerResult, type WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { LocalJqBackend } from '../scripts/benchmark-backend.ts'
import { maybeRunV9Option7Engine, runOption7V9Engine, type V9Option7ExecutionSeam } from '../src/server/v9/index.ts'
import type { Option7TurnRecord } from '../src/server/v9/live-transcript-writer.ts'
import { OPTION7_PI_TOOLS } from '../src/server/v9/live-turn-driver.ts'
import type { InvestigatorAction, Option7TurnDriver, Option7TurnRequest } from '../src/server/v9/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import {
  buildV9LiveRepoBashAndBrowserSeam, capRepoBashOutput, clampRepoBashTimeoutMs, createWorkerRepoBashHandle, formatRepoBashToolResult,
  isRepoBashSupportedBackend, REPO_BASH_MAX_OUTPUT_BYTES, REPO_BASH_TRUNCATION_MARKER, resolveRepoBashCwd, shellSingleQuote,
  type RepoBashExecutor, type RepoBashRequest, type RepoBashResult,
} from '../src/server/v9/repo-bash.ts'
import { MAX_SOURCE_CALLS_PER_ASSET } from '../src/server/v9/source-call-budgets.ts'
import { runWhiteBoxPipeline } from '../src/server/v9/whitebox-pipeline.ts'
import { PLANNER_TOOL_NAME } from '../src/server/v9/whitebox-plan-json.ts'

interface ExecCall { readonly command: string; readonly timeoutMs: number | undefined }

/** Fake worker backend: counts opens, records exec calls, optionally delays opens or fails one exec. */
function makeFakeBackend(opts: { openDelayMs?: number; failExecOnce?: boolean; stdout?: (command: string) => string } = {}) {
  const state = { opens: 0, closes: 0, execs: [] as ExecCall[], openOptions: [] as unknown[], failNext: opts.failExecOnce === true }
  const backend = {
    run: async () => { throw new Error('not used') },
    verifyStaticAst: async () => { throw new Error('not used') },
    openSession: async (assignmentId: string, _signal: AbortSignal, options?: unknown): Promise<WorkerSession> => {
      assert.equal(assignmentId, 'v9-repo-bash')
      state.opens += 1
      state.openOptions.push(options)
      if (opts.openDelayMs) await new Promise(resolve => setTimeout(resolve, opts.openDelayMs))
      let sessionClosed = false
      return {
        exec: async (command: string, _outputs: string[], _sig: AbortSignal, timeoutMs?: number): Promise<WorkerResult> => {
          if (sessionClosed) throw new Error('Worker session is closed.')
          state.execs.push({ command, timeoutMs })
          if (state.failNext) { state.failNext = false; sessionClosed = true; throw new Error('Worker session exited unexpectedly.') }
          return { exitCode: 0, stdout: opts.stdout ? opts.stdout(command) : 'ok\n', stderr: '', outputs: {} }
        },
        close: async () => { if (!sessionClosed) { sessionClosed = true; state.closes += 1 } },
      } as unknown as WorkerSession
    },
  } as unknown as WorkerBackend
  return { backend, state }
}

function put(root: string, rel: string, body: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, body, 'utf8')
}

test('1: lazy single-session reuse, concurrent open coalescing, crash recovery, and idempotent close', async () => {
  const { backend, state } = makeFakeBackend({ openDelayMs: 20, failExecOnce: false })
  const handle = createWorkerRepoBashHandle({ backend, reposDir: '/tmp/fake-repos', runId: 'run_rb_1' })
  assert.equal(state.opens, 0, 'building the handle starts no container')
  const results = await Promise.all([1, 2, 3, 4, 5].map(i => handle.exec({ command: `echo ${i}` })))
  assert.ok(results.every(r => r.ok && r.exitCode === 0))
  assert.equal(state.opens, 1, 'parallel first calls coalesce onto ONE openSession')
  assert.deepEqual(state.openOptions[0], { reposDir: '/tmp/fake-repos', runId: 'run_rb_1' })
  await handle.exec({ command: 'echo again' })
  assert.equal(state.opens, 1, 'later calls reuse the warm session')
  await handle.close()
  await handle.close()
  assert.equal(state.closes, 1, 'close is idempotent and closes the session exactly once')
  const afterClose = await handle.exec({ command: 'echo late' })
  assert.equal(afterClose.ok, false)
  assert.equal(afterClose.error, 'repo_bash_closed')
  assert.equal(state.opens, 1, 'a closed handle never reopens a container')

  // Mid-command session failure: the dead session is dropped and the next call reopens a fresh one.
  const crashy = makeFakeBackend({ failExecOnce: true })
  const errors: string[] = []
  const h2 = createWorkerRepoBashHandle({ backend: crashy.backend, reposDir: '/tmp/r', runId: 'run_rb_1b', onError: m => errors.push(m) })
  const failed = await h2.exec({ command: 'rg foo' })
  assert.equal(failed.ok, false)
  assert.match(failed.error ?? '', /^session_error: Worker session exited unexpectedly/)
  assert.equal(errors.length, 1, 'session failures reach the diagnostic sink')
  const recovered = await h2.exec({ command: 'rg foo' })
  assert.equal(recovered.ok, true)
  assert.equal(crashy.state.opens, 2, 'recovery reopens exactly one new session')
  await h2.close()

  // close() racing an in-flight open: the late session is torn down, never leaked.
  const slow = makeFakeBackend({ openDelayMs: 30 })
  const h3 = createWorkerRepoBashHandle({ backend: slow.backend, reposDir: '/tmp/r', runId: 'run_rb_1c' })
  const pending = h3.exec({ command: 'ls' })
  await new Promise(resolve => setTimeout(resolve, 5))
  await h3.close()
  const raced = await pending
  assert.equal(raced.ok, false)
  assert.equal(raced.error, 'repo_bash_closed')
  assert.equal(slow.state.opens, 1)
  assert.equal(slow.state.closes, 1, 'session that finished opening after close() is closed')
  assert.equal(slow.state.execs.length, 0)
})

test('2: cwd must be relative inside /repos; valid paths are POSIX single-quoted; commands are validated', async () => {
  for (const bad of ['/etc', '../x', 'a/../../b', 'a/..', 'a\\b', 'a\0b', 'x'.repeat(257)]) {
    assert.equal(resolveRepoBashCwd(bad), null, `cwd ${JSON.stringify(bad.slice(0, 20))} must be rejected`)
  }
  assert.equal(resolveRepoBashCwd(undefined), '/repos')
  assert.equal(resolveRepoBashCwd(''), '/repos')
  assert.equal(resolveRepoBashCwd('./packages//api/'), '/repos/packages/api')
  assert.equal(shellSingleQuote("it's"), `'it'\\''s'`)

  const { backend, state } = makeFakeBackend()
  const handle = createWorkerRepoBashHandle({ backend, reposDir: '/tmp/r', runId: 'run_rb_2', defaultCwd: 'apps/web' })
  const rejected = await handle.exec({ command: 'ls', cwd: '../../etc' })
  assert.deepEqual(rejected, { ok: false, exitCode: 2, stdout: '', stderr: '', truncated: false, timedOut: false, error: 'invalid_cwd: must be a relative path inside /repos' })
  assert.equal((await handle.exec({ command: 'ls', cwd: '/repos' })).error, 'invalid_cwd: must be a relative path inside /repos')
  assert.equal((await handle.exec({ command: '   ' })).error, 'invalid_command')
  assert.equal((await handle.exec({ command: 'x'.repeat(8_001) })).error, 'invalid_command')
  assert.equal(state.opens, 0, 'invalid requests never start a container')

  await handle.exec({ command: 'rg -n UseGuards | head -5' })
  await handle.exec({ command: 'ls', cwd: "pkg/it's here" })
  assert.equal(state.execs[0]!.command, `cd '/repos/apps/web' && {\nrg -n UseGuards | head -5\n}`, 'default cwd is applied and quoted')
  assert.equal(state.execs[1]!.command, `cd '/repos/pkg/it'\\''s here' && {\nls\n}`, 'single quotes in cwd are escaped')
  await handle.close()
})

test('3: timeouts clamp to [1s, 30s] and combined output caps at 16 KiB', async () => {
  assert.equal(clampRepoBashTimeoutMs(undefined), 15_000)
  assert.equal(clampRepoBashTimeoutMs(Number.NaN), 15_000)
  assert.equal(clampRepoBashTimeoutMs(5), 1_000)
  assert.equal(clampRepoBashTimeoutMs(10 * 60_000), 30_000)
  assert.equal(clampRepoBashTimeoutMs(7_500.9), 7_500)

  const big = 'a'.repeat(REPO_BASH_MAX_OUTPUT_BYTES + 500)
  const { backend, state } = makeFakeBackend({ stdout: () => big })
  const handle = createWorkerRepoBashHandle({ backend, reposDir: '/tmp/r', runId: 'run_rb_3' })
  const res = await handle.exec({ command: 'cat big', timeoutMs: 999_999 })
  assert.equal(state.execs[0]!.timeoutMs, 30_000, 'session.exec receives the clamped timeout')
  await handle.exec({ command: 'true', timeoutMs: 1 })
  assert.equal(state.execs[1]!.timeoutMs, 1_000)
  assert.equal(res.truncated, true)
  assert.ok(res.stdout.endsWith(REPO_BASH_TRUNCATION_MARKER))
  assert.equal(Buffer.byteLength(res.stdout) - Buffer.byteLength(REPO_BASH_TRUNCATION_MARKER), REPO_BASH_MAX_OUTPUT_BYTES)
  await handle.close()

  const mixed = capRepoBashOutput('o'.repeat(10_000), 'e'.repeat(10_000))
  assert.equal(mixed.truncated, true)
  assert.equal(mixed.stdout.length, 10_000, 'stdout is kept first')
  assert.equal(Buffer.byteLength(mixed.stderr) - Buffer.byteLength(REPO_BASH_TRUNCATION_MARKER), REPO_BASH_MAX_OUTPUT_BYTES - 10_000)
  const multibyte = capRepoBashOutput('é'.repeat(REPO_BASH_MAX_OUTPUT_BYTES), '')
  assert.ok(!multibyte.stdout.includes('�'), 'a cut multi-byte character is dropped, not mangled')
  assert.deepEqual(capRepoBashOutput('small', 'err'), { stdout: 'small', stderr: 'err', truncated: false })

  const formatted = JSON.parse(formatRepoBashToolResult({ ok: false, exitCode: 124, stdout: '', stderr: 'deadline', truncated: false, timedOut: true, error: 'timed_out after 1000ms' })) as Record<string, unknown>
  assert.deepEqual(formatted, { tool: 'repo_bash', ok: false, exit_code: 124, timed_out: true, truncated: false, error: 'timed_out after 1000ms', stdout: '', stderr: 'deadline' })
})

test('4: only LinuxWorkerBackend supports repo_bash; the live seam omits it otherwise; browser discovery is opt-in', () => {
  const linux = Object.create(LinuxWorkerBackend.prototype) as WorkerBackend
  assert.equal(isRepoBashSupportedBackend(linux), true)
  assert.equal(isRepoBashSupportedBackend(new LocalJqBackend()), false, 'local-jq is replay-only')
  assert.equal(isRepoBashSupportedBackend(makeFakeBackend().backend), false, 'duck-typed fakes are not real sandboxes')
  assert.equal(isRepoBashSupportedBackend(undefined), false)

  const base = { repoDir: '/tmp/repo', runId: 'run_rb_4', allowedOrigins: ['https://app.example.test', 'not a url'], env: {} }
  const jq = buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: new LocalJqBackend() })
  assert.equal(jq.repoBash, undefined)
  assert.equal(jq.closeRepoBash, undefined)
  assert.equal(jq.browser, undefined, 'browser discovery stays OFF by default')
  assert.equal(buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: linux, repoDir: null }).repoBash, undefined, 'black-box runs get no repo_bash')
  const wired = buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: linux })
  assert.equal(typeof wired.repoBash, 'function')
  assert.equal(typeof wired.closeRepoBash, 'function')

  const optIn = buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: undefined, browserDiscovery: true })
  assert.deepEqual(optIn.browser, { allowedOrigins: ['https://app.example.test'], entryUrls: ['https://app.example.test/'] })
  assert.ok(buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: undefined, env: { KOVO_V9_BROWSER_DISCOVERY: '1' } }).browser)
  assert.equal(buildV9LiveRepoBashAndBrowserSeam({ ...base, backend: undefined, browserDiscovery: false, env: { KOVO_V9_BROWSER_DISCOVERY: '1' } }).browser, undefined, 'explicit host opt-out wins')

  const schema = OPTION7_PI_TOOLS.find(t => t.name === 'repo_bash')
  assert.ok(schema, 'repo_bash must be registered in OPTION7_PI_TOOLS or models.stream silently drops it')
  assert.match(schema.description, /read-only/)
  assert.match(schema.description, /No network/)
})

/** npm-workspaces monorepo with one NestJS/GraphQL server package (0 static REST routes => sharded multi-turn audit). */
function buildMonorepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-repo-bash-'))
  put(root, 'package.json', JSON.stringify({ name: 'acme', private: true, workspaces: ['packages/*'] }))
  put(root, 'packages/acme-server/package.json', JSON.stringify({ name: 'acme-server', dependencies: { '@nestjs/core': '10.3.0', '@nestjs/graphql': '12.0.0', graphql: '16.8.1' } }))
  put(root, 'packages/acme-server/src/main.ts', `import { NestFactory } from '@nestjs/core'\nexport async function bootstrap() { const app = await NestFactory.create({}); await app.listen(3000) }\n`)
  put(root, 'packages/acme-server/src/workspace/workspace.resolver.ts', [
    `export class WorkspaceResolver {`,
    `  // @UseGuards(WorkspaceAuthGuard)`,
    `  async workspaceMembers(workspaceId: string) { return { workspaceId } }`,
    `  async exportWorkspace(workspaceId: string) { return { workspaceId } }`,
    `}`,
  ].join('\n'))
  put(root, 'packages/acme-ui/package.json', JSON.stringify({ name: 'acme-ui', dependencies: { react: '18.2.0' } }))
  put(root, 'packages/acme-ui/src/Button.tsx', `export const Button = () => null\n`)
  return root
}

const API = 'https://api.example.test'
const resolverHypothesis = {
  tool: PLANNER_TOOL_NAME,
  hypotheses: [{
    title: 'exportWorkspace resolver lacks the workspace guard applied to workspaceMembers',
    assetKey: 'tenant_isolation', priority: 90, routes: ['POST /graphql'], invariant: 'tenant_isolation',
    steps: ['1. Control: workspaceMembers for another workspace (expect denial)', '2. Variant: exportWorkspace with the same principal'],
    sourceFiles: ['src/workspace/workspace.resolver.ts:4'], evidenceSource: 'llm_audit', authState: 'user',
  }],
} as unknown as InvestigatorAction

test('5: the sharded white-box auditor runs repo_bash follow-ups with paired history and grounded hypotheses', async () => {
  const root = buildMonorepo()
  try {
    const bashCalls: RepoBashRequest[] = []
    const repoBash: RepoBashExecutor = async req => {
      bashCalls.push(req)
      return { ok: true, exitCode: 0, stdout: 'src/workspace/workspace.resolver.ts:2:  // @UseGuards(WorkspaceAuthGuard)\n', stderr: '', truncated: false, timedOut: false }
    }
    const requests: Option7TurnRequest[] = []
    const turnDriver: Option7TurnDriver = async req => {
      requests.push(req)
      if (requests.length === 1) {
        return [
          { tool: 'repo_bash', command: 'rg -n "UseGuards|@Resolver" src', callId: 'call_b1' },
          { tool: 'repo_bash', command: 'find . -name "*.guard.ts"', cwd: 'packages', callId: 'call_b2' },
        ] as unknown as InvestigatorAction[]
      }
      return [resolverHypothesis]
    }
    const res = await runWhiteBoxPipeline({ repoDir: root, allowedOrigins: [API], allowedPersonas: ['member_a'], turnDriver, repoBash, trivy: 'off', env: {} })
    const audits = requests.filter(r => r.branchId.startsWith('wb_audit_'))
    assert.ok(audits.length >= 2, 'the shard took a repo_bash follow-up turn')
    assert.ok(audits[0]!.toolNames.includes('repo_bash'), `turn 1 must expose repo_bash: ${audits[0]!.toolNames.join(',')}`)
    assert.ok(audits[0]!.messages[0]!.content.includes('"repo_bash"'), 'system prompt documents repo_bash')
    assert.deepEqual(bashCalls, [
      { command: 'rg -n "UseGuards|@Resolver" src', cwd: 'packages/acme-server' },
      { command: 'find . -name "*.guard.ts"', cwd: 'packages' },
    ], 'omitted cwd defaults to the app unit root; explicit cwd is kept')
    const followUp = audits[1]!.messages
    const toolResults = followUp.filter(m => m.role === 'tool')
    assert.equal(toolResults.length, 2)
    for (const t of toolResults) {
      assert.ok(followUp.some(m => m.role === 'assistant' && m.name === t.name && m.content.includes('"repo_bash"')), `tool result ${t.name} is paired with its repo_bash call`)
      assert.equal((JSON.parse(t.content) as { exit_code: number }).exit_code, 0)
    }
    assert.ok(toolResults[0]!.content.includes('WorkspaceAuthGuard'))
    assert.equal(res.planStats.shardResults?.[0]?.followUpRepoBash, 2)
    assert.ok(res.hypotheses.some(h => h.file === 'packages/acme-server/src/workspace/workspace.resolver.ts'), 'hypothesis cites the workspace-relative resolver file')

    // Unwired: the same shard never lists repo_bash and ignores stray repo_bash calls.
    const unwired: Option7TurnRequest[] = []
    await runWhiteBoxPipeline({ repoDir: root, allowedOrigins: [API], allowedPersonas: ['member_a'], trivy: 'off', env: {},
      turnDriver: async req => { unwired.push(req); return [resolverHypothesis] } })
    assert.ok(unwired.length > 0 && unwired.every(r => !r.toolNames.includes('repo_bash')), 'repo_bash is omitted from toolNames when unavailable')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

const ORIGIN = 'http://127.0.0.1:42091'
const principals: GridPrincipal[] = [
  { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
  { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
]
const routes: GridRoute[] = [
  { routeKey: `${ORIGIN} POST /payouts/:id/approve`, origin: ORIGIN, method: 'POST', pathTemplate: '/payouts/:id/approve', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
]

test('6: the Option 7 investigator runs repo_bash, counts it, and charges the per-asset source budget', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-repo-bash-o7-'))
  try {
    writeFileSync(join(root, 'server.ts'), 'export const header = "x-sig"\n', 'utf8')
    const executed: RepoBashRequest[] = []
    const repoBash: RepoBashExecutor = async req => { executed.push(req); return { ok: true, exitCode: 0, stdout: 'server.ts:1:x-sig\n', stderr: '', truncated: false, timedOut: false } satisfies RepoBashResult }
    const overBudget = MAX_SOURCE_CALLS_PER_ASSET + 2
    const records: Option7TurnRecord[] = []
    const seenToolNames: string[][] = []
    const result = await runOption7V9Engine({
      runId: 'run_v9_repo_bash', routes, principals, repoDir: root, repoBash,
      transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{"ok":true}' }),
      verifier: async () => ({ verified: false, reason: 'clean control' }),
      onTurn: record => { records.push(record) },
      turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
        seenToolNames.push([...req.toolNames])
        if (req.turn === 1) return Array.from({ length: overBudget }, (_, i) => ({ tool: 'repo_bash', command: `rg -n x-sig . | head -${i + 1}` }) as InvestigatorAction)
        return [{ tool: 'complete', summary: 'done' }]
      },
    })
    assert.ok(seenToolNames[0]!.includes('repo_bash'), 'white-box investigators see repo_bash when wired')
    assert.equal(result.toolCounts.repo_bash % overBudget, 0, 'every repo_bash call is counted')
    assert.ok(result.toolCounts.repo_bash >= overBudget)
    const first = records.find(r => r.entries.some(e => e.tool === 'repo_bash'))!
    const results = first.entries.filter(e => e.tool === 'repo_bash').map(e => JSON.parse(e.result) as Record<string, unknown>)
    assert.equal(results.filter(r => r.exit_code === 0).length, MAX_SOURCE_CALLS_PER_ASSET, 'calls within the source budget run in the sandbox')
    assert.equal(results.filter(r => r.errorCode === 'SOURCE_READ_BUDGET_REACHED').length, 2, 'calls beyond the per-asset source budget are refused')
    assert.equal(executed.length, MAX_SOURCE_CALLS_PER_ASSET * (result.toolCounts.repo_bash / overBudget), 'the executor never runs past the budget')

    const plain: string[][] = []
    await runOption7V9Engine({
      runId: 'run_v9_repo_bash_off', routes, principals, repoDir: root,
      transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{"ok":true}' }),
      verifier: async () => ({ verified: false, reason: 'clean control' }),
      turnDriver: async req => { plain.push([...req.toolNames]); return [{ tool: 'complete', summary: 'done' }] },
    })
    assert.ok(plain.length > 0 && plain.every(names => !names.includes('repo_bash') && names.includes('read_source')), 'repo_bash is omitted without an executor')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

function makeSeamStorage(events: Array<{ kind: string }>, opts: { failListEndpoints?: boolean } = {}): V9Option7ExecutionSeam['storage'] {
  return {
    event: (_runId, kind) => { events.push({ kind }) },
    listEndpoints: () => { if (opts.failListEndpoints) throw new Error('endpoint inventory unavailable'); return [] },
    run: id => ({ id, approvedPersonaIds: [] }),
  }
}

test('7: maybeRunV9Option7Engine forwards repoBash and ALWAYS awaits closeRepoBash, even when the run throws', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-repo-bash-seam-'))
  try {
    writeFileSync(join(root, 'server.ts'), 'export const ok = 1\n', 'utf8')
    const order: string[] = []
    const events: Array<{ kind: string }> = []
    const repoBash: RepoBashExecutor = async req => { order.push(`exec:${req.command}`); return { ok: true, exitCode: 0, stdout: '', stderr: '', truncated: false, timedOut: false } }
    const seam: V9Option7ExecutionSeam = {
      storage: makeSeamStorage(events), routes, principals, v9RepoDir: root, codeAuditHypotheses: [], runtimeServerActions: [],
      v9Transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{}' }),
      v9Verifier: async () => ({ verified: false, reason: 'clean control' }),
      v9TurnDriver: async req => (req.turn === 1 ? [{ tool: 'repo_bash', command: 'ls' } as InvestigatorAction] : [{ tool: 'complete', summary: 'done' }]),
      repoBash,
      closeRepoBash: async () => { order.push('close') },
      onComplete: () => { order.push('complete') },
    }
    assert.equal(await maybeRunV9Option7Engine(seam, { id: 'run_seam_ok' }), true)
    assert.ok(order.includes('exec:ls'), 'the seam forwards repoBash to the Option 7 investigators')
    assert.equal(order.filter(o => o === 'close').length, 1)
    assert.ok(order.indexOf('close') < order.indexOf('complete'), 'the worker session is released before the run is finalized')

    const closes: string[] = []
    const failing: V9Option7ExecutionSeam = {
      storage: makeSeamStorage(events, { failListEndpoints: true }), principals, v9RepoDir: root,
      v9Transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{}' }),
      v9Verifier: async () => ({ verified: false, reason: 'clean control' }),
      v9TurnDriver: async () => [{ tool: 'complete', summary: 'done' }],
      repoBash,
      closeRepoBash: async () => { closes.push('close'); throw new Error('docker rm failed') },
    }
    assert.equal(await maybeRunV9Option7Engine(failing, { id: 'run_seam_throw' }), false, 'the engine failure is reported, not thrown')
    assert.deepEqual(closes, ['close'], 'closeRepoBash runs even when the run body throws')
    assert.ok(events.some(e => e.kind === 'v9.option7.failed'))
    assert.ok(events.some(e => e.kind === 'v9.repo_bash.error'), 'a failed close becomes one run event instead of an unhandled rejection')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
