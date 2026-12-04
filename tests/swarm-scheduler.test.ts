/**
 * swarm-scheduler.mjs: continuous lease-aware DAG work-queue scheduler. Pure lease/eligibility helpers
 * plus real CLI runs driven by a fast fake worker (`--worker-cmd`) that logs start/end timestamps.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'swarm-scheduler.mjs')

interface Ticket {
  id: string
  branch: string
  promptFile: string
  lease: string[]
  dependsOn?: string[]
  priority?: number
  status?: string
  isKernel?: boolean
  host?: string
  repo?: string
  [k: string]: unknown
}
interface Analysis { byId: Map<string, Ticket & { index: number }>; invalid: Array<{ id: string; reason: string }>; cycles: Set<string> }
interface SchedOpts { queue: string; maxParallel: number; autoFallback: string; repo: string; base: string; worktreeRoot: string; workerCmd?: string; remoteWorkerCmd?: string; onMergedEnqueue?: string }
interface SchedulerModule {
  parseArgs(argv: string[], env?: NodeJS.ProcessEnv): SchedOpts & { mode: string }
  normalizeLeasePath(p: string): string
  leasesOverlap(a: string[], b: string[]): [string, string] | null
  validateTicket(t: unknown): string | null
  analyzeQueue(raw: unknown[]): Analysis
  pickEligible(a: Analysis, o: { maxParallel: number; defaultRepo: string }): { start: Ticket[]; waiting: Array<{ id: string; reason: string }>; blocked: Array<{ id: string; reason: string }> }
  buildWorkerSpawn(t: Ticket, o: SchedOpts, env?: NodeJS.ProcessEnv): { cmd: string; args: string[]; cwd: string; worktree: string; env: Record<string, string> }
  enqueueCommand(cmd: string, branch: string): string
  SwarmUsageError: new (m: string) => Error
  DEFAULT_MAX_PARALLEL: number
}
const mod = (await import(pathToFileURL(SCRIPT).href)) as SchedulerModule

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-swarm-'))
  roots.push(d)
  return d
}

/** Fake worker: per-ticket sleep/exit from `<dir>/<id>.sleep|.exit`, start/end ms stamps to `<dir>/events`. */
const FAKE_WORKER =
  'echo "start $SWARM_TICKET_ID $(date +%s%3N)" >> "$SWARM_TEST_DIR/events"; ' +
  'sleep "$(cat "$SWARM_TEST_DIR/$SWARM_TICKET_ID.sleep" 2>/dev/null || echo 0.05)"; ' +
  'echo "end $SWARM_TICKET_ID $(date +%s%3N)" >> "$SWARM_TEST_DIR/events"; ' +
  'exit "$(cat "$SWARM_TEST_DIR/$SWARM_TICKET_ID.exit" 2>/dev/null || echo 0)"'

function ticket(id: string, lease: string[], extra: Partial<Ticket> = {}): Ticket {
  return { id, branch: `agents/${id}`, promptFile: `${id}.md`, lease, status: 'pending', ...extra }
}

function setup(tickets: Ticket[], behaviour: Record<string, { sleep?: number; exit?: number }> = {}) {
  const dir = tmp()
  const queue = join(dir, 'work-queue.json')
  writeFileSync(queue, JSON.stringify(tickets, null, 2))
  for (const [id, b] of Object.entries(behaviour)) {
    if (b.sleep !== undefined) writeFileSync(join(dir, `${id}.sleep`), String(b.sleep))
    if (b.exit !== undefined) writeFileSync(join(dir, `${id}.exit`), String(b.exit))
  }
  return { dir, queue }
}

function baseArgs(dir: string, queue: string): string[] {
  return ['--queue', queue, '--worker-cmd', FAKE_WORKER, '--log-dir', join(dir, 'logs'), '--repo', dir, '--worktree-root', dir]
}

function runCli(dir: string, args: string[]) {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', timeout: 30_000, env: { ...process.env, SWARM_TEST_DIR: dir } })
  return r
}

function events(dir: string): { start: Record<string, number>; end: Record<string, number>; order: string[] } {
  const start: Record<string, number> = {}
  const end: Record<string, number> = {}
  const order: string[] = []
  const file = join(dir, 'events')
  if (!existsSync(file)) return { start, end, order }
  for (const line of readFileSync(file, 'utf8').trim().split('\n')) {
    const [kind, id, ms] = line.split(' ')
    if (kind === 'start') {
      start[id] = Number(ms)
      order.push(id)
    } else end[id] = Number(ms)
  }
  return { start, end, order }
}

function statuses(queue: string): Record<string, string> {
  return Object.fromEntries((JSON.parse(readFileSync(queue, 'utf8')) as Ticket[]).map((t) => [t.id, t.status ?? '']))
}

describe('swarm-scheduler: lease + ticket helpers', () => {
  it('lease prefixes overlap on file/dir boundaries only, globs truncate conservatively', () => {
    assert.deepEqual(mod.leasesOverlap(['src/a'], ['src/a/b.ts']), ['src/a', 'src/a/b.ts'])
    assert.deepEqual(mod.leasesOverlap(['./src/a/'], ['src/a']), ['./src/a/', 'src/a'])
    assert.equal(mod.leasesOverlap(['src/a'], ['src/ab.ts']), null)
    assert.equal(mod.leasesOverlap(['scripts/x.mjs', 'tests/x.test.ts'], ['scripts/y.mjs', 'tests/y.test.ts']), null)
    assert.equal(mod.normalizeLeasePath('src/server/*.ts'), 'src/server')
    assert.ok(mod.leasesOverlap(['src/server/**'], ['src/server/deep/f.ts']))
    assert.ok(mod.leasesOverlap(['.'], ['anything/at/all']), '"." leases the whole repo')
  })

  it('validates tickets fail-closed (protected branch, absolute / ".." leases, empty lease, bad status)', () => {
    assert.equal(mod.validateTicket(ticket('ok', ['src/a'])), null)
    assert.match(mod.validateTicket({ ...ticket('m', ['src']), branch: 'main' }) ?? '', /protected/)
    assert.match(mod.validateTicket(ticket('abs', ['/etc/passwd'])) ?? '', /repo-relative/)
    assert.match(mod.validateTicket(ticket('up', ['src/../x'])) ?? '', /repo-relative/)
    assert.match(mod.validateTicket(ticket('empty', [])) ?? '', /non-empty array/)
    assert.match(mod.validateTicket(ticket('s', ['a'], { status: 'queued' })) ?? '', /status/)
    assert.match(mod.validateTicket(ticket('self', ['a'], { dependsOn: ['self'] })) ?? '', /itself/)
    const a = mod.analyzeQueue([ticket('dup', ['a']), ticket('dup', ['b'])])
    assert.deepEqual(a.invalid, [{ id: 'dup', reason: 'duplicate id' }])
  })

  it('pickEligible: priority DESC, a lease-blocked ticket never holds back a disjoint one, same branch serializes', () => {
    const a = mod.analyzeQueue([
      ticket('run', ['src/x'], { status: 'running' }),
      ticket('hi-conflict', ['src/x/y.ts'], { priority: 9 }),
      ticket('lo', ['docs'], { priority: 1 }),
      ticket('mid', ['tests'], { priority: 5 }),
      ticket('same-branch', ['other'], { branch: 'agents/run' }),
    ])
    const step = mod.pickEligible(a, { maxParallel: 3, defaultRepo: '/repo' })
    assert.deepEqual(step.start.map((t) => t.id), ['mid', 'lo'])
    assert.match(step.waiting.find((w) => w.id === 'hi-conflict')?.reason ?? '', /^lease:src\/x\/y\.ts~src\/x \(held by run\)$/)
    assert.match(step.waiting.find((w) => w.id === 'same-branch')?.reason ?? '', /^branch:agents\/run/)
  })

  it('tickets in different repos never conflict on the same lease path', () => {
    const a = mod.analyzeQueue([ticket('r1', ['src'], { repo: '/repo-one' }), ticket('r2', ['src'], { repo: '/repo-two' })])
    assert.deepEqual(mod.pickEligible(a, { maxParallel: 6, defaultRepo: '/repo-one' }).start.map((t) => t.id), ['r1', 'r2'])
  })

  it('default worker = wt-new --reuse + dispatch-worker --tier standard --auto-fallback (opencode default, none configurable)', () => {
    const opts = mod.parseArgs(['--once', '--queue', '/q/work-queue.json', '--repo', '/repo', '--worktree-root', '/wt'])
    assert.equal(opts.maxParallel, mod.DEFAULT_MAX_PARALLEL)
    assert.equal(opts.maxParallel, 6)
    assert.equal(opts.autoFallback, 'opencode')
    const s = mod.buildWorkerSpawn(ticket('t1', ['a'], { branch: 'agents/accel-1-x' }), opts, {})
    const script = s.args[1]
    assert.match(script, /bash "\$SWARM_WT_NEW" --reuse "\$SWARM_TICKET_BRANCH" "\$SWARM_TICKET_WORKTREE" "\$SWARM_BASE"/)
    assert.match(script, /dispatch-worker|SWARM_DISPATCH/)
    assert.match(script, /--tier standard --worktree "\$SWARM_TICKET_WORKTREE" --prompt-file "\$SWARM_TICKET_PROMPT_FILE" --auto-fallback "\$SWARM_AUTO_FALLBACK"/)
    assert.equal(s.env.SWARM_AUTO_FALLBACK, 'opencode')
    assert.equal(s.env.SWARM_TICKET_WORKTREE, '/wt/wt-accel-1-x')
    assert.equal(s.env.SWARM_TICKET_PROMPT_FILE, '/q/t1.md', 'relative promptFile resolves against the queue dir')
    assert.match(s.env.SWARM_DISPATCH, /scripts\/dispatch-worker\.mjs$/)
    assert.equal(s.cwd, '/repo')
    const none = mod.parseArgs(['--once', '--auto-fallback', 'none'])
    assert.equal(mod.buildWorkerSpawn(ticket('t2', ['a']), none, {}).env.SWARM_AUTO_FALLBACK, 'none')
    assert.throws(() => mod.parseArgs(['--once', '--auto-fallback', 'gemini']), mod.SwarmUsageError)
    assert.throws(() => mod.parseArgs(['--once', '--daemon']), mod.SwarmUsageError)
    assert.throws(() => mod.parseArgs([]), mod.SwarmUsageError)
  })

  it('enqueueCommand quotes the branch (appended, or substituted for {branch})', () => {
    assert.equal(mod.enqueueCommand('node q.mjs --enqueue', 'agents/x'), `node q.mjs --enqueue 'agents/x'`)
    assert.equal(mod.enqueueCommand('echo {branch} >> f', "agents/o'k"), `echo 'agents/o'\\''k' >> f`)
  })
})

describe('swarm-scheduler: --once continuous scheduling (real processes)', () => {
  it('overlapping leases serialize while disjoint leases run concurrently', () => {
    const { dir, queue } = setup(
      [ticket('a', ['src/shared']), ticket('b', ['src/shared/file.ts']), ticket('c', ['docs/readme.md'])],
      { a: { sleep: 0.6 } },
    )
    const r = runCli(dir, ['--once', ...baseArgs(dir, queue)])
    assert.equal(r.status, 0, r.stderr)
    const ev = events(dir)
    assert.ok(ev.start.b >= ev.end.a, `b (lease overlaps a) must wait for a: start.b=${ev.start.b} end.a=${ev.end.a}`)
    assert.ok(ev.start.c < ev.end.a, 'c (disjoint lease) runs concurrently with a')
    assert.deepEqual(statuses(queue), { a: 'done', b: 'done', c: 'done' })
  })

  it('dependsOn DAG ordering: a dependent starts only after its dependency is done', () => {
    const { dir, queue } = setup(
      [ticket('child', ['b'], { dependsOn: ['parent'], priority: 100 }), ticket('parent', ['a'], { priority: 0 }), ticket('grandchild', ['c'], { dependsOn: ['child'] })],
      { parent: { sleep: 0.3 } },
    )
    const r = runCli(dir, ['--once', ...baseArgs(dir, queue)])
    assert.equal(r.status, 0, r.stderr)
    const ev = events(dir)
    assert.deepEqual(ev.order, ['parent', 'child', 'grandchild'])
    assert.ok(ev.start.child >= ev.end.parent)
    assert.ok(ev.start.grandchild >= ev.end.child)
  })

  it('a failed dependency blocks its dependents (exit 1); cycles block with exit 3', () => {
    const failed = setup([ticket('p', ['a']), ticket('d', ['b'], { dependsOn: ['p'] }), ticket('free', ['c'])], { p: { exit: 7 } })
    const r = runCli(failed.dir, ['--once', '--json', ...baseArgs(failed.dir, failed.queue)])
    assert.equal(r.status, 1, r.stderr)
    const summary = JSON.parse(r.stdout)
    assert.deepEqual(summary.blocked, [{ id: 'd', reason: 'dependency_failed:p' }])
    assert.deepEqual(statuses(failed.queue), { p: 'failed', d: 'pending', free: 'done' })
    assert.equal(events(failed.dir).start.d, undefined)

    const cyc = setup([ticket('x', ['a'], { dependsOn: ['y'] }), ticket('y', ['b'], { dependsOn: ['x'] }), ticket('z', ['c'], { dependsOn: ['ghost'] })])
    const r2 = runCli(cyc.dir, ['--once', '--json', ...baseArgs(cyc.dir, cyc.queue)])
    assert.equal(r2.status, 3, r2.stderr)
    const reasons = Object.fromEntries((JSON.parse(r2.stdout).blocked as Array<{ id: string; reason: string }>).map((b) => [b.id, b.reason]))
    assert.deepEqual(reasons, { x: 'dependency_cycle', y: 'dependency_cycle', z: 'dependency_unknown:ghost' })
  })

  it('priority ordering: highest priority starts first when slots are scarce', () => {
    const { dir, queue } = setup([ticket('p1', ['a'], { priority: 1 }), ticket('p5', ['b'], { priority: 5 }), ticket('p3', ['c'], { priority: 3 }), ticket('p0', ['d'])])
    const r = runCli(dir, ['--once', '--max-parallel', '1', ...baseArgs(dir, queue)])
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(events(dir).order, ['p5', 'p3', 'p1', 'p0'])
  })

  it('instant slot refill: a freed slot is refilled in <1s without waiting for a slower sibling', () => {
    const { dir, queue } = setup([ticket('slow', ['a']), ticket('fast', ['b']), ticket('next', ['c'])], { slow: { sleep: 2.5 }, fast: { sleep: 0.05 } })
    const r = runCli(dir, ['--once', '--max-parallel', '2', ...baseArgs(dir, queue)])
    assert.equal(r.status, 0, r.stderr)
    const ev = events(dir)
    assert.ok(ev.start.next < ev.end.slow, 'next must not wait for the slow sibling (no lockstep waves)')
    assert.ok(ev.start.next >= ev.end.fast, 'next only starts once a slot frees')
    assert.ok(ev.start.next - ev.end.fast < 1000, `refill latency ${ev.start.next - ev.end.fast}ms must be < 1s`)
  })

  it('--on-merged-enqueue runs on exit 0 for non-kernel tickets only; exit 42 -> handoff', () => {
    const { dir, queue } = setup(
      [ticket('ok', ['a']), ticket('kern', ['b'], { isKernel: true }), ticket('bad', ['c']), ticket('stop', ['d'])],
      { bad: { exit: 1 }, stop: { exit: 42 } },
    )
    const hookFile = join(dir, 'enqueued')
    const r = runCli(dir, ['--once', '--json', ...baseArgs(dir, queue), '--on-merged-enqueue', `echo {branch} "$SWARM_TICKET_ID" >> '${hookFile}'`])
    assert.equal(r.status, 1, r.stderr)
    assert.equal(readFileSync(hookFile, 'utf8'), 'agents/ok ok\n')
    assert.match(r.stderr, /KERNEL_REVIEW_REQUIRED id=kern/)
    assert.match(r.stderr, /ENQUEUED id=ok branch=agents\/ok exit=0/)
    assert.deepEqual(statuses(queue), { ok: 'done', kern: 'done', bad: 'failed', stop: 'handoff' })

    const only42 = setup([ticket('h', ['a'])], { h: { exit: 42 } })
    assert.equal(runCli(only42.dir, ['--once', ...baseArgs(only42.dir, only42.queue)]).status, 42)
  })

  it('reclaims stale running tickets (dead scheduler) and refuses a queue locked by a live scheduler', () => {
    const { dir, queue } = setup([ticket('stale', ['a'], { status: 'running' })])
    writeFileSync(`${queue}.lock`, '999999999')
    const r = runCli(dir, ['--once', ...baseArgs(dir, queue)])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /RECLAIM id=stale/)
    assert.equal(statuses(queue).stale, 'done')
    assert.equal(existsSync(`${queue}.lock`), false, 'lock released')

    writeFileSync(`${queue}.lock`, String(process.pid))
    const locked = runCli(dir, ['--once', ...baseArgs(dir, queue)])
    assert.equal(locked.status, 2)
    assert.match(locked.stderr, /locked by live scheduler pid/)
  })

  it('remote tickets without --remote-worker-cmd stay pending (blocked), with it they run', () => {
    const { dir, queue } = setup([ticket('rem', ['a'], { host: 'remote' })])
    const r = runCli(dir, ['--once', '--json', ...baseArgs(dir, queue)])
    assert.equal(r.status, 3)
    assert.match(JSON.parse(r.stdout).blocked[0].reason, /no_remote_runner/)
    const r2 = runCli(dir, ['--once', ...baseArgs(dir, queue), '--remote-worker-cmd', FAKE_WORKER])
    assert.equal(r2.status, 0, r2.stderr)
    assert.equal(statuses(queue).rem, 'done')
  })
})

describe('swarm-scheduler: --dry-run and --daemon', () => {
  it('--dry-run prints the plan + lease graph as JSON and spawns nothing', () => {
    const tickets = [
      ticket('a', ['src/x'], { priority: 2 }),
      ticket('b', ['src/x/y.ts']),
      ticket('c', ['docs'], { dependsOn: ['a'] }),
      ticket('d', ['tests'], { isKernel: true }),
      { id: 'bad', branch: 'main', promptFile: 'x', lease: ['a'] },
    ] as Ticket[]
    const { dir, queue } = setup(tickets)
    const before = readFileSync(queue, 'utf8')
    const r = runCli(dir, ['--dry-run', ...baseArgs(dir, queue), '--max-parallel', '2', '--on-merged-enqueue', 'true'])
    assert.equal(r.status, 0, r.stderr)
    const plan = JSON.parse(r.stdout)
    assert.equal(plan.mode, 'dry-run')
    assert.equal(plan.maxParallel, 2)
    assert.deepEqual(plan.startNow, ['a', 'd'])
    assert.deepEqual(plan.simulatedWaves, [['a', 'd'], ['b', 'c']])
    assert.deepEqual(
      plan.waiting.map((w: { id: string }) => w.id).sort(),
      ['b', 'c'],
    )
    assert.deepEqual(plan.leaseGraph.dependencies, [{ from: 'a', to: 'c' }])
    assert.deepEqual(plan.leaseGraph.conflicts, [{ a: 'a', b: 'b', conflict: 'lease:src/x~src/x/y.ts' }])
    assert.equal(plan.leaseGraph.nodes.length, 4)
    assert.deepEqual(plan.invalid.map((i: { id: string }) => i.id), ['bad'])
    const cmds = Object.fromEntries(plan.commands.map((c: { id: string; enqueueOnSuccess: boolean }) => [c.id, c.enqueueOnSuccess]))
    assert.deepEqual(cmds, { a: true, b: true, c: true, d: false })
    assert.equal(existsSync(join(dir, 'events')), false, 'dry-run must not spawn workers')
    assert.equal(readFileSync(queue, 'utf8'), before, 'dry-run must not rewrite the queue')
  })

  it('--daemon picks up tickets appended to the queue file and drains gracefully on SIGTERM', async () => {
    const { dir, queue } = setup([])
    const child = spawn(process.execPath, [SCRIPT, '--daemon', '--poll-ms', '200', ...baseArgs(dir, queue)], {
      env: { ...process.env, SWARM_TEST_DIR: dir },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stderr = ''
    child.stderr.on('data', (d) => (stderr += d))
    const exited = new Promise<number | null>((r) => child.on('exit', (code) => r(code)))
    const waitFor = async (pred: () => boolean, ms: number) => {
      const deadline = Date.now() + ms
      while (!pred()) {
        if (Date.now() > deadline) throw new Error(`timeout; stderr=${stderr}`)
        await new Promise((r) => setTimeout(r, 25))
      }
    }
    try {
      await waitFor(() => stderr.includes('DAEMON'), 5000)
      const tmpFile = `${queue}.tmp-test`
      writeFileSync(tmpFile, JSON.stringify([ticket('late', ['a'])]))
      // Atomic replace, like a coordinator appending a ticket.
      spawnSync('mv', [tmpFile, queue])
      await waitFor(() => statuses(queue).late === 'done', 5000)
      child.kill('SIGTERM')
      assert.equal(await exited, 0)
      assert.equal(events(dir).order[0], 'late')
    } finally {
      child.kill('SIGKILL')
    }
  })
})
