/**
 * Per-worker memory caps (scripts/lib/worker-memcap.mjs wired into scripts/dispatch-worker.mjs).
 * Pure helpers are tested directly; the CLI cases drive the real dispatcher against fake
 * `systemd-run` / `systemctl` binaries on PATH. No test allocates memory or creates a real scope.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const EXPECTED = 'claude-opus-5-5'
const G = 1024 ** 3

type RunResult = { status: number | null; stdout?: string; stderr?: string; error?: Error & { code?: string } }
type Run = (cmd: string, args: string[]) => RunResult

interface MemCapConfig {
  enabled: boolean
  reason: string | null
  memMax: string
  memMaxBytes: number
  source: string
  memTier: string
  sliceMax: string
  sliceMaxBytes: number
  sliceMaxExplicit: boolean
  slice: string
}

interface MemCapModule {
  WORKERS_SLICE: string
  OOM_EXIT_CODE: number
  parseMemSize(v: unknown): number | null
  resolveMemCapConfig(flags: { memMax?: string; memTier?: string }, env: Record<string, string | undefined>): MemCapConfig
  probeSystemdScope(a: { config: MemCapConfig; run: Run; platform?: string; apply?: boolean }): Record<string, unknown>
  buildUnitName(a: { branch?: string | null; worktree?: string; now?: number; pid?: number; role?: string }): string
  buildScopeArgs(a: { unit: string; config: MemCapConfig; command: string; args: string[] }): string[]
  classifyScopeExit(a: { show?: Record<string, string>; exitCode?: number | null; signal?: string | null; polledPeak?: number | null; config: MemCapConfig }): {
    oom: boolean
    evidence: string | null
    memPeak: number | null
  }
  createPeakTracker(a: { unit: string; run: Run; readFile: (p: string) => string; cgroupRoot?: string }): { sample(): number | null; stop(): number | null }
  createMemCap(a: Record<string, unknown>): { enabled: boolean; reason: string | null; wrap(inv: { command: string; args: string[] }, role?: string): { inv: { command: string; args: string[] }; scope: unknown } }
  resetMemCapWarnings(): void
}

interface DispatchModule {
  parseArgs(argv: string[]): Record<string, unknown>
  DispatchUsageError: new (m: string) => Error
  registryExitStatus(code: number, action?: string): string
}

const mc = (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'worker-memcap.mjs')).href)) as MemCapModule
const dw = (await import(pathToFileURL(SCRIPT).href)) as DispatchModule

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  tmpRoots.push(d)
  return d
}

const cfg = (flags: { memMax?: string; memTier?: string } = {}, env: Record<string, string> = {}) =>
  mc.resolveMemCapConfig(flags, { KOVO_WORKER_MEM_CAP: '1', NODE_TEST_CONTEXT: 'x', ...env })

describe('worker-memcap: sizes and flag/env precedence', () => {
  it('parses systemd-style 1024-based sizes; rejects junk and zero', () => {
    assert.equal(mc.parseMemSize('12G'), 12 * G)
    assert.equal(mc.parseMemSize('4096M'), 4 * G)
    assert.equal(mc.parseMemSize('1.5G'), 1.5 * G)
    assert.equal(mc.parseMemSize('64GiB'), 64 * G)
    assert.equal(mc.parseMemSize('1024'), 1024)
    for (const bad of ['', 'infinity', '[not set]', '0', '-1G', '12X', 'G']) assert.equal(mc.parseMemSize(bad), null, bad)
  })

  it('default 12G per worker; node-role slice: 48G local, 56G headless', () => {
    const c = cfg()
    assert.equal(c.enabled, true)
    assert.equal(c.memMaxBytes, 12 * G)
    assert.equal(c.source, 'default')
    assert.equal(c.sliceMaxBytes, 48 * G)
    assert.equal(c.slice, 'kovo-workers.slice')
    assert.equal(cfg({}, { KOVO_POOL_NODE: 'kovo-worker-1' }).sliceMaxBytes, 56 * G)
  })

  it('--mem-max > --mem-tier heavy > KOVO_WORKER_MEM_MAX > default; KOVO_WORKERS_MEM_MAX sets the slice', () => {
    const env = { KOVO_WORKER_MEM_MAX: '16G', KOVO_WORKERS_MEM_MAX: '48G' }
    assert.equal(cfg({}, env).memMaxBytes, 16 * G)
    assert.equal(cfg({}, env).source, 'KOVO_WORKER_MEM_MAX')
    assert.equal(cfg({ memTier: 'heavy' }, env).memMaxBytes, 32 * G)
    assert.equal(cfg({ memTier: 'standard' }, env).memMaxBytes, 16 * G)
    assert.equal(cfg({ memMax: '4G', memTier: 'heavy' }, env).memMaxBytes, 4 * G)
    assert.equal(cfg({ memMax: '4G', memTier: 'heavy' }, env).source, '--mem-max')
    assert.equal(cfg({}, env).sliceMaxBytes, 48 * G)
    assert.equal(cfg({}, env).sliceMaxExplicit, true)
  })

  it('KOVO_WORKER_MEM_CAP=0 disables; node --test is hermetic unless KOVO_WORKER_MEM_CAP=1', () => {
    for (const v of ['0', 'false', 'off']) {
      const c = mc.resolveMemCapConfig({}, { KOVO_WORKER_MEM_CAP: v })
      assert.equal(c.enabled, false, v)
      assert.match(String(c.reason), /KOVO_WORKER_MEM_CAP=0/)
    }
    assert.equal(mc.resolveMemCapConfig({}, { NODE_TEST_CONTEXT: 'child' }).reason, 'disabled:hermetic-test')
    assert.equal(mc.resolveMemCapConfig({}, {}).enabled, true)
  })

  it('invalid sizes / tiers throw; the CLI parser maps them to usage errors', () => {
    assert.throws(() => cfg({ memMax: 'lots' }), /invalid --mem-max "lots"/)
    assert.throws(() => cfg({}, { KOVO_WORKER_MEM_MAX: '12X' }), /invalid KOVO_WORKER_MEM_MAX/)
    assert.throws(() => cfg({}, { KOVO_WORKERS_MEM_MAX: 'nope' }), /invalid KOVO_WORKERS_MEM_MAX/)
    assert.throws(() => cfg({ memTier: 'huge' }), /invalid --mem-tier/)
    const ok = dw.parseArgs(['--prompt', 'x', '--mem-max', '8G', '--mem-tier=heavy'])
    assert.equal(ok.memMax, '8G')
    assert.equal(ok.memTier, 'heavy')
    assert.throws(() => dw.parseArgs(['--prompt', 'x', '--mem-max', '0']), (e: Error) => e instanceof dw.DispatchUsageError)
    assert.throws(() => dw.parseArgs(['--prompt', 'x', '--mem-tier', 'xl']), (e: Error) => e instanceof dw.DispatchUsageError && /--mem-tier/.test(e.message))
  })
})

describe('worker-memcap: systemd-run argv', () => {
  it('unit name: kovo-worker-<branch slug>-<ts>-<pid>[-role], sanitized', () => {
    const now = Date.UTC(2026, 11, 3, 21, 39, 5)
    assert.equal(mc.buildUnitName({ branch: 'agents/dispatch-memcap', now, pid: 42 }), 'kovo-worker-dispatch-memcap-20261203T213905Z-42')
    assert.equal(mc.buildUnitName({ branch: 'HEAD', worktree: '/tmp/wt x@y', now, pid: 1, role: 'opencode' }), 'kovo-worker-wt-x-y-20261203T213905Z-1-opencode')
    assert.equal(mc.buildUnitName({ branch: null, worktree: '/', now, pid: 1 }), 'kovo-worker-worker-20261203T213905Z-1')
  })

  it('wrapper: user scope in kovo-workers.slice with MemoryMax bytes + MemorySwapMax=0, then -- <cmd> <args>', () => {
    const args = mc.buildScopeArgs({ unit: 'kovo-worker-a-1', config: cfg(), command: 'claude', args: ['-p', '--model', 'opus'] })
    assert.deepEqual(args, [
      '--user', '--scope', '-q', '--unit=kovo-worker-a-1', '--slice=kovo-workers.slice',
      '-p', `MemoryMax=${12 * G}`, '-p', 'MemorySwapMax=0', '--', 'claude', '-p', '--model', 'opus',
    ])
  })
})

/** Scripted fake for `run(cmd, args)`; records calls. */
function fakeRun(handlers: Record<string, (args: string[]) => RunResult>): { run: Run; calls: string[] } {
  const calls: string[] = []
  const run: Run = (cmd, args) => {
    calls.push(`${cmd} ${args.join(' ')}`)
    const key = cmd === 'systemctl' ? `systemctl ${args[1]}` : cmd
    return handlers[key]?.(args) ?? { status: 0, stdout: '' }
  }
  return { run, calls }
}

describe('worker-memcap: probe + graceful fallback', () => {
  it('non-Linux, missing systemd-run, and no user bus -> unavailable (no slice mutation)', () => {
    assert.deepEqual(mc.probeSystemdScope({ config: cfg(), run: () => ({ status: 0 }), platform: 'darwin' }).reason, 'platform:darwin')
    const enoent = Object.assign(new Error('spawnSync systemd-run ENOENT'), { code: 'ENOENT' })
    assert.equal(mc.probeSystemdScope({ config: cfg(), run: () => ({ status: null, error: enoent }), platform: 'linux' }).reason, 'systemd-run:ENOENT')
    const noBus = fakeRun({ 'systemctl show': () => ({ status: 1, stderr: 'Failed to connect to bus' }) })
    const p = mc.probeSystemdScope({ config: cfg(), run: noBus.run, platform: 'linux' })
    assert.equal(p.available, false)
    assert.equal(p.reason, 'systemctl-user-bus:exit-1')
    assert.ok(!noBus.calls.some((c) => c.includes('set-property')))
  })

  it('caps the slice once when absent (infinity); leaves an existing cap alone unless KOVO_WORKERS_MEM_MAX differs', () => {
    const absent = fakeRun({ 'systemctl show': () => ({ status: 0, stdout: 'MemoryMax=infinity\n' }) })
    assert.equal(mc.probeSystemdScope({ config: cfg(), run: absent.run, platform: 'linux' }).sliceSet, true)
    assert.ok(absent.calls.includes(`systemctl --user set-property --runtime kovo-workers.slice MemoryMax=${48 * G}`), absent.calls.join('\n'))

    const operatorSet = fakeRun({ 'systemctl show': () => ({ status: 0, stdout: `MemoryMax=${48 * G}\n` }) })
    assert.equal(mc.probeSystemdScope({ config: cfg(), run: operatorSet.run, platform: 'linux' }).sliceSet, false)
    assert.ok(!operatorSet.calls.some((c) => c.includes('set-property')))

    const explicit = fakeRun({ 'systemctl show': () => ({ status: 0, stdout: `MemoryMax=${48 * G}\n` }) })
    mc.probeSystemdScope({ config: cfg({}, { KOVO_WORKERS_MEM_MAX: '80G' }), run: explicit.run, platform: 'linux' })
    assert.ok(explicit.calls.includes(`systemctl --user set-property --runtime kovo-workers.slice MemoryMax=${80 * G}`))

    const dry = fakeRun({ 'systemctl show': () => ({ status: 0, stdout: 'MemoryMax=infinity\n' }) })
    const d = mc.probeSystemdScope({ config: cfg(), run: dry.run, platform: 'linux', apply: false })
    assert.equal(d.sliceNeedsSet, true)
    assert.ok(!dry.calls.some((c) => c.includes('set-property')), 'dry-run never mutates the slice')
  })

  it('set-property failure warns but keeps the per-worker cap', () => {
    const { run } = fakeRun({
      'systemctl show': () => ({ status: 0, stdout: 'MemoryMax=infinity\n' }),
      'systemctl set-property': () => ({ status: 1 }),
    })
    const warnings: string[] = []
    const cap = mc.createMemCap({ config: cfg(), run, platform: 'linux', branch: 'agents/x', warn: (t: string) => warnings.push(t) })
    assert.equal(cap.enabled, true)
    assert.equal(warnings.length, 1)
    assert.match(warnings[0], /could not cap kovo-workers\.slice/)
  })

  it('unavailable systemd: warns ONCE per process, wrap() is the identity', () => {
    mc.resetMemCapWarnings()
    const warnings: string[] = []
    const inv = { command: 'claude', args: ['-p'] }
    for (let i = 0; i < 2; i++) {
      const cap = mc.createMemCap({ config: cfg(), run: () => ({ status: 1 }), platform: 'linux', warn: (t: string) => warnings.push(t) })
      assert.equal(cap.enabled, false)
      assert.match(String(cap.reason), /^unavailable:systemd-run:exit-1$/)
      assert.equal(cap.wrap(inv).inv, inv)
      assert.equal(cap.wrap(inv).scope, null)
    }
    assert.equal(warnings.length, 1)
    assert.match(warnings[0], /running worker UNCAPPED/)
  })
})

describe('worker-memcap: OOM classification + peak tracking', () => {
  const config = cfg()
  it('Result=oom-kill is an OOM regardless of exit shape', () => {
    const r = mc.classifyScopeExit({ show: { Result: 'oom-kill', MemoryPeak: String(12 * G) }, exitCode: null, signal: 'SIGTERM', config })
    assert.deepEqual(r, { oom: true, evidence: 'result:oom-kill', memPeak: 12 * G, result: 'oom-kill' })
  })

  it('SIGKILL/137 with MemoryPeak ~= MemoryMax is an OOM even after the unit was collected', () => {
    assert.equal(mc.classifyScopeExit({ show: {}, signal: 'SIGKILL', polledPeak: 12 * G - 1024, config }).oom, true)
    assert.equal(mc.classifyScopeExit({ show: {}, exitCode: 137, polledPeak: 12 * G, config }).evidence, 'sigkill+peak≈max')
  })

  it('SIGKILL far below the cap, or a clean exit at high peak, is NOT an OOM', () => {
    assert.equal(mc.classifyScopeExit({ show: { Result: 'success' }, signal: 'SIGKILL', polledPeak: 2 * G, config }).oom, false)
    const clean = mc.classifyScopeExit({ show: { Result: 'success', MemoryPeak: '[not set]' }, exitCode: 0, polledPeak: 12 * G, config })
    assert.equal(clean.oom, false)
    assert.equal(clean.memPeak, 12 * G)
    assert.equal(mc.classifyScopeExit({ show: {}, exitCode: 0, config }).memPeak, null)
  })

  it('peak tracker resolves the scope cgroup once and keeps the max memory.peak sample', () => {
    const cgroupRoot = tmp('kovo-memcap-cg-')
    const cg = '/user.slice/kovo.slice/kovo-workers.slice/kovo-worker-a-1.scope'
    mkdirSync(join(cgroupRoot, cg), { recursive: true })
    const { run, calls } = fakeRun({ 'systemctl show': () => ({ status: 0, stdout: `ControlGroup=${cg}\n` }) })
    const t = mc.createPeakTracker({ unit: 'kovo-worker-a-1', run, cgroupRoot, readFile: (p) => readFileSync(p, 'utf8') })
    writeFileSync(join(cgroupRoot, cg, 'memory.peak'), '1000\n')
    assert.equal(t.sample(), 1000)
    writeFileSync(join(cgroupRoot, cg, 'memory.peak'), '5000\n')
    t.sample()
    rmSync(join(cgroupRoot, cg), { recursive: true }) // scope gone after exit
    assert.equal(t.sample(), 5000)
    assert.equal(t.stop(), 5000)
    assert.equal(calls.length, 1, 'ControlGroup is looked up once')
  })

  it('registry status: oom action wins over the exit-code mapping', () => {
    assert.equal(dw.registryExitStatus(137, 'oom'), 'oom')
    assert.equal(dw.registryExitStatus(137), 'failed')
    assert.equal(dw.registryExitStatus(0), 'done')
  })
})

// ---------- CLI: real dispatcher, fake systemd-run / systemctl on PATH ----------

interface Fakes {
  dir: string
  binDir: string
  stateDir: string
  callLog: string
  claudeBin: string
}

function makeFakes(): Fakes {
  const dir = tmp('kovo-memcap-cli-')
  const binDir = join(dir, 'bin')
  const stateDir = join(dir, 'state')
  mkdirSync(binDir)
  mkdirSync(stateDir)
  const callLog = join(dir, 'calls.jsonl')
  const prelude = `#!/usr/bin/env node
const fs = require('node:fs'); const path = require('node:path'); const cp = require('node:child_process')
const argv = process.argv.slice(2)
fs.appendFileSync(process.env.FAKE_CALL_LOG, JSON.stringify({ who: path.basename(process.argv[1]), argv, kill: process.env.CLAUDE_CODE_NO_MODEL_FALLBACK ?? null }) + '\\n')
const state = (n) => path.join(process.env.FAKE_SD_STATE, n)
`
  // systemd-run --scope: emulates exec of the command inside the scope; FAKE_SCOPE_OOM=1 emulates a
  // cgroup MemoryMax kill (OOMPolicy=stop SIGKILLs the whole scope) and records the failed unit.
  writeFileSync(
    join(binDir, 'systemd-run'),
    `${prelude}
if (argv[0] === '--version') { console.log('systemd 262 (fake)'); process.exit(0) }
const unit = (argv.find((a) => a.startsWith('--unit=')) || '').slice(7)
if (process.env.FAKE_SCOPE_OOM === '1') {
  fs.writeFileSync(state(unit + '.oom'), process.env.FAKE_OOM_PEAK || '')
  process.kill(process.pid, 'SIGKILL')
}
const sep = argv.indexOf('--')
const r = cp.spawnSync(argv[sep + 1], argv.slice(sep + 2), { stdio: 'inherit' })
process.exit(r.status == null ? 1 : r.status)
`,
  )
  writeFileSync(
    join(binDir, 'systemctl'),
    `${prelude}
if (process.env.FAKE_NO_BUS === '1') { console.error('Failed to connect to bus: No medium found'); process.exit(1) }
const verb = argv[1]
if (verb === 'show' && argv[2] === 'kovo-workers.slice') {
  console.log('MemoryMax=' + (fs.existsSync(state('slice')) ? fs.readFileSync(state('slice'), 'utf8') : 'infinity'))
} else if (verb === 'set-property') {
  fs.writeFileSync(state('slice'), argv.find((a) => a.startsWith('MemoryMax=')).slice(10))
} else if (verb === 'show') {
  const oom = state(argv[2].replace(/\\.scope$/, '') + '.oom')
  if (argv.includes('ControlGroup')) console.log('ControlGroup=')
  else if (fs.existsSync(oom)) console.log('ActiveState=failed\\nResult=oom-kill\\nMemoryPeak=' + fs.readFileSync(oom, 'utf8'))
  else console.log('ActiveState=inactive\\nResult=success\\nMemoryPeak=[not set]')
}
`,
  )
  const claudeBin = join(binDir, 'mock-claude')
  writeFileSync(
    claudeBin,
    `${prelude}
let stdin = ''
process.stdin.on('data', (c) => { stdin += c })
process.stdin.on('end', () => {
  fs.writeFileSync(state('claude-stdin'), stdin)
  const frames = [
    { type: 'system', subtype: 'init', model: '${EXPECTED}' },
    { type: 'assistant', message: { model: '${EXPECTED}', content: [] } },
    { type: 'result', subtype: 'success', is_error: false, safety_stops: 0, result: 'done ok', usage: { fallback_credit: null }, modelUsage: { '${EXPECTED}': {} } },
  ]
  for (const f of frames) process.stdout.write(JSON.stringify(f) + '\\n')
})
`,
  )
  for (const f of ['systemd-run', 'systemctl', 'mock-claude']) chmodSync(join(binDir, f), 0o755)
  return { dir, binDir, stateDir, callLog, claudeBin }
}

function runCli(f: Fakes, args: string[], extraEnv: Record<string, string> = {}) {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env)) if (v !== undefined && !k.startsWith('CLAUDE_CODE_') && !k.startsWith('KOVO_')) env[k] = v
  Object.assign(env, {
    PATH: `${f.binDir}:${process.env.PATH}`,
    KOVO_WORKER_MEM_CAP: '1', // opt in under node --test (hermetic default is off)
    NODE_TEST_CONTEXT: 'child-v8', // isolation=none batches omit it; keeps the host-RAM default out
    KOVO_DISPATCH_CLAUDE_BIN: f.claudeBin,
    KOVO_DISPATCH_LOG_DIR: join(f.dir, 'logs'),
    KOVO_WORKER_REGISTRY: '0',
    FAKE_CALL_LOG: f.callLog,
    FAKE_SD_STATE: f.stateDir,
    ...extraEnv,
  })
  return spawnSync(process.execPath, [SCRIPT, ...args], { env, encoding: 'utf8', timeout: 20_000 })
}

function calls(f: Fakes): Array<{ who: string; argv: string[]; kill: string | null }> {
  if (!existsSync(f.callLog)) return []
  return readFileSync(f.callLog, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l))
}

function worktree(): string {
  const d = tmp('kovo-memcap-wt-')
  writeFileSync(join(d, 'uncommitted.ts'), 'export const wip = 1\n')
  return d
}

const DONE_RE = /^\[dispatch-worker\] DONE status=(\S+) exit=(\d+) .* mem_peak=(\d+|-) mem_cap=(\S+) log=\S+$/m

describe('worker-memcap: dispatch-worker CLI with fake systemd', { skip: process.platform !== 'linux' && 'systemd scopes are Linux-only' }, () => {
  it('clean run: claude exec()d inside a capped scope; slice capped once; DONE carries mem_peak + mem_cap', () => {
    const f = makeFakes()
    const wt = worktree()
    const r = runCli(f, ['--worktree', wt, '--prompt', 'Do the thing.', '--no-preamble'])
    assert.equal(r.status, 0, r.stderr)
    const m = DONE_RE.exec(r.stdout)
    assert.ok(m, r.stdout)
    assert.deepEqual([m[1], m[2], m[3], m[4]], ['clean', '0', '-', '12G'])
    const c = calls(f)
    const sd = c.find((x) => x.who === 'systemd-run' && x.argv[0] !== '--version')
    assert.ok(sd, JSON.stringify(c))
    const sep = sd.argv.indexOf('--')
    assert.deepEqual(sd.argv.slice(0, 3), ['--user', '--scope', '-q'])
    assert.match(sd.argv[3], /^--unit=kovo-worker-kovo-memcap-wt-\w+-\d{8}T\d{6}Z-\d+$/)
    assert.deepEqual(sd.argv.slice(4, sep), ['--slice=kovo-workers.slice', '-p', `MemoryMax=${12 * G}`, '-p', 'MemorySwapMax=0'])
    assert.equal(sd.argv[sep + 1], f.claudeBin)
    assert.ok(sd.argv.includes('bypassPermissions'))
    assert.equal(c.find((x) => x.who === 'mock-claude')?.kill, '1', 'kill-switch env reaches claude through the scope')
    assert.equal(readFileSync(join(f.stateDir, 'claude-stdin'), 'utf8'), 'Do the thing.', 'prompt reaches claude on stdin')
    assert.equal(readFileSync(join(f.stateDir, 'slice'), 'utf8'), String(48 * G))
    assert.equal(c.filter((x) => x.argv[1] === 'set-property').length, 1)
  })

  it('cap kill: status=oom exit=137 mem_peak=<bytes>, no handoff/escalation, unit reset, worktree intact', () => {
    const f = makeFakes()
    const wt = worktree()
    const r = runCli(f, ['--worktree', wt, '--prompt', 'x', '--fallback', 'opencode', '--mem-tier', 'heavy'], {
      FAKE_SCOPE_OOM: '1',
      FAKE_OOM_PEAK: String(32 * G),
      KOVO_DISPATCH_OPENCODE_BIN: join(f.binDir, 'never-opencode'),
    })
    assert.equal(r.status, 137, r.stderr)
    const m = DONE_RE.exec(r.stdout)
    assert.ok(m, r.stdout)
    assert.deepEqual([m[1], m[2], m[3], m[4]], ['oom', '137', String(32 * G), '32G'])
    assert.match(r.stdout, /^oom: worker scope kovo-worker-\S+ killed at MemoryMax=32G \(result:oom-kill\)/m)
    assert.match(r.stderr, /\[dispatch-worker\] oom: scope kovo-worker-/)
    const c = calls(f)
    const sd = c.find((x) => x.who === 'systemd-run' && x.argv[0] !== '--version')
    assert.ok(sd?.argv.includes(`MemoryMax=${32 * G}`))
    assert.ok(c.some((x) => x.who === 'systemctl' && x.argv[1] === 'reset-failed' && /^kovo-worker-.*\.scope$/.test(x.argv[2])))
    assert.ok(!c.some((x) => x.who === 'mock-claude'), 'scope killed before claude ran')
    assert.deepEqual(readdirSync(wt), ['uncommitted.ts'], 'no .kovo-handoff.json, no escalation')
  })

  it('no user bus: warns once and runs claude UNCAPPED (mem_cap=off)', () => {
    const f = makeFakes()
    const r = runCli(f, ['--worktree', worktree(), '--prompt', 'x'], { FAKE_NO_BUS: '1' })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stderr.match(/running worker UNCAPPED/g)?.length, 1)
    assert.deepEqual(DONE_RE.exec(r.stdout)?.slice(1), ['clean', '0', '-', 'off'])
    const c = calls(f)
    assert.ok(!c.some((x) => x.who === 'systemd-run' && x.argv[0] !== '--version'))
    assert.ok(c.some((x) => x.who === 'mock-claude'))
  })

  it('KOVO_WORKER_MEM_CAP=0: no systemd calls at all', () => {
    const f = makeFakes()
    const r = runCli(f, ['--worktree', worktree(), '--prompt', 'x'], { KOVO_WORKER_MEM_CAP: '0' })
    assert.equal(r.status, 0, r.stderr)
    assert.ok(!/UNCAPPED/.test(r.stderr))
    assert.deepEqual(calls(f).map((x) => x.who), ['mock-claude'])
    assert.equal(DONE_RE.exec(r.stdout)?.[4], 'off')
  })

  it('--dry-run prints the exact systemd-run wrapper and never mutates the slice or spawns', () => {
    const f = makeFakes()
    const r = runCli(f, ['--dry-run', '--worktree', worktree(), '--prompt', 'x', '--mem-tier', 'heavy', '--mem-max', '20G'], { KOVO_WORKER_MEM_MAX: '8G' })
    assert.equal(r.status, 0, r.stderr)
    const plan = JSON.parse(r.stdout) as { memCap: { enabled: boolean; command: string; args: string[]; memMax: string; source: string; sliceNeedsSet: boolean }; command: string }
    assert.equal(plan.memCap.enabled, true)
    assert.equal(plan.memCap.memMax, '20G')
    assert.equal(plan.memCap.source, '--mem-max')
    assert.equal(plan.memCap.sliceNeedsSet, true)
    assert.equal(plan.memCap.command, 'systemd-run')
    assert.ok(plan.memCap.args.includes(`MemoryMax=${20 * G}`))
    assert.equal(plan.memCap.args[plan.memCap.args.indexOf('--') + 1], plan.command)
    const c = calls(f)
    assert.ok(!c.some((x) => x.argv[1] === 'set-property'))
    assert.ok(!c.some((x) => x.who === 'mock-claude' || (x.who === 'systemd-run' && x.argv[0] !== '--version')))
  })

  it('invalid KOVO_WORKER_MEM_MAX is a usage error (exit 2) before anything spawns', () => {
    const f = makeFakes()
    const r = runCli(f, ['--worktree', worktree(), '--prompt', 'x'], { KOVO_WORKER_MEM_MAX: 'big' })
    assert.equal(r.status, 2)
    assert.match(r.stderr, /invalid KOVO_WORKER_MEM_MAX "big"/)
    assert.deepEqual(calls(f), [])
  })
})
