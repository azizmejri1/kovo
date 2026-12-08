import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { PassThrough, Writable } from 'node:stream'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const EXPECTED = 'claude-opus-5-5'
const OPENCODE_ARGS_PREFIX = ['run', '--format', 'json', '-m', 'opencode-go/deepseek-v4.1-flash', '--auto', '--archived']
const KILL_SWITCHES = {
  CLAUDE_CODE_NO_MODEL_FALLBACK: '1',
  CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK: '1',
  CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK: '1',
} as const

// ---------- typed view of the untyped ESM module ----------

type Tier = 'standard' | 'security-adjacent'
type Mode = 'implement' | 'review' | 'research'
type Fallback = 'handoff' | 'opencode'

interface DispatchOptions {
  tier: Tier
  worktree?: string
  prompt?: string
  promptFile?: string
  expectedModel: string
  mode: Mode
  fallback: Fallback
  dryRun: boolean
  help: boolean
  stream?: boolean
  log?: string
}

interface Invocation {
  command: string
  args: string[]
  env: Record<string, string | undefined>
  envOverrides: Record<string, string>
  cwd: string
  stdin?: string
}

interface InspectorState {
  frames: number
  detectedModels: string[]
  safetyStops: number
  fallbackCredit: unknown
  sawResult: boolean
  sawCleanResult: boolean
  violation: { reason: string } | null
}

interface SpawnOpts {
  cwd?: string
  env?: Record<string, string | undefined>
}

type SpawnImpl = (command: string, args: string[], opts: SpawnOpts) => MockChild

interface DispatchDeps {
  claudeBin?: string
  opencodeBin?: string
  spawnImpl?: SpawnImpl
  stdout?: Writable
  stderr?: Writable
  env?: Record<string, string | undefined>
  killGraceMs?: number
  transientRetryDelayMs?: number
  signal?: AbortSignal
}

interface DispatchResult {
  exitCode: number
  action: string
  reason?: string
  handoffPath?: string
  logPath?: string | null
  summary?: string
  retriedReason?: string
}

interface HandoffRecord {
  reason: string
  detectedModels: string[]
  safetyStops: number
  fallbackCredit: unknown
  tier: Tier
  worktree: string
  nextTier: string
  tertiaryTier: string
  mode: Mode
  expectedModel: string
  fallback: Fallback
}

interface DispatchModule {
  HANDOFF_EXIT_CODE: number
  HANDOFF_FILENAME: string
  DispatchUsageError: new (message: string) => Error
  parseArgs(argv: string[]): DispatchOptions
  resolvePrompt(opts: Partial<DispatchOptions>, readFile?: (p: string) => string): string
  isExpectedModel(modelId: unknown, expectedModel: string): boolean
  buildClaudeInvocation(input: {
    mode?: Mode
    worktree: string
    prompt: string
    baseEnv?: Record<string, string | undefined>
    claudeBin?: string
  }): Invocation
  buildOpencodeInvocation(input: { worktree: string; prompt: string; mode?: Mode; opencodeBin?: string }): Invocation
  RESEARCH_OPENCODE_DIRECTIVE: string
  resolveHandoffPath(input: { mode: Mode; worktree: string; env?: Record<string, string | undefined>; now?: number; pid?: number }): string
  prepareWorkerPrompt(
    prompt: string,
    opts: { mode: Mode; preamble?: boolean },
    ctx: { worktree: string; exists?: (p: string) => boolean; readFile?: (p: string) => string; baseline?: unknown },
  ): { prompt: string; preamble: string | null }
  parseFrames(text: string, expectedModel?: string): InspectorState
  runDispatch(options: string[] | Partial<DispatchOptions>, deps?: DispatchDeps): Promise<DispatchResult>
  isTransientViolation(violation: unknown, state?: { safetyStops?: number }): boolean
  resolveTransientRetryDelayMs(env?: Record<string, string | undefined>): number
  TRANSIENT_RETRY_DELAY_MS: number
  truncateResultText(text: string, limits?: { maxChars?: number; maxLines?: number }): string
  SUMMARY_TRUNCATION_MARKER: string
  SUMMARY_MAX_LINES: number
}

const mod = (await import(pathToFileURL(SCRIPT).href)) as DispatchModule
const outcome = (await import(pathToFileURL(join(dirname(SCRIPT), 'lib', 'dispatch-outcome.mjs')).href)) as {
  violationSignal(kind: string, detail?: Record<string, unknown>): unknown
  makeViolation(signals: unknown[]): { reason: string; signals: unknown[] }
}

// ---------- helpers ----------

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

function makeWorktree(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dispatch-wt-'))
  tmpRoots.push(dir)
  writeFileSync(join(dir, 'uncommitted.ts'), 'export const wip = 1\n')
  return dir
}

function sink(): Writable & { text: () => string } {
  const chunks: string[] = []
  const w = new Writable({
    write(chunk: Buffer | string, _enc, cb) {
      chunks.push(String(chunk))
      cb()
    },
  }) as Writable & { text: () => string }
  w.text = () => chunks.join('')
  return w
}

const line = (frame: unknown): string => `${JSON.stringify(frame)}\n`
const init = (model = EXPECTED) => ({ type: 'system', subtype: 'init', model, session_id: 's' })
const assistant = (model: string) => ({
  type: 'assistant',
  message: { model, role: 'assistant', content: [{ type: 'text', text: 'ok' }] },
})
const result = (overrides: Record<string, unknown> = {}) => ({
  type: 'result',
  subtype: 'success',
  is_error: false,
  safety_stops: 0,
  usage: { input_tokens: 1, output_tokens: 1, fallback_credit: null },
  modelUsage: { [EXPECTED]: { inputTokens: 1, outputTokens: 1 } },
  ...overrides,
})

class MockChild extends EventEmitter {
  stdin = new PassThrough()
  stdout = new PassThrough()
  stderr = new PassThrough()
  exitCode: number | null = null
  signalCode: string | null = null
  killSignals: string[] = []
  framesWritten = 0
  stdinText = ''

  constructor() {
    super()
    this.stdin.on('data', (c: Buffer) => {
      this.stdinText += String(c)
    })
  }

  get closed(): boolean {
    return this.exitCode !== null || this.signalCode !== null
  }

  kill(signal: string): boolean {
    this.killSignals.push(signal)
    setImmediate(() => this.finish(null, signal))
    return true
  }

  finish(code: number | null, signal: string | null): void {
    if (this.closed) return
    this.exitCode = code
    this.signalCode = signal
    this.stdout.end()
    this.stderr.end()
    setImmediate(() => this.emit('close', code, signal))
  }
}

interface Script {
  frames?: unknown[]
  raw?: string
  chunks?: string[]
  exitCode?: number
  hang?: boolean
  /** Stdout chunks the mock opencode child writes before exiting. */
  opencodeChunks?: string[]
}

interface SpawnCall {
  command: string
  args: string[]
  cwd?: string
  env?: Record<string, string | undefined>
  child: MockChild
}

/** spawnImpl that plays scripted frames for `claude` and exits with a code for `opencode`. */
function mockSpawn(script: Script, opencodeExit = 0): { spawnImpl: SpawnImpl; calls: SpawnCall[] } {
  const calls: SpawnCall[] = []
  const spawnImpl: SpawnImpl = (command, args, opts) => {
    const child = new MockChild()
    calls.push({ command, args, cwd: opts.cwd, env: opts.env, child })
    if (command === 'mock-opencode') {
      setImmediate(() => {
        for (const c of script.opencodeChunks ?? []) child.stdout.write(c)
        child.finish(opencodeExit, null)
      })
      return child
    }
    const chunks = script.chunks ?? (script.raw !== undefined ? [script.raw] : (script.frames ?? []).map(line))
    let i = 0
    const tick = () => {
      if (child.closed) return
      if (i < chunks.length) {
        child.stdout.write(chunks[i++])
        child.framesWritten = i
        setTimeout(tick, 2)
      } else if (!script.hang) {
        child.finish(script.exitCode ?? 0, null)
      }
    }
    setImmediate(tick)
    return child
  }
  return { spawnImpl, calls }
}

async function dispatch(
  opts: Partial<DispatchOptions>,
  script: Script,
  opencodeExit = 0,
  extraEnv: Record<string, string> = {},
): Promise<{ res: DispatchResult; calls: SpawnCall[]; worktree: string; stderr: string; stdout: string }> {
  const worktree = opts.worktree ?? makeWorktree()
  const { spawnImpl, calls } = mockSpawn(script, opencodeExit)
  const out = sink()
  const err = sink()
  const res = await mod.runDispatch(
    { prompt: 'Implement the stream.', ...opts, worktree },
    { spawnImpl, claudeBin: 'mock-claude', opencodeBin: 'mock-opencode', stdout: out, stderr: err, env: { PATH: '/usr/bin', ...extraEnv }, killGraceMs: 50, transientRetryDelayMs: 0 },
  )
  return { res, calls, worktree, stderr: err.text(), stdout: out.text() }
}

function readHandoff(worktree: string): HandoffRecord {
  return JSON.parse(readFileSync(join(worktree, mod.HANDOFF_FILENAME), 'utf8')) as HandoffRecord
}

function assertWorktreePreserved(worktree: string, expectHandoff: boolean): void {
  assert.equal(readFileSync(join(worktree, 'uncommitted.ts'), 'utf8'), 'export const wip = 1\n')
  const expected = expectHandoff ? [mod.HANDOFF_FILENAME, 'uncommitted.ts'] : ['uncommitted.ts']
  assert.deepEqual(readdirSync(worktree).sort(), expected.sort())
}

// ---------- 1. CLI argument parsing ----------

describe('dispatch-worker: argument parsing', () => {
  it('applies defaults', () => {
    const o = mod.parseArgs(['--prompt', 'do it'])
    assert.equal(o.tier, 'standard')
    assert.equal(o.mode, 'implement')
    assert.equal(o.fallback, 'handoff')
    assert.equal(o.expectedModel, EXPECTED)
    assert.equal(o.worktree, undefined)
    assert.equal(o.dryRun, false)
  })

  it('parses every flag in both "--flag value" and "--flag=value" forms', () => {
    const o = mod.parseArgs([
      '--tier', 'security-adjacent', '--worktree=/tmp/wt', '--prompt', 'p',
      '--expected-model=claude-opus-5-5', '--mode', 'review', '--fallback=opencode', '--dry-run',
    ])
    assert.deepEqual(
      { tier: o.tier, worktree: o.worktree, prompt: o.prompt, model: o.expectedModel, mode: o.mode, fb: o.fallback, dry: o.dryRun },
      { tier: 'security-adjacent', worktree: '/tmp/wt', prompt: 'p', model: EXPECTED, mode: 'review', fb: 'opencode', dry: true },
    )
    assert.equal(mod.parseArgs(['--prompt-file', 'x.md']).promptFile, 'x.md')
  })

  it('allows --help without a prompt', () => {
    assert.equal(mod.parseArgs(['-h']).help, true)
    assert.equal(mod.parseArgs(['--help']).help, true)
  })

  it('rejects invalid values cleanly with DispatchUsageError', () => {
    const bad: string[][] = [
      ['--prompt', 'p', '--tier', 'yolo'],
      ['--prompt', 'p', '--mode', 'write'],
      ['--prompt', 'p', '--fallback', 'sonnet'],
      ['--prompt', 'p', '--expected-model', ''],
      ['--prompt', 'p', '--prompt-file', 'f'],
      [],
      ['--prompt'],
      ['--prompt', 'p', '--fallback-model', 'claude-opus-4-8'],
      ['--prompt', 'p', 'stray'],
      ['--prompt', 'a', '--prompt', 'b'],
      ['--prompt', '   '],
    ]
    for (const argv of bad) {
      assert.throws(() => mod.parseArgs(argv), mod.DispatchUsageError, `argv ${JSON.stringify(argv)}`)
    }
  })

  it('reads --prompt-file as UTF-8 and rejects missing/empty files', () => {
    const dir = makeWorktree()
    const f = join(dir, 'prompt.md')
    writeFileSync(f, 'Task: überprüfen ✓\n', 'utf8')
    assert.equal(mod.resolvePrompt({ promptFile: f }), 'Task: überprüfen ✓\n')
    assert.throws(() => mod.resolvePrompt({ promptFile: join(dir, 'missing.md') }), mod.DispatchUsageError)
    writeFileSync(join(dir, 'empty.md'), '\n')
    assert.throws(() => mod.resolvePrompt({ promptFile: join(dir, 'empty.md') }), mod.DispatchUsageError)
  })

  it('returns usage exit code 2 for a non-existent worktree without spawning', async () => {
    const { spawnImpl, calls } = mockSpawn({})
    const res = await mod.runDispatch(
      { prompt: 'x', worktree: join(tmpdir(), 'kovo-dispatch-does-not-exist-xyz') },
      { spawnImpl, stdout: sink(), stderr: sink() },
    )
    assert.equal(res.exitCode, 2)
    assert.equal(calls.length, 0)
  })
})

// ---------- 2. Claude command & env builder ----------

describe('dispatch-worker: claude invocation builder', () => {
  const wt = '/tmp/some-wt'

  it('always injects the 3 fallback kill-switches, even over a hostile base env', () => {
    for (const mode of ['implement', 'review', 'research'] as const) {
      const inv = mod.buildClaudeInvocation({
        mode,
        worktree: wt,
        prompt: 'p',
        baseEnv: { PATH: '/bin', CLAUDE_CODE_NO_MODEL_FALLBACK: '0', CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK: '' },
      })
      for (const [k, v] of Object.entries(KILL_SWITCHES)) {
        assert.equal(inv.env[k], v, `${mode}: ${k}`)
        assert.equal(inv.envOverrides[k], v)
      }
      assert.equal(inv.env.PATH, '/bin')
      assert.equal(inv.cwd, wt)
      assert.equal(inv.stdin, 'p')
    }
  })

  it('never passes --fallback-model', () => {
    for (const mode of ['implement', 'review', 'research'] as const) {
      const { args } = mod.buildClaudeInvocation({ mode, worktree: wt, prompt: 'p' })
      assert.ok(!args.some((a) => a.startsWith('--fallback-model')), `${mode}: ${args.join(' ')}`)
    }
  })

  it('implement mode: bypassPermissions + pinned opus stream-json', () => {
    const { command, args } = mod.buildClaudeInvocation({ mode: 'implement', worktree: wt, prompt: 'p', claudeBin: 'claude' })
    assert.equal(command, 'claude')
    assert.deepEqual(args, [
      '-p', '--permission-mode', 'bypassPermissions', '--no-session-persistence',
      '--model', 'opus', '--output-format', 'stream-json', '--verbose',
    ])
    assert.ok(!args.includes('--safe-mode'))
  })

  it('review mode: --safe-mode + read-only tools, no bypassPermissions', () => {
    const { args } = mod.buildClaudeInvocation({ mode: 'review', worktree: wt, prompt: 'p' })
    assert.deepEqual(args, [
      '-p', '--safe-mode', '--tools', 'Read,Grep,Glob', '--no-session-persistence',
      '--model', 'opus', '--output-format', 'stream-json', '--verbose',
    ])
    assert.ok(!args.includes('bypassPermissions'))
    assert.ok(!args.includes('--permission-mode'))
  })

  it('research mode: --safe-mode + Read,Grep,Glob + read-only Agent subagents; no write/Bash tools', () => {
    const research = mod.buildClaudeInvocation({ mode: 'research', worktree: wt, prompt: 'p' })
    assert.ok(research.args.includes('--safe-mode'))
    const tools = research.args[research.args.indexOf('--tools') + 1].split(',')
    assert.deepEqual(tools, ['Read', 'Grep', 'Glob', 'Agent'])
    for (const banned of ['Bash', 'Edit', 'Write', 'NotebookEdit']) assert.ok(!tools.includes(banned), banned)
    assert.ok(!research.args.includes('bypassPermissions'))
    assert.ok(!research.args.includes('--permission-mode'))
    assert.deepEqual(research.args.slice(research.args.indexOf('--model'), research.args.indexOf('--model') + 2), ['--model', 'opus'])
  })

  it('research mode: opencode fallback prompt carries the read-only directive; other modes are untouched', () => {
    const r = mod.buildOpencodeInvocation({ worktree: wt, prompt: 'Trace X.', mode: 'research' })
    assert.deepEqual(r.args, [...OPENCODE_ARGS_PREFIX, `${mod.RESEARCH_OPENCODE_DIRECTIVE}Trace X.`])
    assert.match(mod.RESEARCH_OPENCODE_DIRECTIVE, /READ-ONLY/)
    for (const mode of ['implement', 'review'] as const) {
      assert.deepEqual(mod.buildOpencodeInvocation({ worktree: wt, prompt: 'Trace X.', mode }).args, [...OPENCODE_ARGS_PREFIX, 'Trace X.'])
    }
  })

  it('research mode never gets the writer-only velocity preamble (matches review)', () => {
    const kovoLike = { exists: () => true, readFile: () => '--preflight', baseline: null }
    const impl = mod.prepareWorkerPrompt('Task.', { mode: 'implement' }, { worktree: wt, ...kovoLike })
    assert.ok(impl.preamble, 'implement mode gets the preamble in a Kovo checkout')
    for (const mode of ['review', 'research'] as const) {
      const p = mod.prepareWorkerPrompt('Task.', { mode }, { worktree: wt, ...kovoLike })
      assert.equal(p.preamble, null, mode)
      assert.equal(p.prompt, 'Task.', mode)
    }
  })

  it('handoff path: writer modes stay in the worktree; research goes outside the repo', () => {
    for (const mode of ['implement', 'review'] as const) {
      assert.equal(mod.resolveHandoffPath({ mode, worktree: wt }), join(wt, mod.HANDOFF_FILENAME))
    }
    const p = mod.resolveHandoffPath({ mode: 'research', worktree: '/home/u/guardian', env: {}, now: 123, pid: 9 })
    assert.equal(p, join(tmpdir(), 'kovo-research-handoffs', `guardian-123-9${mod.HANDOFF_FILENAME}`))
    const q = mod.resolveHandoffPath({ mode: 'research', worktree: '/r/repo', env: { KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: '/x/h' }, now: 1, pid: 2 })
    assert.equal(q, join('/x/h', `repo-1-2${mod.HANDOFF_FILENAME}`))
  })

  it('opencode invocation is pinned to deepseek-v4.1-flash on the same worktree', () => {
    const inv = mod.buildOpencodeInvocation({ worktree: wt, prompt: 'the task' })
    assert.equal(inv.command, 'opencode')
    assert.deepEqual(inv.args, [...OPENCODE_ARGS_PREFIX, 'the task'])
    assert.equal(inv.cwd, wt)
  })
})

// ---------- 3. model matching & frame parser ----------

describe('dispatch-worker: model matching and frame parser', () => {
  it('isExpectedModel accepts exact + dated/variant suffixes, rejects other versions and families', () => {
    for (const ok of [EXPECTED, `${EXPECTED}-20261101`, `${EXPECTED}[1m]`]) {
      assert.equal(mod.isExpectedModel(ok, EXPECTED), true, ok)
    }
    for (const bad of [
      'claude-opus-4-8', 'claude-opus-5', 'claude-opus-5-50', 'claude-opus-5-4', 'claude-sonnet-5-5',
      'claude-haiku-5-5', 'opus', '', '<synthetic>', `x-${EXPECTED}`, undefined, 42,
    ]) {
      assert.equal(mod.isExpectedModel(bad, EXPECTED), false, String(bad))
    }
  })

  it('clean stream-json session passes', () => {
    const st = mod.parseFrames([init(), assistant(EXPECTED), assistant(`${EXPECTED}-20261101`), result()].map(line).join(''))
    assert.equal(st.violation, null)
    assert.equal(st.sawCleanResult, true)
    assert.deepEqual(st.detectedModels, [EXPECTED, `${EXPECTED}-20261101`])
  })

  it('clean single-object json (compact and pretty-printed) passes', () => {
    assert.equal(mod.parseFrames(JSON.stringify(result())).sawCleanResult, true)
    const pretty = mod.parseFrames(JSON.stringify(result(), null, 2))
    assert.equal(pretty.violation, null)
    assert.equal(pretty.sawCleanResult, true)
    assert.equal(mod.parseFrames(JSON.stringify([init(), assistant(EXPECTED), result()])).sawCleanResult, true)
  })

  it('flags assistant downgrades to older opus, sonnet, and haiku', () => {
    for (const m of ['claude-opus-4-8', 'claude-sonnet-5-5', 'claude-haiku-5-5-20261001']) {
      const st = mod.parseFrames([init(), assistant(m), result()].map(line).join(''))
      assert.ok(st.violation, m)
      assert.match(st.violation.reason, /model-mismatch:assistant/)
      assert.ok(st.detectedModels.includes(m))
      assert.equal(st.sawResult, false, 'stops at first violation')
    }
  })

  it('flags result frames: safety_stops, fallback_credit, is_error, modelUsage, canonicalModel', () => {
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ safety_stops: 2 }, /safety_stops:2/],
      [{ usage: { fallback_credit: { amount: 3 } } }, /fallback_credit/],
      [{ is_error: true, subtype: 'error_during_execution' }, /is_error:error_during_execution/],
      [{ subtype: 'error_refusal', status: 'error' }, /result-error/],
      [{ stop_reason: 'refusal' }, /refusal/],
      [{ modelUsage: { [EXPECTED]: {}, 'claude-opus-4-8': {} } }, /modelUsage:claude-opus-4-8/],
      [{ modelUsage: { [EXPECTED]: { canonicalModel: 'claude-sonnet-5-5' } } }, /modelUsage\.canonicalModel/],
      [{ canonicalModel: 'claude-haiku-5-5' }, /canonicalModel:claude-haiku-5-5/],
    ]
    for (const [over, re] of cases) {
      const st = mod.parseFrames(line(result(over)))
      assert.ok(st.violation, JSON.stringify(over))
      assert.match(st.violation.reason, re)
      assert.equal(st.sawCleanResult, false)
    }
    assert.equal(mod.parseFrames(line(result({ safety_stops: 2 }))).safetyStops, 2)
    assert.deepEqual(mod.parseFrames(line(result({ usage: { fallback_credit: { amount: 3 } } }))).fallbackCredit, { amount: 3 })
  })

  it('flags an init frame that already reports a different model', () => {
    const st = mod.parseFrames(line(init('claude-opus-4-8')))
    assert.match(st.violation?.reason ?? '', /model-mismatch:init:claude-opus-4-8/)
  })

  it('handles frames split across arbitrary chunk boundaries', async () => {
    const text = [init(), assistant('claude-opus-4-8')].map(line).join('')
    const mid = Math.floor(text.length / 2)
    const { res, calls } = await dispatch({}, { chunks: [text.slice(0, 7), text.slice(7, mid), text.slice(mid)], hang: true })
    assert.equal(res.exitCode, 42)
    assert.deepEqual(calls[0].child.killSignals, ['SIGTERM'])
  })
})

// ---------- runner: standard tier ----------

describe('dispatch-worker: standard tier runner', () => {
  it('clean claude-opus-5-5 session -> exit 0, no handoff, prompt on stdin, cwd = worktree', async () => {
    const { res, calls, worktree, stdout } = await dispatch({}, { frames: [init(), assistant(EXPECTED), result()], exitCode: 0 })
    assert.equal(res.exitCode, 0)
    assert.equal(calls.length, 1)
    const c = calls[0]
    assert.equal(c.command, 'mock-claude')
    assert.equal(c.cwd, worktree)
    for (const [k, v] of Object.entries(KILL_SWITCHES)) assert.equal(c.env?.[k], v)
    assert.ok(!c.args.some((a) => a.startsWith('--fallback-model')))
    assert.equal(c.child.stdinText, 'Implement the stream.')
    assert.deepEqual(c.child.killSignals, [])
    assert.ok(!stdout.includes('"type":"result"'), 'quiet by default: raw stream is NOT echoed to stdout')
    assert.match(stdout, /^\[dispatch-worker\] DONE status=clean exit=0 /)
    assertWorktreePreserved(worktree, false)
  })

  it('silent mid-stream downgrade to claude-opus-4-8 -> kills immediately, preserves worktree, writes handoff, exits 42', async () => {
    const frames = [init(), assistant(EXPECTED), assistant('claude-opus-4-8'), assistant(EXPECTED), assistant(EXPECTED), result()]
    const { res, calls, worktree } = await dispatch({}, { frames, hang: true })
    assert.equal(res.exitCode, mod.HANDOFF_EXIT_CODE)
    assert.equal(res.exitCode, 42)
    const child = calls[0].child
    assert.deepEqual(child.killSignals, ['SIGTERM'])
    assert.ok(child.framesWritten < frames.length, `killed before stream finished (${child.framesWritten}/${frames.length})`)
    assert.equal(calls.length, 1, 'no opencode in handoff mode')
    const h = readHandoff(worktree)
    assert.ok(h.detectedModels.includes('claude-opus-4-8'))
    assert.match(h.reason, /claude-opus-4-8/)
    assert.equal(h.nextTier, 'gemini-neon')
    assert.equal(h.tertiaryTier, 'opencode-go/deepseek-v4.1-flash')
    assert.equal(h.tier, 'standard')
    assert.equal(h.worktree, worktree)
    assert.equal(h.safetyStops, 0)
    assert.equal(h.fallbackCredit, null)
    assertWorktreePreserved(worktree, true)
  })

  it('escalates SIGKILL when the child ignores SIGTERM', async () => {
    const worktree = makeWorktree()
    let child: MockChild | undefined
    const spawnImpl: SpawnImpl = () => {
      const c = new MockChild()
      child = c
      c.kill = (signal: string) => {
        c.killSignals.push(signal)
        if (signal === 'SIGKILL') setImmediate(() => c.finish(null, 'SIGKILL'))
        return true
      }
      setImmediate(() => c.stdout.write(line(assistant('claude-sonnet-5-5'))))
      return c
    }
    const res = await mod.runDispatch({ prompt: 'p', worktree }, { spawnImpl, stdout: sink(), stderr: sink(), killGraceMs: 10 })
    assert.equal(res.exitCode, 42)
    assert.deepEqual(child?.killSignals, ['SIGTERM', 'SIGKILL'])
  })

  it('result safety_stops > 0 -> handoff records safetyStops', async () => {
    const { res, worktree } = await dispatch({}, { frames: [init(), assistant(EXPECTED), result({ safety_stops: 3 })], hang: true })
    assert.equal(res.exitCode, 42)
    const h = readHandoff(worktree)
    assert.equal(h.safetyStops, 3)
    assert.match(h.reason, /safety_stops:3/)
  })

  it('result usage.fallback_credit != null -> handoff records fallbackCredit', async () => {
    const { res, worktree } = await dispatch({}, { frames: [result({ usage: { fallback_credit: 0.25 } })], exitCode: 0 })
    assert.equal(res.exitCode, 42)
    assert.equal(readHandoff(worktree).fallbackCredit, 0.25)
  })

  it('result is_error: true -> one transient retry, then handoff', async () => {
    const { res, worktree, calls } = await dispatch({}, { frames: [result({ is_error: true, subtype: 'error_during_execution' })], exitCode: 1 })
    assert.equal(res.exitCode, 42)
    assert.equal(calls.length, 2, 'retried exactly once')
    assert.match(readHandoff(worktree).reason, /is_error:error_during_execution \(after transient retry: is_error:error_during_execution\)/)
  })

  it('unexpected modelUsage key / canonicalModel -> handoff', async () => {
    const a = await dispatch({}, { frames: [result({ modelUsage: { 'claude-haiku-5-5': {} } })] })
    assert.equal(a.res.exitCode, 42)
    assert.ok(readHandoff(a.worktree).detectedModels.includes('claude-haiku-5-5'))
    const b = await dispatch({}, { frames: [result({ modelUsage: { [EXPECTED]: { canonicalModel: 'claude-opus-4-8' } } })] })
    assert.equal(b.res.exitCode, 42)
    assert.ok(readHandoff(b.worktree).detectedModels.includes('claude-opus-4-8'))
  })

  it('non-zero exit without a clean result -> handoff; missing result frame -> handoff', async () => {
    const a = await dispatch({}, { frames: [init(), assistant(EXPECTED)], exitCode: 1 })
    assert.equal(a.res.exitCode, 42)
    assert.equal(a.calls.length, 2, 'transient: retried once')
    assert.match(readHandoff(a.worktree).reason, /claude-exit:1/)
    const b = await dispatch({}, { frames: [init(), assistant(EXPECTED)], exitCode: 0 })
    assert.equal(b.res.exitCode, 42)
    assert.equal(b.calls.length, 2, 'transient: retried once')
    assert.match(readHandoff(b.worktree).reason, /no-result/)
  })

  it('accepts a single-object json result on stdout', async () => {
    const { res, worktree } = await dispatch({}, { raw: JSON.stringify(result(), null, 2), exitCode: 0 })
    assert.equal(res.exitCode, 0)
    assertWorktreePreserved(worktree, false)
  })

  it('--fallback opencode on opus-4-8 downgrade -> kills claude, writes handoff, runs opencode on the same worktree', async () => {
    const frames = [init(), assistant('claude-opus-4-8'), assistant(EXPECTED), result()]
    const { res, calls, worktree } = await dispatch({ fallback: 'opencode', prompt: 'Fix the gate.' }, { frames, hang: true }, 7)
    assert.equal(calls.length, 2)
    assert.deepEqual(calls[0].child.killSignals, ['SIGTERM'])
    assert.equal(calls[1].command, 'mock-opencode')
    assert.deepEqual(calls[1].args, [...OPENCODE_ARGS_PREFIX, 'Fix the gate.'])
    assert.equal(calls[1].cwd, worktree)
    assert.equal(res.exitCode, 7, "propagates opencode's exit code")
    assert.ok(readHandoff(worktree).detectedModels.includes('claude-opus-4-8'))
    assertWorktreePreserved(worktree, true)
  })
})

// ---------- quiet output: worker log + compact summary ----------

describe('dispatch-worker: quiet output (log file + compact summary)', () => {
  function logDir(): string {
    const d = mkdtempSync(join(tmpdir(), 'kovo-dispatch-logs-'))
    tmpRoots.push(d)
    return d
  }

  it('parses --stream / --verbose / --log', () => {
    assert.equal(mod.parseArgs(['--prompt', 'p']).stream, false)
    assert.equal(mod.parseArgs(['--stream', '--prompt', 'p']).stream, true)
    assert.equal(mod.parseArgs(['--verbose', '--prompt', 'p']).stream, true)
    assert.equal(mod.parseArgs(['--log=/tmp/x.log', '--prompt', 'p']).log, '/tmp/x.log')
    assert.throws(() => mod.parseArgs(['--log', '', '--prompt', 'p']), mod.DispatchUsageError)
  })

  it('default quiet mode: raw stream goes to a log OUTSIDE the worktree; stdout is a short DONE summary', async () => {
    const dir = logDir()
    const frames = [init(), assistant(EXPECTED), result({ result: 'Implemented X; tests green.' })]
    const { res, worktree, stdout, stderr } = await dispatch({}, { frames, exitCode: 0 }, 0, { KOVO_DISPATCH_LOG_DIR: dir })
    assert.equal(res.exitCode, 0)
    const lines = stdout.trimEnd().split('\n')
    assert.match(lines[0], /^\[dispatch-worker\] DONE status=clean exit=0 mode=implement model=claude-opus-5-5 branch=\S+ head=\S+ dur=\d+s subagents=0 mem_peak=(?:\d+|-) mem_cap=\S+ log=\S+$/)
    assert.ok(lines.length <= mod.SUMMARY_MAX_LINES)
    assert.ok(stdout.includes('Implemented X; tests green.'), 'final result text is echoed')
    assert.ok(!stdout.includes('"type":'), 'no raw frames on stdout')
    assert.ok(!stderr.includes('"type":'), 'no raw frames on stderr')
    assert.ok(stderr.trim().split('\n').length <= 3, `stderr stays a few lines:\n${stderr}`)
    const logPath = String(res.logPath)
    assert.ok(logPath.startsWith(`${dir}/`), logPath)
    assert.ok(lines[0].endsWith(`log=${logPath}`))
    assert.ok(!logPath.startsWith(worktree))
    const logText = readFileSync(logPath, 'utf8')
    assert.ok(logText.includes('"type":"result"'), 'full stream is in the log')
    assert.ok(logText.includes('"type":"assistant"'))
    assertWorktreePreserved(worktree, false)
  })

  it('--log <path> overrides the log location', async () => {
    const target = join(logDir(), 'nested', 'w.log')
    const { res, stdout } = await dispatch({ log: target }, { frames: [result()], exitCode: 0 })
    assert.equal(res.logPath, target)
    assert.ok(readFileSync(target, 'utf8').includes('"type":"result"'))
    assert.ok(stdout.split('\n')[0].endsWith(`log=${target}`))
  })

  it('--stream restores full passthrough (and still ends with the DONE summary)', async () => {
    const dir = logDir()
    const { res, stdout } = await dispatch({ stream: true }, { frames: [init(), result({ result: 'ok' })], exitCode: 0 }, 0, { KOVO_DISPATCH_LOG_DIR: dir })
    assert.equal(res.exitCode, 0)
    assert.ok(stdout.includes('"type":"result"'), 'stream is passed through')
    assert.ok(stdout.includes('"subtype":"init"'))
    const last = stdout.trimEnd().split('\n').filter((l) => l.startsWith('[dispatch-worker] DONE'))
    assert.equal(last.length, 1)
    assert.match(last[0], /status=clean exit=0 .* log=-$/)
    assert.deepEqual(readdirSync(dir), [], '--stream without --log writes no log file')
  })

  it('truncates a huge final result to ~1500 chars / the line budget with a "…(see log)" marker', async () => {
    const big = `${'A'.repeat(4000)}\nTAIL-NEVER-SHOWN`
    const { stdout } = await dispatch({}, { frames: [result({ result: big })], exitCode: 0 }, 0, { KOVO_DISPATCH_LOG_DIR: logDir() })
    assert.ok(stdout.includes(mod.SUMMARY_TRUNCATION_MARKER))
    assert.ok(!stdout.includes('TAIL-NEVER-SHOWN'))
    assert.ok(stdout.length < 1500 + 600, `summary stays compact (${stdout.length} chars)`)
    const many = Array.from({ length: 200 }, (_, i) => `line ${i}`).join('\n')
    const r2 = await dispatch({}, { frames: [result({ result: many })], exitCode: 0 }, 0, { KOVO_DISPATCH_LOG_DIR: logDir() })
    const lines = r2.stdout.trimEnd().split('\n')
    assert.ok(lines.length <= mod.SUMMARY_MAX_LINES, `${lines.length} lines`)
    assert.ok(lines[lines.length - 1].endsWith(mod.SUMMARY_TRUNCATION_MARKER))
    assert.equal(mod.truncateResultText('short'), 'short')
    assert.equal(mod.truncateResultText('x'.repeat(20), { maxChars: 5 }), `xxxxx${mod.SUMMARY_TRUNCATION_MARKER}`)
    assert.equal(mod.truncateResultText(''), '')
  })

  it('handoff summary (exit 42) names the .kovo-handoff.json path and reason', async () => {
    const frames = [init(), assistant('claude-opus-4-8')]
    const { res, worktree, stdout } = await dispatch({}, { frames, hang: true }, 0, { KOVO_DISPATCH_LOG_DIR: logDir() })
    assert.equal(res.exitCode, 42)
    const lines = stdout.trimEnd().split('\n')
    assert.match(lines[0], /^\[dispatch-worker\] DONE status=handoff exit=42 mode=implement model=claude-opus-5-5,claude-opus-4-8 /)
    assert.equal(lines[1], `handoff: ${join(worktree, mod.HANDOFF_FILENAME)} reason=model-mismatch:assistant:claude-opus-4-8`)
  })

  it('security-adjacent + opencode: status=opencode, propagates exit, handoff path listed', async () => {
    const { res, stdout } = await dispatch({ tier: 'security-adjacent', fallback: 'opencode' }, { frames: [] }, 3, { KOVO_DISPATCH_LOG_DIR: logDir() })
    assert.equal(res.exitCode, 3)
    assert.match(stdout, /^\[dispatch-worker\] DONE status=opencode exit=3 /)
    assert.match(stdout, /\nhandoff: .*\.kovo-handoff\.json reason=pre-routed:security-adjacent\n/)
  })
})

// ---------- runner: transient CLI/network retry ----------

describe('dispatch-worker: transient retry before handoff', () => {
  /** spawnImpl whose N-th claude call plays scripts[N] (last script repeats). */
  function sequencedSpawn(scripts: Script[]): { spawnImpl: SpawnImpl; calls: SpawnCall[] } {
    const calls: SpawnCall[] = []
    let n = 0
    const spawnImpl: SpawnImpl = (command, args, opts) => {
      const inner = mockSpawn(scripts[Math.min(n++, scripts.length - 1)])
      const child = inner.spawnImpl(command, args, opts)
      calls.push(...inner.calls)
      return child
    }
    return { spawnImpl, calls }
  }

  async function run(scripts: Script[], deps: Partial<DispatchDeps> = {}) {
    const worktree = makeWorktree()
    const { spawnImpl, calls } = sequencedSpawn(scripts)
    const err = sink()
    const res = await mod.runDispatch(
      { prompt: 'p', worktree },
      { spawnImpl, claudeBin: 'mock-claude', stdout: sink(), stderr: err, env: { PATH: '/usr/bin' }, killGraceMs: 50, transientRetryDelayMs: 0, ...deps },
    )
    return { res, calls, worktree, stderr: err.text() }
  }

  it('classifies transient vs. safety/policy violations from typed signals', () => {
    const v = (...signals: Array<[string, Record<string, unknown>?]>) =>
      outcome.makeViolation(signals.map(([k, d]) => outcome.violationSignal(k, d)))
    const isErr = (subtype: string): [string, Record<string, unknown>] => ['is_error', { subtype }]
    const transient = [
      v(isErr('error_during_execution')), v(isErr('unknown')), v(['no_result']), v(['spawn_error', { code: 'ENOENT' }]),
      v(['exit', { code: 1 }]), v(['exit', { code: 1 }], isErr('api_error')),
    ]
    for (const ok of transient) assert.equal(mod.isTransientViolation(ok, { safetyStops: 0 }), true, ok.reason)
    const escalate = [
      v(['safety_stops', { count: 1 }]), v(['refusal']), v(isErr('refusal')), v(isErr('policy_violation')), v(isErr('error_max_turns')),
      v(isErr('success'), ['refusal']), v(['model_mismatch', { where: 'assistant', model: 'claude-opus-4-8' }]), v(['fallback_credit']),
      v(['signal', { signal: 'SIGKILL' }]), v(['aborted']), v(),
    ]
    for (const bad of escalate) assert.equal(mod.isTransientViolation(bad, { safetyStops: 0 }), false, bad.reason)
    for (const raw of ['claude-exit:1', '', undefined]) {
      assert.equal(mod.isTransientViolation(raw, { safetyStops: 0 }), false, 'untyped reason strings are never parsed')
    }
    assert.equal(mod.isTransientViolation(v(['exit', { code: 1 }]), { safetyStops: 2 }), false, 'any safety stop escalates immediately')
  })

  it('transient failure then clean session -> exit 0, no handoff, one retry', async () => {
    const { res, calls, worktree, stderr } = await run([
      { frames: [result({ is_error: true, subtype: 'error_during_execution' })], exitCode: 1 },
      { frames: [init(), assistant(EXPECTED), result()], exitCode: 0 },
    ])
    assert.equal(res.exitCode, 0)
    assert.equal(calls.length, 2)
    assert.equal(res.retriedReason, 'is_error:error_during_execution')
    assert.match(stderr, /\[dispatch-worker\] transient error \(is_error:error_during_execution\); retrying once in 0s/)
    assertWorktreePreserved(worktree, false)
  })

  it('safety stops and refusals escalate immediately with no retry', async () => {
    const a = await run([{ frames: [result({ safety_stops: 1, is_error: true, subtype: 'error_during_execution' })], exitCode: 1 }])
    assert.equal(a.res.exitCode, 42)
    assert.equal(a.calls.length, 1)
    assert.equal(a.res.retriedReason, undefined)
    const b = await run([{ frames: [result({ stop_reason: 'refusal', is_error: true, subtype: 'error_during_execution' })], exitCode: 1 }])
    assert.equal(b.res.exitCode, 42)
    assert.equal(b.calls.length, 1)
    assert.doesNotMatch(b.stderr, /retrying once/)
  })

  it('backoff is honored and an abort during backoff exits 130 without a handoff', async () => {
    const controller = new AbortController()
    const worktree = makeWorktree()
    const { spawnImpl, calls } = sequencedSpawn([{ frames: [init(), assistant(EXPECTED)], exitCode: 1 }])
    const pending = mod.runDispatch(
      { prompt: 'p', worktree },
      { spawnImpl, claudeBin: 'mock-claude', stdout: sink(), stderr: sink(), env: { PATH: '/usr/bin' }, killGraceMs: 50, transientRetryDelayMs: 60_000, signal: controller.signal },
    )
    setTimeout(() => controller.abort(), 100)
    const res = await pending
    assert.equal(res.exitCode, 130)
    assert.equal(calls.length, 1, 'no retry spawned after abort')
    assertWorktreePreserved(worktree, false)
  })

  it('KOVO_DISPATCH_TRANSIENT_RETRY_MS overrides the 5s default; invalid values are usage errors', () => {
    assert.equal(mod.TRANSIENT_RETRY_DELAY_MS, 5000)
    assert.equal(mod.resolveTransientRetryDelayMs({}), 5000)
    assert.equal(mod.resolveTransientRetryDelayMs({ KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0' }), 0)
    assert.throws(() => mod.resolveTransientRetryDelayMs({ KOVO_DISPATCH_TRANSIENT_RETRY_MS: 'soon' }), mod.DispatchUsageError)
  })
})

// ---------- runner: read-only research mode ----------

describe('dispatch-worker: research mode runner', () => {
  async function research(
    opts: Partial<DispatchOptions>,
    script: Script,
    opencodeExit = 0,
  ): Promise<{ res: DispatchResult; calls: SpawnCall[]; repo: string; handoffDir: string }> {
    const repo = makeWorktree()
    const handoffDir = mkdtempSync(join(tmpdir(), 'kovo-dispatch-research-ho-'))
    tmpRoots.push(handoffDir)
    const { spawnImpl, calls } = mockSpawn(script, opencodeExit)
    const res = await mod.runDispatch(
      { prompt: 'Where is X wired?', mode: 'research', ...opts, worktree: repo },
      {
        spawnImpl, claudeBin: 'mock-claude', opencodeBin: 'mock-opencode', stdout: sink(), stderr: sink(), killGraceMs: 50,
        env: { PATH: '/usr/bin', KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: handoffDir },
      },
    )
    return { res, calls, repo, handoffDir }
  }

  it('parses --mode research', () => {
    assert.equal(mod.parseArgs(['--mode', 'research', '--prompt', 'p']).mode, 'research')
    assert.equal(mod.parseArgs(['--mode=research', '--prompt', 'p']).mode, 'research')
  })

  it('clean session: read-only flags, raw prompt on stdin (no preamble), cwd = repo, nothing written', async () => {
    const { res, calls, repo, handoffDir } = await research({}, { frames: [init(), assistant(EXPECTED), result()], exitCode: 0 })
    assert.equal(res.exitCode, 0)
    assert.equal(calls.length, 1)
    assert.equal(calls[0].cwd, repo)
    assert.ok(calls[0].args.includes('--safe-mode'))
    assert.ok(!calls[0].args.includes('bypassPermissions'))
    for (const [k, v] of Object.entries(KILL_SWITCHES)) assert.equal(calls[0].env?.[k], v)
    assert.equal(calls[0].child.stdinText, 'Where is X wired?')
    assertWorktreePreserved(repo, false)
    assert.deepEqual(readdirSync(handoffDir), [])
  })

  it('refusal / downgrade -> exit 42 with the handoff written OUTSIDE the repo (repo stays clean)', async () => {
    const { res, calls, repo, handoffDir } = await research({}, { frames: [init(), assistant('claude-opus-4-8')], hang: true })
    assert.equal(res.exitCode, 42)
    assert.equal(calls.length, 1)
    assertWorktreePreserved(repo, false)
    const files = readdirSync(handoffDir)
    assert.equal(files.length, 1)
    assert.ok(files[0].endsWith(mod.HANDOFF_FILENAME))
    assert.equal(res.handoffPath, join(handoffDir, files[0]))
    const h = JSON.parse(readFileSync(join(handoffDir, files[0]), 'utf8')) as HandoffRecord
    assert.equal(h.mode, 'research')
    assert.equal(h.worktree, repo)
    assert.equal(h.nextTier, 'gemini-neon')
    assert.ok(h.detectedModels.includes('claude-opus-4-8'))
  })

  it('security-adjacent + opencode: pre-routed handoff outside the repo, opencode gets the read-only directive', async () => {
    const { res, calls, repo, handoffDir } = await research({ tier: 'security-adjacent', fallback: 'opencode' }, {}, 0)
    assert.equal(res.exitCode, 0)
    assert.equal(calls.length, 1)
    assert.equal(calls[0].command, 'mock-opencode')
    assert.equal(calls[0].cwd, repo)
    assert.deepEqual(calls[0].args, [...OPENCODE_ARGS_PREFIX, `${mod.RESEARCH_OPENCODE_DIRECTIVE}Where is X wired?`])
    assertWorktreePreserved(repo, false)
    assert.equal(readdirSync(handoffDir).length, 1)
  })
})

describe('dispatch-worker: research mode worker registry', () => {
  it('keys research entries per-process and omits `branch` so they never shadow a writer stream row', () => {
    const reg = mod as unknown as {
      registerWorkerStart(
        info: { worktree: string; opts: Record<string, string> },
        deps: { env: Record<string, string | undefined>; spawnImpl: () => { on(): void; unref(): void } },
      ): { path: string; stream: string } | null
    }
    const repo = makeWorktree()
    const git = (...args: string[]) => spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
    assert.equal(git('init', '-q', '-b', 'agents/wip-z').status, 0)
    assert.equal(git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '--allow-empty', '-m', 'init').status, 0)
    const state = mkdtempSync(join(tmpdir(), 'kovo-dispatch-state-'))
    tmpRoots.push(state)
    const env = { PATH: process.env.PATH, KOVO_STATE_DIR: state }
    const spawnImpl = () => ({ on() {}, unref() {} })
    const handle = reg.registerWorkerStart(
      { worktree: repo, opts: { tier: 'standard', mode: 'research', expectedModel: EXPECTED } },
      { env, spawnImpl },
    )
    assert.ok(handle)
    const key = `research:${resolve(repo).split('/').pop()}:${process.pid}`
    assert.equal(handle.stream, key)
    const entry = (JSON.parse(readFileSync(handle.path, 'utf8')) as { workers: Record<string, Record<string, unknown>> }).workers[key]
    assert.equal(entry.mode, 'research')
    assert.equal(entry.branch, undefined)
    assert.equal(entry.checkoutBranch, 'agents/wip-z')
  })
})

describe('dispatch-worker: worker registry records the model that actually runs', () => {
  type Handle = { path: string; stream: string } | null
  const reg = mod as unknown as {
    registerWorkerStart(
      info: { worktree: string; opts: Record<string, string> },
      deps: { env: Record<string, string | undefined>; spawnImpl: () => { on(): void; unref(): void } },
    ): Handle
    registerWorkerModel(handle: Handle, model: string): void
    runDispatch(opts: Record<string, unknown>, deps: Record<string, unknown>): Promise<DispatchResult>
  }
  const OPENCODE = 'opencode-go/deepseek-v4.1-flash'
  const gitRepo = (): { repo: string; env: Record<string, string | undefined> } => {
    const repo = makeWorktree()
    const git = (...args: string[]) => spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
    assert.equal(git('init', '-q', '-b', 'agents/model-reg').status, 0)
    const commit = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '--allow-empty', '-m', 'i']
    assert.equal(git(...commit).status, 0)
    const state = mkdtempSync(join(tmpdir(), 'kovo-dispatch-state-'))
    tmpRoots.push(state)
    return { repo, env: { PATH: process.env.PATH, KOVO_STATE_DIR: state } }
  }
  const entryOf = (handle: Handle) =>
    (JSON.parse(readFileSync(handle!.path, 'utf8')) as { workers: Record<string, Record<string, unknown>> }).workers[handle!.stream]
  const spawnImpl = () => ({ on() {}, unref() {} })

  it('security-adjacent + --fallback opencode registers the opencode model, not Opus', () => {
    const { repo, env } = gitRepo()
    const opts = { tier: 'security-adjacent', mode: 'implement', fallback: 'opencode', expectedModel: EXPECTED }
    const handle = reg.registerWorkerStart({ worktree: repo, opts }, { env, spawnImpl })
    assert.ok(handle)
    assert.equal(entryOf(handle).model, OPENCODE)
  })

  it('standard tier registers Opus, then a mid-run opencode switch updates the running entry', () => {
    const { repo, env } = gitRepo()
    const opts = { tier: 'standard', mode: 'implement', fallback: 'handoff', expectedModel: EXPECTED }
    const handle = reg.registerWorkerStart({ worktree: repo, opts }, { env, spawnImpl })
    assert.equal(entryOf(handle).model, EXPECTED)
    reg.registerWorkerModel(handle, OPENCODE)
    assert.equal(entryOf(handle).model, OPENCODE)
    assert.equal(entryOf(handle).status, 'running')
  })

  it('runDispatch logs the opencode start model and signals the switch before spawning opencode', async () => {
    for (const tier of ['security-adjacent', 'standard'] as const) {
      const worktree = makeWorktree()
      const frames = tier === 'standard' ? [init(), assistant('claude-opus-4-8')] : []
      const { spawnImpl: spawn, calls } = mockSpawn({ frames }, 0)
      const err = sink()
      const seen: Array<{ model: string; spawned: number }> = []
      await reg.runDispatch(
        { prompt: 'p', tier, fallback: 'opencode', worktree },
        {
          spawnImpl: spawn, claudeBin: 'mock-claude', opencodeBin: 'mock-opencode', stdout: sink(), stderr: err,
          env: { PATH: '/usr/bin' }, killGraceMs: 50, transientRetryDelayMs: 0,
          onWorkerModel: (model: string) => seen.push({ model, spawned: calls.filter((c) => c.command === 'mock-opencode').length }),
        },
      )
      assert.deepEqual(seen, [{ model: OPENCODE, spawned: 0 }], tier)
      const start = err.text().split('\n').find((l) => l.startsWith('[dispatch-worker] start '))
      assert.match(start ?? '', tier === 'standard' ? / model=claude-opus-5-5 / : / model=opencode-go\/deepseek-v4\.1-flash /)
    }
  })
})

// ---------- 4. security-adjacent pre-routing ----------

describe('dispatch-worker: security-adjacent pre-router', () => {
  it('handoff mode: never spawns claude, writes pre-routed handoff, exits 42', async () => {
    const { res, calls, worktree } = await dispatch({ tier: 'security-adjacent' }, {})
    assert.equal(res.exitCode, 42)
    assert.equal(calls.length, 0)
    const h = readHandoff(worktree)
    assert.deepEqual(
      { reason: h.reason, tier: h.tier, detectedModels: h.detectedModels, safetyStops: h.safetyStops, fallbackCredit: h.fallbackCredit, worktree: h.worktree, nextTier: h.nextTier, tertiaryTier: h.tertiaryTier },
      { reason: 'pre-routed:security-adjacent', tier: 'security-adjacent', detectedModels: [], safetyStops: 0, fallbackCredit: null, worktree, nextTier: 'gemini-neon', tertiaryTier: 'opencode-go/deepseek-v4.1-flash' },
    )
    assertWorktreePreserved(worktree, true)
  })

  it('opencode mode: never spawns claude, writes handoff, runs opencode with the exact args in the worktree', async () => {
    const { res, calls, worktree } = await dispatch({ tier: 'security-adjacent', fallback: 'opencode', prompt: 'Audit oracle.' }, {}, 0)
    assert.equal(res.exitCode, 0)
    assert.equal(calls.length, 1)
    assert.ok(calls.every((c) => c.command !== 'mock-claude'))
    assert.equal(calls[0].command, 'mock-opencode')
    assert.deepEqual(calls[0].args, [...OPENCODE_ARGS_PREFIX, 'Audit oracle.'])
    assert.equal(calls[0].cwd, worktree)
    assert.equal(readHandoff(worktree).reason, 'pre-routed:security-adjacent')
  })
})

// ---------- 4b. opencode --format json event stream ----------

describe('dispatch-worker: opencode --format json events', () => {
  const ev = (type: string, extra: Record<string, unknown>) => `${JSON.stringify({ type, timestamp: 1, sessionID: 'ses_1', ...extra })}\n`
  const OC_EVENTS = [
    ev('step_start', { part: { type: 'step-start' } }),
    ev('tool_use', { part: { type: 'tool', tool: 'read', state: { status: 'completed', input: { filePath: 'a.ts' } } } }),
    ev('text', { part: { type: 'text', text: 'Audited the oracle; no issues.' } }),
    ev('step_finish', { part: { type: 'step-finish', reason: 'stop' } }),
  ]

  it('collector joins assistant text events across split chunks and ignores activity events', async () => {
    const lib = (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'opencode-json-events.mjs')).href)) as {
      createOpencodeResultCollector(): { push(c: string): void; text(): string }
    }
    const c = lib.createOpencodeResultCollector()
    const all = OC_EVENTS.join('') + ev('text', { part: { type: 'text', text: 'Second block.' } }).trimEnd()
    for (let i = 0; i < all.length; i += 7) c.push(all.slice(i, i + 7))
    assert.equal(c.text(), 'Audited the oracle; no issues.\n\nSecond block.')
    const err = lib.createOpencodeResultCollector()
    err.push(ev('error', { error: { name: 'APIError', data: { message: 'rate limited' } } }))
    assert.equal(err.text(), '[opencode error] rate limited')
    const plain = lib.createOpencodeResultCollector()
    plain.push('> build · model\nDone.\n')
    assert.equal(plain.text(), '> build · model\nDone.\n', 'no JSON events -> raw stdout fallback')
  })

  it('spawns opencode with --format json, keeps raw JSONL in the log, and summarizes only assistant text', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dispatch-logs-'))
    tmpRoots.push(dir)
    const opts = { tier: 'security-adjacent' as const, fallback: 'opencode' as const, prompt: 'Audit oracle.' }
    const { res, calls, stdout } = await dispatch(opts, { opencodeChunks: OC_EVENTS }, 0, { KOVO_DISPATCH_LOG_DIR: dir })
    assert.equal(res.exitCode, 0)
    assert.deepEqual(calls[0].args.slice(0, 4), ['run', '--format', 'json', '-m'])
    assert.equal(calls[0].args[4], 'opencode-go/deepseek-v4.1-flash')
    const logLines = readFileSync(String(res.logPath), 'utf8').split('\n').filter((l) => l.startsWith('{'))
    assert.deepEqual(logLines, OC_EVENTS.map((l) => l.trimEnd()), 'raw JSONL is written to the log untouched')
    assert.match(stdout, /^\[dispatch-worker\] DONE status=\S+ exit=0 .*model=opencode-go\/deepseek-v4\.1-flash /)
    assert.ok(stdout.includes('--- result ---\nAudited the oracle; no issues.'))
    assert.ok(!stdout.includes('"type":'), 'no raw opencode events in the summary')
  })

  it('registry model stays opencode-go/deepseek-v4.1-flash under --format json', async () => {
    const seen: string[] = []
    const { spawnImpl } = mockSpawn({ opencodeChunks: OC_EVENTS }, 0)
    await mod.runDispatch(
      { prompt: 'p', tier: 'standard', fallback: 'opencode', worktree: makeWorktree() },
      {
        spawnImpl, claudeBin: 'mock-claude', opencodeBin: 'mock-opencode', stdout: sink(), stderr: sink(), env: { PATH: '/usr/bin' },
        killGraceMs: 50, transientRetryDelayMs: 0, onWorkerModel: (m: string) => seen.push(m),
      } as never,
    )
    assert.deepEqual(seen, ['opencode-go/deepseek-v4.1-flash'])
  })
})

// ---------- 5/6. CLI subprocess tests (mock bins via env) ----------

interface MockBins {
  dir: string
  claudeBin: string
  opencodeBin: string
  logPath: string
}

function makeMockBins(): MockBins {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dispatch-bin-'))
  tmpRoots.push(dir)
  const logPath = join(dir, 'calls.jsonl')
  const logger = `
import { appendFileSync } from 'node:fs'
const log = (who) => appendFileSync(process.env.MOCK_LOG, JSON.stringify({
  who, argv: process.argv.slice(2), cwd: process.cwd(),
  killSwitches: [process.env.CLAUDE_CODE_NO_MODEL_FALLBACK, process.env.CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK, process.env.CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK],
}) + '\\n')
`
  const claudeBin = join(dir, 'mock-claude.mjs')
  writeFileSync(
    claudeBin,
    `#!/usr/bin/env node
${logger}
log('claude')
for (const f of JSON.parse(process.env.MOCK_FRAMES || '[]')) process.stdout.write(JSON.stringify(f) + '\\n')
if (process.env.MOCK_HANG === '1') setInterval(() => {}, 1000)
`,
  )
  const opencodeBin = join(dir, 'mock-opencode.mjs')
  writeFileSync(
    opencodeBin,
    `#!/usr/bin/env node
${logger}
log('opencode')
process.exitCode = Number(process.env.MOCK_OPENCODE_EXIT || 0)
`,
  )
  chmodSync(claudeBin, 0o755)
  chmodSync(opencodeBin, 0o755)
  return { dir, claudeBin, opencodeBin, logPath }
}

function runCli(args: string[], bins: MockBins, extraEnv: Record<string, string> = {}) {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env)) if (v !== undefined && !k.startsWith('CLAUDE_CODE_')) env[k] = v
  Object.assign(env, {
    KOVO_DISPATCH_CLAUDE_BIN: bins.claudeBin,
    KOVO_DISPATCH_OPENCODE_BIN: bins.opencodeBin,
    MOCK_LOG: bins.logPath,
    ...extraEnv,
  })
  return spawnSync(process.execPath, [SCRIPT, ...args], { env, encoding: 'utf8', timeout: 10_000 })
}

interface CallLog {
  who: string
  argv: string[]
  cwd: string
  killSwitches: Array<string | undefined>
}

function readCalls(bins: MockBins): CallLog[] {
  if (!existsSync(bins.logPath)) return []
  return readFileSync(bins.logPath, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l) as CallLog)
}

describe('dispatch-worker: CLI', () => {
  it('--help prints usage and exits 0', () => {
    const bins = makeMockBins()
    const r = runCli(['--help'], bins)
    assert.equal(r.status, 0)
    assert.match(r.stdout, /--tier <standard\|security-adjacent>/)
    assert.match(r.stdout, /--mode <implement\|review\|research>/)
  })

  it('invalid flag values exit 2 without spawning anything', () => {
    const bins = makeMockBins()
    const r = runCli(['--prompt', 'x', '--mode', 'yolo'], bins)
    assert.equal(r.status, 2)
    assert.match(r.stderr, /invalid --mode/)
    assert.deepEqual(readCalls(bins), [])
  })

  it('--dry-run prints a valid JSON plan for every tier/mode and writes nothing', () => {
    const bins = makeMockBins()
    for (const tier of ['standard', 'security-adjacent'] as const) {
      for (const mode of ['implement', 'review', 'research'] as const) {
        for (const fallback of ['handoff', 'opencode'] as const) {
          const wt = makeWorktree()
          const hoDir = join(bins.dir, 'research-handoffs')
          const r = runCli(['--dry-run', '--tier', tier, '--mode', mode, '--fallback', fallback, '--worktree', wt, '--prompt', 'Plan only.'], bins, {
            KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: hoDir,
          })
          assert.equal(r.status, 0, r.stderr)
          const plan = JSON.parse(r.stdout) as Record<string, unknown> & { args: string[]; envOverrides: Record<string, string>; handoffPreview: HandoffRecord }
          for (const k of ['tier', 'mode', 'worktree', 'expectedModel', 'fallback', 'action', 'command', 'args', 'envOverrides', 'handoffPreview']) {
            assert.ok(k in plan, `${tier}/${mode}/${fallback}: missing ${k}`)
          }
          assert.equal(plan.tier, tier)
          assert.equal(plan.mode, mode)
          assert.equal(plan.worktree, wt)
          assert.equal(plan.expectedModel, EXPECTED)
          assert.equal(plan.handoffPreview.nextTier, 'gemini-neon')
          assert.equal(plan.readOnly, mode !== 'implement')
          const handoffPath = String(plan.handoffPath)
          if (mode === 'research') assert.ok(handoffPath.startsWith(`${hoDir}/`), handoffPath)
          else assert.equal(handoffPath, join(wt, mod.HANDOFF_FILENAME))
          assert.equal(existsSync(hoDir), false, 'dry-run never creates the research handoff dir')
          if (tier === 'standard') {
            assert.equal(plan.action, 'spawn-claude')
            assert.deepEqual(plan.envOverrides, KILL_SWITCHES)
            assert.equal(plan.args.includes('--safe-mode'), mode !== 'implement')
            assert.equal(plan.args.includes('bypassPermissions'), mode === 'implement')
            assert.ok(!plan.args.includes('--fallback-model'))
          } else {
            assert.equal(plan.action, fallback === 'opencode' ? 'handoff+opencode' : 'handoff')
            assert.equal(plan.handoffPreview.reason, 'pre-routed:security-adjacent')
          }
          assertWorktreePreserved(wt, false)
        }
      }
    }
    assert.deepEqual(readCalls(bins), [], 'dry-run never spawns')
  })

  it('end-to-end: opus-4-8 downgrade with --fallback opencode kills claude and runs opencode in the worktree', () => {
    const bins = makeMockBins()
    const wt = makeWorktree()
    const promptFile = join(bins.dir, 'task.md')
    writeFileSync(promptFile, 'CLI task.')
    const frames = [init(), assistant('claude-opus-4-8')]
    const r = runCli(['--worktree', wt, '--prompt-file', promptFile, '--fallback', 'opencode'], bins, {
      KOVO_DISPATCH_LOG_DIR: join(bins.dir, 'logs'),
      MOCK_FRAMES: JSON.stringify(frames),
      MOCK_HANG: '1',
      MOCK_OPENCODE_EXIT: '5',
    })
    assert.equal(r.status, 5, r.stderr)
    assert.match(r.stdout, /^\[dispatch-worker\] DONE status=opencode exit=5 mode=implement /)
    assert.ok(r.stdout.trimEnd().split('\n').length <= 25)
    const calls = readCalls(bins)
    assert.deepEqual(calls.map((c) => c.who), ['claude', 'opencode'])
    assert.deepEqual(calls[0].killSwitches, ['1', '1', '1'])
    assert.equal(realpathSync(calls[0].cwd), realpathSync(wt))
    assert.deepEqual(calls[1].argv, [...OPENCODE_ARGS_PREFIX, 'CLI task.'])
    assert.equal(realpathSync(calls[1].cwd), realpathSync(wt))
    assert.ok(readHandoff(wt).detectedModels.includes('claude-opus-4-8'))
    assertWorktreePreserved(wt, true)
  })

  it('end-to-end: security-adjacent handoff exits 42 and never invokes claude', () => {
    const bins = makeMockBins()
    const wt = makeWorktree()
    const r = runCli(['--tier', 'security-adjacent', '--worktree', wt, '--prompt', 'x'], bins)
    assert.equal(r.status, 42)
    assert.deepEqual(readCalls(bins), [])
    assert.equal(readHandoff(wt).reason, 'pre-routed:security-adjacent')
  })
})
