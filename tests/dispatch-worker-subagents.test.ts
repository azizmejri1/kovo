import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { PassThrough, Writable } from 'node:stream'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPT = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'dispatch-worker.mjs',
)
const EXPECTED = 'claude-opus-5-5'
const HAIKU = 'claude-haiku-4-5'
const SONNET = 'claude-sonnet-4-6'

interface InspectorState {
  detectedModels: string[]
  subagentModels: string[]
  safetyStops: number
  fallbackCredit: unknown
  sawCleanResult: boolean
  violation: { reason: string; signals: unknown[] } | null
}

interface SubagentModule {
  parseFrames(text: string, expectedModel?: string): InspectorState
  buildClaudeInvocation(input: { mode?: string; worktree: string; prompt: string }): {
    args: string[]
  }
  buildVelocityPreamble(
    prompt: string,
    ctx: { worktree: string; readFile: (p: string) => string; baseline: unknown },
  ): { text: string }
  classifyDispatchOutcome(facts: Record<string, unknown>): {
    stopKind: string
    salvageEligible: boolean
  }
  runDispatch(
    options: Record<string, unknown>,
    deps: Record<string, unknown>,
  ): Promise<{ exitCode: number; action: string; reason?: string }>
}

const mod = (await import(pathToFileURL(SCRIPT).href)) as SubagentModule
const stopKindOf = (st: InspectorState): string =>
  mod.classifyDispatchOutcome({ ...st, signals: st.violation?.signals ?? [] }).stopKind

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const line = (frame: unknown): string => `${JSON.stringify(frame)}\n`
const init = () => ({ type: 'system', subtype: 'init', model: EXPECTED, session_id: 's' })
const assistant = (model: string, parent?: string, usage: Record<string, unknown> = {}) => ({
  type: 'assistant',
  parent_tool_use_id: parent ?? null,
  message: { model, role: 'assistant', content: [{ type: 'text', text: 'ok' }], usage },
})
const result = (modelUsage: Record<string, unknown> = { [EXPECTED]: {} }) => ({
  type: 'result',
  subtype: 'success',
  is_error: false,
  safety_stops: 0,
  usage: { input_tokens: 1, output_tokens: 1, fallback_credit: null },
  modelUsage,
})
const parse = (frames: unknown[]): InspectorState =>
  mod.parseFrames(frames.map(line).join(''), EXPECTED)

describe('dispatch-worker: hybrid subagent frames', () => {
  it('root assistant frame on another Claude model still fails closed (model-mismatch)', () => {
    const st = parse([init(), assistant(SONNET), result()])
    assert.match(st.violation?.reason ?? '', /^model-mismatch:assistant:claude-sonnet-4-6/)
    assert.equal(stopKindOf(st), 'model_downgrade')
    assert.deepEqual(st.subagentModels, [])
    for (const parent of ['', undefined]) {
      const s = parse([init(), assistant(HAIKU, parent), result()])
      assert.match(
        s.violation?.reason ?? '',
        /model-mismatch:assistant/,
        `parent=${String(parent)}`,
      )
    }
  })

  it('subagent frames on Haiku/Sonnet pass and populate subagentModels (deduplicated)', () => {
    const st = parse([
      init(),
      assistant(EXPECTED),
      assistant(HAIKU, 'toolu_abc'),
      assistant(SONNET, 'toolu_def'),
      assistant(HAIKU, 'toolu_abc'),
      result({ [EXPECTED]: {}, [HAIKU]: {}, [SONNET]: {} }),
    ])
    assert.equal(st.violation, null)
    assert.equal(st.sawCleanResult, true)
    assert.deepEqual(st.subagentModels, [HAIKU, SONNET])
    assert.deepEqual(st.detectedModels, [EXPECTED])
  })

  it('root modelUsage key never seen on a subagent frame still fails closed', () => {
    const st = parse([
      init(),
      assistant(EXPECTED),
      assistant(HAIKU, 'toolu_abc'),
      result({ [EXPECTED]: {}, [SONNET]: {} }),
    ])
    assert.match(st.violation?.reason ?? '', /model-mismatch:modelUsage:claude-sonnet-4-6/)
  })

  it('subagent frame on a foreign non-Claude model fails closed', () => {
    for (const foreign of ['gpt-4o', 'gemini-4-neon-high', '<synthetic>']) {
      const st = parse([init(), assistant(foreign, 'toolu_abc'), result()])
      assert.match(st.violation?.reason ?? '', /^model-mismatch:subagent\.assistant:/, foreign)
      assert.equal(st.sawCleanResult, false)
      assert.equal(stopKindOf(st), 'model_downgrade')
    }
  })

  it('safety_stops and fallback_credit fail closed on subagent frames', () => {
    const stops = parse([init(), { ...assistant(HAIKU, 'toolu_abc'), safety_stops: 1 }, result()])
    assert.match(stops.violation?.reason ?? '', /safety_stops:1/)
    assert.equal(stops.safetyStops, 1)
    assert.equal(stopKindOf(stops), 'safety_stop')
    const nested = parse([init(), assistant(HAIKU, 'toolu_abc', { safety_stops: 2 }), result()])
    assert.match(nested.violation?.reason ?? '', /safety_stops:2/)
    const credit = parse([
      init(),
      assistant(SONNET, 'toolu_abc', { fallback_credit: { amount: 1 } }),
      result(),
    ])
    assert.match(credit.violation?.reason ?? '', /fallback_credit/)
    assert.deepEqual(credit.fallbackCredit, { amount: 1 })
  })

  it('research mode: Agent + read-only --agents explorer alongside --safe-mode; review unchanged', () => {
    const { args } = mod.buildClaudeInvocation({
      mode: 'research',
      worktree: '/tmp/wt',
      prompt: 'p',
    })
    assert.ok(args.includes('--safe-mode'))
    assert.ok(!args.includes('--permission-mode'))
    assert.equal(args[args.indexOf('--tools') + 1], 'Read,Grep,Glob,Agent')
    const agents = JSON.parse(args[args.indexOf('--agents') + 1]) as Record<
      string,
      { description: string; tools: string[] }
    >
    assert.deepEqual(Object.keys(agents), ['explorer'])
    assert.equal(agents.explorer.description, 'Read-only parallel codebase explorer')
    assert.deepEqual(agents.explorer.tools, ['Read', 'Grep', 'Glob'])
    const review = mod.buildClaudeInvocation({
      mode: 'review',
      worktree: '/tmp/wt',
      prompt: 'p',
    }).args
    assert.equal(review[review.indexOf('--tools') + 1], 'Read,Grep,Glob')
    assert.ok(!review.includes('--agents'))
    const impl = mod.buildClaudeInvocation({
      mode: 'implement',
      worktree: '/tmp/wt',
      prompt: 'p',
    }).args
    assert.ok(impl.includes('bypassPermissions') && !impl.includes('--agents'))
  })

  it('implement velocity preamble carries the subagent tip and keeps the fmt reminder', () => {
    const { text } = mod.buildVelocityPreamble('Task.', {
      worktree: '/tmp/wt',
      readFile: () => '--preflight',
      baseline: null,
    })
    assert.match(text, /Subagents enabled/)
    assert.match(text, /`Explore`/)
    assert.match(text, />=4 disjoint files with strictly non-overlapping file paths/)
    assert.match(text, /npm run fmt:write/)
  })

  it('clean session note (dispatch log) lists subagent models', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dispatch-sub-'))
    tmpRoots.push(dir)
    const frames = [
      init(),
      assistant(EXPECTED),
      assistant(HAIKU, 'toolu_abc'),
      result({ [EXPECTED]: {}, [HAIKU]: {} }),
    ]
    const spawnImpl = () => {
      const child = Object.assign(new EventEmitter(), {
        stdin: new PassThrough(),
        stdout: new PassThrough(),
        stderr: new PassThrough(),
        exitCode: null as number | null,
        signalCode: null as string | null,
        kill: () => true,
      })
      setImmediate(() => {
        child.stdout.end(frames.map(line).join(''))
        child.stderr.end()
        child.exitCode = 0
        setImmediate(() => child.emit('close', 0, null))
      })
      return child
    }
    let out = ''
    const stdout = new Writable({
      write(chunk: Buffer | string, _enc, cb) {
        out += String(chunk)
        cb()
      },
    })
    const env = { PATH: '/usr/bin', KOVO_STATE_DIR: dir, KOVO_DISPATCH_LOG_DIR: dir }
    const res = await mod.runDispatch(
      { prompt: 'Task.', worktree: dir },
      {
        spawnImpl,
        claudeBin: 'mock-claude',
        stdout,
        stderr: new Writable({ write: (_c, _e, cb) => cb() }),
        env,
        killGraceMs: 50,
        transientRetryDelayMs: 0,
      },
    )
    assert.equal(res.exitCode, 0, res.reason ?? 'unexpected non-zero exit')
    const logPath = /log=(\S+)/.exec(out)?.[1] ?? ''
    assert.ok(logPath.startsWith(dir), out)
    assert.match(
      readFileSync(logPath, 'utf8'),
      /clean claude-opus-5-5 session \(models: claude-opus-5-5; subagents: claude-haiku-4-5\)/,
    )
  })
})
