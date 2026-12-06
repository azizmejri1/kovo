import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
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

interface VelocityState {
  subagentInvocations: number
  subagentModels: string[]
  violation: { reason: string } | null
}

interface VelocityModule {
  parseFrames(text: string, expectedModel?: string): VelocityState
  prepareWorkerPrompt(
    prompt: string,
    opts: { mode: string; preamble?: boolean },
    ctx: { worktree: string; exists: () => boolean; readFile: () => string; baseline: null },
  ): { prompt: string; preamble: string | null }
  createSubagentInvocationCounter(): { observe(frame: unknown): void; count(): number }
  formatDispatchSummary(input: Record<string, unknown>): string
  runDispatch(
    options: Record<string, unknown>,
    deps: Record<string, unknown>,
  ): Promise<{ exitCode: number; reason?: string; subagents?: number }>
}

const mod = (await import(pathToFileURL(SCRIPT).href)) as VelocityModule

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const line = (frame: unknown): string => `${JSON.stringify(frame)}\n`
const init = () => ({ type: 'system', subtype: 'init', model: EXPECTED, session_id: 's' })
const assistant = (model: string, parent: string | null = null, content: unknown[] = []) => ({
  type: 'assistant',
  parent_tool_use_id: parent,
  message: { model, role: 'assistant', content: [{ type: 'text', text: 'ok' }, ...content] },
})
const toolUse = (id: string, name: string) => ({ type: 'tool_use', id, name, input: {} })
const result = (modelUsage: Record<string, unknown> = { [EXPECTED]: {} }) => ({
  type: 'result',
  subtype: 'success',
  is_error: false,
  safety_stops: 0,
  usage: { input_tokens: 1, output_tokens: 1, fallback_credit: null },
  modelUsage,
})
const kovoLike = {
  worktree: '/tmp/wt',
  exists: () => true,
  readFile: () => '--preflight',
  baseline: null,
}

describe('dispatch-worker: implement preamble subagent parallelism block', () => {
  it('carries the >=4-file fan-out, disjoint no-git subagent, and 15-min WIP checkpoint rules', () => {
    const { preamble } = mod.prepareWorkerPrompt('Task.', { mode: 'implement' }, kovoLike)
    const text = preamble ?? ''
    assert.match(text, /In-worktree subagent parallelism & checkpointing/)
    assert.match(text, />= 4 files.*fan out 2–4 parallel `Agent` calls in a SINGLE turn/)
    assert.match(text, /`Explore`.*read-only.*`general-purpose`.*strictly disjoint file subsets/)
    assert.match(
      text,
      /explicit, disjoint file list; subagents MUST NOT run `git add`, `git commit`, or `git checkout`/,
    )
    assert.match(text, /15-minute WIP checkpoint: on large refactors \(>= 10 files\)/)
    assert.match(text, /Subagents enabled/, 'legacy subagent tip stays')
  })

  it('--no-preamble and research/review modes omit the implement preamble', () => {
    const off = mod.prepareWorkerPrompt('Task.', { mode: 'implement', preamble: false }, kovoLike)
    assert.equal(off.preamble, null)
    assert.equal(off.prompt, 'Task.')
    for (const mode of ['research', 'review']) {
      const p = mod.prepareWorkerPrompt('Task.', { mode }, kovoLike)
      assert.equal(p.preamble, null, mode)
      assert.equal(p.prompt, 'Task.', mode)
    }
  })
})

describe('dispatch-worker: subagents=<n> telemetry', () => {
  it('counts distinct Agent/Task tool_use ids ∪ parent_tool_use_id roots', () => {
    const st = mod.parseFrames(
      [
        init(),
        assistant(EXPECTED, null, [
          toolUse('toolu_a', 'Agent'),
          toolUse('toolu_b', 'Task'),
          toolUse('toolu_r', 'Read'),
        ]),
        assistant(HAIKU, 'toolu_a'),
        assistant(HAIKU, 'toolu_a'),
        assistant(HAIKU, 'toolu_b'),
        assistant(HAIKU, 'toolu_c'),
        result({ [EXPECTED]: {}, [HAIKU]: {} }),
      ]
        .map(line)
        .join(''),
      EXPECTED,
    )
    assert.equal(st.violation, null)
    assert.equal(st.subagentInvocations, 3)
    assert.deepEqual(st.subagentModels, [HAIKU], 'subagentModels watchdog unchanged')
  })

  it('defaults to 0 with no subagents; foreign subagent model still fails closed', () => {
    const none = mod.parseFrames(
      [init(), assistant(EXPECTED), result()].map(line).join(''),
      EXPECTED,
    )
    assert.equal(none.subagentInvocations, 0)
    const foreign = mod.parseFrames(
      [init(), assistant('gpt-4o', 'toolu_x'), result()].map(line).join(''),
      EXPECTED,
    )
    assert.match(foreign.violation?.reason ?? '', /^model-mismatch:subagent\.assistant:gpt-4o/)
    const c = mod.createSubagentInvocationCounter()
    for (const f of [
      null,
      'x',
      { parent_tool_use_id: '' },
      { type: 'assistant', message: { content: 'nope' } },
    ])
      c.observe(f)
    assert.equal(c.count(), 0)
  })

  it('formats subagents=<n> between dur= and mem_peak= without breaking the DONE grammar', () => {
    const base = {
      res: { action: 'claude', exitCode: 0 },
      mode: 'implement',
      models: [EXPECTED],
      branch: 'b',
      head: 'h',
      logPath: '/l',
    }
    const done = mod.formatDispatchSummary({ ...base, subagents: 3 }).split('\n')[0]
    assert.match(
      done,
      /^\[dispatch-worker\] DONE status=clean exit=0 mode=implement .* dur=0s subagents=3 mem_peak=- mem_cap=off log=\/l$/,
    )
    for (const bad of [undefined, -1, 1.5, Number.NaN]) {
      assert.match(
        mod.formatDispatchSummary({ ...base, subagents: bad }).split('\n')[0],
        / subagents=0 mem_peak=/,
      )
    }
  })

  it('runDispatch reports subagents=<n> on the DONE line and in the result', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dispatch-subvel-'))
    tmpRoots.push(dir)
    const frames = [
      init(),
      assistant(EXPECTED, null, [toolUse('toolu_a', 'Agent'), toolUse('toolu_b', 'Agent')]),
      assistant(HAIKU, 'toolu_a'),
      assistant(HAIKU, 'toolu_b'),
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
    const res = await mod.runDispatch(
      { prompt: 'Task.', worktree: dir },
      {
        spawnImpl,
        claudeBin: 'mock-claude',
        stdout,
        stderr: new Writable({ write: (_c, _e, cb) => cb() }),
        env: { PATH: '/usr/bin', KOVO_STATE_DIR: dir, KOVO_DISPATCH_LOG_DIR: dir },
        killGraceMs: 50,
        transientRetryDelayMs: 0,
      },
    )
    assert.equal(res.exitCode, 0, res.reason ?? 'unexpected non-zero exit')
    assert.equal(res.subagents, 2)
    assert.match(out, /^\[dispatch-worker\] DONE status=clean exit=0 .* subagents=2 mem_peak=/m)
  })
})
