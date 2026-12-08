/**
 * `DispatchOutcome` discriminated union + `.kovo-handoff.json` v2 (`scripts/lib/dispatch-outcome.mjs`):
 * every `stopKind` maps deterministically to an exit code and salvage eligibility, mixed `<synthetic>` /
 * refusal / downgrade stops fail closed, and legacy / unknown / corrupt handoff records are never
 * retried or salvaged. Also drives the real frame inspector + `runDispatch` so the written record is v2.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { PassThrough, Writable } from 'node:stream'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const EXPECTED = 'claude-opus-5-5'
type Rec = Record<string, unknown>
type Signal = { kind: string; detail: Rec }
type Outcome = {
  schemaVersion: number
  stopKind: string
  exitCode: number
  salvageEligible: boolean
  retryable: boolean
  modelMismatch: number
  stopClass: string | null
  reasons: readonly string[]
}
type Parsed = {
  ok: boolean
  why: string
  stopKind: string | null
  salvageEligible: boolean
  retryable: boolean
}

const du = (await import(pathToFileURL(join(ROOT, 'scripts/lib/dispatch-outcome.mjs')).href)) as {
  STOP_KINDS: readonly string[]
  violationSignal(kind: string, detail?: Rec): Signal
  makeViolation(signals: Signal[]): { reason: string; signals: Signal[] }
  classifyDispatchOutcome(facts: Rec): Outcome
  exitCodeForOutcome(o: unknown): number
  handoffOutcomeFields(o: Outcome): Rec
  parseHandoffRecord(raw: unknown): Parsed
}
const worker = (await import(pathToFileURL(join(ROOT, 'scripts/dispatch-worker.mjs')).href)) as {
  parseFrames(
    text: string,
    expected?: string,
  ): Rec & { violation: { reason: string; signals: Signal[] } | null }
  runDispatch(o: Rec, d: Rec): Promise<{ exitCode: number; action: string; handoffPath?: string }>
}
const helpers = (await import(
  pathToFileURL(join(ROOT, 'scripts/lib/kovo-dispatch-helpers.mjs')).href
)) as {
  classifySyntheticHandoff(r: unknown): { retry: boolean; verdict: string }
}
const velocity = (await import(
  pathToFileURL(join(ROOT, 'scripts/lib/kovo-dispatch-velocity.mjs')).href
)) as {
  readSalvageHandoff(path: string | null): { ok: boolean; why: string; stop?: string }
}

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-du-'))
  tmpRoots.push(d)
  return d
}

const sig = du.violationSignal
const synthetic = () => sig('model_mismatch', { where: 'assistant', model: '<synthetic>' })
const downgrade = () => sig('model_mismatch', { where: 'assistant', model: 'claude-sonnet-5-5' })

/** One representative fact set per variant: [stopKind, facts, exitCode, salvageEligible, retryable]. */
const VARIANTS: Array<[string, Rec, number, boolean, boolean]> = [
  ['clean', {}, 0, false, false],
  [
    'safety_stop',
    { signals: [sig('safety_stops', { count: 1 })], safetyStops: 1 },
    42,
    true,
    false,
  ],
  ['model_downgrade', { signals: [downgrade()] }, 42, false, false],
  ['transient_synthetic', { signals: [synthetic()] }, 42, false, true],
  ['pre_routed', { preRouted: true }, 42, false, false],
  ['fallback_credit', { signals: [sig('fallback_credit')], fallbackCredit: 3 }, 42, false, false],
  ['oom', { oom: true }, 137, false, false],
  ['cli_error', { signals: [sig('exit', { code: 1 })] }, 42, false, false],
]

describe('DispatchOutcome union: variant -> exitCode + salvageEligible', () => {
  it('covers every STOP_KINDS variant exactly once, deterministically', () => {
    assert.deepEqual(VARIANTS.map(v => v[0]).sort(), [...du.STOP_KINDS].sort())
    for (const [kind, facts, exitCode, salvage, retryable] of VARIANTS) {
      const a = du.classifyDispatchOutcome(facts)
      assert.deepEqual(du.classifyDispatchOutcome(facts), a, `${kind} is deterministic`)
      assert.equal(a.schemaVersion, 2)
      assert.equal(a.stopKind, kind)
      assert.equal(a.exitCode, exitCode, kind)
      assert.equal(du.exitCodeForOutcome(a), exitCode, kind)
      assert.equal(a.salvageEligible, salvage, kind)
      assert.equal(a.retryable, retryable, kind)
      assert.ok(Object.isFrozen(a) && Object.isFrozen(a.reasons), `${kind} outcome is frozen`)
    }
  })

  it('exitCodeForOutcome is total over STOP_KINDS and throws on an unknown variant', () => {
    for (const k of du.STOP_KINDS)
      assert.equal(typeof du.exitCodeForOutcome({ stopKind: k }), 'number')
    assert.throws(() => du.exitCodeForOutcome({ stopKind: 'refusal' }), /unknown dispatch stopKind/)
    assert.throws(() => du.exitCodeForOutcome(null), /unknown dispatch stopKind/)
    assert.throws(() => du.violationSignal('reason-text'), /unknown dispatch violation signal/)
  })

  it('mixed <synthetic> + refusal / downgrade / safety stops fail closed (salvageEligible === false)', () => {
    const mixes: Array<[string, Rec, string]> = [
      [
        'synthetic + stop_reason refusal',
        { signals: [synthetic(), sig('refusal')] },
        'safety_stop',
      ],
      [
        'synthetic + safety stop',
        { signals: [synthetic(), sig('safety_stops', { count: 1 })], safetyStops: 1 },
        'safety_stop',
      ],
      ['synthetic + real downgrade', { signals: [synthetic(), downgrade()] }, 'model_downgrade'],
      [
        'subagent synthetic',
        { signals: [sig('model_mismatch', { where: 'subagent.assistant', model: '<synthetic>' })] },
        'model_downgrade',
      ],
      [
        'synthetic after a transient retry',
        { signals: [synthetic()], retried: true },
        'model_downgrade',
      ],
      [
        'synthetic + fallback credit',
        { signals: [synthetic()], fallbackCredit: 1 },
        'model_downgrade',
      ],
      [
        'synthetic + cli error',
        { signals: [synthetic(), sig('exit', { code: 1 })] },
        'model_downgrade',
      ],
      [
        'refusal + downgrade',
        { signals: [sig('is_error', { subtype: 'refusal' }), downgrade()] },
        'safety_stop',
      ],
      [
        'non-finite safety stops',
        { signals: [sig('exit', { code: 1 })], safetyStops: Number.NaN },
        'safety_stop',
      ],
    ]
    for (const [name, facts, kind] of mixes) {
      const o = du.classifyDispatchOutcome(facts)
      assert.equal(o.stopKind, kind, name)
      assert.equal(o.exitCode, 42, name)
      assert.equal(o.retryable, false, name)
      if (o.modelMismatch > 0) assert.equal(o.salvageEligible, false, name)
    }
    assert.equal(
      du.classifyDispatchOutcome({ signals: [sig('refusal')] }).salvageEligible,
      true,
      'pure refusal',
    )
  })

  it('the real frame inspector feeds typed signals (reason text is display-only)', () => {
    const line = (f: Rec) => `${JSON.stringify(f)}\n`
    const st = worker.parseFrames(
      [
        line({ type: 'system', subtype: 'init', model: EXPECTED }),
        line({ type: 'assistant', message: { model: '<synthetic>', content: [] } }),
        line({
          type: 'result',
          subtype: 'success',
          is_error: false,
          stop_reason: 'refusal',
          modelUsage: {},
        }),
      ].join(''),
      EXPECTED,
    )
    assert.ok(st.violation)
    assert.deepEqual(
      st.violation.signals.map(s => s.kind),
      ['model_mismatch'],
    )
    const o = du.classifyDispatchOutcome({ ...st, signals: st.violation.signals })
    assert.equal(o.stopKind, 'transient_synthetic')
    assert.equal(du.makeViolation(st.violation.signals).reason, st.violation.reason)
  })
})

describe('.kovo-handoff.json v2: parseHandoffRecord fails closed', () => {
  const v2 = (facts: Rec, extra: Rec = {}) => {
    const o = du.classifyDispatchOutcome(facts)
    return {
      ...du.handoffOutcomeFields(o),
      reason: o.reasons.join(', '),
      safetyStops: 0,
      fallbackCredit: null,
      ...extra,
    }
  }

  it('round-trips every handoff variant and re-derives eligibility from the variant', () => {
    for (const [kind, facts, , salvage, retryable] of VARIANTS) {
      if (kind === 'clean' || kind === 'oom') continue
      const rec = v2(facts, {
        safetyStops: kind === 'safety_stop' ? 1 : 0,
        fallbackCredit: facts.fallbackCredit ?? null,
      })
      for (const raw of [rec, JSON.stringify(rec)]) {
        const p = du.parseHandoffRecord(raw)
        assert.equal(p.ok, true, kind)
        assert.equal(p.stopKind, kind)
        assert.equal(p.salvageEligible, salvage, kind)
        assert.equal(p.retryable, retryable, kind)
      }
    }
    const tampered = du.parseHandoffRecord(
      v2({ signals: [downgrade()] }, { stopKind: 'safety_stop', salvageEligible: true }),
    )
    assert.equal(
      tampered.salvageEligible,
      false,
      'a forged salvageEligible flag never sticks when modelMismatch > 0',
    )
  })

  it('unknown / corrupt / legacy records never retry or salvage', () => {
    const base = v2(
      { signals: [sig('safety_stops', { count: 1 })], safetyStops: 1 },
      { safetyStops: 1 },
    )
    const bad: Array<[unknown, string]> = [
      [null, 'handoff-missing'],
      ['{torn', 'handoff-unreadable'],
      [[], 'handoff-unreadable'],
      [42, 'handoff-unreadable'],
      [{ reason: 'safety_stops:1', safetyStops: 1 }, 'handoff-legacy-v1'],
      [{ reason: 'model-mismatch:assistant:<synthetic>', safetyStops: 0 }, 'handoff-legacy-v1'],
      [{ ...base, schemaVersion: 1 }, 'handoff-unknown-schema'],
      [{ ...base, schemaVersion: '2' }, 'handoff-unknown-schema'],
      [{ ...base, stopKind: 'refusal' }, 'handoff-unknown-stop-kind'],
      [{ ...base, stopKind: undefined }, 'handoff-unknown-stop-kind'],
      [{ ...base, safetyStops: 'many' }, 'handoff-invalid-safety-stops'],
      [{ ...base, safetyStops: -1 }, 'handoff-invalid-safety-stops'],
      [{ ...base, modelMismatch: 0.5 }, 'handoff-invalid-model-mismatch'],
      [{ ...base, modelMismatch: undefined }, 'handoff-invalid-model-mismatch'],
      [
        { ...base, stopKind: 'transient_synthetic', safetyStops: 1, modelMismatch: 1 },
        'handoff-inconsistent',
      ],
      [
        { ...base, stopKind: 'transient_synthetic', modelMismatch: 0, safetyStops: 0 },
        'handoff-inconsistent',
      ],
      [{ ...base, stopKind: 'clean' }, 'handoff-not-a-handoff'],
    ]
    for (const [raw, why] of bad) {
      const p = du.parseHandoffRecord(raw)
      assert.equal(p.ok, false, JSON.stringify(raw))
      assert.equal(p.why, why, JSON.stringify(raw))
      assert.equal(p.salvageEligible, false)
      assert.equal(p.retryable, false)
      assert.notEqual(helpers.classifySyntheticHandoff(raw).retry, true, JSON.stringify(raw))
    }
  })

  it('consumers switch on stopKind: synthetic retry and summary-time salvage', () => {
    const dir = tmp()
    const write = (name: string, rec: unknown) => {
      const p = join(dir, name)
      writeFileSync(p, typeof rec === 'string' ? rec : JSON.stringify(rec))
      return p
    }
    const synth = v2({ signals: [synthetic()] })
    assert.deepEqual(helpers.classifySyntheticHandoff(synth), {
      retry: true,
      verdict: 'transient-synthetic',
    })
    assert.equal(
      velocity.readSalvageHandoff(write('s.json', synth)).ok,
      false,
      'a synthetic stop is never salvaged',
    )
    const stop = v2(
      { signals: [sig('safety_stops', { count: 1 })], safetyStops: 1 },
      { safetyStops: 1 },
    )
    assert.deepEqual(velocity.readSalvageHandoff(write('ok.json', stop)), {
      ok: true,
      why: 'handoff-ok',
      stop: 'safety_stop',
    })
    const mixed = v2({ signals: [synthetic(), sig('refusal')] })
    assert.equal(
      velocity.readSalvageHandoff(write('mixed.json', mixed)).why,
      'handoff-not-salvageable:safety_stop',
    )
    for (const facts of [
      { signals: [downgrade()] },
      { signals: [sig('exit', { code: 1 })] },
      { preRouted: true },
    ]) {
      const r = velocity.readSalvageHandoff(write('x.json', v2(facts)))
      assert.equal(r.ok, false, JSON.stringify(facts))
      assert.match(r.why, /^handoff-not-salvageable:/)
    }
    assert.equal(
      velocity.readSalvageHandoff(
        write('legacy.json', { reason: 'safety_stops:1', safetyStops: 1 }),
      ).why,
      'handoff-legacy-v1',
    )
  })
})

describe('runDispatch writes a v2 handoff record', () => {
  const sink = () =>
    new Writable({
      write(_c, _e, cb) {
        cb()
      },
    })
  const spawnFrames = (frames: Rec[]) => () => {
    const child = new EventEmitter() as EventEmitter & Rec
    const stdout = new PassThrough()
    Object.assign(child, {
      stdout,
      stderr: new PassThrough(),
      stdin: new PassThrough(),
      exitCode: null,
      signalCode: null,
    })
    child.kill = () => true
    setImmediate(() => {
      for (const f of frames) stdout.write(`${JSON.stringify(f)}\n`)
      stdout.end()
      setImmediate(() => child.emit('close', 0, null))
    })
    return child
  }

  for (const [name, frames, kind, salvage] of [
    [
      'a <synthetic> gateway frame',
      [{ type: 'assistant', message: { model: '<synthetic>', content: [] } }],
      'transient_synthetic',
      false,
    ],
    [
      'a genuine safety stop',
      [{ type: 'assistant', message: { model: EXPECTED, content: [] }, safety_stops: 1 }],
      'safety_stop',
      true,
    ],
  ] as const) {
    it(`${name} -> exit 42 + stopKind ${kind}`, async () => {
      const wt = tmp()
      const res = await worker.runDispatch(
        { prompt: 'p', worktree: wt },
        {
          spawnImpl: spawnFrames([{ type: 'system', subtype: 'init', model: EXPECTED }, ...frames]),
          claudeBin: 'mock-claude',
          stdout: sink(),
          stderr: sink(),
          env: { PATH: '/usr/bin' },
          killGraceMs: 10,
          transientRetryDelayMs: 0,
        },
      )
      assert.equal(res.exitCode, 42)
      const rec = JSON.parse(readFileSync(res.handoffPath ?? '', 'utf8'))
      assert.equal(rec.schemaVersion, 2)
      assert.equal(rec.stopKind, kind)
      const parsed = du.parseHandoffRecord(rec)
      assert.equal(parsed.ok, true)
      assert.equal(parsed.salvageEligible, salvage)
    })
  }
})
