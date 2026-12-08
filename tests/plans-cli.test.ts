/**
 * Hermetic tests for scripts/plans.mjs (plans.json -> active-only priorities.md) and its
 * scripts/sync-priorities.mjs hook. Every write goes to a mkdtemp dir; ~/.config/kovo is never touched.
 * The rendered priorities.md is checked against the real parsers: next-council-ledger
 * `parsePrioritiesCouncilState` and the inline follow-through parser extracted from parallel-pulse.sh.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PLANS = join(REPO_ROOT, 'scripts', 'plans.mjs')
const SYNC = join(REPO_ROOT, 'scripts', 'sync-priorities.mjs')

interface Item {
  id: string
  label: string
  done: boolean
}
interface Wave {
  id: string
  label: string
  done: boolean
  items: Item[]
}
interface Plan {
  id: string
  title: string
  status: string
  meta: string[]
  waves: Wave[]
  exitGate: { label: string; done: boolean }
  createdAt: string
  updatedAt: string
  archivedAt?: string
  supersededBy?: string
  reason?: string
}
interface State {
  version: number
  northStar: string
  feeder: string[]
  plans: Plan[]
}
interface PlansModule {
  parsePrioritiesMd(text: string): {
    northStar: string
    feeder: string[]
    plans: Plan[]
    archived: Plan[]
  }
  renderPrioritiesText(state: State, o?: { now?: number; sha?: string }): string
  renderPriorities(o: { stateDir: string; repoDir?: string; now?: number; sha?: string }): {
    path: string
    wrote: boolean
  }
  normalizePlan(p: unknown): Plan
}
interface LedgerModule {
  parsePrioritiesCouncilState(text: string): {
    plans: Array<{ id: string; done: number; total: number; complete: boolean }>
    activePlanIds: string[]
    activeWave0Pct: number | null
  }
}
interface SyncModule {
  archiveCompletedPlans(p: string, a?: string): { archived: string[] }
}

const plans = (await import(pathToFileURL(PLANS).href)) as PlansModule
const ledger = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'next-council-ledger.mjs')).href
)) as LedgerModule
const sync = (await import(pathToFileURL(SYNC).href)) as SyncModule

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-plans-'))
  roots.push(d)
  return d
}
const childEnv = (stateDir: string): NodeJS.ProcessEnv => ({
  ...process.env,
  KOVO_STATE_DIR: stateDir,
  KOVO_PRIORITIES_SYNC: '1',
})
function cli(
  stateDir: string,
  ...args: string[]
): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(
    process.execPath,
    [PLANS, ...args, '--state-dir', stateDir, '--repo-dir', REPO_ROOT],
    {
      encoding: 'utf8',
      env: childEnv(stateDir),
    },
  )
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}
function ok(stateDir: string, ...args: string[]): string {
  const r = cli(stateDir, ...args)
  assert.equal(r.status, 0, `plans ${args.join(' ')}: ${r.stderr}`)
  return r.stdout
}
const readState = (d: string): State => JSON.parse(readFileSync(join(d, 'plans.json'), 'utf8'))
const readArchive = (d: string): Plan[] =>
  JSON.parse(readFileSync(join(d, 'plans-archive.json'), 'utf8'))
const readMd = (d: string): string => readFileSync(join(d, 'priorities.md'), 'utf8')

/** Run the exact follow-through node script embedded in parallel-pulse.sh against `stateDir`. */
type FollowThrough = {
  present: boolean
  plans: Array<{
    title: string
    done: number
    total: number
    complete: boolean
    due: boolean
    next: string | null
    readyWaves: Array<{ wave: string }>
  }>
  due: Array<{ title: string }>
}
function pulseFollowThrough(stateDir: string): FollowThrough {
  const sh = readFileSync(join(REPO_ROOT, 'scripts', 'parallel-pulse.sh'), 'utf8')
  const start = sh.indexOf(`followthrough_json="$(node -e '`)
  assert.ok(start >= 0, 'parallel-pulse.sh follow-through block not found')
  const bodyStart = sh.indexOf("'", start) + 1
  const bodyEnd = sh.indexOf(`' "$LEASE_STATE_DIR"`, bodyStart)
  assert.ok(bodyEnd > bodyStart, 'parallel-pulse.sh follow-through block end not found')
  const r = spawnSync(process.execPath, ['-e', sh.slice(bodyStart, bodyEnd), stateDir], {
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout)
}

const LEGACY_MD = [
  '<!-- AUTO:LIVE-START -->',
  'live junk',
  '<!-- AUTO:LIVE-END -->',
  '',
  '# Kovo Priorities',
  '',
  '> **North Star:** 100% recall at 0 FP',
  '',
  '## Plan C38: Coding-Swarm Incremental Cutover (C38-INCREMENTAL-MAIN: a)',
  'Blueprint: plans/c38.md',
  '',
  '- [x] Wave 0 — 2 disjoint streams straight to main (UNBLOCKS Wave 1)',
  '  - [x] leaf extract',
  '  - [x] seam split',
  '- [ ] Wave 1 — integration',
  '  - [ ] wire it',
  '  - [ ] delete legacy',
  '- [ ] Exit Gate C38: 0 FP on twins',
  '',
  '---',
  '',
  '## Plan C37: Old approach',
  'Status: superseded by C38',
  '- [x] Wave 0 — x',
  '- [ ] Exit Gate C37: never',
  '',
  '## Continuous Productive Recall Feeder',
  '- keep the feeder warm',
  '- second line',
  '',
].join('\n')

const NEW_PLAN = {
  id: 'C40',
  title: 'Premise lattice',
  meta: ['Blueprint: plans/c40.md'],
  waves: [
    {
      id: 'w0',
      label: 'Wave 0 — spine (UNBLOCKS Wave 1)',
      items: [
        { id: 'c40-a', label: 'stream a' },
        { id: 'c40-b', label: 'stream b' },
      ],
    },
    { id: 'w1', label: 'Wave 1 — cutover' },
  ],
  exitGate: { label: 'Exit Gate C40: 0 FP' },
}

describe('plans.mjs init --from-md', () => {
  it('imports active plans, north star, feeder; evicts superseded plans to the archive', () => {
    const d = tmp()
    writeFileSync(join(d, 'priorities.md'), LEGACY_MD)
    ok(d, 'init', '--from-md', join(d, 'priorities.md'))
    const st = readState(d)
    assert.equal(st.version, 1)
    assert.equal(st.northStar, '100% recall at 0 FP')
    assert.deepEqual(st.feeder, ['keep the feeder warm', 'second line'])
    assert.deepEqual(
      st.plans.map(p => p.id),
      ['C38'],
    )
    const c38 = st.plans[0]
    assert.equal(c38.title, 'Coding-Swarm Incremental Cutover (C38-INCREMENTAL-MAIN: a)')
    assert.deepEqual(c38.meta, ['Blueprint: plans/c38.md'])
    assert.deepEqual(
      c38.waves.map(w => [w.id, w.done, w.items.length]),
      [
        ['w0', true, 2],
        ['w1', false, 2],
      ],
    )
    assert.deepEqual(c38.exitGate, { label: 'Exit Gate C38: 0 FP on twins', done: false })
    const arch = readArchive(d)
    assert.deepEqual(
      arch.map(p => [p.id, p.status, p.supersededBy]),
      [['C37', 'superseded', 'C38']],
    )
    const md = readMd(d)
    assert.match(
      md,
      /^# Kovo Active Priorities — Updated \d{4}-\d\d-\d\d \d\d:\d\d UTC \(`main` = `[0-9a-f?]+`\)\n/,
    )
    assert.match(md, /^> \*\*North Star:\*\* 100% recall at 0 FP$/m)
    assert.ok(!md.includes('C37'), 'superseded plan must not render')
    assert.ok(!md.includes('AUTO:LIVE'), 'legacy live block must not survive')
    assert.match(
      md,
      /^## Continuous Productive Recall Feeder\n- keep the feeder warm\n- second line$/m,
    )
    assert.match(
      readFileSync(join(d, 'priorities-archive.md'), 'utf8'),
      /## Plan C37: Old approach\nStatus: superseded by C38/,
    )
    assert.equal(
      readFileSync(join(d, 'priorities.pre-plans-json.md'), 'utf8'),
      LEGACY_MD,
      'original kept as backup',
    )
    // Re-init refuses to clobber an existing plans.json.
    assert.notEqual(cli(d, 'init').status, 0)
  })

  it('init with no priorities.md creates an empty state', () => {
    const d = tmp()
    ok(d, 'init')
    assert.deepEqual(readState(d).plans, [])
    assert.match(readMd(d), /^# Kovo Active Priorities/)
  })
})

describe('plans.mjs add / tick / complete / supersede / list', () => {
  it('adds and upserts a plan, preserving createdAt; rejects malformed plans', () => {
    const d = tmp()
    ok(d, 'init')
    assert.match(ok(d, 'add', '--json', JSON.stringify(NEW_PLAN)), /added C40/)
    const created = readState(d).plans[0].createdAt
    const planFile = join(d, 'plan.json')
    writeFileSync(planFile, JSON.stringify({ ...NEW_PLAN, title: 'Premise lattice v2' }))
    assert.match(ok(d, 'add', '--file', planFile), /updated C40/)
    const st = readState(d)
    assert.equal(st.plans.length, 1)
    assert.equal(st.plans[0].title, 'Premise lattice v2')
    assert.equal(st.plans[0].createdAt, created)
    assert.notEqual(
      cli(d, 'add', '--json', JSON.stringify({ ...NEW_PLAN, exitGate: undefined })).status,
      0,
    )
    const dup = {
      ...NEW_PLAN,
      waves: [
        { id: 'w0', label: 'a' },
        { id: 'w0', label: 'b' },
      ],
    }
    assert.notEqual(cli(d, 'add', '--json', JSON.stringify(dup)).status, 0)
    assert.notEqual(
      cli(d, 'add', '--json', JSON.stringify({ ...NEW_PLAN, id: 'bad id' })).status,
      0,
    )
  })

  it('ticks items/waves, auto-syncs wave state, and auto-archives on exit gate', () => {
    const d = tmp()
    ok(d, 'init')
    ok(d, 'add', '--json', JSON.stringify(NEW_PLAN))
    ok(d, 'tick', 'C40', 'c40-a')
    assert.equal(readState(d).plans[0].waves[0].done, false)
    ok(d, 'tick', 'C40', 'c40-b')
    assert.equal(readState(d).plans[0].waves[0].done, true, 'all items done => wave done')
    ok(d, 'tick', 'C40', 'c40-b', '--undone')
    assert.equal(readState(d).plans[0].waves[0].done, false)
    ok(d, 'tick', 'C40', 'w0')
    assert.deepEqual(
      readState(d).plans[0].waves[0].items.map(i => i.done),
      [true, true],
    )
    const list = JSON.parse(ok(d, 'list', '--json'))
    assert.deepEqual(
      list.map((r: { id: string; done: number; total: number; next: string }) => [
        r.id,
        r.done,
        r.total,
        r.next,
      ]),
      [['C40', 2, 4, 'Wave 1 — cutover']],
    )
    assert.match(ok(d, 'list'), /C40 {2}2\/4 {2}next: Wave 1 — cutover/)
    // Exit gate alone does not archive while a wave is still open.
    ok(d, 'tick', 'C40', '--exit-gate')
    assert.equal(readState(d).plans.length, 1)
    assert.match(readMd(d), /^- \[x\] Exit Gate C40: 0 FP$/m)
    assert.notEqual(cli(d, 'tick', 'C40', 'nope').status, 0)
    assert.match(ok(d, 'tick', 'C40', 'w1'), /completed \+ archived/)
    assert.deepEqual(readState(d).plans, [])
    const arch = readArchive(d)
    assert.deepEqual(
      arch.map(p => [p.id, p.status]),
      [['C40', 'completed']],
    )
    assert.ok(arch[0].archivedAt)
    assert.ok(!readMd(d).includes('C40'), 'completed plan leaves the render')
    assert.match(
      readFileSync(join(d, 'priorities-archive.md'), 'utf8'),
      /^## Plan C40: Premise lattice\nStatus: completed · archived .* · 4\/4 done/m,
    )
  })

  it('complete and supersede move plans to the archive with note / reason', () => {
    const d = tmp()
    ok(d, 'init')
    ok(d, 'add', '--json', JSON.stringify(NEW_PLAN))
    ok(d, 'add', '--json', JSON.stringify({ ...NEW_PLAN, id: 'C41', title: 'Next' }))
    ok(d, 'add', '--json', JSON.stringify({ ...NEW_PLAN, id: 'C42', title: 'Replacement' }))
    ok(d, 'complete', 'C40', '--note', 'shipped early')
    assert.notEqual(cli(d, 'supersede', 'C41').status, 0, '--by is required')
    ok(d, 'supersede', 'C41', '--by', 'C42', '--reason', 'folded in')
    assert.deepEqual(
      readState(d).plans.map(p => p.id),
      ['C42'],
    )
    const arch = readArchive(d)
    assert.deepEqual(
      arch.map(p => [p.id, p.status, p.supersededBy ?? null, p.reason]),
      [
        ['C40', 'completed', null, 'shipped early'],
        ['C41', 'superseded', 'C42', 'folded in'],
      ],
    )
    const archMd = readFileSync(join(d, 'priorities-archive.md'), 'utf8')
    assert.match(archMd, /^# Kovo Priorities Archive/)
    assert.match(archMd, /Status: superseded by C42 .*\nReason: folded in/)
    assert.match(archMd, /Status: completed .*\nNote: shipped early/)
    const md = readMd(d)
    assert.deepEqual(md.match(/^## Plan .*$/gm), ['## Plan C42: Replacement'])
    assert.notEqual(cli(d, 'complete', 'C40').status, 0, 'already archived')
  })
})

describe('rendered priorities.md parser compatibility', () => {
  function stateWithPlans(): State {
    const c50 = plans.normalizePlan({
      ...NEW_PLAN,
      id: 'C50',
      title: 'Running',
      waves: [
        {
          id: 'w0',
          label: 'Wave 0 — spine (UNBLOCKS Wave 2)',
          done: true,
          items: [{ id: 'a', label: 'a', done: true }],
        },
        {
          id: 'w1',
          label: 'Wave 1 — partial',
          items: [
            { id: 'b', label: 'b', done: true },
            { id: 'c', label: 'c' },
          ],
        },
        { id: 'w2', label: 'Wave 2 — follow-up', items: [{ id: 'd', label: 'd' }] },
      ],
      exitGate: { label: '0 FP' },
    })
    const c51 = plans.normalizePlan({
      ...NEW_PLAN,
      id: 'C51',
      title: 'Queued',
      meta: ['Status: superseded (must not render)'],
    })
    return { version: 1, northStar: 'NS', feeder: [], plans: [c50, c51] }
  }

  it('next-council-ledger parsePrioritiesCouncilState sees every active plan with matching counts', () => {
    const md = plans.renderPrioritiesText(stateWithPlans(), {
      now: Date.UTC(2026, 11, 8, 9, 5),
      sha: 'abc1234',
    })
    assert.ok(
      md.startsWith(
        '# Kovo Active Priorities — Updated 2026-12-08 09:05 UTC (`main` = `abc1234`)\n',
      ),
    )
    assert.match(
      md,
      /^- \[ \] Exit Gate C50: 0 FP$/m,
      'bare gate label gets the Exit Gate <ID>: prefix',
    )
    assert.ok(!/^Status:/m.test(md), 'closed Status meta never renders for an active plan')
    const st = ledger.parsePrioritiesCouncilState(md)
    assert.deepEqual(st.activePlanIds, ['C50', 'C51'])
    const c50 = st.plans.find(p => p.id === 'C50')
    assert.deepEqual([c50?.done, c50?.total], [2, 5])
    assert.equal(st.activeWave0Pct, 100)
  })

  it('parallel-pulse.sh follow-through parses titles, counts, next item, and UNBLOCKS auto-fire', () => {
    const d = tmp()
    writeFileSync(join(d, 'plans.json'), JSON.stringify(stateWithPlans()))
    plans.renderPriorities({ stateDir: d, sha: 'abc1234' })
    const ft = pulseFollowThrough(d)
    assert.equal(ft.present, true)
    assert.deepEqual(
      ft.plans.map(p => [p.title, p.done, p.total, p.complete]),
      [
        ['Plan C50: Running', 2, 5, false],
        ['Plan C51: Queued', 0, 4, false],
      ],
    )
    const c50 = ft.plans[0]
    assert.equal(c50.due, true)
    assert.equal(c50.next, 'c')
    assert.deepEqual(
      c50.readyWaves.map(w => w.wave),
      ['Wave 2'],
    )
    assert.deepEqual(
      ft.due.map(p => p.title),
      ['Plan C50: Running'],
    )
  })

  it('import -> render round-trips through parsePrioritiesMd', () => {
    const md = plans.renderPrioritiesText(stateWithPlans(), { sha: 'x' })
    const back = plans.parsePrioritiesMd(md)
    assert.deepEqual(
      back.plans.map(p => p.id),
      ['C50', 'C51'],
    )
    assert.deepEqual(
      back.plans[0].waves.map(w => [w.done, w.items.map(i => i.done)]),
      [
        [true, [true]],
        [false, [true, false]],
        [false, [false]],
      ],
    )
    assert.deepEqual(back.plans[0].exitGate, { label: 'Exit Gate C50: 0 FP', done: false })
    assert.equal(back.northStar, 'NS')
  })
})

describe('sync-priorities.mjs integration', () => {
  it('re-renders priorities.md from plans.json during a normal sync', () => {
    const d = tmp()
    ok(d, 'init')
    ok(d, 'add', '--json', JSON.stringify(NEW_PLAN))
    writeFileSync(join(d, 'priorities.md'), 'stale hand edit\n')
    const r = spawnSync(
      process.execPath,
      [SYNC, '--repo', REPO_ROOT, '--registry', join(d, 'reg.json')],
      {
        encoding: 'utf8',
        env: { ...childEnv(d), KOVO_GATE_STATE_DIR: d },
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.ok(existsSync(join(d, 'live-status.md')))
    const md = readMd(d)
    assert.match(md, /^# Kovo Active Priorities — Updated .* UTC \(`main` = `[0-9a-f]+`\)/)
    assert.match(md, /^## Plan C40: Premise lattice$/m)
    assert.match(r.stdout, /re-rendered .*priorities\.md from plans\.json/)
  })

  it('leaves a legacy priorities.md untouched when plans.json is absent', () => {
    const d = tmp()
    writeFileSync(join(d, 'priorities.md'), LEGACY_MD)
    const r = spawnSync(
      process.execPath,
      [SYNC, '--repo', REPO_ROOT, '--registry', join(d, 'reg.json')],
      {
        encoding: 'utf8',
        env: { ...childEnv(d), KOVO_GATE_STATE_DIR: d },
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(readMd(d), LEGACY_MD)
  })

  it('--archive-completed also archives Status: superseded / completed sections in legacy mode', () => {
    const d = tmp()
    const p = join(d, 'priorities.md')
    const md = [
      '## Plan C1: Active',
      '- [ ] Wave 0',
      '- [ ] Exit Gate C1: x',
      '## Plan C2: Replaced',
      'Status: superseded by C1',
      '- [ ] Wave 0',
      '## Plan C3: Finished by status',
      'Status: completed',
      '- [x] Wave 0',
      '',
    ].join('\n')
    writeFileSync(p, md)
    const r = sync.archiveCompletedPlans(p)
    assert.deepEqual(r.archived, ['Plan C2: Replaced', 'Plan C3: Finished by status'])
    const kept = readFileSync(p, 'utf8')
    assert.ok(kept.includes('Plan C1') && !kept.includes('Plan C2') && !kept.includes('Plan C3'))
    assert.match(
      readFileSync(join(d, 'priorities-archive.md'), 'utf8'),
      /Plan C2: Replaced\nStatus: superseded by C1/,
    )
  })
})
