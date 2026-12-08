/**
 * next-council-gate.mjs: `$0` objective trigger gate for the `next-council` skill. Hermetic: pure
 * evaluation on synthetic signals plus CLI runs against temp ledger / red-lock / priorities / JSON
 * telemetry files with `--skip-telemetry-probe`; nothing touches ~/.config, SSH, or warm-farm DBs.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'next-council-gate.mjs',
)
type Fn = (...args: any[]) => any
const gate = (await import(pathToFileURL(SCRIPT).href)) as {
  evaluateNextCouncilGate: Fn
  rankCouncilCandidates: Fn
  parsePrioritiesCouncilState: Fn
  deathMapSignals: Fn
  countCouncils: Fn
  claudeQuotaWeeklyUsedPct: Fn
  CANONICAL_APPS: string[]
}

const NOW = '2026-12-07T12:00:00.000Z'
const ALL_APPS = [...gate.CANONICAL_APPS]

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

/** Fresh, healthy, trigger-free baseline: evaluates to YIELD(no_triggers_fired). */
function base(over: Record<string, unknown> = {}) {
  return {
    now: NOW,
    redLock: { present: false, reason: null },
    activeCouncils: 0,
    activePlanTitles: [],
    activeWave0Pct: null,
    queuedBlueprints: 0,
    headroomPct: 60,
    hasTelemetry: true,
    sweepAgeHours: 2,
    nonTestCommitsSinceSweep: 3,
    sweepShaUnreachable: false,
    appsCovered: ALL_APPS,
    recallPct: 70,
    cleanTwinFp: 0,
    rejectionClusters: [],
    ubGaps: [],
    camCompletionPct: null,
    confirmationConversionPct: null,
    confirmedByVulnClass: null,
    repeatPatchEscalations: [],
    netLocDelta: null,
    snoozedTopics: {},
    homeNodes: {},
    ...over,
  }
}
const evaluate = (over: Record<string, unknown> = {}) => gate.evaluateNextCouncilGate(base(over))
const cliff = {
  rejectionClusters: [{ reasonCode: 'missing_premise', total: 12, apps: ['grafana', 'twenty'] }],
}

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'next-council-gate-'))
  tmpRoots.push(dir)
  mkdirSync(join(dir, 'state'))
  return {
    dir,
    ledger: join(dir, 'state', 'next-council-ledger.json'),
    redLock: join(dir, 'state', 'main-red.lock'),
    priorities: join(dir, 'state', 'priorities.md'),
  }
}

function cli(sb: ReturnType<typeof sandbox>, args: string[]) {
  const r = spawnSync(
    process.execPath,
    [
      SCRIPT,
      '--ledger',
      sb.ledger,
      '--red-lock',
      sb.redLock,
      '--priorities',
      sb.priorities,
      '--now',
      NOW,
      ...args,
    ],
    { encoding: 'utf8', cwd: sb.dir },
  )
  let json: any = null
  try {
    json = JSON.parse(r.stdout)
  } catch {
    json = null
  }
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, json }
}

describe('next-council-gate YIELD branch', () => {
  it('main-red.lock wins over every trigger', () => {
    const r = evaluate({
      ...cliff,
      redLock: { present: true, reason: 'gate red' },
      activeWave0Pct: 90,
    })
    assert.equal(r.action, 'YIELD')
    assert.equal(r.reason, 'main_red_lock')
    assert.deepEqual(r.candidates, [])
  })

  it('yields on a full council pipeline, met recall target, and low headroom', () => {
    assert.equal(evaluate({ ...cliff, activeCouncils: 2 }).reason, 'council_pipeline_full')
    assert.equal(evaluate({ ...cliff, recallPct: 82 }).reason, 'recall_target_met')
    assert.equal(
      evaluate({ recallPct: 82, cleanTwinFp: 1, ...cliff }).action,
      'PROPOSE_NEXT_COUNCIL',
    )
    assert.equal(
      evaluate({ recallPct: 82, appsCovered: ALL_APPS.slice(0, 7), ...cliff }).action,
      'PROPOSE_NEXT_COUNCIL',
    )
    assert.equal(evaluate({ ...cliff, headroomPct: 24.9 }).reason, 'low_cluster_headroom')
    assert.equal(evaluate({ ...cliff, headroomPct: null }).action, 'PROPOSE_NEXT_COUNCIL')
  })

  it('splits coding vs deliberating councils: 3 coding or 2 deliberating fill the pipeline', () => {
    const two = evaluate({ ...cliff, codingCouncils: 2, deliberatingCouncils: 0, headroomPct: 50 })
    assert.equal(two.action, 'PROPOSE_NEXT_COUNCIL')
    assert.equal(two.signals.codingCouncils, 2)
    assert.equal(two.signals.deliberatingCouncils, 0)
    assert.equal(two.signals.activeCouncils, 2)
    const coding3 = evaluate({ ...cliff, codingCouncils: 3, deliberatingCouncils: 0 })
    assert.equal(coding3.reason, 'council_pipeline_full')
    const delib2 = evaluate({ ...cliff, codingCouncils: 0, deliberatingCouncils: 2 })
    assert.equal(delib2.reason, 'council_pipeline_full')
    assert.equal(
      evaluate({ ...cliff, codingCouncils: 2, deliberatingCouncils: 1 }).action,
      'PROPOSE_NEXT_COUNCIL',
    )
    const custom = gate.evaluateNextCouncilGate(base({ ...cliff, codingCouncils: 2 }), {
      maxCodingCouncils: 2,
    })
    assert.equal(custom.reason, 'council_pipeline_full')
  })

  it('claude_quota_guard yields at >= 60% weekly quota consumed', () => {
    assert.equal(evaluate({ ...cliff, claudeQuotaWeeklyPct: 60 }).reason, 'claude_quota_guard')
    assert.equal(evaluate({ ...cliff, claudeQuotaWeeklyPct: 59.9 }).action, 'PROPOSE_NEXT_COUNCIL')
    assert.equal(evaluate({ ...cliff, claudeQuotaWeeklyPct: null }).action, 'PROPOSE_NEXT_COUNCIL')
    assert.equal(gate.claudeQuotaWeeklyUsedPct({ claudeQuotaWeeklyPct: 70 }), 70)
    assert.equal(gate.claudeQuotaWeeklyUsedPct({ usageQuota: { weeklyPct: 35 } }), 65)
    assert.equal(gate.claudeQuotaWeeklyUsedPct({ usageQuota: { weeklyPct: null } }), null)
    assert.equal(gate.claudeQuotaWeeklyUsedPct(null), null)
  })

  it('non-CLI agy-usage snapshots never trip claude_quota_guard; file-sourced quota still does', () => {
    const agy = { usageQuota: { tier: 'full', weeklyPct: 9.36, source: 'agy-usage-non-cli' } }
    const agyUsed = gate.claudeQuotaWeeklyUsedPct(agy)
    assert.equal(agyUsed, null)
    assert.equal(
      evaluate({ ...cliff, claudeQuotaWeeklyPct: agyUsed }).action,
      'PROPOSE_NEXT_COUNCIL',
    )
    const fileUsed = gate.claudeQuotaWeeklyUsedPct({
      usageQuota: { weeklyPct: 30, source: 'file' },
    })
    assert.equal(fileUsed, 70)
    assert.equal(
      evaluate({ ...cliff, claudeQuotaWeeklyPct: fileUsed }).reason,
      'claude_quota_guard',
    )
  })

  it('counts launched ledger councils as coding and fresh deliberating entries separately', () => {
    const pri = gate.parsePrioritiesCouncilState('## Plan C7: Live\n- [ ] Wave 0\n')
    const at = (h: number) => new Date(Date.parse(NOW) - h * 3_600_000).toISOString()
    const proposals = [
      { id: 'C7', status: 'launched', updatedAt: at(1) },
      { id: 'C8', status: 'launched', updatedAt: at(1) },
      { id: 'C9', status: 'launched', phase: 'deliberating', updatedAt: at(1) },
      { id: 'C10', status: 'deliberating', updatedAt: at(2) },
      { id: 'C11', status: 'deliberating', updatedAt: at(72) },
      { id: 'C12', status: 'proposed', updatedAt: at(1) },
    ]
    assert.deepEqual(gate.countCouncils(pri, { proposals }, Date.parse(NOW)), {
      codingCouncils: 2,
      deliberatingCouncils: 2,
    })
  })

  it('yields silently when no trigger fires', () => {
    const r = evaluate()
    assert.equal(r.action, 'YIELD')
    assert.equal(r.reason, 'no_triggers_fired')
  })
})

describe('next-council-gate REFRESH_DATA_FIRST branch', () => {
  it('flags a stale sweep, too many non-test commits, and missing telemetry', () => {
    const stale = evaluate({ ...cliff, sweepAgeHours: 25 })
    assert.equal(stale.action, 'REFRESH_DATA_FIRST')
    assert.deepEqual(stale.staleReasons, ['sweep_age_exceeded'])
    assert.equal(stale.refreshPlan.length, 8)
    assert.deepEqual(evaluate({ nonTestCommitsSinceSweep: 21 }).staleReasons, [
      'commits_since_sweep_exceeded',
    ])
    assert.equal(evaluate({ nonTestCommitsSinceSweep: 20 }).action, 'YIELD')
    const none = evaluate({ hasTelemetry: false, sweepAgeHours: null, appsCovered: [] })
    assert.deepEqual(none.staleReasons, [
      'no_death_map_data',
      'sweep_age_unknown',
      'apps_covered_below_min',
    ])
  })

  it('reports missingApps against the canonical 8-app warm farm when < 4 apps are covered', () => {
    const r = evaluate({
      appsCovered: ['grafana', 'xwiki', 'twenty'],
      homeNodes: { formbricks: 'kovo-worker-1' },
    })
    assert.equal(r.action, 'REFRESH_DATA_FIRST')
    assert.deepEqual(r.staleReasons, ['apps_covered_below_min'])
    assert.deepEqual(r.missingApps, [
      'formbricks',
      'documenso',
      'directus',
      'chatwoot',
      'label-studio',
    ])
    assert.deepEqual(r.refreshPlan[0], { app: 'formbricks', node: 'kovo-worker-1' })
    assert.equal(r.refreshPlan.length, 5)
  })
})

describe('next-council-gate PROPOSE_NEXT_COUNCIL triggers', () => {
  it('RUNWAY_PIPELINING: Wave 0 crossed with an empty blueprint queue', () => {
    const r = evaluate({ activeCouncils: 1, activeWave0Pct: 75, queuedBlueprints: 0 })
    assert.equal(r.action, 'PROPOSE_NEXT_COUNCIL')
    assert.deepEqual(r.triggers, ['RUNWAY_PIPELINING'])
    assert.equal(r.candidates[0].topic, 'runway:next-blueprint')
    assert.equal(
      evaluate({ activeCouncils: 1, activeWave0Pct: 75, queuedBlueprints: 1 }).action,
      'YIELD',
    )
    assert.equal(evaluate({ activeCouncils: 1, activeWave0Pct: 60 }).action, 'YIELD')
  })

  it('FUNNEL_CLIFF: multi-app reject cluster >= 5 and ubCeiling > confirmed', () => {
    const r = evaluate({
      rejectionClusters: [{ reasonCode: 'missing_premise', total: 5, apps: ['grafana', 'twenty'] }],
    })
    assert.deepEqual(r.triggers, ['FUNNEL_CLIFF'])
    assert.equal(r.candidates[0].topic, 'reject:missing_premise')
    const singleApp = evaluate({
      rejectionClusters: [{ reasonCode: 'x', total: 40, apps: ['grafana'] }],
    })
    assert.equal(singleApp.action, 'YIELD')
    const ub = evaluate({ ubGaps: [{ app: 'xwiki', ceiling: 3, confirmed: 1 }] })
    assert.deepEqual(ub.triggers, ['FUNNEL_CLIFF'])
    assert.equal(ub.candidates[0].topic, 'conversion:ub-gap')
    assert.deepEqual(ub.candidates[0].targetApps, ['xwiki'])
    assert.equal(evaluate({ recallPct: 55 }).candidates[0].topic, 'recall:fleet-floor')
  })

  it('BREADTH_CONVERSION_GAP: CAM conversion gap or >= 2 zero-confirmation core classes', () => {
    const cam = evaluate({ camCompletionPct: 80, confirmationConversionPct: 20 })
    assert.deepEqual(cam.triggers, ['BREADTH_CONVERSION_GAP'])
    assert.equal(cam.candidates[0].topic, 'conversion:cam')
    const classes = { authz: 3, ssrf: 0, ssti: 2, sqli: 1, file_upload: 4 }
    const zero = evaluate({ confirmedByVulnClass: classes })
    assert.deepEqual(zero.triggers, ['BREADTH_CONVERSION_GAP'])
    assert.deepEqual(zero.candidates.map((c: any) => c.topic).sort(), [
      'class:auth_state_machine',
      'class:ssrf',
    ])
    const one = evaluate({ confirmedByVulnClass: { ...classes, auth_state_machine: 1 } })
    assert.equal(one.action, 'YIELD')
  })

  it('ARCH_DEBT_TRIPWIRE: pulse escalation or > 3000 net LOC across 3 councils', () => {
    const esc = evaluate({
      repeatPatchEscalations: [{ file: 'src/server/x.ts', reasons: ['2 fixes in window'] }],
    })
    assert.deepEqual(esc.triggers, ['ARCH_DEBT_TRIPWIRE'])
    assert.equal(esc.candidates[0].topic, 'debt:src/server/x.ts')
    const loc = evaluate({ netLocDelta: 3500 })
    assert.equal(loc.candidates[0].topic, 'debt:simplification-pass')
    assert.equal(evaluate({ netLocDelta: 3000 }).action, 'YIELD')
  })
})

describe('next-council-gate candidate slate', () => {
  it('ranks the top 3 deterministically with evidence, lease status, and anti-FP notes', () => {
    const r = evaluate({
      activeCouncils: 1,
      activePlanTitles: ['C40 Collapse missing_premise wall'],
      rejectionClusters: [
        { reasonCode: 'missing_premise', total: 30, apps: ['grafana', 'twenty', 'xwiki'] },
        { reasonCode: 'no_control', total: 6, apps: ['grafana', 'twenty'] },
      ],
      ubGaps: [{ app: 'xwiki', ceiling: 4, confirmed: 0 }],
      repeatPatchEscalations: [{ file: 'src/server/y.ts', reasons: [] }],
    })
    assert.equal(r.action, 'PROPOSE_NEXT_COUNCIL')
    assert.equal(r.candidates.length, 3)
    assert.deepEqual(
      r.candidates.map((c: any) => [c.rank, c.topic]),
      [
        [1, 'reject:missing_premise'],
        [2, 'conversion:ub-gap'],
        [3, 'reject:no_control'],
      ],
    )
    for (const c of r.candidates) {
      assert.ok(c.evidence.length > 0)
      assert.ok(c.antiFpNote)
      assert.ok(c.impactScore >= 0 && c.impactScore <= 100)
    }
    assert.equal(r.candidates[0].leaseStatus, 'WAIT_FOR_CUTOVER')
    assert.equal(r.candidates[1].leaseStatus, 'SAFE_TO_PLAN_NOW')
    const idle = evaluate({ ...cliff })
    assert.equal(idle.candidates[0].leaseStatus, 'SAFE_TO_CODE_NOW')
    const debt = gate.rankCouncilCandidates(
      [
        {
          topic: 'debt:a',
          title: 'a',
          impactScore: 50,
          trigger: 'ARCH_DEBT_TRIPWIRE',
          evidence: ['e'],
          targetApps: [],
        },
      ],
      { nowMs: Date.parse(NOW), signals: { activeCouncils: 1 } },
    )
    assert.equal(debt[0].leaseStatus, 'WAIT_FOR_CUTOVER')
  })

  it('suppresses snoozed topics until expiry and drops the trigger when nothing live remains', () => {
    const until = '2026-12-08T00:00:00.000Z'
    const snoozed = evaluate({ ...cliff, snoozedTopics: { 'reject:missing_premise': until } })
    assert.equal(snoozed.action, 'YIELD')
    assert.deepEqual(snoozed.snoozedTopics, ['reject:missing_premise'])
    const expired = gate.evaluateNextCouncilGate(
      base({
        ...cliff,
        now: '2026-12-08T00:00:01.000Z',
        snoozedTopics: { 'reject:missing_premise': until },
      }),
    )
    assert.equal(expired.action, 'PROPOSE_NEXT_COUNCIL')
  })
})

describe('next-council-gate priorities + death-map parsing', () => {
  it('counts active council plans, Wave-0 progress, and queued blueprints', () => {
    const md = [
      '## Plan C40: Premise lattice',
      '- [x] Wave 0: spine',
      '  - [x] stream a',
      '  - [x] stream b',
      '  - [x] stream c',
      '  - [ ] stream d',
      '- [ ] Wave 1: cutover',
      '- [ ] Exit Gate C40: 0 FP',
      '## Plan C41: Queued blueprint',
      '- [ ] Wave 0: a',
      '  - [ ] s1',
      '## Plan C39: Done',
      '- [x] Wave 0: x',
      '- [x] Exit Gate C39: ok',
      '## Plan B2: not a council',
      '- [ ] Wave 0: z',
    ].join('\n')
    const st = gate.parsePrioritiesCouncilState(md)
    assert.deepEqual(st.activePlanIds, ['C40', 'C41'])
    assert.equal(st.activeWave0Pct, 100)
    assert.equal(st.queuedBlueprints, 1)
    const partial = gate.parsePrioritiesCouncilState(
      '## Plan C7: x\n- [ ] Wave 0\n  - [x] a\n  - [x] b\n  - [ ] c\n',
    )
    assert.equal(partial.activeWave0Pct, 66.7)
  })

  it('projects death-map clusters, UB gaps, recall, and clean-twin FP', () => {
    const dm = gate.deathMapSignals({
      targets: [
        {
          target: 'grafana',
          confirmed: 1,
          ubCeiling: 2,
          top3Rejections: [{ reasonCode: 'r1', count: 3 }],
        },
        {
          target: 'twenty',
          confirmed: 2,
          ubCeiling: 2,
          top3Rejections: [{ reasonCode: 'r1', count: 4 }],
        },
        { target: 'grafana-twin', confirmed: 0, top3Rejections: [] },
        { target: 'xwiki', confirmed: 0, firewalled: true, top3Rejections: [] },
      ],
    })
    assert.deepEqual(dm.rejectionClusters, [
      { reasonCode: 'r1', total: 7, apps: ['grafana', 'twenty'] },
    ])
    assert.deepEqual(dm.ubGaps, [{ app: 'grafana', ceiling: 2, confirmed: 1 }])
    assert.equal(dm.recallPct, 75)
    assert.equal(dm.cleanTwinFp, 0)
    assert.deepEqual(dm.appsCovered, ['grafana', 'twenty', 'xwiki'])
  })
})

describe('next-council-gate CLI', () => {
  it('--snooze persists atomically and re-enables after expiry', () => {
    const sb = sandbox()
    const s = cli(sb, ['--snooze', 'reject:r1', '--hours', '2'])
    assert.equal(s.code, 0, s.stderr)
    assert.equal(s.json.snoozeUntilIso, '2026-12-07T14:00:00.000Z')
    const ledger = JSON.parse(readFileSync(sb.ledger, 'utf8'))
    assert.equal(ledger.snoozedTopics['reject:r1'], '2026-12-07T14:00:00.000Z')
    assert.deepEqual(readdirSync(dirname(sb.ledger)), ['next-council-ledger.json'])
    const dmPath = join(sb.dir, 'dm.json')
    writeFileSync(
      dmPath,
      JSON.stringify({
        generatedAt: NOW,
        targets: ALL_APPS.map(app => ({
          target: app,
          confirmed: 1,
          top3Rejections: ['grafana', 'twenty'].includes(app)
            ? [{ reasonCode: 'r1', count: 9 }]
            : [],
        })),
      }),
    )
    const args = [
      '--json',
      '--skip-telemetry-probe',
      '--death-map-json',
      dmPath,
      '--non-test-commits-since-sweep',
      '0',
    ]
    const during = cli(sb, args)
    assert.equal(during.code, 0, during.stderr)
    assert.equal(during.json.action, 'YIELD')
    assert.equal(during.json.reason, 'no_triggers_fired')
    assert.deepEqual(during.json.snoozedTopics, ['reject:r1'])
    const after3h = cli(sb, [...args, '--now', '2026-12-07T15:00:00.000Z'])
    assert.equal(after3h.code, 0, after3h.stderr)
    assert.equal(after3h.json.action, 'PROPOSE_NEXT_COUNCIL')
    assert.equal(after3h.json.candidates[0].topic, 'reject:r1')
    assert.deepEqual(after3h.json.snoozedTopics, [])
  })

  it('--record-proposal and --mark-sweep upsert the ledger', () => {
    const sb = sandbox()
    const p = cli(sb, [
      '--record-proposal',
      JSON.stringify({ id: 'C42', topic: 'reject:r1', status: 'launched' }),
    ])
    assert.equal(p.code, 0, p.stderr)
    const m = cli(sb, [
      '--mark-sweep',
      JSON.stringify({ appsCovered: ['grafana-twin', 'xwiki'], recallPct: 50 }),
    ])
    assert.equal(m.code, 0, m.stderr)
    assert.deepEqual(m.json.appsCovered, ['grafana', 'xwiki'])
    const r = cli(sb, ['--json', '--skip-telemetry-probe', '--non-test-commits-since-sweep', '0'])
    assert.equal(r.json.signals.activeCouncils, 1)
    assert.equal(r.json.signals.codingCouncils, 1)
    assert.equal(r.json.signals.deliberatingCouncils, 0)
    const flagged = ['--json', '--skip-telemetry-probe']
    const full = cli(sb, [...flagged, '--coding-councils', '3'])
    assert.equal(full.json.reason, 'council_pipeline_full')
    const legacy = cli(sb, [...flagged, '--active-councils', '2'])
    assert.equal(legacy.json.reason, 'council_pipeline_full')
    assert.equal(legacy.json.signals.codingCouncils, null)
    assert.equal(r.json.action, 'REFRESH_DATA_FIRST')
    assert.deepEqual(r.json.staleReasons, ['apps_covered_below_min'])
    assert.equal(cli(sb, ['--record-proposal', '{"id":"x","topic":"bad topic!"}']).code, 1)
  })

  it('a corrupt ledger fails closed with exit 2 and is never overwritten', () => {
    const sb = sandbox()
    cli(sb, ['--snooze', 'a:b'])
    writeFileSync(sb.ledger, '{not json')
    for (const args of [
      ['--json', '--skip-telemetry-probe'],
      ['--snooze', 'a:b'],
      ['--mark-sweep', '{"appsCovered":[]}'],
    ]) {
      const r = cli(sb, args)
      assert.equal(r.code, 2, `${args[0]} -> ${r.code}`)
      assert.match(r.stderr, /corrupt ledger/)
      assert.equal(readFileSync(sb.ledger, 'utf8'), '{not json')
    }
  })

  it('--json end-to-end: red lock yields, otherwise proposes from file-injected telemetry', () => {
    const sb = sandbox()
    const dmPath = join(sb.dir, 'dm.json')
    const poolPath = join(sb.dir, 'pool.json')
    const pulsePath = join(sb.dir, 'pulse.json')
    writeFileSync(
      dmPath,
      JSON.stringify({
        generatedAt: '2026-12-07T10:00:00.000Z',
        targets: ALL_APPS.map(app => ({
          target: app,
          confirmed: 0,
          ubCeiling: app === 'xwiki' ? 2 : 0,
          top3Rejections: [],
        })),
      }),
    )
    const nodes = [
      { name: 'local', online: true, interactive: true, headroom: { effectiveFreeRatio: 0.9 } },
      {
        name: 'kovo-worker-1',
        online: true,
        interactive: false,
        headroom: { effectiveFreeRatio: 0.4 },
      },
    ]
    writeFileSync(poolPath, JSON.stringify({ nodes }))
    writeFileSync(
      pulsePath,
      JSON.stringify({ repeatPatchEscalations: [{ file: 'src/server/z.ts', reasons: ['r'] }] }),
    )
    writeFileSync(
      sb.priorities,
      '## Plan C50: Running\n- [ ] Wave 0\n  - [x] a\n  - [x] b\n  - [x] c\n  - [ ] d\n',
    )
    const args = [
      '--json',
      '--skip-telemetry-probe',
      '--death-map-json',
      dmPath,
      '--pool-json',
      poolPath,
    ]
    const r = cli(sb, [...args, '--pulse-json', pulsePath, '--non-test-commits-since-sweep', '1'])
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.json.action, 'PROPOSE_NEXT_COUNCIL')
    assert.deepEqual(r.json.triggers, ['RUNWAY_PIPELINING', 'FUNNEL_CLIFF', 'ARCH_DEBT_TRIPWIRE'])
    assert.equal(r.json.signals.headroomPct, 40)
    assert.equal(r.json.signals.activeWave0Pct, 75)
    assert.equal(r.json.signals.sweepAgeHours, 2)
    assert.deepEqual(r.json.sources, {
      deathMap: 'json',
      pool: 'json',
      pulse: 'json',
      priorities: 'file',
    })
    assert.ok(r.json.candidates.length >= 1 && r.json.candidates.length <= 3)
    writeFileSync(sb.redLock, 'merge gate red\n')
    const red = cli(sb, args)
    assert.equal(red.json.action, 'YIELD')
    assert.equal(red.json.reason, 'main_red_lock')
    assert.equal(existsSync(sb.ledger), false)
    const human = cli(sb, ['--skip-telemetry-probe'])
    assert.match(human.stdout, /^next-council-gate: YIELD \(main_red_lock\)/)
  })
})

describe('next-council-gate RECOMMEND_TRAJECTORY_AUDIT (diminishing returns)', () => {
  const snap = (id: string, recallPct: number, extra: Record<string, unknown> = {}) => ({
    id,
    completedAt: `2026-12-0${id.slice(1)}T00:00:00.000Z`,
    recallPct,
    netLocDelta: null,
    confirmedByVulnClass: null,
    ...extra,
  })
  const traj = (series: unknown[], over: Record<string, unknown> = {}) => ({
    councilTrajectory: { series, auditOpen: false, lastAuditAt: null, ...over },
  })
  const flat = traj([snap('C1', 40), snap('C2', 40), snap('C3', 38)])

  it('flat / regressed recall across consecutive completed councils recommends the audit', () => {
    const r = evaluate({ ...cliff, recallPct: 38, ...flat })
    assert.equal(r.action, 'RECOMMEND_TRAJECTORY_AUDIT')
    assert.equal(r.reason, 'recall_plateau_across_councils')
    assert.equal(r.skill, '.agents/skills/trajectory-audit/SKILL.md')
    assert.match(r.instruction, /hold incremental seam councils/)
    assert.equal(r.trajectoryAudit.recommended, true)
    assert.deepEqual(
      r.trajectoryAudit.evidence.window.map((w: any) => [w.id, w.recallPct]),
      [
        ['C2', 40],
        ['C3', 38],
      ],
    )
    assert.ok(r.candidates.length >= 1 && r.candidates.length <= 3, 'top-3 slate kept as context')
    assert.deepEqual(r.triggers, ['FUNNEL_CLIFF'])
    // Fires even when no incremental trigger has a live candidate.
    assert.equal(evaluate({ recallPct: 70, ...flat }).action, 'RECOMMEND_TRAJECTORY_AUDIT')
    // --plateau-councils widens the window: C1 -> C2 -> C3 is still non-increasing, 4 needs more data.
    const t3 = gate.evaluateNextCouncilGate(base({ ...flat }), { plateauCouncils: 3 })
    assert.equal(t3.action, 'RECOMMEND_TRAJECTORY_AUDIT')
    const t4 = gate.evaluateNextCouncilGate(base({ ...flat }), { plateauCouncils: 4 })
    assert.equal(t4.reason, 'no_triggers_fired')
    assert.equal(t4.trajectoryAudit.recommended, false)
  })

  it('improving recall never recommends the audit (normal PROPOSE / YIELD path)', () => {
    const up = traj([snap('C1', 30), snap('C2', 40), snap('C3', 45)])
    const p = evaluate({ ...cliff, recallPct: 45, ...up })
    assert.equal(p.action, 'PROPOSE_NEXT_COUNCIL')
    assert.deepEqual(p.trajectoryAudit.reasons, [])
    const y = evaluate({ recallPct: 70, ...up })
    assert.equal(y.action, 'YIELD')
    assert.equal(y.reason, 'no_triggers_fired')
    assert.equal(evaluate({ ...cliff, ...traj([snap('C1', 40)]) }).action, 'PROPOSE_NEXT_COUNCIL')
  })

  it('rising LOC with flat live recall or persistent zero non-AuthZ classes recommends the audit', () => {
    const up = traj([snap('C1', 30), snap('C2', 40)])
    const div = evaluate({ ...cliff, recallPct: 30, netLocDelta: 800, ...up })
    assert.equal(div.action, 'RECOMMEND_TRAJECTORY_AUDIT')
    assert.deepEqual(div.trajectoryAudit.reasons, ['complexity_divergence_flat_recall'])
    assert.equal(
      evaluate({ ...cliff, recallPct: 45, netLocDelta: 800, ...up }).action,
      'PROPOSE_NEXT_COUNCIL',
    )
    assert.equal(
      evaluate({ ...cliff, recallPct: 30, netLocDelta: -50, ...up }).action,
      'PROPOSE_NEXT_COUNCIL',
    )
    const authzOnly = { authz: 4, ssrf: 0 }
    const zero = traj([
      snap('C1', 30, { confirmedByVulnClass: authzOnly }),
      snap('C2', 40, { confirmedByVulnClass: authzOnly }),
    ])
    const z = evaluate({
      recallPct: 45,
      netLocDelta: 200,
      confirmedByVulnClass: authzOnly,
      ...zero,
    })
    assert.equal(z.action, 'RECOMMEND_TRAJECTORY_AUDIT')
    assert.deepEqual(z.trajectoryAudit.reasons, ['complexity_divergence_zero_non_authz'])
    const lifted = evaluate({
      recallPct: 45,
      netLocDelta: 200,
      confirmedByVulnClass: { authz: 4, ssrf: 1 },
      ...zero,
    })
    assert.notEqual(lifted.action, 'RECOMMEND_TRAJECTORY_AUDIT')
  })

  it('a trajectory-audit snooze (or an open audit) suppresses it until expiry', () => {
    const until = new Date(Date.parse(NOW) + 3_600_000).toISOString()
    const s = evaluate({
      ...cliff,
      recallPct: 38,
      ...flat,
      snoozedTopics: { 'trajectory-audit': until },
    })
    assert.equal(s.action, 'PROPOSE_NEXT_COUNCIL')
    assert.equal(s.trajectoryAudit.suppressedBy, 'snoozed')
    assert.ok(s.snoozedTopics.includes('trajectory-audit'))
    const quiet = evaluate({ recallPct: 70, ...flat, snoozedTopics: { 'trajectory-audit': until } })
    assert.equal(quiet.reason, 'no_triggers_fired')
    const expired = new Date(Date.parse(NOW) - 1).toISOString()
    const back = evaluate({ ...flat, snoozedTopics: { 'trajectory-audit': expired } })
    assert.equal(back.action, 'RECOMMEND_TRAJECTORY_AUDIT')
    const open = evaluate({ ...cliff, ...traj(flat.councilTrajectory.series, { auditOpen: true }) })
    assert.equal(open.action, 'PROPOSE_NEXT_COUNCIL')
    assert.equal(open.trajectoryAudit.suppressedBy, 'audit_in_progress')
  })

  it('main_red_lock and other YIELD guards still win silently', () => {
    const red = evaluate({ ...flat, redLock: { present: true, reason: 'gate red' } })
    assert.equal(red.action, 'YIELD')
    assert.equal(red.reason, 'main_red_lock')
    assert.equal(red.trajectoryAudit, undefined)
    assert.equal(evaluate({ ...flat, codingCouncils: 3 }).reason, 'council_pipeline_full')
    assert.equal(evaluate({ ...flat, sweepAgeHours: 48 }).action, 'REFRESH_DATA_FIRST')
  })

  it('CLI: ledger snapshots drive the audit, --snooze silences it, a completed audit resets the window', () => {
    const sb = sandbox()
    const rec = (p: Record<string, unknown>, now: string) => {
      const r = spawnSync(
        process.execPath,
        [SCRIPT, '--ledger', sb.ledger, '--now', now, '--record-proposal', JSON.stringify(p)],
        { encoding: 'utf8' },
      )
      assert.equal(r.status, 0, r.stderr)
    }
    rec(
      { id: 'C1', topic: 'reject:a', status: 'completed', recallPct: 40 },
      '2026-12-01T00:00:00.000Z',
    )
    rec(
      { id: 'C2', topic: 'reject:b', status: 'completed', recallPct: 40 },
      '2026-12-03T00:00:00.000Z',
    )
    const sweep = { appsCovered: ALL_APPS, recallPct: 70, cleanTwinFp: 0, lastSweepAt: NOW }
    assert.equal(cli(sb, ['--mark-sweep', JSON.stringify(sweep)]).code, 0)
    const args = ['--json', '--skip-telemetry-probe', '--non-test-commits-since-sweep', '0']
    const r = cli(sb, args)
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.json.action, 'RECOMMEND_TRAJECTORY_AUDIT')
    assert.match(
      cli(sb, ['--skip-telemetry-probe']).stdout,
      /RECOMMEND_TRAJECTORY_AUDIT[\s\S]*trajectory-audit:/,
    )
    assert.equal(cli(sb, [...args, '--plateau-councils', '1']).code, 1)
    assert.equal(cli(sb, [...args, '--plateau-councils', '3']).json.action, 'YIELD')
    assert.equal(cli(sb, ['--snooze', 'trajectory-audit', '--hours', '24']).code, 0)
    assert.equal(cli(sb, args).json.action, 'YIELD')
    const later = ['--json', '--skip-telemetry-probe', '--non-test-commits-since-sweep', '0']
    const afterSnooze = spawnSync(
      process.execPath,
      [
        SCRIPT,
        '--ledger',
        sb.ledger,
        '--red-lock',
        sb.redLock,
        '--priorities',
        sb.priorities,
        '--now',
        '2026-12-08T13:00:00.000Z',
        '--max-sweep-age-hours',
        '48',
        ...later,
      ],
      { encoding: 'utf8' },
    )
    assert.equal(JSON.parse(afterSnooze.stdout).action, 'RECOMMEND_TRAJECTORY_AUDIT')
    rec({ id: 'TA1', topic: 'trajectory-audit', status: 'completed' }, '2026-12-05T00:00:00.000Z')
    const r2 = cli(sb, args)
    assert.equal(r2.json.action, 'YIELD')
    assert.equal(r2.json.trajectoryAudit.evidence.lastAuditAt, '2026-12-05T00:00:00.000Z')
  })
})
