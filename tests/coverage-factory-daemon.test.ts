/**
 * Coverage-factory daemon: one bounded coverage-loop cycle end to end over a synthetic corpus. A multi-app
 * stage-loss cluster becomes a dispatch plan, clears the 4-layer anti-overfit guard, and promotes; a
 * single-app quirk is quarantined; any clean-twin FP hard-blocks promotion; `r305_only` quota pauses offline
 * Claude audits + fix authoring while standalone Flash scans still run; the fingerprint ledger dedupes
 * across cycles; low disk triggers Docker GC; the CLI writes atomic reports and stops on SIGTERM.
 * Hermetic: injected funnel readers / quota / disk probes, temp state dirs, no Docker or network.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mod = (rel: string) => pathToFileURL(join(REPO_ROOT, rel)).href
type Fn = (...args: any[]) => any
const cycleLib = (await import(mod('scripts/lib/coverage-factory-cycle.mjs'))) as Record<
  string,
  any
>
const daemon = (await import(mod('scripts/coverage-factory-daemon.mjs'))) as Record<string, any>
const { gcPool } = (await import(mod('scripts/lib/docker-node-gc.mjs'))) as { gcPool: Fn }
const runCycle = cycleLib.runCoverageFactoryCycle as Fn

const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'coverage-factory-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let dirSeq = 0
const freshDir = () => mkdtempSync(join(ROOT, `case-${++dirSeq}-`))

const entry = (cohort: string) => ({ cohort, assignedAt: '2026-12-01T00:00:00.000Z' })
const MANIFEST = {
  schema: 'kovo.oss-corpus-manifest/v1',
  heldOutPct: 20,
  repos: {
    'acme/widgethub': entry('train'),
    'globex/ledgerly': entry('train'),
    'initech/tpsboard': entry('train'),
    'umbrella/vaultkeep': entry('held_out_sealed'),
    'acme/widgethub-twin': { ...entry('clean_twin'), cleanTwinOf: 'acme/widgethub' },
  },
}
const REPOS = Object.keys(MANIFEST.repos).map(slug => ({
  slug,
  sqlite: `${slug.split('/')[1]}.sqlite`,
}))

const P = '/api/projects/:projectId'
let gtSeq = 0
const gt = (repo: string, over: Record<string, unknown> = {}) => ({
  schema: 'kovo.ground-truth/v2',
  id: `gt-${++gtSeq}`,
  repo,
  vulnClass: 'idor_read',
  status: 'kernel_confirmed',
  receipts: { mode: 'internal', coldBoots: 2, vulnPass: [true, true], patchedFail: [true, true] },
  method: 'GET',
  pathTemplate: P,
  cvss: 7.5,
  ...over,
})
const GROUND_TRUTH = [
  gt('acme/widgethub'),
  gt('globex/ledgerly'),
  gt('initech/tpsboard', { pathTemplate: '/api/boards/:boardId' }),
  gt('umbrella/vaultkeep'),
]

const reached = (template: string) => ({
  staticRows: [
    { method: 'GET', pathTemplate: template, opId: `op:GET:${template}`, sinkFile: 'x.ts' },
  ],
  schedulerUnits: [{ operationKey: `GET ${template}`, status: 'completed' }],
  exchanges: [{ method: 'GET', pathTemplate: template.replace(/:\w+/g, '42'), status: 200 }],
  attempts: [] as unknown[],
  confirmed: [] as unknown[],
})
/** Kernel reject on the projects route (shared loss) vs. no dynamic reach on the boards route (quirk). */
const kernelLoss = () => ({
  ...reached(P),
  attempts: [
    { opId: `op:GET:${P}`, oracleId: 'tenancy', reasonCode: 'premise_gap', stage: 'kernel' },
  ],
})
const SNAPSHOTS: Record<string, () => Record<string, unknown>> = {
  'widgethub.sqlite': kernelLoss,
  'ledgerly.sqlite': kernelLoss,
  'tpsboard.sqlite': () => ({
    ...reached('/api/boards/:boardId'),
    exchanges: [{ method: 'GET', pathTemplate: '/api/boards/7', status: 403 }],
  }),
}
const BASE_CONFIRMED: Record<string, number> = {
  'widgethub.sqlite': 1,
  'ledgerly.sqlite': 0,
  'tpsboard.sqlite': 2,
  'vaultkeep.sqlite': 1,
  'widgethub-twin.sqlite': 0,
}

const diffOf = (file: string, lines: string[]) =>
  [
    `diff --git a/${file} b/${file}`,
    `--- a/${file}`,
    `+++ b/${file}`,
    `@@ -10,0 +11,${lines.length} @@`,
  ]
    .concat(lines.map(l => `+${l}`))
    .join('\n')
const CLEAN_DIFF = diffOf('src/server/discovery/premise-ladder.ts', [
  'export function premiseRank(slots: readonly string[]): number {',
  "  return slots.filter(s => s.startsWith(':')).length",
  '}',
])
const afterCard = ({ twinFp = 0, heldOut = 1 } = {}) => ({
  perTarget: [
    { target: 'acme/widgethub', confirmed: 2 },
    { target: 'globex/ledgerly', confirmed: 1 },
    { target: 'initech/tpsboard', confirmed: 2 },
    { target: 'umbrella/vaultkeep', confirmed: heldOut },
    { target: 'acme/widgethub-twin', twin: true, confirmed: twinFp },
  ],
})
const KERNEL_CLUSTER = 'coverage-cluster:S5_KERNEL_REJECT:authz:premise_gap:tenancy'

function makeDeps(over: Record<string, unknown> = {}, confirmed = BASE_CONFIRMED) {
  const calls = { scans: [] as string[], audits: [] as string[], gc: 0 }
  const deps = {
    now: () => new Date('2026-12-07T10:00:00.000Z'),
    nproc: () => 16,
    probeDisk: () => ({ diskAvailGb: 120, activeContainers: 2, containerRssGb: 1 }),
    readLeases: () => [],
    gcPool: (nodes: unknown, leases: unknown, o: Record<string, unknown>) => {
      calls.gc += 1
      return gcPool(nodes, leases, o)
    },
    readQuota: () => ({ tier: 'full' }),
    readFunnel: async (p: string) => ({ confirmed: confirmed[basename(p)] ?? 0, turns: 3 }),
    readSnapshot: async (p: string) => SNAPSHOTS[basename(p)]?.() ?? reached('/none'),
    runFlashScan: null as Fn | null,
    runOfflineAudit: null as Fn | null,
    ...over,
  }
  return { deps, calls }
}
const baseOpts = (over: Record<string, unknown> = {}) => ({
  manifest: MANIFEST,
  groundTruth: GROUND_TRUTH,
  repos: REPOS,
  ...over,
})

describe('coverage-factory cycle', () => {
  it('multi-app loss cluster -> dispatch plan -> overfit guard pass -> promotion; single-app quirk quarantined', async () => {
    const ledgerPath = join(freshDir(), 'ledger.json')
    const { deps } = makeDeps()
    const fixes = [
      { clusterId: KERNEL_CLUSTER, diffText: CLEAN_DIFF, scorecards: { after: afterCard() } },
    ]
    const r = await runCycle(baseOpts({ ledgerPath, fixes }), deps)
    assert.equal(r.schema, 'kovo.coverage-factory-cycle/v1')
    assert.equal(r.status, 'completed')
    assert.equal(r.budget.usdPerRepo, 8)
    assert.equal(r.budget.ceiling.usdPerRepo, 10)
    assert.deepEqual(
      r.clusters.actionable.map((c: any) => [c.clusterId, c.apps]),
      [[KERNEL_CLUSTER, ['acme/widgethub', 'globex/ledgerly']]],
    )
    assert.equal(r.clusters.quarantined.length, 1)
    assert.deepEqual(r.clusters.quarantined[0].apps, ['initech/tpsboard'])
    assert.equal(
      r.clusters.totals.groundTruthUnpaired,
      1,
      'held-out ground truth never feeds clusters',
    )
    assert.deepEqual(
      r.dispatchPlans.map((p: any) => [p.clusterId, p.status, p.jobKind]),
      [[KERNEL_CLUSTER, 'planned', 'coding-worker']],
    )
    assert.match(r.dispatchPlans[0].stream, /^coverage-fix-[0-9a-f]{10}$/)
    assert.equal(r.promotions[0].verdict, 'PROMOTE')
    assert.equal(r.promotions[0].hardBlocked, false)
    assert.ok(r.promotions[0].devLift > 0)
    const ledger = JSON.parse(readFileSync(ledgerPath, 'utf8'))
    assert.equal(ledger.findings[KERNEL_CLUSTER].status, 'in_flight')
    assert.equal(ledger.findings[KERNEL_CLUSTER].severity, 'high')
    assert.deepEqual(
      r.audits.map((a: any) => a.status),
      ['planned', 'planned', 'planned'],
    )
    assert.equal(r.scorecard.cleanTwinFp, 0)
  })

  it('a fix for a single-app quirk is rejected by cross-app generality', async () => {
    const { deps } = makeDeps()
    const quirk = 'coverage-cluster:S2_NO_DYNAMIC_REACH:authz:reach_status_403:none'
    const fixes = [{ clusterId: quirk, diffText: CLEAN_DIFF, scorecards: { after: afterCard() } }]
    const r = await runCycle(baseOpts({ fixes }), deps)
    assert.equal(r.clusters.quarantined[0].clusterId, quirk)
    assert.ok(!r.dispatchPlans.some((p: any) => p.clusterId === quirk))
    assert.equal(r.promotions[0].verdict, 'REJECT')
    assert.ok(r.promotions[0].failedLayers.includes('crossAppGenerality'))
    assert.ok(r.promotions[0].reasons.includes('single_app_diagnostic'))
  })

  it('clean-twin FP > 0 hard-blocks promotion (fix evidence or the cycle scorecard)', async () => {
    const ledgerPath = join(freshDir(), 'ledger.json')
    const { deps } = makeDeps()
    const fixFp = [
      {
        clusterId: KERNEL_CLUSTER,
        diffText: CLEAN_DIFF,
        scorecards: { after: afterCard({ twinFp: 1 }) },
      },
    ]
    const a = await runCycle(baseOpts({ ledgerPath, fixes: fixFp }), deps)
    assert.equal(a.promotions[0].verdict, 'REJECT')
    assert.equal(a.promotions[0].hardBlocked, true)
    assert.ok(a.promotions[0].failedLayers.includes('cleanTwinFp'))
    assert.equal(
      JSON.parse(readFileSync(ledgerPath, 'utf8')).findings[KERNEL_CLUSTER].status,
      'open',
    )

    const twinHit = { ...BASE_CONFIRMED, 'widgethub-twin.sqlite': 1 }
    const { deps: fpDeps } = makeDeps({}, twinHit)
    const clean = [
      { clusterId: KERNEL_CLUSTER, diffText: CLEAN_DIFF, scorecards: { after: afterCard() } },
    ]
    const b = await runCycle(baseOpts({ fixes: clean }), fpDeps)
    assert.equal(b.scorecard.cleanTwinFp, 1)
    assert.equal(b.promotions[0].verdict, 'REJECT')
    assert.equal(b.promotions[0].hardBlocked, true)
    assert.ok(b.promotions[0].reasons.includes('cycle_clean_twin_fp'))
    assert.equal(b.summary.hardBlocked, 1)
  })

  it('r305_only quota pauses offline Claude audits + fix authoring while Flash scans still run', async () => {
    const { deps, calls } = makeDeps({
      readQuota: () => ({ tier: 'r305_only', source: 'file' }),
      runFlashScan: async ({ repo, budget }: { repo: string; budget: { usdPerRepo: number } }) => {
        assert.equal(budget.usdPerRepo, 8)
        calls.scans.push(repo)
        return { sqlitePath: `/scans/${repo.split('/')[1]}.sqlite` }
      },
      runOfflineAudit: async ({ repo }: { repo: string }) => {
        calls.audits.push(repo)
        return { candidates: [] }
      },
    })
    const r = await runCycle(baseOpts(), deps)
    assert.equal(r.quota.tier, 'r305_only')
    assert.equal(calls.scans.length, 5, 'every managed repo is Flash-scanned')
    assert.ok(r.repos.every((x: any) => x.scan === 'scanned'))
    assert.ok(r.work.admitted.every((a: any) => a.jobKind === 'flash-scan' && a.gated === false))
    assert.deepEqual(calls.audits, [])
    assert.ok(r.audits.every((a: any) => a.status === 'paused' && a.reason === 'quota_r305_only'))
    assert.deepEqual(
      r.dispatchPlans.map((p: any) => [p.status, p.reason]),
      [['paused', 'quota_r305_only']],
    )
    assert.equal(r.clusters.actionable.length, 1, 'gap analysis still runs on Flash data')
  })

  it('runs Docker GC below the disk floor and defers new scans that still lack headroom', async () => {
    const gcOut = '__KOVO_DOCKER_GC__=builder=0 network=0 volume=0 diskKb=20971520'
    const { deps, calls } = makeDeps({
      probeDisk: () => ({ diskAvailGb: 10, activeContainers: 0 }),
      gcPool: (nodes: unknown, leases: unknown, o: Record<string, unknown>) => {
        calls.gc += 1
        return gcPool(nodes, leases, { ...o, runLocal: async () => ({ code: 0, stdout: gcOut }) })
      },
      runFlashScan: async ({ repo }: { repo: string }) => {
        calls.scans.push(repo)
        return { sqlitePath: 'never.sqlite' }
      },
    })
    const r = await runCycle(baseOpts(), deps)
    assert.equal(calls.gc, 1)
    assert.deepEqual(r.headroom.gc, { action: 'gc', reason: 'disk_below_gc_floor', ok: true })
    assert.equal(r.headroom.diskAvailGb, 20)
    assert.equal(r.headroom.scanAdmission, 'disk_low')
    assert.deepEqual(calls.scans, [], 'no new scan below the disk floor')
    assert.ok(
      r.repos.every((x: any) => x.scan === 'recorded'),
      'recorded Flash runs still pair',
    )
  })

  it('dedupes against the fingerprint ledger across cycles', async () => {
    const ledgerPath = join(freshDir(), 'ledger.json')
    const { deps } = makeDeps()
    const first = await runCycle(baseOpts({ ledgerPath }), deps)
    assert.deepEqual(first.ledgerRecorded, [KERNEL_CLUSTER])
    const second = await runCycle(baseOpts({ ledgerPath }), deps)
    assert.deepEqual(second.clusters.actionable, [])
    assert.equal(second.clusters.skipped[0].ledgerStatus, 'open')
    assert.deepEqual(second.ledgerRecorded, [])
    assert.equal(second.dispatchPlans[0].clusterId, KERNEL_CLUSTER, 'open ticket keeps its plan')
    const fixes = [
      { clusterId: KERNEL_CLUSTER, diffText: CLEAN_DIFF, scorecards: { after: afterCard() } },
    ]
    assert.equal(
      (await runCycle(baseOpts({ ledgerPath, fixes }), deps)).promotions[0].verdict,
      'PROMOTE',
    )
    const fourth = await runCycle(baseOpts({ ledgerPath }), deps)
    assert.equal(fourth.clusters.skipped[0].ledgerStatus, 'in_flight')
    assert.deepEqual(fourth.dispatchPlans, [], 'in-flight fixes are not re-dispatched')
  })

  it('fails fast above the $10/repo Flash ceiling and stops cleanly on abort', async () => {
    const { deps } = makeDeps()
    await assert.rejects(runCycle(baseOpts({ flashBudgetUsd: 12 }), deps), /\(0, 10\]/)
    const ledgerPath = join(freshDir(), 'ledger.json')
    const ac = new AbortController()
    ac.abort()
    const r = await runCycle(baseOpts({ ledgerPath, signal: ac.signal }), deps)
    assert.equal(r.status, 'interrupted')
    assert.equal(r.interruptedAt, 'headroom')
    assert.equal(existsSync(ledgerPath), false)
  })
})

describe('coverage-factory daemon CLI', () => {
  function writeCorpus(dir: string, fixes: unknown[] = []) {
    writeFileSync(join(dir, 'manifest.json'), JSON.stringify(MANIFEST))
    writeFileSync(join(dir, 'gt.jsonl'), GROUND_TRUTH.map(r => JSON.stringify(r)).join('\n'))
    writeFileSync(join(dir, 'fix.diff'), CLEAN_DIFF)
    writeFileSync(join(dir, 'cards.json'), JSON.stringify({ after: afterCard() }))
    const corpus = {
      schema: 'kovo.coverage-factory-corpus/v1',
      manifest: 'manifest.json',
      groundTruth: 'gt.jsonl',
      repos: REPOS,
      fixes,
    }
    writeFileSync(join(dir, 'corpus.json'), JSON.stringify(corpus))
    return join(dir, 'corpus.json')
  }

  it('--once writes an atomic cycle report, records the ledger, and releases the lock', async () => {
    const dir = freshDir()
    const stateDir = join(dir, 'state')
    const corpus = writeCorpus(dir, [
      { clusterId: KERNEL_CLUSTER, diffFile: 'fix.diff', scorecardsFile: 'cards.json' },
    ])
    const lines: string[] = []
    const { deps } = makeDeps()
    const argv = ['--corpus', corpus, '--state-dir', stateDir, '--once', '--json']
    const code = await daemon.main(argv, { out: (s: string) => lines.push(s), deps })
    assert.equal(code, 0)
    const latest = JSON.parse(readFileSync(join(stateDir, 'latest-cycle.json'), 'utf8'))
    assert.equal(latest.status, 'completed')
    assert.equal(latest.summary.promoted, 1)
    assert.deepEqual(readdirSync(join(stateDir, 'cycles')), [`${latest.cycleId}.json`])
    assert.equal(JSON.parse(lines[0]).cycleId, latest.cycleId)
    const ledger = JSON.parse(readFileSync(join(stateDir, 'fingerprint-ledger.json'), 'utf8'))
    assert.equal(ledger.findings[KERNEL_CLUSTER].status, 'in_flight')
    assert.equal(existsSync(join(stateDir, 'daemon.lock')), false)
  })

  it('SIGTERM stops the loop after the running cycle; --dry-run writes nothing; a live lock refuses', async () => {
    const dir = freshDir()
    const stateDir = join(dir, 'state')
    const corpus = writeCorpus(dir)
    const proc = new EventEmitter()
    const lines: string[] = []
    const { deps } = makeDeps()
    const out = (s: string) => {
      lines.push(s)
      if (lines.length === 1) proc.emit('SIGTERM')
    }
    const argv = [
      '--corpus',
      corpus,
      '--state-dir',
      stateDir,
      '--max-cycles',
      '3',
      '--interval-min',
      '60',
    ]
    assert.equal(await daemon.main(argv, { out, deps, proc }), 0)
    assert.match(lines.at(-1) ?? '', /stopped \(signal\) after 1 cycle/)
    assert.equal(proc.listenerCount('SIGTERM'), 0)

    const dryState = join(dir, 'dry-state')
    const dry = ['--corpus', corpus, '--state-dir', dryState, '--dry-run', '--once', '--json']
    assert.equal(await daemon.main(dry, { out: () => {}, deps }), 0)
    assert.equal(existsSync(dryState), false)

    writeFileSync(join(stateDir, 'daemon.lock'), `${process.ppid}\n`)
    const held = ['--corpus', corpus, '--state-dir', stateDir, '--once']
    assert.equal(await daemon.main(held, { out: () => {}, deps }), 2)
    assert.equal(
      await daemon.main([...held, '--flash-budget-usd', '11', '--dry-run'], {
        out: () => {},
        deps,
      }),
      1,
    )
  })
})
