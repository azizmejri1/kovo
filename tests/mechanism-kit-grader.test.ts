/**
 * Mechanism-kit suite in the unified `kovo-bench` grader: manifest → EvalCase discovery (vulnerable cases + clean
 * twins across edgekit / railforge / laradesk), strict zero-FP clean-twin grading, runtime status + graceful skips,
 * loopback twin launchers with unconditional `stop()`, the `kovo-bench run` boot spec, and the bench
 * contamination / sprawl guards. Hermetic: loopback only, zero LLM, zero Docker; synthetic findings only.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'

import { checkFrontDoorLaw, runBenchContaminationChecks } from '../scripts/check-bench-contamination.ts'
import { checkBenchSprawl } from '../scripts/check-bench-sprawl.ts'
import {
  GRADER_SUITES,
  MECHANISM_KIT_DIR,
  MECHANISM_KIT_SURFACES,
  REPO_ROOT,
  SUITE_TIER,
  evaluateGate,
  gradeBench,
  ledgerRowsFromReport,
  loadMechanismKitManifest,
  loadSuiteCases,
  mechanismKitBootSpec,
  mechanismKitHealth,
  mechanismKitRuntimeStatus,
  nonTsShareOf,
  parseFindingsFile,
  probeCommand,
  startMechanismKitApp,
  validateLedgerRow,
  type BenchFinding,
  type BenchRun,
  type EvalCase,
  type GateSpec,
  type MechanismKitTarget,
} from '../scripts/lib/kovo-bench-grader.ts'

const scratch = mkdtempSync(join(tmpdir(), 'mkit-grader-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const HAS_RUBY = probeCommand('ruby', ['-e', 'exit 0'])
const LOOPBACK_ORIGIN_RE = /^http:\/\/127\.0\.0\.1:\d{2,5}$/
const manifest = loadMechanismKitManifest()
const devCases = loadSuiteCases('mechanism-kit', 'dev')
const heldoutCases = loadSuiteCases('mechanism-kit', 'frozen_heldout')

const G4_ONLY: GateSpec = {
  schemaVersion: 1, id: 'tier2-mechanism-kit-test', tier: 2, description: 'mechanism-kit zero-FP clean-twin gate (test copy)', suites: ['mechanism-kit'],
  gates: {
    G4: {
      enabled: true, fpCount: 0, cleanTwinFpCount: 0, unmeasuredCleanTwinRuns: 0, minNonTsShare: 0.4, maxPolyglotDeltaPp: 100,
      maxGeneralizationGapPp: 100, requireDualMode: false, requireSplits: ['dev'],
    },
  },
}

const targetsOf = (cases: readonly EvalCase[]): string[] => [...new Set(cases.map((c) => c.targetId))].sort()
const runFor = (targetId: string, findings: BenchFinding[] = []): BenchRun => ({ targetId, mode: 'no_llm', status: 'completed', findings })
const positive = (caseId: string): EvalCase => devCases.find((c) => !c.isCleanTwin && c.expected.chainId === caseId)!

describe('mechanism-kit discovery', () => {
  test('loads every manifest case as a positive plus a paired clean twin across all three apps', () => {
    assert.equal(manifest.cases.length, 12)
    const positives = devCases.filter((c) => !c.isCleanTwin)
    const twins = devCases.filter((c) => c.isCleanTwin)
    assert.equal(positives.length, manifest.cases.length)
    assert.equal(twins.length, manifest.cases.length)
    assert.deepEqual(positives.map((c) => c.expected.chainId).sort(), manifest.cases.map((c) => c.id).sort())
    assert.deepEqual([...new Set(devCases.map((c) => c.appId))].sort(), ['edgekit', 'laradesk', 'railforge'])
    for (const t of twins) {
      const twinOf = positives.find((p) => p.id === t.twinOf)
      assert.ok(twinOf, `${t.id} pairs with a positive`)
      assert.equal(t.appId, twinOf.appId)
      assert.deepEqual(t.expected, {})
    }
    for (const c of devCases) {
      assert.equal(c.suite, 'mechanism-kit')
      assert.equal(c.tier, 2)
      assert.equal(c.split, 'dev')
      const target = c.target as MechanismKitTarget
      assert.equal(target.kind, 'mechanism-kit-app')
      assert.equal(target.twin, c.isCleanTwin ? 'clean' : 'vulnerable')
      assert.ok(target.appDir.startsWith(`${MECHANISM_KIT_DIR}/apps/${c.appId}/`))
      assert.ok(existsSync(join(REPO_ROOT, target.appDir)), `${target.appDir} exists`)
    }
    // One scanned target per (app, twin): every case of a target grades from that single scan.
    assert.deepEqual(targetsOf(devCases), ['edgekit', 'laradesk', 'railforge'].flatMap((a) => [`mkit:dev:${a}:clean`, `mkit:dev:${a}:vulnerable`]))
  })

  test('polyglot share stays >= 0.5 in both splits; source-only laradesk never serves held-out', () => {
    assert.ok(nonTsShareOf(devCases) >= 0.5, `dev nonTsShare ${nonTsShareOf(devCases)}`)
    assert.ok(nonTsShareOf(heldoutCases) >= 0.5, `heldout nonTsShare ${nonTsShareOf(heldoutCases)}`)
    assert.ok(heldoutCases.every((c) => c.split === 'frozen_heldout' && c.appId !== 'laradesk'))
    assert.ok(heldoutCases.every((c) => c.id.startsWith('mkit-heldout-') && c.targetId.startsWith('mkit:heldout:')))
    assert.ok(heldoutCases.some((c) => c.isCleanTwin))
    assert.equal(loadSuiteCases('mechanism-kit').length, devCases.length + heldoutCases.length)
    assert.ok(devCases.find((c) => c.appId === 'laradesk' && !(c.target as MechanismKitTarget).supportsSeed))
  })

  test('every case carries a parseable answer-key surface and the suite is a graded Tier 2 suite', () => {
    assert.ok(GRADER_SUITES.includes('mechanism-kit'))
    assert.equal(SUITE_TIER['mechanism-kit'], 2)
    for (const c of manifest.cases) {
      const surfaces = MECHANISM_KIT_SURFACES[c.id]
      assert.ok(surfaces && surfaces.length > 0, `${c.id} has surfaces`)
      for (const s of surfaces) assert.match(s, /^(GET|POST|PATCH|PUT|DELETE) \/\S*$/)
    }
  })

  test('manifest drift fails fast: missing answer key, unmapped class, unknown app', () => {
    const root = join(scratch, 'drift')
    const path = join(root, MECHANISM_KIT_DIR, 'manifest.json')
    mkdirSync(dirname(path), { recursive: true })
    copyFileSync(join(REPO_ROOT, MECHANISM_KIT_DIR, 'manifest.json'), path)
    const base = JSON.parse(readFileSync(path, 'utf8')) as { cases: Array<Record<string, unknown>> }
    const write = (mutate: (c: Record<string, unknown>) => void): void => {
      const m = structuredClone(base)
      mutate(m.cases[0])
      writeFileSync(path, JSON.stringify(m))
    }
    write((c) => { c.id = 'edgekit.unlisted_case' })
    assert.throws(() => loadSuiteCases('mechanism-kit', 'dev', root), /no answer-key surface/)
    write((c) => { c.vulnClass = 'mystery' })
    assert.throws(() => loadSuiteCases('mechanism-kit', 'dev', root), /unmapped vulnClass/)
    write((c) => { c.app = 'ghostapp' })
    assert.throws(() => loadSuiteCases('mechanism-kit', 'dev', root), /unknown app/)
    assert.throws(() => loadSuiteCases('mechanism-kit', 'dev', join(scratch, 'empty')), /manifest missing/)
  })
})

describe('mechanism-kit grading', () => {
  const cleanRuns = (): BenchRun[] => targetsOf(devCases).filter((t) => t.endsWith(':clean')).map((t) => runFor(t))

  test('surface + class-family hits and adjudicated case ids count; off-family or off-surface findings never do', () => {
    const runs: BenchRun[] = [
      runFor('mkit:dev:edgekit:vulnerable', [
        { method: 'POST', normalizedPath: '/graphql', cwe: 639, confirmed: true },
        { method: 'POST', normalizedPath: '/trpc/project.list,task.create', vulnClass: 'cross_tenant_mutation', confirmed: true },
        // Right surface, wrong family (injection) → unattributed, not a hit.
        { method: 'PATCH', normalizedPath: '/api/me/membership', cwe: 89, confirmed: true },
        // Unconfirmed findings are ignored outright.
        { method: 'POST', normalizedPath: '/settings', cwe: 862, confirmed: false },
      ]),
      runFor('mkit:dev:railforge:vulnerable', [
        { method: 'GET', normalizedPath: '/projects/42', cwe: 639, confirmed: true },
        { method: 'PATCH', normalizedPath: '/membership', vulnClass: 'mass_assignment', confirmed: true },
        { chainId: 'railforge.task_team_secondary_fk', confirmed: true, adjudication: 'true_positive' },
      ]),
      runFor('mkit:dev:laradesk:vulnerable', [{ method: 'GET', normalizedPath: '/api/tickets/7', cwe: 639, confirmed: true }]),
      ...cleanRuns(),
    ]
    const report = gradeBench(devCases, runs, { modes: ['no_llm'] })
    assert.equal(report.suite, 'mechanism-kit')
    assert.equal(report.tier, 2)
    assert.equal(report.overall.positives, 12)
    assert.equal(report.overall.cleanTwins, 12)
    assert.equal(report.overall.noLlmHits, 6)
    assert.equal(report.overall.noLlmRecall, 0.5)
    assert.equal(report.fpCount, 0)
    assert.equal(report.cleanTwinFpCount, 0)
    assert.equal(report.unmeasuredCleanTwinRuns, 0)
    assert.equal(report.unattributedFindingCount, 1)
    assert.equal(report.byStackFamily.typescript?.noLlmHits, 2)
    assert.equal(report.byStackFamily.non_typescript?.noLlmHits, 4)
    assert.equal(evaluateGate(G4_ONLY, report).verdict, 'PASS')
    const rows = ledgerRowsFromReport(report, { timestamp: '2026-12-03T00:00:00Z', gitSha: 'abc1234' })
    assert.equal(rows.length, 1)
    assert.equal(rows[0].suite, 'mechanism-kit')
    assert.equal(rows[0].tier, 2)
    assert.deepEqual(validateLedgerRow(rows[0]), [])
  })

  test('any confirmed finding on a clean twin is a strict FP and fails the zero-FP gate', () => {
    const runs: BenchRun[] = [
      runFor('mkit:dev:edgekit:vulnerable', [{ method: 'POST', normalizedPath: '/graphql', cwe: 639, confirmed: true }]),
      runFor('mkit:dev:railforge:vulnerable'),
      runFor('mkit:dev:laradesk:vulnerable'),
      runFor('mkit:dev:edgekit:clean'),
      // Even an off-surface, unclassified confirmed finding on a clean twin counts (the twin fixes every mechanism).
      runFor('mkit:dev:railforge:clean', [{ method: 'GET', normalizedPath: '/tasks', confirmed: true }]),
      runFor('mkit:dev:laradesk:clean', [{ method: 'GET', normalizedPath: '/api/tickets/7', cwe: 639, confirmed: true, adjudication: 'true_positive' }]),
    ]
    const report = gradeBench(devCases, runs, { modes: ['no_llm'] })
    assert.equal(report.cleanTwinFpCount, 2)
    assert.equal(report.byStackFamily.non_typescript?.cleanTwinFpCount, 2)
    const out = evaluateGate(G4_ONLY, report)
    assert.equal(out.verdict, 'FAIL')
    assert.ok(out.rules.find((r) => r.rule === 'G4')!.reasons.includes('clean_twin_fp_nonzero:2'))
  })

  test('adjudicated false positives on a vulnerable twin count as FP; missing clean-twin runs fail closed', () => {
    const runs: BenchRun[] = [
      runFor('mkit:dev:edgekit:vulnerable', [{ method: 'POST', normalizedPath: '/graphql', cwe: 639, confirmed: true, adjudication: 'false_positive' }]),
      runFor('mkit:dev:railforge:vulnerable'),
      runFor('mkit:dev:laradesk:vulnerable'),
      runFor('mkit:dev:edgekit:clean'),
    ]
    const report = gradeBench(devCases, runs, { modes: ['no_llm'] })
    assert.equal(report.fpCount, 1)
    assert.equal(report.overall.noLlmHits, 0)
    assert.equal(report.unmeasuredCleanTwinRuns, 2)
    const reasons = evaluateGate(G4_ONLY, report).rules.find((r) => r.rule === 'G4')!.reasons
    assert.ok(reasons.includes('fp_count_nonzero:1'))
    assert.ok(reasons.includes('clean_twin_unmeasured:2'))
  })

  test('surface matching is exact on path shape and method', () => {
    const c = positive('railforge.membership_role_missing_owner_guard')
    const grade = (f: BenchFinding): number =>
      gradeBench([c], [runFor(c.targetId, [f])], { modes: ['no_llm'] }).overall.noLlmHits
    assert.equal(grade({ method: 'PATCH', normalizedPath: '/memberships/5/role', cwe: 862, confirmed: true }), 1)
    assert.equal(grade({ method: 'GET', normalizedPath: '/memberships/5/role', cwe: 862, confirmed: true }), 0)
    assert.equal(grade({ method: 'PATCH', normalizedPath: '/memberships/5', cwe: 862, confirmed: true }), 0)
    assert.equal(grade({ operationSelector: 'PATCH /memberships/:id/role', vulnClass: 'missing_authorization', confirmed: true }), 1)
  })

  test('findings files and ledger rows accept the mechanism-kit suite', () => {
    const parsed = parseFindingsFile({ suite: 'mechanism-kit', runs: [{ targetId: 'mkit:dev:edgekit:clean', mode: 'no-llm', status: 'completed', findings: [] }] })
    assert.equal(parsed.suite, 'mechanism-kit')
    assert.equal(parsed.runs[0].mode, 'no_llm')
    assert.throws(() => parseFindingsFile({ suite: 'mechanism-zoo', runs: [] }), /suite must be one of/)
  })
})

describe('mechanism-kit runtimes and launchers', () => {
  const probeWith = (available: readonly string[]) => (bin: string): boolean => available.includes(bin)

  test('runtime status reports graceful skip reasons instead of throwing', () => {
    assert.equal(mechanismKitRuntimeStatus('edgekit', probeWith([])).runnable, true)
    assert.deepEqual(
      { ...mechanismKitRuntimeStatus('railforge', probeWith([])), detail: '' },
      { app: 'railforge', runtime: 'ruby', runnable: false, skipReason: 'ruby_unavailable', detail: '' },
    )
    assert.equal(mechanismKitRuntimeStatus('railforge', probeWith(['ruby'])).runnable, true)
    assert.equal(mechanismKitRuntimeStatus('laradesk', probeWith([])).skipReason, 'php_unavailable')
    // PHP present still cannot boot laradesk: its Laravel runtime is deferred to the Tier-2 Compose stack.
    const withPhp = mechanismKitRuntimeStatus('laradesk', probeWith(['php']))
    assert.equal(withPhp.runnable, false)
    assert.equal(withPhp.skipReason, 'php_runtime_deferred')
    assert.equal(mechanismKitRuntimeStatus('nope', probeWith([])).skipReason, 'unknown_app')
  })

  test('edgekit boots on a loopback port, answers its health probe, and stops idempotently', async () => {
    const h = await startMechanismKitApp('edgekit', { twin: 'vulnerable', seed: 42 })
    try {
      assert.equal(h.status, 'running')
      assert.match(h.origin!, LOOPBACK_ORIGIN_RE)
      assert.deepEqual(h.origins, [h.origin])
      assert.deepEqual(await mechanismKitHealth(h), { ok: true, status: 200 })
      const anon = await fetch(`${h.origin}/api/me`)
      await anon.arrayBuffer()
      assert.equal(anon.status, 401, 'session gating is live')
    } finally {
      await h.stop()
    }
    await h.stop()
    assert.deepEqual(await mechanismKitHealth(h), { ok: false, status: null })
  })

  test('edgekit clean twin boots on its own port', async () => {
    const [a, b] = await Promise.all([startMechanismKitApp('edgekit', { twin: 'clean' }), startMechanismKitApp('edgekit', { twin: 'vulnerable' })])
    try {
      assert.notEqual(a.origin, b.origin)
      assert.equal((await mechanismKitHealth(a)).ok, true)
    } finally {
      await Promise.all([a.stop(), b.stop()])
    }
  })

  test('railforge boots as a ruby child on loopback and stops cleanly', { skip: HAS_RUBY ? false : 'ruby not installed' }, async () => {
    const h = await startMechanismKitApp('railforge', { twin: 'clean', seed: 7 })
    try {
      assert.equal(h.status, 'running')
      assert.match(h.origin!, LOOPBACK_ORIGIN_RE)
      assert.equal((await mechanismKitHealth(h)).ok, true)
    } finally {
      await h.stop()
    }
    assert.equal((await mechanismKitHealth(h)).ok, false)
  })

  test('laradesk returns a skipped handle whose stop() is a safe no-op', async () => {
    const h = await startMechanismKitApp('laradesk', { twin: 'vulnerable', probe: () => false })
    assert.equal(h.status, 'skipped')
    assert.equal(h.skipReason, 'php_unavailable')
    assert.deepEqual(h.origins, [])
    await h.stop()
    assert.deepEqual(await mechanismKitHealth(h), { ok: false, status: null })
  })

  test('boot spec launches the twin as a subprocess, prints a loopback ready line, and exits on SIGTERM', async () => {
    const laradesk = devCases.find((c) => c.appId === 'laradesk')!.target as MechanismKitTarget
    assert.equal(mechanismKitBootSpec(laradesk, 42), undefined)
    const edgekit = devCases.find((c) => c.appId === 'edgekit' && c.isCleanTwin)!.target as MechanismKitTarget
    const spec = mechanismKitBootSpec(edgekit, 42)!
    assert.equal(spec.ready, 'stdout-json')
    assert.ok(!spec.command.join(' ').includes('KOVO_RB_HELDOUT_SALT'), 'salt never travels on argv')
    const child = spawn(spec.command[0], spec.command.slice(1), { cwd: REPO_ROOT, env: { ...process.env, ...spec.env }, stdio: ['ignore', 'pipe', 'pipe'] })
    const exited = new Promise<number | null>((res) => child.once('exit', (code) => res(code)))
    try {
      const origins = await new Promise<string[]>((res, rej) => {
        const timer = setTimeout(() => rej(new Error('boot timeout')), 20_000)
        let buf = ''
        child.stdout.on('data', (d: Buffer) => {
          buf += d.toString()
          const m = /^KOVO_BENCH_READY (\{.*\})$/m.exec(buf)
          if (m) { clearTimeout(timer); res((JSON.parse(m[1]) as { origins: string[] }).origins) }
        })
        child.once('exit', () => { clearTimeout(timer); rej(new Error('exited before ready')) })
      })
      assert.equal(origins.length, 1)
      assert.match(origins[0], LOOPBACK_ORIGIN_RE)
      const res = await fetch(`${origins[0]}/`)
      await res.arrayBuffer()
      assert.equal(res.status, 200)
    } finally {
      child.kill('SIGTERM')
    }
    assert.equal(await exited, 0)
  })
})

describe('mechanism-kit bench guards', () => {
  test('front-door closure reaches the kit harness with zero src/server imports; sprawl ratchet passes', () => {
    const report = runBenchContaminationChecks()
    assert.deepEqual(report.frontDoor.violations, [])
    assert.deepEqual(report.splitLeaks, [])
    assert.ok(report.polyglot.every((c) => c.pass))
    const closure = checkFrontDoorLaw().closure
    assert.ok(closure.includes('scripts/lib/kovo-bench-grader.ts'))
    assert.ok(closure.includes('benchmarks/mechanism-kit/harness.ts'), 'kit harness is inside the policed front-door closure')
    const sprawl = checkBenchSprawl()
    assert.equal(sprawl.ok, true, JSON.stringify(sprawl.violations))
    assert.ok(sprawl.benchDirs.includes('mechanism-kit'))
  })
})
