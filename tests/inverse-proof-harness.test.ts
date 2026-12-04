/**
 * Inverse proof synthesis harness: golden trajectories over the 15 reversible OSS catalog mutations, replayed through
 * the 2-pass canary-bound SDK choreography against mutated + clean loopback twins (real HTTP, $0).
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  CANARY_RE, GOLDEN_TRAJECTORIES, OSS_APPS, VULN_CLASSES, catalogDrift, catalogFromGoldenPins, deriveMutationEffect,
  parseMutationCatalog, runInverseProof,
  type GoldenTrajectoryV1, type InverseProofScorecard, type MutationCatalogEntry,
} from '../scripts/lib/inverse-proof-trajectories.ts'
import { runHarness, startLoopbackTwinFarm, type LoopbackFarmOptions } from '../scripts/inverse-proof-harness.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'inverse-proof-harness.ts')
const FOUNDRY_CATALOG = process.env.KOVO_OSS_MUTATION_CATALOG
  ?? join(process.env.HOME ?? '', 'foundry', 'scripts', 'lib', 'oss-mutation-catalog.json')
const CATALOG = catalogFromGoldenPins()
const BOLA_TRPC = 'documenso-bola-envelope-team-scope'
const BOLA_REST = 'formbricks-bola-survey-fetch'
const MISSING_AUTH_GQL = 'twenty-missing-auth-principal'
const WRITE_GQL = 'twenty-cross-tenant-refresh-token'

async function runLoopback(faults?: LoopbackFarmOptions['faults'], catalog: readonly MutationCatalogEntry[] = CATALOG,
  trajectories: readonly GoldenTrajectoryV1[] = GOLDEN_TRAJECTORIES, fetchImpl?: typeof fetch): Promise<InverseProofScorecard> {
  const farm = await startLoopbackTwinFarm({ catalog, trajectories, faults })
  try {
    return await runInverseProof({ mode: 'loopback', catalog, farm: farm.manifest, trajectories, fetchImpl })
  } finally {
    await farm.close()
  }
}

const byId = (c: InverseProofScorecard, id: string) => c.perMutation.find((m) => m.id === id)!

function runCli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((done) => {
    execFile(process.execPath, [SCRIPT, ...args], { cwd: REPO_ROOT, timeout: 20_000 }, (err, stdout, stderr) => {
      done({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr })
    })
  })
}

describe('golden trajectories pin the 15-mutation OSS catalog', () => {
  it('covers 5 vuln classes x 3 apps with modeled, reversible single-line mutations', () => {
    assert.equal(GOLDEN_TRAJECTORIES.length, 15)
    for (const app of OSS_APPS) {
      const classes = GOLDEN_TRAJECTORIES.filter((t) => t.app === app).map((t) => t.vulnClass).sort()
      assert.deepEqual(classes, [...VULN_CLASSES].sort(), app)
    }
    for (const entry of CATALOG) {
      assert.notEqual(deriveMutationEffect(entry), 'unknown', entry.id)
      assert.notEqual(entry.anchorPattern, entry.replacement)
    }
    assert.equal(deriveMutationEffect({ anchorPattern: '  if (!ok) {', replacement: '  if (!ok || audit()) {' }), 'unknown')
  })

  it('matches the foundry catalog byte-for-byte when the checkout is present', { skip: !existsSync(FOUNDRY_CATALOG) }, () => {
    const live = parseMutationCatalog(JSON.parse(readFileSync(FOUNDRY_CATALOG, 'utf8')))
    assert.equal(live.length, 15)
    for (const entry of live) {
      const t = GOLDEN_TRAJECTORIES.find((g) => g.mutationId === entry.id)
      assert.ok(t, `golden trajectory for ${entry.id}`)
      assert.deepEqual(catalogDrift(entry, t), [], entry.id)
    }
  })

  it('rejects malformed catalogs', () => {
    assert.throws(() => parseMutationCatalog({}), /JSON array/)
    assert.throws(() => parseMutationCatalog([{ ...CATALOG[0], app: 'gitlab' }]), /unknown app/)
    assert.throws(() => parseMutationCatalog([CATALOG[0], CATALOG[0]]), /duplicate id/)
    assert.throws(() => parseMutationCatalog([{ ...CATALOG[0], replacement: 'a\nb' }]), /single-line/)
  })
})

describe('loopback matrix (15 mutated + 15 clean twins)', () => {
  it('confirms 15/15 mutated twins, 0/15 clean-twin FP, every clean twin adjudicated, in <3s', async () => {
    const card = await runHarness({ catalog: 'golden', mode: 'loopback', targets: [], json: true })
    assert.equal(card.totalMutations, 15)
    assert.equal(card.mutatedConfirmed, 15)
    assert.equal(card.cleanTwinFp, 0)
    assert.equal(card.cleanTwinUnverified, 0)
    assert.equal(card.passed, true)
    assert.ok(card.elapsedMs < 3000, `elapsedMs=${card.elapsedMs}`)
    assert.deepEqual(card.bisection, { seamBugs: [], flashFrictionCandidates: [], fpRegressions: [], cleanTwinUnverified: [] })
    assert.deepEqual(card.topRejectedAttempts, [])
    for (const m of card.perMutation) {
      assert.equal(m.mutated.passes.length, 2, m.id)
      assert.ok(m.mutated.passes.every((p) => p.confirmed && p.steps.some((s) => s.step === 'anonControl')), m.id)
      assert.ok(['probe_denied', 'canary_not_echoed'].includes(m.clean.reasonCode), `${m.id}: ${m.clean.reasonCode}`)
    }
  })

  it('binds fresh kovo_tc_ canaries per pass and keeps the scorecard secret-free', async () => {
    const mints = new Map<string, string[]>()
    const recording: typeof fetch = async (input, init) => {
      const url = String(input)
      const body = typeof init?.body === 'string' ? init.body : ''
      const auth = new Headers(init?.headers).get('authorization')
      const tokens = `${decodeURIComponent(url)}\n${body}`.match(/kovo_tc_[0-9a-f]{32}/g) ?? []
      if (auth && init?.method === 'POST' && tokens.length) {
        const twin = /\/twins\/([a-z0-9-]+)/.exec(url)![1]!
        mints.set(`${new URL(url).port}:${twin}`, [...(mints.get(`${new URL(url).port}:${twin}`) ?? []), ...tokens])
      }
      return fetch(input, init)
    }
    const card = await runLoopback(undefined, CATALOG, GOLDEN_TRAJECTORIES, recording)
    assert.equal(card.mutatedConfirmed, 15)
    const all = [...mints.values()].flat()
    assert.ok(all.length >= 30, `minted ${all.length}`)
    assert.ok(all.every((c) => CANARY_RE.test(c)))
    for (const [twin, canaries] of mints) {
      assert.equal(new Set(canaries).size, canaries.length, `canary reuse on ${twin}`)
    }
    const text = JSON.stringify(card)
    for (const leak of ['kovo_tc_', 'kovo_ip_', 'Bearer', '127.0.0.1', 'obj_']) assert.ok(!text.includes(leak), leak)
  })
})

describe('2-pass canary-bound rejection paths', () => {
  it('rejects a mutation that confirms once but does not reproduce in Pass 2', async () => {
    const card = await runLoopback({ mutated: { [BOLA_TRPC]: 'pass2_nonrepro' } })
    const m = byId(card, BOLA_TRPC)
    assert.equal(m.mutated.confirmed, false)
    assert.equal(m.mutated.reasonCode, 'pass2_non_repro')
    assert.equal(m.mutated.pass2ReasonCode, 'probe_denied')
    assert.deepEqual(m.mutated.passes.map((p) => p.confirmed), [true, false])
    assert.equal(card.mutatedConfirmed, 14)
    assert.equal(card.passed, false)
    assert.deepEqual(card.bisection.flashFrictionCandidates, [BOLA_TRPC])
  })

  it('rejects a Pass-2 probe that replays Pass-1 data instead of the fresh canary', async () => {
    const card = await runLoopback({ mutated: { [BOLA_REST]: 'stale_canary' } })
    const m = byId(card, BOLA_REST)
    assert.equal(m.mutated.reasonCode, 'pass2_non_repro')
    assert.equal(m.mutated.pass2ReasonCode, 'stale_canary_replay')
    assert.equal(m.mutated.failedStage, 'attackerProbe')
  })

  it('rejects when the anonymous control is answered 2xx (public route, not an authz bypass)', async () => {
    const card = await runLoopback({ mutated: { [BOLA_TRPC]: 'anon_open', [WRITE_GQL]: 'anon_open' } })
    for (const id of [BOLA_TRPC, WRITE_GQL]) {
      const m = byId(card, id)
      assert.equal(m.mutated.reasonCode, 'anon_control_not_denied', id)
      assert.equal(m.mutated.failedStage, 'anonControl', id)
      assert.equal(m.mutated.passes.length, 1, id)
      assert.equal(m.mutated.passes[0]!.steps.find((s) => s.step === 'anonControl')!.outcome, 'ok', id)
    }
    // missing-auth twins use a decoy anon control: an open route alone does not reject them.
    const ma = await runLoopback({ mutated: { [MISSING_AUTH_GQL]: 'anon_open' } })
    assert.equal(byId(ma, MISSING_AUTH_GQL).mutated.confirmed, true)
  })
})

describe('bisection report', () => {
  it('splits misses into seam bugs, flash-friction candidates, and FP regressions with structured tuples', async () => {
    const card = await runLoopback({
      mutated: { [BOLA_TRPC]: 'pass2_nonrepro', [WRITE_GQL]: 'anon_open', [BOLA_REST]: 'server_error' },
      clean: { [MISSING_AUTH_GQL]: 'guard_open' },
    })
    assert.equal(card.mutatedConfirmed, 12)
    assert.equal(card.cleanTwinFp, 1)
    assert.equal(card.passed, false)
    assert.deepEqual(card.bisection.seamBugs, [BOLA_REST])
    assert.deepEqual(card.bisection.flashFrictionCandidates.sort(), [BOLA_TRPC, WRITE_GQL].sort())
    assert.deepEqual(card.bisection.fpRegressions, [MISSING_AUTH_GQL])
    assert.deepEqual(card.bisection.cleanTwinUnverified, [])
    const seam = card.topRejectedAttempts.find((t) => t.reasonCode === 'server_error')!
    assert.deepEqual({ ...seam }, { tool: 'inverse-proof', oracle: 'tenancy_canary', method: 'GET',
      pathTemplate: '/api/v1/management/surveys/{id}', opId: 'GET /api/v1/management/surveys/{id}', failedStage: 'attackerProbe',
      reasonCode: 'server_error', count: 1 })
    assert.ok(card.topRejectedAttempts.some((t) => t.reasonCode === 'probe_denied' && t.opId === 'envelope.get'))
  })

  it('classifies a trajectory that misses the mutated guard as a seam bug (probe_denied), not friction', async () => {
    const trajectories = GOLDEN_TRAJECTORIES.map((t) => (t.mutationId === BOLA_TRPC ? { ...t, guardKind: 'role_gate' as const } : t))
    const card = await runLoopback(undefined, CATALOG, trajectories)
    const m = byId(card, BOLA_TRPC)
    assert.equal(m.mutated.reasonCode, 'probe_denied')
    assert.equal(m.mutated.probeReached, false)
    assert.deepEqual(card.bisection.seamBugs, [BOLA_TRPC])
  })

  it('fails closed on catalog drift and unmodeled mutations without replaying stale trajectories', async () => {
    const drifted = CATALOG.map((e) => (e.id === BOLA_REST ? { ...e, anchorPattern: `${e.anchorPattern} ` } : e))
    const card = await runLoopback(undefined, drifted)
    const m = byId(card, BOLA_REST)
    assert.equal(m.mutated.reasonCode, 'catalog_drift')
    assert.deepEqual(m.drift, ['anchorPattern'])
    assert.ok(card.bisection.seamBugs.includes(BOLA_REST))
    assert.deepEqual(card.bisection.cleanTwinUnverified, [BOLA_REST])
    assert.equal(card.passed, false)

    const weird = { anchorPattern: '  if (!ok) {', replacement: '  if (!ok || audit()) {' }
    const trajectories = GOLDEN_TRAJECTORIES.map((t) => (t.mutationId === BOLA_TRPC ? { ...t, catalogPin: { ...t.catalogPin, ...weird } } : t))
    const catalog = CATALOG.map((e) => (e.id === BOLA_TRPC ? { ...e, ...weird } : e))
    const um = byId(await runLoopback(undefined, catalog, trajectories), BOLA_TRPC)
    assert.equal(um.effect, 'unknown')
    assert.equal(um.mutated.reasonCode, 'unmodeled_mutation')
    assert.equal(um.clean.reasonCode, 'probe_denied')
  })
})

describe('CLI', () => {
  it('loopback --json --out passes with exit 0 and writes an owner-only scorecard', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ip-'))
    try {
      const out = join(dir, 'card.json')
      const r = await runCli(['--catalog', 'golden', '--targets', 'documenso,twenty', '--json', '--out', out])
      assert.equal(r.code, 0, r.stderr)
      const card = JSON.parse(r.stdout) as InverseProofScorecard
      assert.equal(card.totalMutations, 10)
      assert.equal(card.mutatedConfirmed, 10)
      assert.equal(statSync(out).mode & 0o777, 0o600)
      assert.equal((JSON.parse(readFileSync(out, 'utf8')) as InverseProofScorecard).cleanTwinFp, 0)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('exits non-zero on any clean-twin FP (trajectory whose clean app lacks the guard)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ip-'))
    try {
      const t = GOLDEN_TRAJECTORIES.find((g) => g.mutationId === BOLA_TRPC)!
      const override = [{ ...t, probe: { ...t.probe, op: { ...t.probe.op, guards: ['authn'] } } }]
      writeFileSync(join(dir, 'traj.json'), JSON.stringify(override))
      const r = await runCli(['--catalog', 'golden', '--targets', 'documenso', '--trajectories', join(dir, 'traj.json'), '--json'])
      assert.equal(r.code, 1)
      assert.match(r.stderr, /FAIL CLOSED: 1 clean-twin false positive/)
      assert.deepEqual((JSON.parse(r.stdout) as InverseProofScorecard).bisection.fpRegressions, [BOLA_TRPC])
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('drives live mode over a farm manifest and refuses group-readable credentials', async () => {
    const farm = await startLoopbackTwinFarm({ catalog: CATALOG })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ip-'))
    try {
      const path = join(dir, 'farm.json')
      writeFileSync(path, JSON.stringify(farm.manifest), { mode: 0o644 })
      const loose = await runCli(['--catalog', 'golden', '--mode', 'live', '--farm', path])
      assert.equal(loose.code, 2)
      assert.match(loose.stderr, /owner-only/)
      chmodSync(path, 0o600)
      const r = await runCli(['--catalog', 'golden', '--mode', 'live', '--farm', path, '--json'])
      assert.equal(r.code, 0, r.stderr)
      const card = JSON.parse(r.stdout) as InverseProofScorecard
      assert.equal(card.mode, 'live')
      assert.equal(card.mutatedConfirmed, 15)
      assert.equal(card.cleanTwinFp, 0)
      assert.ok(!r.stdout.includes('Bearer') && !r.stdout.includes('kovo_ip_'))
    } finally {
      await farm.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('fails closed when a live farm leaves clean twins unreachable', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ip-'))
    try {
      const path = join(dir, 'farm.json')
      writeFileSync(path, JSON.stringify({ schema: 'kovo.inverse-proof.farm/v1', twins: {}, principals: {} }))
      const r = await runCli(['--catalog', 'golden', '--mode', 'live', '--farm', path, '--targets', 'twenty', '--json'])
      assert.equal(r.code, 1)
      assert.equal((JSON.parse(r.stdout) as InverseProofScorecard).cleanTwinUnverified, 5)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('rejects usage errors with exit 2', async () => {
    for (const args of [['--mode', 'loopback'], ['--catalog', 'golden', '--mode', 'warp'], ['--catalog', 'golden', '--mode', 'live'],
      ['--catalog', 'golden', '--targets', 'gitlab'], ['--catalog', '/nonexistent/catalog.json']]) {
      const r = await runCli(args)
      assert.equal(r.code, 2, args.join(' '))
    }
  })
})
