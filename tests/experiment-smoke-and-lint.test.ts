import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main as arenaMain } from '../scripts/arena-race.ts'
import { validateExperimentsDir } from '../scripts/check-experiments.ts'
import {
  evaluateSmokeLiveness,
  parseSmokeArgs,
  parseSmokeTelemetry,
  runLiveSmoke,
  SMOKE_CHECK_IDS,
} from '../scripts/experiment-smoke.ts'
import type { ExperimentSmokeTelemetry } from '../scripts/experiment-smoke.ts'
import { registerExperimentEngine } from '../src/server/experiments/registry.ts'
import type {
  ExperimentManifest,
  KovoEngine,
  KovoEngineResult,
  KovoScanRuntime,
} from '../src/server/core/ports/kovo-scan-runtime.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const tmpRoots: string[] = []
after(() => tmpRoots.forEach(d => rmSync(d, { recursive: true, force: true })))

const alive: ExperimentSmokeTelemetry = {
  exitCode: 0,
  uncaughtErrors: 0,
  authenticated2xxOps: 3,
  llmCalls: 4,
  toolArgParseErrors: 0,
  proveCallsAttempted: 2,
  sandboxErrors: 0,
  cleanTwinConfirmed: 0,
}

describe('evaluateSmokeLiveness', () => {
  it('passes when all 6 invariants hold (LLM mode)', () => {
    const r = evaluateSmokeLiveness(alive)
    assert.equal(r.ok, true)
    assert.deepEqual(r.failedChecks, [])
    assert.deepEqual(
      r.checks.map(c => c.id),
      [...SMOKE_CHECK_IDS],
    )
    assert.ok(r.checks.every(c => c.ok && c.diagnostic === undefined))
    assert.match(r.summary, /ALIVE/)
  })

  it('passes in --no-llm mode with zero model calls (LLM check not applicable)', () => {
    const r = evaluateSmokeLiveness({ ...alive, llmCalls: 0 }, { requiresLlm: false })
    assert.equal(r.ok, true)
    const llm = r.checks.find(c => c.id === 'llm_multi_turn_roundtrip')!
    assert.equal(llm.applicable, false)
    assert.equal(llm.ok, true)
  })

  const failures: [string, Partial<ExperimentSmokeTelemetry>, string][] = [
    ['toolArgParseErrors > 0', { toolArgParseErrors: 1 }, 'tool_arg_single_encode'],
    ['sandboxErrors > 0', { sandboxErrors: 1 }, 'kernel_bridge_live'],
    ['proveCallsAttempted === 0', { proveCallsAttempted: 0 }, 'kernel_bridge_live'],
    ['llmCalls < 2', { llmCalls: 1 }, 'llm_multi_turn_roundtrip'],
    ['authenticated2xxOps === 0', { authenticated2xxOps: 0 }, 'authenticated_2xx_reachability'],
    ['cleanTwinConfirmed > 0', { cleanTwinConfirmed: 1 }, 'clean_twin_zero_fp'],
    ['uncaughtErrors > 0', { uncaughtErrors: 1 }, 'process_clean_exit'],
    ['exitCode !== 0', { exitCode: 124 }, 'process_clean_exit'],
  ]
  for (const [label, patch, id] of failures) {
    it(`fails fast with exactly '${id}' when ${label}`, () => {
      const r = evaluateSmokeLiveness({ ...alive, ...patch })
      assert.equal(r.ok, false)
      assert.deepEqual(r.failedChecks, [id])
      const failed = r.checks.find(c => c.id === id)!
      assert.equal(typeof failed.diagnostic, 'string')
      assert.match(r.summary, new RegExp(`DEAD \\(failed: ${id}\\)`))
    })
  }

  it('reports every failed invariant at once', () => {
    const r = evaluateSmokeLiveness({
      ...alive,
      uncaughtErrors: 2,
      toolArgParseErrors: 1,
      cleanTwinConfirmed: 1,
    })
    assert.deepEqual(r.failedChecks, [
      'process_clean_exit',
      'tool_arg_single_encode',
      'clean_twin_zero_fp',
    ])
  })
})

describe('smoke telemetry + argument parsing fail closed', () => {
  it('rejects malformed telemetry documents', () => {
    assert.throws(() => parseSmokeTelemetry([]), /must be an object/)
    assert.throws(() => parseSmokeTelemetry({ ...alive, llmCalls: '4' }), /llmCalls/)
    assert.throws(() => parseSmokeTelemetry({ ...alive, sandboxErrors: -1 }), /sandboxErrors/)
    const { cleanTwinConfirmed: _drop, ...missing } = alive
    assert.throws(() => parseSmokeTelemetry(missing), /cleanTwinConfirmed/)
    assert.deepEqual(parseSmokeTelemetry({ ...alive, extra: 'ignored' }), alive)
  })

  it('requires an engine and one of --telemetry-json / --target / --dry-run', () => {
    assert.throws(() => parseSmokeArgs(['--dry-run']), /--engine/)
    assert.throws(() => parseSmokeArgs(['--engine', 'x']), /--telemetry-json/)
    assert.throws(() => parseSmokeArgs(['--engine', 'x', '--target', 'ftp://h']), /http\(s\)/)
    assert.throws(() => parseSmokeArgs(['--engine', 'x', '--bogus']), /unknown argument/)
    assert.equal(parseSmokeArgs(['--engine', 'x', '--no-llm', '--dry-run']).requiresLlm, false)
  })
})

/** Build a hermetic `<root>/src/server` tree and run the structural validator over it. */
function tree(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-exp-plumbing-'))
  tmpRoots.push(root)
  for (const [rel, body] of Object.entries(files)) {
    const abs = join(root, 'src/server', rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, typeof body === 'string' ? body : JSON.stringify(body))
  }
  const srcDir = join(root, 'src/server')
  return validateExperimentsDir({
    experimentsDir: join(srcDir, 'experiments'),
    srcDir,
    nowMs: Date.parse('2026-12-07T00:00:00Z'),
  })
}

const expManifest = (id: string) => ({
  id,
  owner: 'arena-team',
  createdAt: '2026-11-07T00:00:00Z',
  hypothesis: 'h',
  winMetric: 'confirmed at 0 twin FP',
  killCriterion: 'no lift',
})

const RUNTIME_IMPORT = `import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'\n`

function plumbingCase(body: string, file = 'engine.ts') {
  return tree({
    'experiments/registry.ts': 'export {}\n',
    'experiments/exp-a/EXPERIMENT.json': expManifest('exp-a'),
    [`experiments/exp-a/${file}`]: body,
  })
}

describe('check-experiments invariant #5 (no_custom_plumbing)', () => {
  it('passes a clean experiment that only uses KovoScanRuntime ports', () => {
    const r = plumbingCase(
      `${RUNTIME_IMPORT}// a comment mentioning fetch( and openrouter.ai never matches\n` +
        `export async function go(rt: KovoScanRuntime) {\n` +
        `  const res = await rt.broker.send('anonymous', { method: 'GET', url: '/' })\n` +
        `  return rt.kernel.prove({ oracle: 'o', hypothesis: 'h', evidenceRefs: [res.headers['x']!] })\n}\n`,
    )
    assert.deepEqual(r.errors, [])
    assert.equal(r.ok, true)
  })

  const bad: [string, string, RegExp][] = [
    [
      'a raw LLM fetch',
      `export const go = () => fetch('https://openrouter.ai/api/v1/chat')\n`,
      /fetch\(/,
    ],
    [
      'a node:http import',
      `import { request } from 'node:http'\nexport const go = request\n`,
      /node:http/,
    ],
    ['a bare https require', `const h = require('https')\nexport const go = h\n`, /https/],
    ['an undici import', `import { request } from 'undici'\nexport const go = request\n`, /undici/],
    ['a globalThis.fetch call', `export const go = () => globalThis.fetch('/x')\n`, /fetch\(/],
    [
      'a direct RequestBroker',
      `import { RequestBroker } from '../../request-broker.ts'\nexport const b = new RequestBroker({})\n`,
      /RequestBroker/,
    ],
    [
      'a raw OpenAI host literal',
      'export const u = `https://api.openai.com/v1`\n',
      /api\.openai\.com/,
    ],
    [
      'a raw Anthropic host literal',
      `export const u = 'https://api.anthropic.com'\n`,
      /api\.anthropic\.com/,
    ],
    ['a credential dir read', `export const p = 'data/credentials/profile-1'\n`, /credential/],
    [
      'a legacy key-file read',
      `export const p = '~/.config/guardian-fixtures/openrouter.key'\n`,
      /credential/,
    ],
  ]
  for (const [label, body, detail] of bad) {
    it(`fails closed on ${label}`, () => {
      const r = plumbingCase(body)
      assert.equal(r.ok, false)
      const hits = r.errors.filter(e => e.kind === 'no_custom_plumbing')
      assert.ok(hits.length >= 1, JSON.stringify(r.errors))
      assert.ok(hits.every(e => e.file.endsWith('experiments/exp-a/engine.ts') && e.line! >= 1))
      assert.ok(
        hits.some(e => detail.test(e.detail)),
        JSON.stringify(hits),
      )
    })
  }

  it('ignores type-only transport imports and *.test.ts files', () => {
    assert.equal(
      plumbingCase(
        `import type { IncomingMessage } from 'node:http'\nexport type M = IncomingMessage\n`,
      ).ok,
      true,
    )
    assert.equal(plumbingCase(`export const go = () => fetch('/x')\n`, 'engine.test.ts').ok, true)
  })

  it('passes on the real src/server/experiments tree (lead-coordinator)', () => {
    const srcDir = join(ROOT, 'src/server')
    const r = validateExperimentsDir({
      experimentsDir: join(srcDir, 'experiments'),
      srcDir,
      nowMs: Date.now(),
    })
    assert.deepEqual(
      r.errors.filter(e => e.kind === 'no_custom_plumbing'),
      [],
    )
    assert.ok(r.inventory.some(row => row.id === 'lead-coordinator'))
  })
})

describe('runLiveSmoke (in-process micro-run against a loopback target)', () => {
  let base = ''
  const server = createServer((req, res) => {
    const authed = req.headers.authorization === 'Bearer smoke'
    res.statusCode = authed ? 200 : 401
    res.setHeader('content-type', 'application/json')
    res.end('{"id":1}')
  })
  before(async () => {
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(() => server.close())

  const personasFile = (): string => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-smoke-personas-'))
    tmpRoots.push(dir)
    const p = join(dir, 'personas.json')
    writeFileSync(p, JSON.stringify({ member: { headers: { authorization: 'Bearer smoke' } } }))
    return p
  }

  const register = (id: string, run: (rt: KovoScanRuntime, target: string) => Promise<number>) => {
    const manifest: ExperimentManifest = { ...expManifest(id), status: 'active' }
    const engine: KovoEngine = {
      id,
      experimental: true,
      async run(rt, cfg): Promise<KovoEngineResult> {
        const confirmed = await run(rt, cfg.target)
        return {
          engineId: id,
          target: cfg.target,
          confirmedCount: confirmed,
          nonAuthzConfirmedCount: 0,
          confirmedByOracle: {},
          distinct2xxOps: 0,
          twoXxRate: 0,
          turnsUsed: 0,
          spendUsd: 0,
          elapsedSec: rt.telemetry.elapsedSec(),
        }
      },
    }
    registerExperimentEngine(manifest, engine)
  }

  register('smoke-probe-alive', async rt => {
    const res = await rt.broker.send('member', { method: 'GET', url: '/api/items/1' })
    rt.telemetry.recordCounter('llm.calls', 2)
    const verdict = await rt.kernel.prove({
      oracle: 'not-a-routable-oracle',
      hypothesis: 'liveness',
      evidenceRefs: [res.headers['x-kovo-exchange-id']!],
    })
    return verdict.confirmed ? 1 : 0
  })
  register('smoke-probe-crash', async () => {
    throw new Error('boom')
  })
  register('smoke-probe-hang', () => new Promise<number>(() => {}))

  const opts = (engine: string, extra: Record<string, unknown> = {}) => ({
    ...parseSmokeArgs(['--engine', engine, '--target', base, '--personas-json', personasFile()]),
    ...extra,
  })

  it('observes credentialed 2xx ops, LLM counters and kernel bridge calls end to end', async () => {
    const { telemetry, errors } = await runLiveSmoke(opts('smoke-probe-alive', { twin: base }))
    assert.deepEqual(errors, [])
    assert.deepEqual(telemetry, {
      exitCode: 0,
      uncaughtErrors: 0,
      authenticated2xxOps: 1,
      llmCalls: 2,
      toolArgParseErrors: 0,
      proveCallsAttempted: 1,
      sandboxErrors: 0,
      cleanTwinConfirmed: 0,
    })
    assert.equal(evaluateSmokeLiveness(telemetry).ok, true)
  })

  it('turns an engine crash into process_clean_exit failure', async () => {
    const { telemetry, errors } = await runLiveSmoke(opts('smoke-probe-crash'))
    assert.equal(telemetry.exitCode, 1)
    assert.equal(telemetry.uncaughtErrors, 1)
    assert.match(errors[0]!, /boom/)
    assert.ok(evaluateSmokeLiveness(telemetry).failedChecks.includes('process_clean_exit'))
  })

  it('turns a hang past the first-contact window into process_clean_exit failure', async () => {
    const { telemetry, errors } = await runLiveSmoke(opts('smoke-probe-hang', { windowMs: 50 }))
    assert.equal(telemetry.exitCode, 124)
    assert.match(errors[0]!, /hang/)
    assert.ok(evaluateSmokeLiveness(telemetry).failedChecks.includes('process_clean_exit'))
  })

  it("refuses live mode for the 'default' engine (smoke it via --telemetry-json)", async () => {
    await assert.rejects(runLiveSmoke(opts('default')), /telemetry-json/)
  })
})

describe('experiment-smoke CLI', () => {
  const cli = (args: string[]) =>
    spawnSync(process.execPath, ['scripts/experiment-smoke.ts', ...args], {
      cwd: ROOT,
      encoding: 'utf8',
    })

  it('--engine lead-coordinator --dry-run --json exits 0 with the smoke plan', () => {
    const res = cli(['--engine', 'lead-coordinator', '--dry-run', '--json'])
    assert.equal(res.status, 0, res.stderr)
    const plan = JSON.parse(res.stdout)
    assert.equal(plan.schema, 'kovo-experiment-smoke-plan/v1')
    assert.equal(plan.engine, 'lead-coordinator')
    assert.equal(plan.engineKind, 'experiment')
    assert.deepEqual(
      plan.checks.map((c: { id: string }) => c.id),
      [...SMOKE_CHECK_IDS],
    )
  })

  it('fails an unknown engine as a usage error', () => {
    assert.equal(cli(['--engine', 'not-registered', '--dry-run']).status, 2)
  })

  it('--telemetry-json exits 0 when alive and 1 with the failed check id otherwise', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-smoke-tel-'))
    tmpRoots.push(dir)
    const ok = join(dir, 'ok.json')
    const dead = join(dir, 'dead.json')
    writeFileSync(ok, JSON.stringify(alive))
    writeFileSync(dead, JSON.stringify({ ...alive, toolArgParseErrors: 2 }))
    assert.equal(cli(['--engine', 'default', '--telemetry-json', ok]).status, 0)
    const res = cli(['--engine', 'default', '--telemetry-json', dead, '--json'])
    assert.equal(res.status, 1)
    assert.deepEqual(JSON.parse(res.stdout).failedChecks, ['tool_arg_single_encode'])
  })
})

describe('arena-race First-Contact Liveness preflight', () => {
  const arenaCli = (args: string[]) =>
    spawnSync(process.execPath, ['scripts/arena-race.ts', ...args], { cwd: ROOT, encoding: 'utf8' })
  const dryPlan = (extra: string[]) => {
    const res = arenaCli([
      ...['--engines', 'default,lead-coordinator', '--apps', 'app1,app2', '--dry-run'],
      ...extra,
    ])
    assert.equal(res.status, 0, res.stderr)
    return JSON.parse(res.stdout) as {
      smokePreflight: { enabled: boolean; firstTarget: string; engines: string[] }
      steps: unknown[]
    }
  }

  it('--dry-run plans the preflight on the first app by default', () => {
    const plan = dryPlan([])
    assert.deepEqual(plan.smokePreflight, {
      enabled: true,
      firstTarget: 'app1',
      engines: ['lead-coordinator'],
    })
    assert.equal(plan.steps.length, 4)
  })

  it('--dry-run --skip-smoke disables the preflight', () => {
    assert.equal(dryPlan(['--skip-smoke']).smokePreflight.enabled, false)
  })

  const runs = { alive: 0, dead: 0 }
  const server = createServer((req, res) => {
    res.statusCode = req.headers.authorization === 'Bearer arena-smoke' ? 200 : 401
    res.setHeader('content-type', 'application/json')
    res.end('{"id":1}')
  })
  let base = ''
  before(async () => {
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(() => server.close())

  const registerCounted = (id: string, key: keyof typeof runs, healthy: boolean) => {
    registerExperimentEngine(
      { ...expManifest(id), status: 'active' },
      {
        id,
        experimental: true,
        async run(rt, cfg): Promise<KovoEngineResult> {
          runs[key] += 1
          if (!healthy) throw new Error('engine plumbing dead')
          const res = await rt.broker.send('member', { method: 'GET', url: '/api/items/1' })
          await rt.kernel.prove({
            oracle: 'not-a-routable-oracle',
            hypothesis: 'liveness',
            evidenceRefs: [res.headers['x-kovo-exchange-id']!],
          })
          return {
            engineId: id,
            target: cfg.target,
            confirmedCount: 0,
            nonAuthzConfirmedCount: 0,
            confirmedByOracle: {},
            distinct2xxOps: 1,
            twoXxRate: 1,
            turnsUsed: 0,
            spendUsd: 0,
            elapsedSec: rt.telemetry.elapsedSec(),
          }
        },
      },
    )
  }
  registerCounted('arena-smoke-alive', 'alive', true)
  registerCounted('arena-smoke-dead', 'dead', false)

  const race = async (extra: string[]) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-smoke-test-'))
    tmpRoots.push(dir)
    const personas = join(dir, 'personas.json')
    const out = join(dir, 'race.json')
    writeFileSync(
      personas,
      JSON.stringify({ member: { headers: { authorization: 'Bearer arena-smoke' } } }),
    )
    runs.alive = 0
    runs.dead = 0
    const code = await arenaMain([
      ...['--engines', 'arena-smoke-dead,arena-smoke-alive', '--apps', 'app1,app2,app3'],
      ...['--local', '--no-llm', '--personas-json', personas, '--out', out],
      ...['--target-urls', ['app1', 'app2', 'app3'].map(a => `${a}=${base}`).join(',')],
      ...extra,
    ])
    return {
      code,
      doc: JSON.parse(readFileSync(out, 'utf8')) as {
        results: { engineId: string; target: string; distinct2xxOps: number }[]
        errors: { engineId: string; target: string; error: string }[]
        smokePreflight: { engineId: string; ok: boolean; failedChecks: string[] }[]
      },
    }
  }

  it('stops an unhealthy engine before burning later targets while healthy engines proceed', async () => {
    const { code, doc } = await race([])
    assert.equal(code, 0)
    assert.equal(runs.dead, 1, 'only the preflight micro-run touched the dead engine')
    assert.equal(runs.alive, 4, 'healthy engine ran its preflight plus every target')
    const dead = doc.smokePreflight.find(p => p.engineId === 'arena-smoke-dead')
    assert.equal(dead?.ok, false)
    assert.ok(dead?.failedChecks.includes('process_clean_exit'))
    assert.equal(doc.smokePreflight.find(p => p.engineId === 'arena-smoke-alive')?.ok, true)
    const deadErrors = doc.errors.filter(e => e.engineId === 'arena-smoke-dead')
    assert.deepEqual(
      deadErrors.map(e => e.target),
      ['app1', 'app2', 'app3'],
    )
    assert.ok(deadErrors.every(e => e.error.startsWith('SMOKE_PREFLIGHT_FAIL')))
    assert.ok(doc.errors.every(e => e.engineId === 'arena-smoke-dead'))
    const aliveRows = doc.results.filter(r => r.engineId === 'arena-smoke-alive')
    assert.deepEqual(
      aliveRows.map(r => r.distinct2xxOps),
      [1, 1, 1],
    )
  })

  it('--skip-smoke runs every cell of the unhealthy engine (debug escape hatch)', async () => {
    const { doc } = await race(['--skip-smoke'])
    assert.equal(runs.dead, 3)
    assert.equal(runs.alive, 3)
    assert.deepEqual(doc.smokePreflight, [])
  })
})
