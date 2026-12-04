/**
 * v11 Stage-Ablation seed surface (`kovo scan --seed-surface <json>` / `--seed-surface-only`).
 *
 * Dev-only fast loop: seed 1-5 specific routes into the Lead Market at T=0 and (with `--seed-surface-only`) run ONLY
 * those leads through live probing + verification, skipping the white-box pre-pass, matrix sweep, browser crawl, and the
 * background multi-lens hunters. Seeds are discovery HINTS: they never confirm anything on their own — every confirmed
 * finding still needs the run's verifier verdict (clean twin => 0 confirmed).
 *
 * Hermetic: temp files + temp SQLite, `Execution.prototype.start` patched for the CLI cases, scripted turn drivers and
 * in-memory transports for the engine cases.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { loadSeedSurfaceFile, parseCliArgs, runCli } from '../scripts/cli.ts'
import {
  armedRunSeedSurface, armRunSeedSurface, disarmRunSeedSurface, maybeRunV9Option7Engine, MAX_SEED_SURFACE_LEADS, parseSeedSurfaceLeads,
  type InvestigatorAction, type Option7TurnRequest, type SeedSurfaceConfig, type V9Option7ExecutionSeam,
} from '../src/server/engine/index.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { Execution } from '../src/server/execution.ts'
import type { Store } from '../src/server/store.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4733'
const SEED_PATH = '/api/trpc/organisation.member.invite.find'
const SEED = [{ method: 'get', path: SEED_PATH, opId: 'organisation.member.invite.find', vulnClass: 'Intra_Tenant_RBAC_BFLA', notes: 'member reads owner-only invites' }]

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Run `runCli` with captured stderr (the CLI reports validation errors there). */
async function runCliCaptured(argv: string[]): Promise<{ code: number; stderr: string }> {
  const orig = console.error
  let stderr = ''
  console.error = (...args: unknown[]) => { stderr += `${args.map(String).join(' ')}\n` }
  try { return { code: await runCli(argv), stderr } } finally { console.error = orig }
}

// ---- CLI parsing + fail-fast validation ---------------------------------------------------------------------------

test('cli: --seed-surface / --seed-surface-only parse; invalid combinations fail at parse time', () => {
  const opts = parseCliArgs(['scan', '--origin', ORIGIN, '--seed-surface', 'seeds.json', '--seed-surface-only'])
  assert.ok(opts.seedSurfacePath?.endsWith('seeds.json'))
  assert.equal(opts.seedSurfaceOnly, true)
  assert.equal(parseCliArgs(['--origin', ORIGIN]).seedSurfaceOnly, false, 'default OFF')
  assert.throws(() => parseCliArgs(['--origin', ORIGIN, '--seed-surface-only']), /--seed-surface-only requires --seed-surface/)
  assert.throws(() => parseCliArgs(['--origin', ORIGIN, '--seed-surface', 'x.json', '--no-llm']), /cannot be combined with --no-llm/)
  assert.throws(() => parseCliArgs(['--origin', ORIGIN, '--seed-surface']), /Missing value for --seed-surface/)
})

test('cli: missing / malformed / invalid seed files exit non-zero BEFORE any SQLite or engine work', async (t) => {
  const dir = tempDir(t, 'kovo-seed-cli-')
  const write = (name: string, body: string): string => { const p = join(dir, name); writeFileSync(p, body); return p }
  const cases: Array<[string, string, RegExp]> = [
    ['missing', join(dir, 'nope.json'), /Invalid --seed-surface .*ENOENT/],
    ['directory', dir, /not a regular file/],
    ['malformed', write('bad.json', '[{"method":"GET",'), /malformed JSON/],
    ['not-array', write('obj.json', JSON.stringify(SEED[0])), /must be a JSON array/],
    ['unknown-key', write('typo.json', JSON.stringify([{ method: 'GET', pathTemplate: '/x', vulnClass: 'bola' }])), /unknown key\(s\) pathTemplate/],
    ['protocol-relative', write('pr.json', JSON.stringify([{ method: 'GET', path: '//evil.example/x', vulnClass: 'bola' }])), /origin-relative path/],
    ['foreign-origin', write('fo.json', JSON.stringify([{ ...SEED[0], origin: 'https://not-approved.example' }])), /not an approved --origin/],
    ['oversized', write('big.json', `[${' '.repeat(70 * 1024)}]`), /exceeds 65536 bytes/],
  ]
  for (const [label, path, expected] of cases) {
    const outputDir = join(dir, `out-${label}`)
    const { code, stderr } = await runCliCaptured(['--local-lab', '--origin', ORIGIN, '--seed-surface', path, '--output-dir', outputDir])
    assert.equal(code, 1, `${label}: invalid arguments exit 1 (exit 2 is reserved for confirmed findings >= --fail-on)`)
    assert.match(stderr, expected, `${label}: ${stderr}`)
    assert.equal(existsSync(join(outputDir, 'data')), false, `${label}: fail-fast before the SQLite store is created`)
  }
  const noTarget = await runCliCaptured(['--repo', dir, '--seed-surface', write('ok.json', JSON.stringify(SEED))])
  assert.equal(noTarget.code, 1)
  assert.match(noTarget.stderr, /needs a live target/)
})

test('cli: a valid seed surface is armed for the run before Execution starts, disarmed after, and flagged in summary.json', async (t) => {
  const dir = tempDir(t, 'kovo-seed-cli-ok-')
  const seedFile = join(dir, 'seeds.json')
  writeFileSync(seedFile, JSON.stringify(SEED))
  const outputDir = join(dir, 'out')
  const proto = Execution.prototype as unknown as { start: () => void }
  const originalStart = proto.start
  const captured: { armed: SeedSurfaceConfig | null; runId: string } = { armed: null, runId: '' }
  proto.start = function patchedStart(this: { storage: Store }) {
    const [run] = this.storage.runnable()
    captured.runId = run!.id
    captured.armed = armedRunSeedSurface(captured.runId)
    this.storage.updateRun(captured.runId, { status: 'complete' })
  }
  try {
    const { code } = await runCliCaptured(['--local-lab', '--origin', ORIGIN, '--seed-surface', seedFile, '--seed-surface-only', '--timeout-sec', '5', '--output-dir', outputDir])
    assert.equal(code, 0)
  } finally { proto.start = originalStart }
  const armed = captured.armed
  assert.ok(armed, 'seed surface armed for the run at T=0 (before Execution.start)')
  assert.equal(armed.only, true)
  assert.deepEqual(armed.leads.map(l => [l.method, l.path, l.vulnClass, l.opId]), [['GET', SEED_PATH, 'intra_tenant_rbac_bfla', 'organisation.member.invite.find']])
  assert.equal(armedRunSeedSurface(captured.runId), null, 'disarmed when runCli returns (no cross-run leak)')
  const summary = JSON.parse(readFileSync(join(outputDir, 'summary.json'), 'utf8')) as Record<string, unknown>
  assert.deepEqual(summary.seedSurface, { leads: 1, only: true }, 'ablation runs are labelled, never mistaken for a full scan')
})

test('validator: strict, fail-closed lead schema', () => {
  const [lead] = parseSeedSurfaceLeads([{ method: 'post', path: '/api/members/{id}', vulnClass: 'BOLA', origin: 'HTTP://127.0.0.1:4733/' }])
  assert.deepEqual(lead, { method: 'POST', path: '/api/members/{id}', vulnClass: 'bola', origin: 'http://127.0.0.1:4733' })
  const bad: Array<[unknown, RegExp]> = [
    [[], /1\.\.32 leads/],
    [Array.from({ length: MAX_SEED_SURFACE_LEADS + 1 }, () => SEED[0]), /1\.\.32 leads/],
    [[null], /must be an object/],
    [[{ method: 'TRACE', path: '/x', vulnClass: 'bola' }], /unsupported method/],
    [[{ method: 'GET', path: 'http://evil.example/x', vulnClass: 'bola' }], /origin-relative path/],
    [[{ method: 'GET', path: '/a/../admin', vulnClass: 'bola' }], /dot segments/],
    [[{ method: 'GET', path: '/x?debug=1', vulnClass: 'bola' }], /origin-relative path/],
    [[{ method: 'GET', path: '/x y', vulnClass: 'bola' }], /origin-relative path/],
    [[{ method: 'GET', path: '/x', vulnClass: 'not a class' }], /snake_case/],
    [[{ method: 'GET', path: '/x', vulnClass: 'bola', origin: 'https://h.example/path' }], /bare http\(s\) origin/],
    [[{ method: 'GET', path: '/x', vulnClass: 'bola', origin: 'file:///etc' }], /bare http\(s\) origin/],
    [[{ method: 'GET', path: '/x', vulnClass: 'bola', notes: 'n'.repeat(501) }], /exceeds 500/],
  ]
  for (const [raw, expected] of bad) assert.throws(() => parseSeedSurfaceLeads(raw), expected, JSON.stringify(raw).slice(0, 80))
  // armRunSeedSurface re-validates: an in-process caller cannot smuggle an unchecked lead past the CLI validator.
  assert.throws(() => armRunSeedSurface('run_smuggle', { leads: [{ method: 'GET', path: '//evil.example', vulnClass: 'bola' }], only: true }), /origin-relative path/)
  assert.equal(armedRunSeedSurface('run_smuggle'), null)
})

test('loader: lead origins must match an approved --origin (trailing slash / case-insensitive)', (t) => {
  const file = join(tempDir(t, 'kovo-seed-load-'), 'seeds.json')
  writeFileSync(file, JSON.stringify([{ ...SEED[0], origin: ORIGIN }]))
  assert.equal(loadSeedSurfaceFile(file, [`${ORIGIN.toUpperCase().replace('HTTP', 'http')}/`])[0]?.origin, ORIGIN)
  assert.throws(() => loadSeedSurfaceFile(file, ['http://127.0.0.1:9']), /not an approved --origin/)
})

// ---- Engine: Lead Market at T=0, seed-only skips background hunters, kernel verdict still required -----------------

const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
]
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['bearer'],
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const BASE_ROUTES = [route('GET', '/api/projects/{id}'), route('POST', '/api/projects')]
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction
const isHunter = (req: Option7TurnRequest): boolean => req.asset.assetId.startsWith('asset_hunter_')
const OWNER_ONLY_CANARY = 'invite_owner_only_7f3a'

/** Tiny repo so the white-box pre-pass WOULD run (proves `--seed-surface-only` skips it). */
function buildRepo(t: TestContext): string {
  const root = tempDir(t, 'kovo-seed-repo-')
  const put = (rel: string, content: string): void => { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), content) }
  mkdirSync(join(root, '.git'))
  put('package.json', JSON.stringify({ name: 'app', dependencies: { express: '4.21.2' } }))
  put('src/server.ts', [
    "import express from 'express'",
    'const app = express()',
    "app.get('/api/projects/:id', (_req: any, res: any) => res.json({}))",
    "app.post('/api/projects', (_req: any, res: any) => res.json({}))",
    "app.get('/api/reports/export', (_req: any, res: any) => res.json([]))",
    'app.listen(3000)',
  ].join('\n'))
  return root
}

interface RunCapture {
  readonly events: Array<{ kind: string; detail?: Record<string, unknown> }>
  readonly wire: string[]
  readonly hunterTurnsSeenByDriver: () => number
  readonly firstInvestigatorRoutes: () => readonly string[] | null
  readonly verifierCalls: () => number
  readonly verifyChainResults: readonly Record<string, unknown>[]
  readonly ok: boolean
  readonly confirmed: number
}

/**
 * One engine run on a scripted target. The investigator (primed by the seed) always CLAIMS the leak; whether anything is
 * confirmed is decided only by the verifier, which replays the claim through the transport (clean twin: a properly scoped
 * 2xx with no owner-only canary, so the claim clears the host preflight and the verifier itself must reject it).
 */
async function runSeededEngine(t: TestContext, runId: string, opts: { only: boolean; vulnerable: boolean }): Promise<RunCapture> {
  const events: RunCapture['events'] = [], wire: string[] = []
  let hunterTurns = 0, verifierCalls = 0, confirmed = 0, firstRoutes: readonly string[] | null = null
  const verifyChainResults: Record<string, unknown>[] = []
  const target = async (req: { method: string; path: string }) => {
    wire.push(`${req.method} ${req.path}`)
    const leak = opts.vulnerable && req.path.startsWith(SEED_PATH)
    return { status: 200, exchangeId: `ex_${wire.length}`, bodyText: JSON.stringify({ result: { data: leak ? [{ id: 'inv_1', token: OWNER_ONLY_CANARY }] : [] } }) }
  }
  armRunSeedSurface(runId, { leads: parseSeedSurfaceLeads(SEED), only: opts.only })
  t.after(() => disarmRunSeedSurface(runId))
  const seam: V9Option7ExecutionSeam = {
    storage: {
      event: (_r, kind, _m, detail) => { events.push({ kind, ...(detail ? { detail } : {}) }) },
      listEndpoints: () => [],
      run: id => ({ id, approvedPersonaIds: PRINCIPALS.map(p => p.id) }),
    },
    v9RepoDir: buildRepo(t),
    routes: BASE_ROUTES,
    principals: PRINCIPALS,
    allowedOrigins: [ORIGIN],
    leadMarketEnabled: true,
    matrixSweepEnabled: true,
    maxTurnsPerBranch: 4,
    v9Transport: target,
    v9Verifier: async ({ replay }) => {
      verifierCalls += 1
      const res = await replay({ origin: ORIGIN, method: 'GET', path: SEED_PATH, headers: {}, principalId: 'org_a_member' })
      const verified = res.status === 200 && String(res.bodyText).includes(OWNER_ONLY_CANARY)
      return { verified, reason: verified ? 'member read owner-only invite canary' : 'control denied / no canary' }
    },
    v9TurnDriver: async req => {
      if (isHunter(req)) { hunterTurns += 1; return [act({ tool: 'complete', summary: 'lens exhausted' })] }
      firstRoutes ??= req.asset.routes.map(r => `${r.method} ${r.pathTemplate}`)
      const last = [...req.messages].reverse().find(m => m.role === 'tool')
      const prior = last ? (JSON.parse(last.content) as Record<string, unknown>) : null
      if (req.turn === 3 && prior) verifyChainResults.push(prior)
      if (req.turn === 1) return [act({ tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'GET', path: SEED_PATH })]
      if (req.turn === 2 && typeof prior?.exchangeId === 'string') {
        return [act({ tool: 'verify_chain', terminalExchangeId: prior.exchangeId, invariant: 'privilege_boundary', hypothesis: 'member reads owner-only invites (seeded hint)' })]
      }
      return [act({ tool: 'complete', summary: 'done' })]
    },
    onComplete: result => { confirmed = result.confirmedFindings.length },
  }
  const ok = await maybeRunV9Option7Engine(seam, { id: runId })
  return {
    events, wire, hunterTurnsSeenByDriver: () => hunterTurns, firstInvestigatorRoutes: () => firstRoutes, verifierCalls: () => verifierCalls, verifyChainResults,
    ok: ok === true, confirmed,
  }
}

test('engine: --seed-surface-only runs ONLY the seeded lead (T=0 Lead Market, no pre-pass/matrix/hunters) and still needs a verifier verdict', async (t) => {
  const started = Date.now()
  const vuln = await runSeededEngine(t, 'run_seed_only_vuln', { only: true, vulnerable: true })
  const elapsed = Date.now() - started
  assert.equal(vuln.ok, true)
  assert.ok(elapsed < 20_000, `seed-only loop settles fast (${elapsed}ms)`)
  const applied = vuln.events.find(e => e.kind === 'v11.seed_surface.applied')?.detail
  assert.deepEqual(applied && { only: applied.only, seeded: applied.seeded, routesAdded: applied.routesAdded, operations: applied.operations },
    { only: true, seeded: 1, routesAdded: 1, operations: [`GET ${SEED_PATH}`] })
  assert.equal(vuln.hunterTurnsSeenByDriver(), 0, 'background hunters never reach the LLM driver')
  assert.ok(Number(vuln.events.find(e => e.kind === 'v11.seed_surface.finished')?.detail?.gatedHunterTurns) >= 1, 'gated hunter turns are counted')
  assert.equal(vuln.events.some(e => e.kind === 'v9.option7.wb_plan'), false, 'no white-box pre-pass')
  const completed = vuln.events.find(e => e.kind === 'v9.option7.completed')?.detail
  assert.ok(completed, 'engine completed')
  assert.equal(completed.matrixSweep, undefined, 'no matrix sweep')
  assert.equal(vuln.events.some(e => e.kind === 'world_builder'), false, 'no Stage 0.5 World Builder (default-ON elsewhere)')
  assert.deepEqual(vuln.firstInvestigatorRoutes(), [`GET ${SEED_PATH}`], 'the first investigator turn is the seeded lead (Lead Market T=0)')
  assert.ok(vuln.wire.length > 0 && vuln.wire.every(w => w.startsWith(`GET ${SEED_PATH}`)), `only the seeded surface is probed: ${vuln.wire.join(' | ')}`)
  assert.ok(vuln.verifierCalls() >= 1, 'the claim went through the verifier')
  assert.ok(vuln.verifyChainResults.some(r => r.verified === true), JSON.stringify(vuln.verifyChainResults).slice(0, 300))
  assert.ok(vuln.confirmed >= 1, 'vulnerable twin: the verifier confirms the seeded lead')

  // Clean twin: identical seed + identical claiming investigator, but the target denies the member => 0 confirmed.
  const clean = await runSeededEngine(t, 'run_seed_only_clean', { only: true, vulnerable: false })
  assert.equal(clean.ok, true)
  assert.ok(clean.verifyChainResults.length >= 1, 'the seeded claim was submitted')
  assert.ok(clean.verifierCalls() >= 1, 'the seeded claim reached the verifier (not short-circuited by the seed)')
  assert.ok(clean.verifyChainResults.every(r => r.verified === false), `verifier rejected every claim: ${JSON.stringify(clean.verifyChainResults).slice(0, 300)}`)
  assert.equal(clean.confirmed, 0, 'clean twin: 0 FP (a seed is a hint, never proof)')
})

test('engine: --seed-surface without -only keeps full discovery (hunters + matrix sweep) and adds the seeded lead at T=0', async (t) => {
  const full = await runSeededEngine(t, 'run_seed_full', { only: false, vulnerable: false })
  assert.equal(full.ok, true)
  const applied = full.events.find(e => e.kind === 'v11.seed_surface.applied')?.detail
  assert.equal(applied?.only, false)
  assert.equal(applied?.routesAdded, 1, 'the seeded route is registered beside the discovered surface')
  assert.ok(full.hunterTurnsSeenByDriver() >= 1, 'background hunters still run')
  assert.ok(full.events.some(e => e.kind === 'v9.option7.wb_plan'), 'white-box pre-pass still runs')
  assert.equal(full.events.some(e => e.kind === 'v11.seed_surface.finished'), false)
  assert.ok(full.wire.some(w => w.startsWith(`GET ${SEED_PATH}`)), 'the seeded lead is probed')
  assert.equal(full.confirmed, 0, 'clean twin: 0 FP')

  // Unseeded runs are byte-identical in shape: no seed events at all.
  const events: Array<{ kind: string }> = []
  await maybeRunV9Option7Engine({
    storage: { event: (_r, kind) => { events.push({ kind }) }, listEndpoints: () => [], run: id => ({ id, approvedPersonaIds: [] }) },
    routes: BASE_ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], leadMarketEnabled: true, matrixSweepEnabled: false,
    v9Transport: async () => ({ status: 200, exchangeId: 'ex', bodyText: '{}' }), v9Verifier: async () => ({ verified: false, reason: 'n/a' }),
    v9TurnDriver: async () => [act({ tool: 'complete', summary: 'n/a' })],
  }, { id: 'run_unseeded' })
  assert.equal(events.some(e => e.kind.startsWith('v11.seed_surface')), false)
})

test('engine: seeds naming an unapproved origin are dropped fail-closed (never probed)', async (t) => {
  const runId = 'run_seed_foreign'
  armRunSeedSurface(runId, { leads: [{ method: 'GET', path: '/x', vulnClass: 'bola', origin: 'https://not-approved.example' }], only: true })
  t.after(() => disarmRunSeedSurface(runId))
  const events: Array<{ kind: string; detail?: Record<string, unknown> }> = [], wire: string[] = []
  await maybeRunV9Option7Engine({
    storage: { event: (_r, kind, _m, detail) => { events.push({ kind, ...(detail ? { detail } : {}) }) }, listEndpoints: () => [], run: id => ({ id, approvedPersonaIds: [] }) },
    routes: BASE_ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], leadMarketEnabled: true,
    v9Transport: async req => { wire.push(`${req.origin}${req.path}`); return { status: 200, exchangeId: 'ex', bodyText: '{}' } },
    v9Verifier: async () => ({ verified: false, reason: 'n/a' }),
    v9TurnDriver: async () => [act({ tool: 'complete', summary: 'n/a' })],
  }, { id: runId })
  const applied = events.find(e => e.kind === 'v11.seed_surface.applied')?.detail
  assert.equal(applied?.seeded, 0)
  assert.deepEqual(applied?.dropped, [{ index: 0, reason: 'origin_not_approved' }])
  assert.equal(wire.some(w => w.includes('not-approved')), false)
})
