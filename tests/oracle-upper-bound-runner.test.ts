/**
 * Oracle Upper-Bound runner contract (`$0` LLM, hermetic, 127.0.0.1 only).
 *
 *   1. Catalog shape: the 15-case warm-farm pilot spans all 8 apps, every clean twin mirrors a vuln spec, and turn
 *      scripts are deterministic, structural, and credential-free.
 *   2. End to end: `--mode loopback` drives the REAL `Execution` + untouched confirmation kernel through a real
 *      `SynthLlmServer` and must report `verifierCeilingPct === 100` with `cleanTwinFp === 0`.
 *   3. Farm mode with a missing farm dir reports structured `skipped` cases (never kernel rejections).
 *   4. Farm specs are calibrated to the real warm-farm seeds (`foundry/scripts/oss-dogfood/targets/*.sh`): real
 *      routes / protocols, seeded tenant ids from `personaSeed`, per-surface credential headers, and Mode-D
 *      `ctx.prove.*` traces.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  ALL_UPPER_BOUND_CASES,
  EXTENDED_CASES,
  LOOPBACK_CASES,
  PILOT_CASES,
  SANDBOX_TRACE_MODES,
  selectUpperBoundCases,
  type UpperBoundCaseSpec,
  type UpperBoundRuntime,
} from '../scripts/lib/upper-bound-cases.ts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  aggregateUpperBound,
  main,
  parseFarmPersonas,
  projectPersonaCredential,
  resolveRoles,
  scoreUpperBoundRun,
  UPPER_BOUND_SCORECARD_FORMAT,
  type UpperBoundScorecard,
} from '../scripts/oracle-upper-bound.ts'

const PILOT_APPS = [
  'chatwoot',
  'directus',
  'documenso',
  'formbricks',
  'grafana',
  'label-studio',
  'twenty',
  'xwiki',
]

const RT: UpperBoundRuntime = {
  origins: ['http://127.0.0.1:1'],
  roles: { victim: 'org_a_owner', peer: 'org_a_member', outsider: 'org_b_owner' },
  seed: {},
}

test('pilot catalog: 15 farm cases across all 8 warm-farm apps with mirrored clean twins', () => {
  assert.equal(PILOT_CASES.length, 15)
  assert.deepEqual([...new Set(PILOT_CASES.map(c => c.app))].sort(), PILOT_APPS)
  const ids = ALL_UPPER_BOUND_CASES.map(c => c.id)
  assert.equal(new Set(ids).size, ids.length, 'case ids are unique')
  for (const c of PILOT_CASES) {
    assert.equal(c.target, 'farm')
    assert.equal(c.expectedConfirmed, c.variant === 'vuln')
    if (c.variant !== 'clean') continue
    const twin = PILOT_CASES.find(v => v.id === c.id.replace(/-clean$/, '-vuln'))
    assert.ok(twin, `${c.id} mirrors a vuln spec`)
    assert.deepEqual(c.turns(RT), twin.turns(RT))
  }
  assert.ok(PILOT_CASES.some(c => c.variant === 'clean'))
})

test('turn scripts are deterministic, end in verify_finding, and never carry persona secrets', () => {
  const secret = 'ubtok_never_in_turn_scripts'
  for (const c of ALL_UPPER_BOUND_CASES) {
    const a = c.turns(RT)
    assert.deepEqual(a, c.turns(RT), `${c.id} deterministic`)
    assert.ok(a.length > 0)
    assert.equal(a.at(-1)!.tool, 'verify_finding', `${c.id} ends with a kernel verdict request`)
    assert.ok(!JSON.stringify(a).includes(secret))
  }
})

test('case selection narrows by target, app, and case id', () => {
  assert.deepEqual(selectUpperBoundCases({ target: 'loopback' }), [...LOOPBACK_CASES])
  assert.equal(selectUpperBoundCases({ target: 'farm', pilotOnly: true }).length, 15)
  assert.ok(selectUpperBoundCases({ target: 'farm' }).length > 15)
  assert.ok(
    selectUpperBoundCases({ target: 'farm', app: 'grafana' }).every(c => c.app === 'grafana'),
  )
  assert.equal(
    selectUpperBoundCases({ target: 'farm', caseId: 'grafana-teams-cross-org-read-clean' }).length,
    1,
  )
})

test('farm personas parse structurally and resolve victim / peer / outsider roles', () => {
  const personas = parseFarmPersonas({
    personas: {
      org_a_member: { secret: 's1', authKind: 'bearer', tenantRef: 'a', privilege: 'member' },
      org_a_owner: { secret: 's2', authKind: 'cookie', tenantRef: 'a', privilege: 'owner' },
      org_b_owner: {
        secret: 's3',
        authKind: 'header',
        headerName: 'x-api-key',
        tenantRef: 'b',
        privilege: 'owner',
      },
    },
  })
  assert.deepEqual(resolveRoles(personas), {
    victim: 'org_a_owner',
    peer: 'org_a_member',
    outsider: 'org_b_owner',
  })
  assert.throws(
    () => parseFarmPersonas({ personas: { x: { authKind: 'bearer' } } }),
    /missing secret/,
  )
})

test('persona extra headers stay in-process and project into a per-surface header credential', () => {
  const [p] = parseFarmPersonas({
    personas: {
      org_a_owner: {
        secret: 'cookie-s',
        authKind: 'cookie',
        tenantRef: 'a',
        privilege: 'owner',
        headers: { 'X-Api-Key': 'key-s', bogus: 7 },
      },
    },
  })
  assert.deepEqual(p!.extraHeaders, { 'X-Api-Key': 'key-s' })
  assert.equal(projectPersonaCredential(p!, undefined), p)
  assert.equal(projectPersonaCredential(p!, 'authorization'), p, 'absent header: persona unchanged')
  const projected = projectPersonaCredential(p!, 'x-api-key')
  assert.equal(projected.authKind, 'header')
  assert.equal(projected.headerName, 'X-Api-Key')
  assert.equal(projected.secret, 'key-s')
  assert.equal('extraHeaders' in projected, false)
})

const SEEDED_RT: UpperBoundRuntime = {
  ...RT,
  seed: {
    private_seed_team: { id: 41 },
    private_seed_survey: { id: 'svy41' },
    private_seed_object: { collection: 'kovo_records', id: 42, space: 'OrgA', page: 'Canary' },
  },
}

const flat = (c: UpperBoundCaseSpec, rt = RT): string => JSON.stringify(c.turns(rt))
const pilot = (id: string): UpperBoundCaseSpec => {
  const c = PILOT_CASES.find(p => p.id === id)
  assert.ok(c, id)
  return c
}

test('farm specs target the real warm-farm routes, protocols, and seeded tenant objects', () => {
  const grafana = pilot('grafana-teams-cross-org-read-vuln')
  const g = grafana.turns(RT)
  assert.equal(grafana.mode, 'A')
  assert.equal(g[0]!.args.path, '/api/teams/search')
  assert.equal(g[0]!.args.principalId, 'org_a_owner', 'victim baseline read comes first')
  assert.equal(g[0]!.args.arm, 'setup')
  assert.match(String((g[0]!.args.query as Record<string, string>).query), /^kovo-team-org-a/)
  assert.equal(g[2]!.args.principalId, 'org_b_owner')
  assert.match(String(g[2]!.args.path), /^\/api\/teams\/<capture:0:teams\.0\.id>$/)
  assert.equal(g.at(-1)!.args.oracle, 'tenancy_canary')

  const metadata = pilot('twenty-metadata-app-registration-isolation-vuln')
  assert.ok(flat(metadata).includes('findApplicationRegistrationByUniversalIdentifier'))
  assert.ok(
    metadata
      .turns(RT)
      .slice(0, -1)
      .every(s => s.args.path === '/metadata'),
  )
  assert.ok(flat(pilot('twenty-graphql-cross-workspace-read-vuln')).includes('"/graphql"'))

  const fb = pilot('formbricks-responses-secondary-fk-vuln')
  assert.equal(fb.credentialHeader, 'x-api-key')
  assert.equal(fb.oracleFamily, 'tenancy_secondary_fk')
  assert.ok(flat(fb, SEEDED_RT).includes('/api/v1/management/surveys/svy41'), 'seeded survey id')
  for (const c of PILOT_CASES.concat(EXTENDED_CASES).filter(x => x.app === 'formbricks'))
    if (c.protocol === 'rest') assert.equal(c.credentialHeader, 'x-api-key', c.id)
  const fbRoutes = EXTENDED_CASES.filter(c => c.app === 'formbricks').map(c => flat(c))
  assert.ok(fbRoutes.some(t => t.includes('/api/v2/management/webhooks')))
  assert.ok(fbRoutes.some(t => t.includes('/api/v1/management/action-classes')))

  const folder = pilot('documenso-trpc-folder-read-vuln')
  assert.equal(folder.protocol, 'trpc')
  assert.ok(flat(folder).includes('/api/trpc/folder.getFolders'))
  assert.ok(flat(folder).includes('\\"json\\"'), 'tRPC JSON input envelope')
  const stepUp = pilot('documenso-step-up-vuln')
  assert.equal(stepUp.oracleFamily, 'step_up_bypass')
  const mutation = stepUp.turns(RT).find(s => s.args.method === 'POST')!
  assert.deepEqual((mutation.args.headers as Record<string, string>).origin, '<origin:0>')
  assert.ok(
    EXTENDED_CASES.some(c => flat(c).includes('/api/trpc/template.findTemplates')),
    'template tRPC read in the extended catalog',
  )

  assert.ok(
    flat(pilot('xwiki-cross-space-page-read-vuln'), SEEDED_RT).includes(
      '/spaces/OrgA/pages/Canary',
    ),
  )
  assert.equal(pilot('xwiki-cross-space-page-read-vuln').credentialHeader, 'authorization')
  assert.ok(
    flat(pilot('label-studio-cross-org-project-read-vuln'), SEEDED_RT).includes('/api/projects/42'),
  )
  assert.ok(
    flat(pilot('chatwoot-cross-account-conversation-read-vuln')).includes('/api/v1/accounts/'),
  )
})

test('Mode-D cases ride the unified ctx.prove.* RPC path as pure script traces', () => {
  const modeD = ALL_UPPER_BOUND_CASES.filter(c => c.mode === 'D')
  assert.ok(modeD.length >= 2, 'at least 2 Mode-D cases')
  assert.ok(
    modeD.some(c => c.variant === 'clean'),
    'Mode-D clean twin (0 FP bar)',
  )
  assert.ok(PILOT_CASES.some(c => c.mode === 'D'))
  for (const c of modeD) {
    assert.ok(SANDBOX_TRACE_MODES.has(c.mode))
    const [verdict, ...rest] = c.turns(SEEDED_RT)
    assert.equal(rest.length, 0, c.id)
    assert.equal(verdict!.tool, 'verify_finding')
    assert.deepEqual(Object.keys(verdict!.args).sort(), ['script', 'title'], 'one trace mode only')
    const script = String(verdict!.args.script)
    assert.match(script, /export default async function verify\(ctx\)/)
    assert.match(script, /await ctx\.prove\.(isolation|headerContract)\(/)
    assert.ok(!script.includes('ctx.http.send'), 'host-settled proof calls only')
  }
  assert.ok(
    flat(pilot('directus-prove-isolation-vuln'), SEEDED_RT).includes('/items/kovo_records/42'),
  )
})

test('aggregate: verifier ceiling over vuln cases, clean-twin FP counted, skipped excluded', () => {
  const base = { outcome: 'ran' as const }
  const agg = aggregateUpperBound([
    { ...base, expectedConfirmed: true, confirmed: true, passed: true },
    { ...base, expectedConfirmed: true, confirmed: false, passed: false },
    { ...base, expectedConfirmed: false, confirmed: true, passed: false },
    { outcome: 'skipped' as const, expectedConfirmed: true, confirmed: false, passed: false },
  ] as unknown as Parameters<typeof aggregateUpperBound>[0])
  assert.deepEqual(agg, {
    verifierCeilingPct: 50,
    cleanTwinFp: 1,
    totalCases: 3,
    passed: 1,
    failed: 2,
    skipped: 1,
  })
})

test('scoring fails closed: non-complete or zero-verdict clean twins never claim 0 FP', () => {
  const run = (
    status: string,
    confirmed: number,
    verifyConfirmations: number,
    verifyRejections: number,
  ) => ({
    status,
    confirmed,
    verifyConfirmations,
    verifyRejections,
  })
  // Judged clean twin: passes.
  assert.deepEqual(scoreUpperBoundRun(false, run('complete', 0, 0, 1)), {
    confirmed: false,
    passed: true,
  })
  // Inert clean twin (kernel never judged it): fails closed.
  assert.equal(scoreUpperBoundRun(false, run('complete', 0, 0, 0)).passed, false)
  // Timed-out / errored / stopped / paused clean twins: fail closed even with rejections.
  for (const status of ['failed', 'stopped', 'budget_paused', 'running', 'timeout'])
    assert.equal(scoreUpperBoundRun(false, run(status, 0, 0, 3)).passed, false, status)
  // Confirmed clean twin is a FP.
  assert.deepEqual(scoreUpperBoundRun(false, run('complete', 0, 1, 2)), {
    confirmed: true,
    passed: false,
  })
  // Vuln cases: need complete + confirmed.
  assert.equal(scoreUpperBoundRun(true, run('complete', 1, 1, 0)).passed, true)
  assert.equal(scoreUpperBoundRun(true, run('failed', 1, 1, 0)).passed, false)
  assert.equal(scoreUpperBoundRun(true, run('complete', 0, 0, 1)).passed, false)
})

test('loopback mode: real Execution + kernel reach a 100% verifier ceiling at 0 clean-twin FP', async () => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-test-'))
  try {
    const out = join(dir, 'scorecard.json')
    let stdout = ''
    const code = await main(
      ['--mode', 'loopback', '--pilot', '--out', out],
      l => void (stdout += l),
    )
    const card = JSON.parse(readFileSync(out, 'utf8')) as UpperBoundScorecard
    assert.deepEqual(JSON.parse(stdout), card)
    assert.equal(card.format, UPPER_BOUND_SCORECARD_FORMAT)
    assert.equal(card.targetMode, 'loopback')
    assert.equal(card.aggregate.verifierCeilingPct, 100)
    assert.equal(card.aggregate.cleanTwinFp, 0)
    assert.equal(card.aggregate.skipped, 0)
    assert.equal(card.aggregate.failed, 0)
    assert.equal(card.cases.length, LOOPBACK_CASES.length)
    for (const c of card.cases) {
      assert.equal(c.outcome, 'ran')
      assert.equal(c.confirmed, c.expectedConfirmed, c.id)
      if (c.variant === 'clean')
        assert.ok(c.verifyRejections > 0, `${c.id} was judged by the kernel`)
    }
    assert.ok(!stdout.includes('ubtok_'), 'scorecard is secret-free')
    assert.equal(code, 0)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('farm mode without farm state reports structured skips, and usage errors exit 2', async () => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-farm-'))
  try {
    let stdout = ''
    const code = await main(['--farm-dir', dir, '--app', 'grafana'], l => void (stdout += l))
    const card = JSON.parse(stdout) as UpperBoundScorecard
    assert.ok(card.cases.length >= 2)
    for (const c of card.cases) {
      const sandbox = SANDBOX_TRACE_MODES.has(c.mode)
      assert.equal(c.outcome, 'skipped', c.id)
      assert.equal(c.skipReason, sandbox ? 'sandbox_backend_required' : 'farm_state_missing', c.id)
    }
    assert.ok(card.cases.some(c => c.skipReason === 'farm_state_missing'))
    assert.equal(card.aggregate.totalCases, 0)
    assert.equal(code, 0)
    assert.equal(await main(['--mode', 'bogus'], () => undefined), 2)
    assert.equal(await main([], () => undefined), 2)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
