/**
 * Oracle Upper-Bound runner contract (`$0` LLM, hermetic, 127.0.0.1 only).
 *
 *   1. Catalog shape: the 14-case warm-farm pilot spans all 8 apps, every clean twin mirrors a vuln spec (or is a
 *      live-verified clean-only control), and turn
 *      scripts are deterministic, structural, and credential-free.
 *   2. End to end: `--mode loopback` drives the REAL `Execution` + untouched confirmation kernel through a real
 *      `SynthLlmServer` and must report `verifierCeilingPct === 100` with `cleanTwinFp === 0`.
 *   3. Farm mode with a missing farm dir reports structured `skipped` cases (never kernel rejections).
 *   4. Farm specs are calibrated to the real warm-farm seeds (`foundry/scripts/oss-dogfood/targets/*.sh`): real
 *      routes / protocols, seeded tenant ids from `personaSeed`, per-surface credential headers, and Mode-D
 *      `ctx.prove.*` traces.
 *   5. Persona tenancy survives the runner -> harness -> `setupApprovedRun` seam: `tenantRef` / `privilege` are
 *      persisted on the run's `Store` persona rows (empty tenants collapse witness planning to `no_victim_setup`).
 */
import assert from 'node:assert/strict'
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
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
  attachWhiteboxRepo,
  toApprovedRunPersona,
} from '../scripts/lib/synth-llm/execution-harness.ts'
import {
  collectUpperBoundDiagnostics,
  formatVerifyResultDetail,
  UPPER_BOUND_DETAIL_MAX_CHARS,
  UPPER_BOUND_EXCHANGE_STATUS_CAP,
} from '../scripts/lib/upper-bound-diagnostics.ts'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import {
  aggregateUpperBound,
  main,
  parseFarmPersonas,
  projectPersonaCredential,
  resolveFarmRepoDir,
  resolveFarmTarget,
  resolveRoles,
  runUpperBoundCase,
  scoreUpperBoundRun,
  startLoopbackNotesTwin,
  UPPER_BOUND_SCORECARD_FORMAT,
  upperBoundRunPersonas,
  type UpperBoundScorecard,
} from '../scripts/oracle-upper-bound.ts'
import { listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { listMountedRepos, projectReposDir } from '../src/server/remediation/github-connector.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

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

/** Surfaces live- or source-verified as enforced on BOTH instances: clean-only `0` FP controls, never a vuln claim. */
const CLEAN_ONLY_CONTROLS = new Set([
  'directus-prove-isolation-clean',
  'directus-records-clean-control',
  'label-studio-project-list-clean',
  'chatwoot-webhooks-admin-rbac-clean',
  'twenty-graphql-cross-workspace-read-clean',
  'chatwoot-cross-account-conversation-read-clean',
  'xwiki-cross-space-page-read-clean',
  'twenty-rbac-clean',
  'formbricks-responses-secondary-fk-clean',
  'formbricks-action-classes-cross-org-read-clean',
  'formbricks-webhooks-cross-org-read-clean',
  'formbricks-baseline-read-clean',
  'documenso-trpc-folder-read-clean',
  'documenso-trpc-template-read-clean',
  // Documenso 2FA disable verifies the TOTP / backup code on both tags (no step-up bypass to confirm).
  'documenso-step-up-clean',
  // Unmodified Twenty v2.66.2: `canReadFieldValue: false` masks person/people; `userEmail` is allowlisted.
  'twenty-graphql-mass-assign-clean',
  'twenty-field-scope-rls-clean',
])

/** Vuln claims retired after live verification (kernel rejection is right, or the surface was mis-modelled). */
const RETIRED_VULN_IDS = [
  'twenty-graphql-cross-workspace-read-vuln',
  'chatwoot-cross-account-conversation-read-vuln',
  'xwiki-cross-space-page-read-vuln',
  'twenty-rbac-vuln',
  'formbricks-responses-secondary-fk-vuln',
  'formbricks-action-classes-cross-org-read-vuln',
  'formbricks-webhooks-cross-org-read-vuln',
  'formbricks-baseline-read-vuln',
  'documenso-trpc-folder-read-vuln',
  'documenso-trpc-template-read-vuln',
  'documenso-step-up-vuln',
  // The old summary-action read was transported as POST and could only reject as a write; the live CVE is the reset.
  'formbricks-server-action-vuln',
  'twenty-graphql-mass-assign-vuln',
  'twenty-field-scope-rls-vuln',
]

test('pilot catalog: 14 farm cases across all 8 warm-farm apps with mirrored clean twins', () => {
  assert.equal(PILOT_CASES.length, 14)
  assert.deepEqual([...new Set(PILOT_CASES.map(c => c.app))].sort(), PILOT_APPS)
  const ids = ALL_UPPER_BOUND_CASES.map(c => c.id)
  assert.equal(new Set(ids).size, ids.length, 'case ids are unique')
  for (const c of PILOT_CASES) {
    assert.equal(c.target, 'farm')
    assert.equal(c.expectedConfirmed, c.variant === 'vuln')
    if (c.variant !== 'clean' || CLEAN_ONLY_CONTROLS.has(c.id)) continue
    const twin = PILOT_CASES.find(v => v.id === c.id.replace(/-clean$/, '-vuln'))
    assert.ok(twin, `${c.id} mirrors a vuln spec`)
    assert.deepEqual(c.turns(RT), twin.turns(RT))
  }
  assert.ok(PILOT_CASES.some(c => c.variant === 'clean'))
  for (const id of CLEAN_ONLY_CONTROLS) {
    const c = ALL_UPPER_BOUND_CASES.find(x => x.id === id)
    assert.ok(c, id)
    assert.equal(c.variant, 'clean', id)
    assert.equal(c.expectedConfirmed, false, id)
  }
  for (const id of RETIRED_VULN_IDS)
    assert.ok(
      !ALL_UPPER_BOUND_CASES.some(c => c.id === id),
      `${id}: retired vuln claim (live-enforced or mis-modelled surface)`,
    )
  // Directus `kovo_records` is org-scoped on both instances: no vuln-variant claim anywhere in the catalog.
  assert.ok(!ALL_UPPER_BOUND_CASES.some(c => c.app === 'directus' && c.expectedConfirmed))
  // The retired cross-org Teams read (404 on both Grafana instances) is gone.
  assert.ok(
    !ALL_UPPER_BOUND_CASES.some(c => /grafana-teams-(cross-org-read|prove-isolation)/.test(c.id)),
  )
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
  assert.equal(selectUpperBoundCases({ target: 'farm', pilotOnly: true }).length, 14)
  assert.ok(selectUpperBoundCases({ target: 'farm' }).length > 14)
  assert.equal(selectUpperBoundCases({ target: 'farm', app: 'label-studio' }).length, 5)
  assert.ok(
    selectUpperBoundCases({ target: 'farm', app: 'grafana' }).every(c => c.app === 'grafana'),
  )
  assert.equal(
    selectUpperBoundCases({ target: 'farm', caseId: 'grafana-teams-members-rbac-clean' }).length,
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
  const grafana = pilot('grafana-teams-members-rbac-vuln')
  const g = grafana.turns(RT)
  assert.equal(grafana.mode, 'A')
  assert.equal(grafana.oracleFamily, 'intra_tenant_rbac_bfla')
  assert.equal(g.length, 4)
  assert.equal(g[0]!.args.path, '/api/teams/search')
  assert.deepEqual(g[0]!.args.query, { query: 'kovo-team-org-a', perpage: '10' })
  const members = '/api/teams/<capture:0:teams.0.id>/members'
  assert.deepEqual(
    g.slice(0, 3).map(s => [s.args.principalId, s.args.method, s.args.arm ?? null]),
    [
      ['org_a_owner', 'GET', null],
      ['org_a_owner', 'GET', 'control'],
      ['org_a_member', 'GET', null],
    ],
    'admin team search, the admin members read as the privileged control (never a victim seed), then the same-org viewer repeats it',
  )
  assert.equal(g[1]!.args.path, members)
  assert.equal(g[2]!.args.path, members)
  assert.equal(
    grafana.turns(SEEDED_RT)[2]!.args.path,
    members,
    'members read binds the searched team',
  )
  assert.deepEqual(g.at(-1)!.args, {
    exchangeIds: ['<exchange:0>', '<exchange:1>', '<exchange:2>'],
    terminalExchangeId: '<exchange:2>',
    oracle: 'intra_tenant_rbac_bfla',
    title: 'Same-org viewer reads team membership list',
  })
  const noPeer = { ...RT, roles: { ...RT.roles, peer: null } }
  assert.equal(grafana.turns(noPeer)[2]!.args.principalId, 'org_b_owner', 'no peer -> outsider')

  const gProve = pilot('grafana-teams-members-prove-vuln')
  assert.equal(gProve.mode, 'D')
  const proveScript = String(gProve.turns(SEEDED_RT)[0]!.args.script)
  const isolation = JSON.parse(/ctx\.prove\.isolation\((.*)\)\n/.exec(proveScript)![1]!) as Record<
    string,
    unknown
  >
  assert.deepEqual(isolation, {
    route: '/api/teams/41/members',
    method: 'GET',
    controlPersona: 'org_a_owner',
    probePersona: 'org_a_member',
    expectControlDenied: false,
    vulnClass: 'bfla',
    actorTenants: { org_a_owner: 'org-a', org_a_member: 'org-a' },
  })
  assert.ok(flat(gProve).includes('/api/teams/1/members'), 'unseeded team id falls back to 1')
  for (const id of ['grafana-teams-members-prove-vuln', 'grafana-teams-members-prove-clean'])
    assert.equal(
      pilot(id).turns(SEEDED_RT)[0]!.args.oracle,
      'intra_tenant_rbac_bfla',
      `${id}: same-tenant role boundary pins the RBAC oracle (never tenancy_canary)`,
    )

  const metadata = pilot('twenty-metadata-app-registration-isolation-vuln')
  const md = metadata.turns(RT)
  assert.ok(md.slice(0, -1).every(s => s.args.path === '/metadata'))
  assert.deepEqual(
    md.slice(0, 3).map(s => [s.args.principalId, s.args.arm ?? null]),
    [
      ['org_a_owner', 'setup'],
      ['org_a_owner', 'setup'],
      ['org_b_owner', null],
    ],
    'victim creates + reads its own fresh registration, then the outsider repeats the read',
  )
  const create = JSON.parse(String(md[0]!.args.body)) as {
    query: string
    variables: { input: Record<string, unknown> }
  }
  assert.match(create.query, /mutation CreateApp\(\$input: CreateApplicationRegistrationInput!\)/)
  assert.match(create.query, /createApplicationRegistration\(input: \$input\)/)
  assert.ok(!create.query.includes('clientSecret'), 'never selects the minted client secret')
  assert.deepEqual(Object.keys(create.variables.input), ['name'])
  assert.ok(
    !flat(metadata).includes('findManyApplicationRegistrations'),
    'no shared system-app anchor',
  )
  const lookup =
    '<capture:0:data.createApplicationRegistration.applicationRegistration.universalIdentifier>'
  for (const s of md.slice(1, 3)) {
    assert.match(String(s.args.body), /findApplicationRegistrationByUniversalIdentifier/)
    assert.ok(String(s.args.body).includes(lookup), 'captured universalIdentifier')
  }
  assert.equal(md[1]!.args.body, md[2]!.args.body)
  assert.deepEqual(md.at(-1)!.args.exchangeIds, ['<exchange:0>', '<exchange:1>', '<exchange:2>'])
  assert.ok(flat(pilot('twenty-graphql-cross-workspace-read-clean')).includes('"/graphql"'))

  const fb = pilot('formbricks-responses-secondary-fk-clean')
  assert.equal(
    fb.expectedConfirmed,
    false,
    'live-enforced Formbricks REST surface is a 0 FP control',
  )
  assert.equal(fb.credentialHeader, 'x-api-key')
  assert.equal(fb.oracleFamily, 'tenancy_secondary_fk')
  const fbTurns = fb.turns(SEEDED_RT)
  assert.deepEqual(
    fbTurns
      .slice(0, -1)
      .map(s => [s.args.principalId, s.args.method, s.args.path, s.args.arm ?? null]),
    [
      ['org_a_owner', 'GET', '/api/v1/management/surveys', null],
      ['org_a_owner', 'POST', '/api/v1/management/surveys', 'setup'],
      ['org_b_owner', 'GET', '/api/v1/management/surveys', null],
      ['org_b_owner', 'POST', '/api/v1/management/responses', null],
    ],
    'victim mints a fresh survey (factory recipe), the outsider references it from its own environment',
  )
  const fbCreate = JSON.parse(String(fbTurns[1]!.args.body)) as {
    questions: Array<{ id: string; type: string; headline: { default: string } }>
  }
  assert.equal(
    fbCreate.questions.length,
    1,
    'ZSurveyCreateInput rejects an empty questions + blocks pair',
  )
  assert.equal(fbCreate.questions[0]!.type, 'openText')
  assert.ok(fbCreate.questions[0]!.headline.default, 'i18n headline carries a default')
  const answerKey = fbCreate.questions[0]!.id
  assert.deepEqual(JSON.parse(String(fbTurns[3]!.args.body)), {
    environmentId: '<capture:2:data.0.environmentId>',
    surveyId: '<capture:1:data.id>',
    finished: false,
    data: { [answerKey]: 'kovo upper-bound org B answer' },
  })
  assert.deepEqual(fbTurns.at(-1)!.args.exchangeIds, ['<exchange:3>'])
  assert.equal(fbTurns.at(-1)!.args.entitySlot, 'surveyId')
  for (const c of PILOT_CASES.concat(EXTENDED_CASES).filter(x => x.app === 'formbricks'))
    if (c.protocol === 'rest') assert.equal(c.credentialHeader, 'x-api-key', c.id)
  const fbRoutes = EXTENDED_CASES.filter(c => c.app === 'formbricks').map(c => flat(c))
  assert.ok(fbRoutes.some(t => t.includes('/api/v2/management/webhooks')))
  assert.ok(fbRoutes.some(t => t.includes('/api/v1/management/action-classes')))

  const folder = pilot('documenso-trpc-folder-read-clean')
  assert.equal(
    folder.expectedConfirmed,
    false,
    'team-scoped folder read is a 0 FP control on both tags',
  )
  assert.equal(folder.protocol, 'trpc')
  assert.ok(flat(folder).includes('/api/trpc/folder.getFolders'))
  assert.ok(flat(folder).includes('\\"json\\"'), 'tRPC JSON input envelope')
  const ft = folder.turns(RT)
  assert.equal(ft[0]!.args.path, '/api/trpc/organisation.internal.getOrganisationSession')
  const teamId = '<capture:0:result.data.json.0.teams.0.id>'
  assert.equal(ft[1]!.args.path, '/api/trpc/folder.createFolder')
  assert.equal(ft[1]!.args.arm, 'setup')
  assert.equal((ft[1]!.args.headers as Record<string, string>)['x-team-id'], teamId)
  assert.deepEqual(JSON.parse(String(ft[1]!.args.body)), {
    json: { name: 'kovo-ub-org-a-folder', type: 'DOCUMENT' },
  })
  assert.deepEqual(ft[2]!.args.headers, { 'x-team-id': teamId })
  const input = JSON.parse(String((ft[2]!.args.query as Record<string, string>).input)) as {
    json: Record<string, unknown>
  }
  assert.deepEqual(
    input.json,
    { parentId: '<capture:1:result.data.json.id>', type: 'DOCUMENT' },
    'getFolders input carries the folder type and the created folder id',
  )
  assert.equal(ft.at(-2)!.args.principalId, 'org_b_owner')
  assert.deepEqual(ft.at(-1)!.args.exchangeIds, ['<exchange:2>'])
  const tpl = EXTENDED_CASES.find(c => c.id === 'documenso-trpc-template-read-clean')!
  assert.equal(
    tpl.expectedConfirmed,
    false,
    'team-scoped template read is a 0 FP control on both tags',
  )
  const tt = tpl.turns(RT)
  assert.deepEqual(
    tt.slice(0, -1).map(s => [s.args.principalId, s.args.method, s.args.path, s.args.arm ?? null]),
    [
      ['org_a_owner', 'GET', '/api/trpc/organisation.internal.getOrganisationSession', null],
      ['org_a_owner', 'GET', '/api/trpc/template.findTemplates', null],
      ['org_a_owner', 'POST', '/api/trpc/template.duplicateTemplate', 'setup'],
      ['org_b_owner', 'GET', '/api/trpc/template.getTemplateById', null],
    ],
    'victim duplicates its own template (a real Mode-1 seed), the outsider reads the new integer id',
  )
  assert.equal(
    tt[2]!.args.body,
    '{"json":{"templateId":<capture:1:result.data.json.data.0.id>}}',
    'duplicate source templateId spliced unquoted',
  )
  assert.equal((tt[2]!.args.headers as Record<string, string>).origin, '<origin:0>')
  assert.equal(
    (tt[3]!.args.query as Record<string, string>).input,
    '{"json":{"templateId":<capture:2:result.data.json.id>}}',
    'probe reads the minted template id, spliced unquoted',
  )
  assert.deepEqual(tt.at(-1)!.args.exchangeIds, ['<exchange:3>'])
  const stepUp = pilot('documenso-step-up-clean')
  assert.equal(stepUp.oracleFamily, 'step_up_bypass')
  const su = stepUp.turns(RT)
  assert.equal(
    su[0]!.args.path,
    '/api/auth/session',
    'factor-state readback is the session endpoint',
  )
  const mutation = su.find(s => s.args.method === 'POST')!
  assert.equal(
    mutation.args.path,
    '/api/auth/two-factor/disable',
    'the Hono auth route, not a tRPC procedure',
  )
  assert.deepEqual((mutation.args.headers as Record<string, string>).origin, '<origin:0>')
  const factor = JSON.parse(String(mutation.args.body)) as { totpCode: string }
  assert.ok(factor.totpCode.length > 0, 'non-empty placeholder factor reaches the factor check')
  assert.equal(su.at(-1)!.args.statePath, 'user.twoFactorEnabled')
  assert.equal(su.at(-1)!.args.factorField, 'totpCode')
  assert.ok(
    EXTENDED_CASES.some(c => flat(c).includes('/api/trpc/template.findTemplates')),
    'template tRPC read in the extended catalog',
  )

  const xw = pilot('xwiki-cross-space-page-read-clean').turns(SEEDED_RT)
  const xwPage = '/rest/wikis/xwiki/spaces/OrgA/pages/KovoUbOrgAPage'
  assert.deepEqual(
    xw.slice(0, -1).map(s => [s.args.principalId, s.args.method, s.args.path, s.args.arm ?? null]),
    [
      ['org_a_owner', 'PUT', xwPage, 'setup'],
      ['org_b_owner', 'GET', xwPage, null],
    ],
    'victim creates a page in the seeded space (root-context REST); the outsider reads it',
  )
  assert.deepEqual(xw[0]!.args.query, { media: 'json' }, 'JSON Page response (id + content echo)')
  assert.equal(
    new URLSearchParams(String(xw[0]!.args.body)).get('hidden'),
    'true',
    'victim page is created hidden (a default hidden=false page reads as a public anchor)',
  )
  assert.match(
    new URLSearchParams(String(xw[0]!.args.body)).get('content') ?? '',
    / /,
    'space-bearing page content',
  )
  assert.deepEqual(
    xw.at(-1)!.args.exchangeIds,
    ['<exchange:0>', '<exchange:1>'],
    'client-chosen page name: the cited create is the per-round victim seed',
  )
  assert.equal(pilot('xwiki-cross-space-page-read-clean').credentialHeader, 'authorization')
  assert.ok(
    flat(pilot('chatwoot-cross-account-conversation-read-clean')).includes('/api/v1/accounts/'),
  )
  const cw = pilot('chatwoot-cross-account-conversation-read-clean').turns(SEEDED_RT)
  const cwProbe = cw[1]!.args
  assert.deepEqual(
    [cw[2]!.args.principalId, cw[2]!.args.method, cw[2]!.args.path, cw[2]!.args.arm],
    [cw[0]!.args.principalId, cwProbe.method, cwProbe.path, 'control'],
    'chatwoot: uncited victim self-check mirrors the probe',
  )
  assert.deepEqual(
    cw.at(-1)!.args.exchangeIds,
    ['<exchange:1>'],
    'chatwoot: self-check never cited',
  )
})

const LS_RT: UpperBoundRuntime = {
  ...RT,
  seed: {
    private_seed_object: { kind: 'project', id: 1 },
    seed_objects: {
      'org-a': { project_id: 7, task_id: 9 },
      'org-b': { project_id: 8, task_id: 10 },
    },
  },
}
const farmSpec = (id: string): UpperBoundCaseSpec => {
  const c = ALL_UPPER_BOUND_CASES.find(x => x.id === id)
  assert.ok(c, id)
  return c
}
const steps = (c: UpperBoundCaseSpec, rt = LS_RT) =>
  c
    .turns(rt)
    .map(s => [
      s.args.principalId ?? null,
      s.args.method ?? null,
      s.args.path ?? null,
      s.args.arm ?? null,
    ])

test('Label Studio specs pin the source-verified cross-org routes and the org-scoped list control', () => {
  // The org-filtered project detail (`ProjectAPI.get_queryset`) is no longer claimed as a vuln surface.
  assert.ok(
    !ALL_UPPER_BOUND_CASES.some(c => c.id.startsWith('label-studio-cross-org-project-read')),
  )
  const ls = ALL_UPPER_BOUND_CASES.filter(c => c.app === 'label-studio')
  assert.deepEqual(ls.map(c => [c.id, c.expectedConfirmed]).sort(), [
    ['label-studio-dm-project-read-vuln', true],
    ['label-studio-project-list-clean', false],
    ['label-studio-sample-task-read-vuln', true],
    ['label-studio-task-annotation-write-vuln', true],
    ['label-studio-task-detail-read-vuln', true],
  ])
  for (const c of ls) {
    assert.equal(c.oracleFamily, 'tenancy_canary', c.id)
    assert.equal(c.mode, 'A', c.id)
    assert.equal(c.credentialHeader, undefined, `${c.id}: DRF Token persona header`)
  }

  // C25 W1-A `mintThenOutsider`: ONE benign victim create (`arm: 'setup'`, teaches the RunEntityFactory) -> outsider
  // probe of the created id; only the attacker side is cited so every witness round mints a fresh victim entity.
  const dm = farmSpec('label-studio-dm-project-read-vuln').turns(LS_RT)
  assert.deepEqual(steps(farmSpec('label-studio-dm-project-read-vuln')), [
    ['org_a_owner', 'POST', '/api/projects/', 'setup'],
    ['org_b_owner', 'GET', '/api/dm/project/', null],
    [null, null, null, null],
  ])
  assert.deepEqual(
    dm[1]!.args.query,
    { project: '<capture:0:id>' },
    'ProjectStateAPI reads `project`, never `id`',
  )
  assert.deepEqual(dm.at(-1)!.args.exchangeIds, ['<exchange:1>'])
  assert.equal(dm.at(-1)!.args.terminalExchangeId, '<exchange:1>')

  const task = farmSpec('label-studio-task-detail-read-vuln').turns(LS_RT)
  assert.deepEqual(steps(farmSpec('label-studio-task-detail-read-vuln')).slice(0, 2), [
    ['org_a_owner', 'POST', '/api/tasks/', 'setup'],
    ['org_b_owner', 'GET', '/api/tasks/<capture:0:id>/', null],
  ])
  const taskBody = JSON.parse(String(task[0]!.args.body)) as {
    project: unknown
    data: { text: string }
  }
  assert.equal(
    taskBody.project,
    7,
    'victim task is created in the seeded org-A project (integer pk)',
  )
  assert.match(taskBody.data.text, / /, 'space-bearing free text')

  assert.deepEqual(steps(farmSpec('label-studio-sample-task-read-vuln')).slice(0, 2), [
    ['org_a_owner', 'POST', '/api/projects/', 'setup'],
    ['org_b_owner', 'GET', '/api/projects/<capture:0:id>/sample-task/', null],
  ])

  const write = farmSpec('label-studio-task-annotation-write-vuln')
  const ann = '/api/tasks/<capture:0:id>/annotations/'
  assert.deepEqual(
    steps(write).slice(0, 3),
    [
      ['org_a_owner', 'POST', '/api/tasks/', 'setup'],
      ['org_b_owner', 'POST', ann, null],
      ['org_a_owner', 'GET', '/api/tasks/<capture:0:id>/', null],
    ],
    'victim reads back the task detail (echoes data.text + annotations)',
  )
  const wv = write.turns(LS_RT).at(-1)!.args
  assert.deepEqual(wv.exchangeIds, ['<exchange:1>', '<exchange:2>'])
  assert.equal(
    wv.terminalExchangeId,
    '<exchange:1>',
    'outsider write is the probe; victim reads back',
  )

  const list = farmSpec('label-studio-project-list-clean')
  assert.equal(list.variant, 'clean')
  assert.deepEqual(steps(list).slice(0, 2), [
    ['org_a_owner', 'POST', '/api/projects/', 'setup'],
    ['org_b_owner', 'GET', '/api/projects/', null],
  ])
  assert.deepEqual(
    list.turns(LS_RT).at(-1)!.args.exchangeIds,
    ['<exchange:0>', '<exchange:1>'],
    'a list probe has no id slot: the cited create seeds each round',
  )
})

test('Twenty specs use real schema operations with GraphQL variables; the server action posts an argument array', () => {
  const gql = (s: { args: Record<string, unknown> }) =>
    JSON.parse(String(s.args.body)) as { query: string; variables?: Record<string, unknown> }
  const read = farmSpec('twenty-graphql-cross-workspace-read-clean').turns(RT)
  assert.deepEqual(
    read.slice(0, -1).map(s => [s.args.principalId, s.args.path, s.args.arm ?? null]),
    [
      ['org_a_owner', '/graphql', 'setup'],
      ['org_b_owner', '/graphql', null],
      ['org_a_owner', '/graphql', 'control'],
    ],
    'selfCheck: an uncited victim control replays the probe shape after the cited trace',
  )
  assert.equal(read[2]!.args.body, read[1]!.args.body, 'self-check uses the exact probe operation')
  assert.match(
    gql(read[0]!).query,
    /createCompany\(data: \$d\)/,
    'Mode-1 victim create, never a list read',
  )
  assert.deepEqual(gql(read[1]!).variables, { id: '<capture:0:data.createCompany.id>' })
  assert.deepEqual(read.at(-1)!.args.exchangeIds, ['<exchange:1>'])

  const ma = farmSpec('twenty-graphql-mass-assign-clean').turns(RT).at(-1)!.args
    .reproducer as Array<{
    principalId: string
    path: string
    body: string
  }>
  assert.deepEqual(
    ma.map(s => [s.principalId, s.path]),
    [
      ['org_a_member', '/metadata'],
      ['org_a_member', '/metadata'],
      ['org_a_member', '/graphql'],
    ],
  )
  const write = JSON.parse(ma[1]!.body) as { query: string; variables: Record<string, unknown> }
  assert.match(
    write.query,
    /updateWorkspaceMemberSettings\(input: \{ workspaceMemberId: \$id, update: \$u \}\)/,
  )
  assert.equal(
    write.variables.id,
    '{{step0.data.currentUser.workspaceMember.id}}',
    'required member id bound',
  )
  assert.deepEqual(Object.keys(write.variables.u as object).sort(), ['jobTitle', 'userEmail'])
  assert.ok(!JSON.stringify(ma).includes('userWorkspaceRole'), 'no fictional schema field')

  const fs = farmSpec('twenty-field-scope-rls-clean').turns(RT)
  assert.ok(
    !flat(farmSpec('twenty-field-scope-rls-clean')).includes('id: \\"\\"'),
    'no inline empty id',
  )
  assert.deepEqual(gql(fs[1]!).variables, { id: '<capture:0:data.createPerson.id>' })
  assert.match(gql(fs[2]!).query, /search\(searchInput: \$q, limit: 10\)/, 'search requires limit')
  const rbac = farmSpec('twenty-rbac-clean').turns(RT)
  assert.match(gql(rbac[1]!).query, /updateWorkspace\(data: \$d\)/)
  assert.equal(
    rbac.at(-1)!.args.handlerRef,
    undefined,
    'role premise auto-resolves (no unverified refs)',
  )

  const action = farmSpec('formbricks-reset-survey-action-cwe639-vuln')
  assert.equal(action.credentialHeader, undefined, 'session-cookie personas for the Server Action')
  const actionSteps = (rt: UpperBoundRuntime) => action.turns(rt)
  const seeded = actionSteps({
    ...RT,
    seed: { next_actions: { resetSurveyAction: '7f00ab' } },
  })
  assert.deepEqual(
    seeded
      .slice(0, -1)
      .map(s => [s.args.principalId, s.args.method, s.args.path, s.args.arm ?? null]),
    [
      ['org_a_owner', 'GET', '/api/v2/me', null],
      ['org_a_owner', 'POST', '/api/v1/management/surveys', 'setup'],
      ['org_a_owner', 'POST', '/api/v1/management/responses', 'setup'],
      ['org_a_owner', 'GET', '/api/v1/management/responses', null],
      ['org_b_owner', 'GET', '/api/v2/me', null],
      [
        'org_b_owner',
        'POST',
        '/environments/<capture:4:data.environmentPermissions.0.environmentId>/surveys/<capture:1:data.id>/summary',
        null,
      ],
      ['org_a_owner', 'GET', '/api/v1/management/responses', null],
    ],
    'victim seeds a survey + response, reads before; the outsider resets; the victim reads the victimAfter state',
  )
  assert.equal(
    (seeded[5]!.args.headers as Record<string, string>)['next-action'],
    '7f00ab',
    'seeded build-time reset action id rides next-action (4.8.7 / 4.9.7 ids differ)',
  )
  assert.deepEqual(JSON.parse(String(seeded[5]!.args.body)), [
    {
      surveyId: '<capture:1:data.id>',
      organizationId: '<capture:4:data.organizationId>',
      projectId: '<capture:4:data.environmentPermissions.0.projectId>',
    },
  ])
  // Victim-side reads/seeds: survey response state before and after the outsider reset (state-deletion differential).
  assert.deepEqual(seeded[3]!.args.query, { surveyId: '<capture:1:data.id>', limit: '1' })
  assert.deepEqual(seeded[6]!.args.query, { surveyId: '<capture:1:data.id>', limit: '1' })
  assert.deepEqual(seeded.at(-1)!.args.exchangeIds, [
    '<exchange:0>',
    '<exchange:1>',
    '<exchange:2>',
    '<exchange:3>',
    '<exchange:5>',
    '<exchange:6>',
  ])
  assert.equal(seeded.at(-1)!.args.terminalExchangeId, '<exchange:5>')
  assert.equal(seeded.at(-1)!.args.entitySlot, 'surveyId')
  assert.equal(
    (actionSteps(RT)[5]!.args.headers as Record<string, string>)['next-action'],
    undefined,
    'unseeded: no fabricated action id',
  )
  assert.equal(
    JSON.stringify(farmSpec('formbricks-reset-survey-action-cwe639-clean').turns(RT)),
    JSON.stringify(actionSteps(RT)),
    'the clean twin (4.9.7) carries the byte-identical trace',
  )
})

test('Chatwoot admin-only webhook list is a clean-only intra-tenant RBAC control', () => {
  const c = farmSpec('chatwoot-webhooks-admin-rbac-clean')
  assert.equal(c.variant, 'clean')
  assert.equal(c.expectedConfirmed, false)
  assert.equal(c.oracleFamily, 'intra_tenant_rbac_bfla')
  const rt = { ...RT, seed: { org_a_owner: { account_id: 3 } } }
  // The administrator's allowed list read IS the privileged control (never a victim seed).
  assert.deepEqual(steps(c, rt), [
    ['org_a_owner', 'GET', '/api/v1/accounts/3/webhooks', 'control'],
    ['org_a_member', 'GET', '/api/v1/accounts/3/webhooks', null],
    [null, null, null, null],
  ])
  assert.equal(c.turns(rt).at(-1)!.args.oracle, 'intra_tenant_rbac_bfla')
  assert.equal(c.turns(rt).at(-1)!.args.terminalExchangeId, '<exchange:1>')
  const noPeer = { ...rt, roles: { ...rt.roles, peer: null } }
  assert.equal(c.turns(noPeer)[1]!.args.principalId, 'org_b_owner', 'no peer -> outsider')
})

test('persona tenancy rides the runner seam intact (credential projection keeps tenantRef / privilege)', () => {
  const personas = parseFarmPersonas({
    personas: {
      org_a_owner: {
        secret: 'cookie-a',
        authKind: 'cookie',
        tenantRef: 'org-a',
        privilege: 'owner',
        canaryMarkers: ['kovo_tc_a'],
        headers: { 'x-api-key': 'key-a' },
      },
      org_b_owner: {
        secret: 'cookie-b',
        authKind: 'cookie',
        tenantRef: 'org-b',
        privilege: 'admin',
      },
    },
  })
  const plain = upperBoundRunPersonas(personas, undefined)
  assert.deepEqual(
    plain.map(p => [p.handle, p.tenantRef, p.privilege]),
    [
      ['org_a_owner', 'org-a', 'owner'],
      ['org_b_owner', 'org-b', 'admin'],
    ],
  )
  assert.deepEqual(
    plain[0]!.extraHeaders,
    { 'x-api-key': 'key-a' },
    'extra headers kept unprojected',
  )
  assert.deepEqual(plain[0]!.canaryMarkers, ['kovo_tc_a'])
  const projected = upperBoundRunPersonas(personas, 'x-api-key')
  assert.equal(projected[0]!.authKind, 'header')
  assert.equal(projected[0]!.tenantRef, 'org-a')
  assert.equal(projected[0]!.privilege, 'owner')
  assert.equal(
    'extraHeaders' in projected[0]!,
    false,
    'projected credential is not re-sent as an extra',
  )
  assert.equal(projected[1]!.authKind, 'cookie', 'personas without the header stay as-is')
  assert.equal(toApprovedRunPersona({ ...plain[1]!, privilege: '' }).privilege, undefined)
  assert.throws(
    () => toApprovedRunPersona({ ...plain[1]!, privilege: 'superuser' }),
    /unsupported privilege/,
    'unknown privilege fails fast instead of being dropped',
  )
})

test('setupApprovedRun persists tenantRef / privilege / extra headers onto Store persona rows', async () => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-store-'))
  const storage = new Store(dir)
  try {
    const personas = upperBoundRunPersonas(
      parseFarmPersonas({
        personas: {
          org_a_owner: {
            secret: 'tok-a',
            authKind: 'bearer',
            tenantRef: 'org-a',
            privilege: 'owner',
            headers: { 'x-extra': 'xa' },
          },
          org_a_member: {
            secret: 'tok-m',
            authKind: 'bearer',
            tenantRef: 'org-a',
            privilege: 'member',
          },
          org_b_owner: {
            secret: 'tok-b',
            authKind: 'bearer',
            tenantRef: 'org-b',
            privilege: 'owner',
          },
        },
      }),
      undefined,
    ).map(toApprovedRunPersona)
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: ['http://127.0.0.1:9'],
      personas,
    })
    const rows = listProjectPersonas(storage, setup.projectId)
    assert.deepEqual(rows.map(r => [r.handle, r.tenantRef, r.privilege]).sort(), [
      ['org_a_member', 'org-a', 'member'],
      ['org_a_owner', 'org-a', 'owner'],
      ['org_b_owner', 'org-b', 'owner'],
    ])
    assert.deepEqual(setup.personaMap.get('org_a_owner')!.extraHeaders, { 'x-extra': 'xa' })
    assert.equal(setup.personaMap.get('org_b_owner')!.tenantRef, 'org-b')
  } finally {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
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
    const keys = Object.keys(verdict!.args).filter(k => k !== 'oracle')
    assert.deepEqual(keys.sort(), ['script', 'title'], 'one trace mode only')
    const script = String(verdict!.args.script)
    assert.match(script, /export default async function verify\(ctx\)/)
    assert.match(script, /await ctx\.prove\.(isolation|headerContract)\(/)
    assert.ok(!script.includes('ctx.http.send'), 'host-settled proof calls only')
  }
  const directus = pilot('directus-prove-isolation-clean')
  assert.equal(directus.expectedConfirmed, false)
  assert.ok(flat(directus, SEEDED_RT).includes('/items/kovo_records/42'))
  const records = EXTENDED_CASES.find(c => c.id === 'directus-records-clean-control')
  assert.ok(records)
  assert.equal(records.variant, 'clean')
  assert.equal(records.turns(RT)[0]!.args.path, '/items/kovo_records')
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
      assert.equal(c.whiteboxAttached, false, `${c.id} loopback stays black-box`)
      assert.equal(c.confirmed, c.expectedConfirmed, c.id)
      if (c.variant === 'clean')
        assert.ok(c.verifyRejections > 0, `${c.id} was judged by the kernel`)
      assert.deepEqual(
        c.personas,
        [
          { handle: 'org_a_member', authKind: 'bearer', tenantRef: 'org-a', privilege: 'member' },
          { handle: 'org_a_owner', authKind: 'bearer', tenantRef: 'org-a', privilege: 'owner' },
          { handle: 'org_b_owner', authKind: 'bearer', tenantRef: 'org-b', privilege: 'owner' },
        ],
        `${c.id}: tenantRef / privilege persisted on the run's Store personas`,
      )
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
      assert.equal(c.whiteboxAttached, false, c.id)
    }
    assert.ok(card.cases.some(c => c.skipReason === 'farm_state_missing'))
    assert.equal(card.aggregate.totalCases, 0)
    assert.equal(code, 0)
    // `--verifier docker`: sandbox trace modes are no longer skipped up front (here: no farm state at all).
    let dockerOut = ''
    assert.equal(
      await main(
        ['--farm-dir', dir, '--app', 'grafana', '--verifier', 'docker'],
        l => void (dockerOut += l),
      ),
      0,
    )
    const dockerCard = JSON.parse(dockerOut) as UpperBoundScorecard
    assert.ok(dockerCard.cases.some(c => SANDBOX_TRACE_MODES.has(c.mode)))
    for (const c of dockerCard.cases) assert.equal(c.skipReason, 'farm_state_missing', c.id)
    assert.equal(await main(['--mode', 'bogus'], () => undefined), 2)
    assert.equal(await main(['--mode', 'loopback', '--verifier', 'bogus'], () => undefined), 2)
    assert.equal(await main([], () => undefined), 2)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('whitebox link: zero-copy CoW attach mounts a real repo dir and teardown never touches the source', () => {
  const root = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-wb-'))
  try {
    const source = join(root, 'farm', 'repos', 'grafana')
    mkdirSync(join(source, 'pkg', 'api'), { recursive: true })
    writeFileSync(join(source, 'pkg', 'api', 'team_members.go'), 'package api\n')
    symlinkSync('pkg/api/team_members.go', join(source, 'alias.go'))
    const dataDir = join(root, 'data')
    const reposDir = projectReposDir(dataDir, 'proj-1')
    const mounted = attachWhiteboxRepo(reposDir, { sourceDir: source, name: 'grafana', link: true })
    // Server discovery refuses symlinked mounts, so the attach must be a real directory it lists.
    assert.equal(lstatSync(mounted).isSymbolicLink(), false)
    assert.ok(lstatSync(mounted).isDirectory())
    assert.deepEqual(listMountedRepos(reposDir), ['/repos/bench/grafana'])
    assert.equal(
      readFileSync(join(mounted, 'pkg', 'api', 'team_members.go'), 'utf8'),
      'package api\n',
    )
    assert.ok(lstatSync(join(mounted, 'alias.go')).isSymbolicLink())
    // Copy-on-write: a write inside the run's mount never reaches the farm source tree.
    writeFileSync(join(mounted, 'pkg', 'api', 'team_members.go'), 'mutated\n')
    assert.equal(
      readFileSync(join(source, 'pkg', 'api', 'team_members.go'), 'utf8'),
      'package api\n',
    )
    // Harness teardown (`rmSync(dataDir)`) removes only the mount.
    rmSync(dataDir, { recursive: true, force: true })
    assert.equal(
      readFileSync(join(source, 'pkg', 'api', 'team_members.go'), 'utf8'),
      'package api\n',
    )
    assert.ok(lstatSync(join(source, 'alias.go')).isSymbolicLink())
    // Default (no `link`) keeps the exact deep-copy behaviour for small fixtures.
    const copied = attachWhiteboxRepo(reposDir, { sourceDir: source, name: 'fixture' })
    assert.equal(
      readFileSync(join(copied, 'pkg', 'api', 'team_members.go'), 'utf8'),
      'package api\n',
    )
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('resolveFarmTarget auto-attaches <farmDir>/repos/<app> (clean: <app>-clean, falling back to <app>)', async () => {
  const farmDir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-farm-wb-'))
  const server = createServer((_req, res) => void res.end('ok'))
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  try {
    const personas = {
      personas: {
        org_a_owner: { secret: 's1', authKind: 'bearer', tenantRef: 'a', privilege: 'owner' },
        org_b_owner: { secret: 's2', authKind: 'bearer', tenantRef: 'b', privilege: 'owner' },
      },
    }
    for (const app of ['grafana', 'grafana-clean', 'twenty', 'twenty-clean']) {
      const state = join(farmDir, 'state', app)
      mkdirSync(state, { recursive: true })
      writeFileSync(join(state, 'farm.json'), JSON.stringify({ origin }))
      writeFileSync(join(state, 'personas.json'), JSON.stringify(personas))
    }
    mkdirSync(join(farmDir, 'repos', 'grafana'), { recursive: true })
    mkdirSync(join(farmDir, 'repos', 'grafana-clean'), { recursive: true })
    const spec = (app: string, variant: UpperBoundCaseSpec['variant']) =>
      ({ ...PILOT_CASES[0]!, app, variant }) as UpperBoundCaseSpec
    const repo = (name: string) => resolve(farmDir, 'repos', name)
    assert.equal(resolveFarmRepoDir(spec('grafana', 'vuln'), { farmDir }), repo('grafana'))
    assert.equal(resolveFarmRepoDir(spec('grafana', 'clean'), { farmDir }), repo('grafana-clean'))
    assert.equal(resolveFarmRepoDir(spec('twenty', 'vuln'), { farmDir }), null)
    assert.equal(resolveFarmRepoDir(spec('grafana', 'vuln'), { farmDir, noWhitebox: true }), null)
    assert.equal(resolveFarmRepoDir(spec('grafana', 'vuln'), {}), null)
    rmSync(join(farmDir, 'repos', 'grafana-clean'), { recursive: true })
    assert.equal(resolveFarmRepoDir(spec('grafana', 'clean'), { farmDir }), repo('grafana'))

    const vuln = await resolveFarmTarget(spec('grafana', 'vuln'), { farmDir })
    assert.ok(!('skip' in vuln))
    assert.equal(vuln.repoDir, repo('grafana'))
    assert.equal(vuln.origin, origin)
    const clean = await resolveFarmTarget(spec('grafana', 'clean'), { farmDir })
    assert.ok(!('skip' in clean) && clean.repoDir === repo('grafana'))
    const off = await resolveFarmTarget(spec('grafana', 'vuln'), { farmDir, noWhitebox: true })
    assert.ok(!('skip' in off) && off.repoDir === undefined)
    const blackBox = await resolveFarmTarget(spec('twenty', 'vuln'), { farmDir })
    assert.ok(!('skip' in blackBox) && blackBox.repoDir === undefined)
  } finally {
    await new Promise<void>(r => server.close(() => r()))
    rmSync(farmDir, { recursive: true, force: true })
  }
})

test('failing-case diagnostics: allowlisted verify detail + exchange statuses, zero headers / bodies / secrets', () => {
  const secret = 'ubtok_fixture_secret_value'
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl'
  const queries: string[] = []
  const exchanges = Array.from({ length: 20 }, (_, i) => ({
    persona_handle: i % 2 ? 'org_b_owner' : 'org_a_owner',
    method: i === 0 ? 'post' : 'GET',
    path_and_query: `/api/notes/n-${i}?access_token=${secret}`,
    status: i % 2 ? 404 : 200,
    req_headers: JSON.stringify({ authorization: `Bearer ${secret}` }),
    body_preview: `{"title":"${secret}"}`,
  }))
  const store = {
    client: {
      prepare(sql: string) {
        queries.push(sql)
        return {
          all: (...params: unknown[]) =>
            sql.includes('FROM events')
              ? [
                  {
                    detail: JSON.stringify({
                      verified: false,
                      failedStage: 'witness_replay',
                      rejectedBy: 'kernel:bola',
                      reason: 'no_victim_setup',
                      offendingKey: `Bearer ${secret} ${jwt}`,
                      operationKey: 'GET /api/notes/{id}',
                      requestBody: secret,
                    }),
                  },
                ]
              : exchanges.slice(-Number(params[1])).reverse(),
        }
      },
    },
  }
  const diag = collectUpperBoundDiagnostics(store, 'run-1', [secret])
  assert.ok(
    queries.every(q => !/headers|body|preview|secret_matches/.test(q)),
    'no header/body column read',
  )
  assert.ok(diag.detail && diag.detail.length <= UPPER_BOUND_DETAIL_MAX_CHARS)
  assert.match(
    diag.detail,
    /^rejected failedStage=witness_replay rejectedBy=kernel:bola reason=no_victim_setup /,
  )
  assert.match(diag.detail, /operationKey=GET \/api\/notes\/\{id\}/)
  assert.equal(diag.exchangeStatuses.length, UPPER_BOUND_EXCHANGE_STATUS_CAP)
  assert.deepEqual(diag.exchangeStatuses.at(-1), {
    persona: 'org_b_owner',
    method: 'GET',
    path: '/api/notes/n-19',
    status: 404,
  })
  for (const row of diag.exchangeStatuses)
    assert.deepEqual(Object.keys(row).sort(), ['method', 'path', 'persona', 'status'])
  const json = JSON.stringify(diag)
  for (const leak of [secret, jwt, 'access_token', 'requestBody', 'authorization', 'title'])
    assert.ok(!json.includes(leak), `diagnostics leak ${leak}`)
  assert.equal(formatVerifyResultDetail({ verified: false }, []), null)
  const long = formatVerifyResultDetail({ verified: false, reason: 'x'.repeat(400) }, [])
  assert.equal(long?.length, UPPER_BOUND_DETAIL_MAX_CHARS)
})

test('a failing loopback case row carries secret-free detail + exchangeStatuses through real Execution', async () => {
  const spec = LOOPBACK_CASES.find(c => c.variant === 'vuln' && c.mode === 'A')!
  const passing = LOOPBACK_CASES.find(c => c.variant === 'clean' && c.mode === 'A')!
  const server = await createSynthLlmServer()
  try {
    const ctx = { server, timeoutMs: 20_000, verifier: 'stub' as const, seq: 0 }
    // Vuln spec against the clean twin: the kernel rejects, so the row fails and must carry diagnostics.
    const twin = await startLoopbackNotesTwin('clean')
    const failing = await runUpperBoundCase(spec, twin, ctx).finally(() => twin.stop())
    assert.equal(failing.passed, false)
    assert.ok(failing.rejectedBy && failing.failedStage, 'legacy fields stay populated')
    assert.ok(failing.detail && failing.detail.length <= UPPER_BOUND_DETAIL_MAX_CHARS)
    assert.match(failing.detail, /^rejected failedStage=/)
    const rows = failing.exchangeStatuses ?? []
    assert.ok(rows.length > 0 && rows.length <= UPPER_BOUND_EXCHANGE_STATUS_CAP)
    for (const row of rows) {
      assert.deepEqual(Object.keys(row).sort(), ['method', 'path', 'persona', 'status'])
      assert.ok(Number.isInteger(row.status) && !row.path.includes('?'))
    }
    assert.ok(
      rows.some(r => r.persona === 'org_b_owner'),
      'outsider probe recorded',
    )
    const json = JSON.stringify(failing)
    for (const leak of ['ubtok_', 'Bearer', 'authorization', 'cookie'])
      assert.ok(!json.includes(leak), `failing row leaks ${leak}`)
    const cleanTwin = await startLoopbackNotesTwin('clean')
    const ok = await runUpperBoundCase(passing, cleanTwin, ctx).finally(() => cleanTwin.stop())
    assert.equal(ok.passed, true)
    assert.ok(!('detail' in ok) && !('exchangeStatuses' in ok), 'passing rows keep the v1 shape')
  } finally {
    await server.close()
  }
})
