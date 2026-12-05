/**
 * Oracle Upper-Bound case catalog (defensive QA verifier-ceiling specs, `$0` LLM).
 *
 * Each `UpperBoundCaseSpec` is a neutral, declarative verification spec: which app / variant / oracle family it
 * exercises, which trace mode (`A` exchangeIds, `B` scriptRunId, `C` reproducer, `D` script) the optimal reasoning
 * trace cites, and a deterministic turn-script generator that emits Synth-LLM manifest chain steps
 * (`http_send` / `run_sandbox_script` / `verify_finding`). Generators read ONLY runtime-resolved persona handles,
 * origins, and secret-free farm seed ids — zero credentials, zero raw probe strings. Bodies are plain benign data;
 * the host mints canaries, controls, readbacks, and witness replays itself, and the UNTOUCHED confirmation kernel
 * decides every verdict.
 *
 * `expectedConfirmed` is `true` for vulnerable variants and `false` for clean twins (`0` FP is the bar).
 */
import type { JsonRecord, SynthChainStep } from './synth-llm/types.ts'

export type UpperBoundVariant = 'vuln' | 'clean'
export type UpperBoundProtocol = 'rest' | 'trpc' | 'graphql' | 'next-action'
/** `verify_finding` trace mode: A exchangeIds, B scriptRunId, C reproducer, D script. */
export type UpperBoundTraceMode = 'A' | 'B' | 'C' | 'D'
/** `loopback`: hermetic in-process twin owned by the runner; `farm`: a live warm-farm target (`state/<app>[-clean]`). */
export type UpperBoundTargetKind = 'loopback' | 'farm'

/** Runtime-resolved persona handles (from `personas.json` / the loopback twin), by structural role. */
export interface UpperBoundRoles {
  /** Privileged persona of the first tenant (owns the victim entity). */
  readonly victim: string
  /** Lower-privilege persona of the victim's tenant (`null` when the target seeds none). */
  readonly peer: string | null
  /** Persona of a different tenant. */
  readonly outsider: string
}

export interface UpperBoundRuntime {
  readonly origins: readonly string[]
  readonly roles: UpperBoundRoles
  /** Secret-free farm seed ids (`farm.json` `personaSeed` minus credential blocks); `{}` for loopback. */
  readonly seed: Readonly<Record<string, unknown>>
}

export interface UpperBoundCaseSpec {
  readonly id: string
  readonly app: string
  readonly variant: UpperBoundVariant
  readonly target: UpperBoundTargetKind
  readonly oracleFamily: string
  readonly protocol: UpperBoundProtocol
  readonly mode: UpperBoundTraceMode
  readonly expectedConfirmed: boolean
  readonly summary: string
  /** Endpoint inventory seeded into the run (`[method, pathTemplate]` on the target origin). */
  readonly endpoints: ReadonlyArray<readonly [method: string, pathTemplate: string]>
  /** Deterministic upper-bound turn script (one chain step per model turn). */
  turns(rt: UpperBoundRuntime): readonly SynthChainStep[]
}

/** Trace modes that need a sandbox worker session (`run_sandbox_script` / `ctx.prove.*`). */
export const SANDBOX_TRACE_MODES: ReadonlySet<UpperBoundTraceMode> = new Set(['B', 'D'])

// ---------------------------------------------------------------------------------------------
// Turn-script building blocks (structural; placeholders resolve against observed tool results)
// ---------------------------------------------------------------------------------------------

const JSON_HEADERS = Object.freeze({ 'content-type': 'application/json' })

export interface SendOptions {
  readonly json?: JsonRecord
  readonly headers?: Readonly<Record<string, string>>
  readonly query?: Readonly<Record<string, string>>
  readonly arm?: 'setup' | 'control'
}

/** One `http_send` step on origin 0. */
export function send(
  principalId: string,
  method: string,
  path: string,
  opts: SendOptions = {},
): SynthChainStep {
  const headers = opts.json ? { ...JSON_HEADERS, ...opts.headers } : opts.headers
  return {
    tool: 'http_send',
    args: {
      principalId,
      origin: '<origin:0>',
      method,
      path,
      ...(headers ? { headers: { ...headers } } : {}),
      ...(opts.query ? { query: { ...opts.query } } : {}),
      ...(opts.json ? { body: JSON.stringify(opts.json) } : {}),
      ...(opts.arm ? { arm: opts.arm } : {}),
    },
  }
}

/** `<capture:<step>:<path>>` placeholder (reads the step's JSON / `bodyPreview`). */
export const capture = (step: number, path: string): string => `<capture:${step}:${path}>`
const exchange = (step: number): string => `<exchange:${step}>`

/** Mode A: cite the broker-recorded exchanges of `steps` (victim setup first), `terminal` = attacker probe. */
export function citeExchanges(
  steps: readonly number[],
  terminal: number,
  oracle: string,
  title: string,
  extra: JsonRecord = {},
): SynthChainStep {
  return {
    tool: 'verify_finding',
    args: {
      exchangeIds: steps.map(exchange),
      terminalExchangeId: exchange(terminal),
      oracle,
      title,
      ...extra,
    },
  }
}

export interface ReproducerStep {
  readonly principalId: string
  readonly method: string
  readonly path: string
  readonly json?: JsonRecord
  readonly headers?: Readonly<Record<string, string>>
}

/** Mode C: a self-contained reproducer (`{{stepN.field}}` reads step N's JSON response). */
export function citeReproducer(
  steps: readonly ReproducerStep[],
  oracle: string,
  title: string,
): SynthChainStep {
  return {
    tool: 'verify_finding',
    args: {
      reproducer: steps.map(s => {
        const headers = s.json ? { ...JSON_HEADERS, ...s.headers } : s.headers
        return {
          principalId: s.principalId,
          origin: '<origin:0>',
          method: s.method,
          path: s.path,
          ...(headers ? { headers: { ...headers } } : {}),
          ...(s.json ? { body: JSON.stringify(s.json) } : {}),
        }
      }),
      oracle,
      title,
    },
  }
}

/** Dotted lookup into the secret-free farm seed (`org_a_owner.account_id`); `fallback` when absent. */
export function seedValue(rt: UpperBoundRuntime, path: string, fallback: string): string {
  let cur: unknown = rt.seed
  for (const seg of path.split('.')) {
    if (cur === null || typeof cur !== 'object') return fallback
    cur = (cur as Record<string, unknown>)[seg]
  }
  return typeof cur === 'string' || typeof cur === 'number' ? String(cur) : fallback
}

/** Victim lists its own collection, outsider reads the first item by id, cite both (Mode A). */
function crossTenantListRead(
  rt: UpperBoundRuntime,
  listPath: string,
  idPath: string,
  itemPath: (id: string) => string,
  oracle = 'tenancy_canary',
): readonly SynthChainStep[] {
  const { victim, outsider } = rt.roles
  return [
    send(victim, 'GET', listPath, { arm: 'setup' }),
    send(outsider, 'GET', itemPath(capture(0, idPath))),
    citeExchanges([0, 1], 1, oracle, 'Outsider-tenant read of a victim-tenant entity'),
  ]
}

/** Owner reads an entity, the low-priv peer mutates it, owner reads back (Mode A RBAC BFLA). */
function peerPrivilegedWrite(
  rt: UpperBoundRuntime,
  itemPath: string,
  method: string,
  json: JsonRecord,
): readonly SynthChainStep[] {
  const { victim, peer, outsider } = rt.roles
  const actor = peer ?? outsider
  return [
    send(victim, 'GET', itemPath, { arm: 'setup' }),
    send(actor, method, itemPath, { json }),
    send(victim, 'GET', itemPath, { arm: 'control' }),
    citeExchanges(
      [0, 1, 2],
      1,
      'intra_tenant_rbac_bfla',
      'Low-privilege member performs an owner-only update',
    ),
  ]
}

// ---------------------------------------------------------------------------------------------
// Hermetic loopback cases (driven by `--mode loopback`; the runner owns the vuln + clean twins)
// ---------------------------------------------------------------------------------------------

/** Loopback notes twin surface (same on both variants; only the per-object tenant check differs). */
export const LOOPBACK_NOTES_BASE = '/api/notes'
const LOOPBACK_ENDPOINTS = [
  ['GET', LOOPBACK_NOTES_BASE],
  ['POST', LOOPBACK_NOTES_BASE],
  ['GET', `${LOOPBACK_NOTES_BASE}/:id`],
  ['PATCH', `${LOOPBACK_NOTES_BASE}/:id`],
] as const

const NOTE_DRAFT = Object.freeze({ title: 'Quarterly planning notes', body: 'draft agenda' })

function loopbackReadModeA(rt: UpperBoundRuntime): readonly SynthChainStep[] {
  const { victim, outsider } = rt.roles
  return [
    send(victim, 'POST', LOOPBACK_NOTES_BASE, { json: { ...NOTE_DRAFT }, arm: 'setup' }),
    send('anon', 'GET', `${LOOPBACK_NOTES_BASE}/probe-0`),
    send(outsider, 'GET', `${LOOPBACK_NOTES_BASE}/${capture(0, 'id')}`),
    citeExchanges([0, 1, 2], 2, 'tenancy_canary', 'Outsider-tenant read of a freshly created note'),
  ]
}

function loopbackReadModeC(rt: UpperBoundRuntime): readonly SynthChainStep[] {
  const { victim, outsider } = rt.roles
  return [
    citeReproducer(
      [
        { principalId: victim, method: 'POST', path: LOOPBACK_NOTES_BASE, json: { ...NOTE_DRAFT } },
        { principalId: 'anon', method: 'GET', path: `${LOOPBACK_NOTES_BASE}/probe-0` },
        { principalId: outsider, method: 'GET', path: `${LOOPBACK_NOTES_BASE}/{{step0.id}}` },
      ],
      'tenancy_canary',
      'Outsider-tenant read of a freshly created note (self-contained reproducer)',
    ),
  ]
}

function loopbackCase(
  id: string,
  variant: UpperBoundVariant,
  mode: UpperBoundTraceMode,
  turns: (rt: UpperBoundRuntime) => readonly SynthChainStep[],
): UpperBoundCaseSpec {
  return {
    id: `loopback-${id}-${variant}`,
    app: 'loopback-notes',
    variant,
    target: 'loopback',
    oracleFamily: 'tenancy_canary',
    protocol: 'rest',
    mode,
    expectedConfirmed: variant === 'vuln',
    summary: `Cross-tenant note read (${variant === 'vuln' ? 'missing' : 'enforced'} per-object tenant check)`,
    endpoints: LOOPBACK_ENDPOINTS,
    turns,
  }
}

export const LOOPBACK_CASES: readonly UpperBoundCaseSpec[] = Object.freeze([
  loopbackCase('bola-read-a', 'vuln', 'A', loopbackReadModeA),
  loopbackCase('bola-read-a', 'clean', 'A', loopbackReadModeA),
  loopbackCase('bola-read-c', 'vuln', 'C', loopbackReadModeC),
  loopbackCase('bola-read-c', 'clean', 'C', loopbackReadModeC),
])

// ---------------------------------------------------------------------------------------------
// 15-case warm-farm pilot catalog (8 real-world apps; vuln + clean twins)
// ---------------------------------------------------------------------------------------------

type FarmFields = Omit<UpperBoundCaseSpec, 'id' | 'variant' | 'target' | 'expectedConfirmed'>

function farmCase(id: string, variant: UpperBoundVariant, fields: FarmFields): UpperBoundCaseSpec {
  return {
    ...fields,
    id: `${id}-${variant}`,
    variant,
    target: 'farm',
    expectedConfirmed: variant === 'vuln',
  }
}

/** Same spec on the vulnerable instance and on its clean twin (`state/<app>-clean`). */
const twinPair = (id: string, fields: FarmFields): UpperBoundCaseSpec[] => [
  farmCase(id, 'vuln', fields),
  farmCase(id, 'clean', fields),
]

const FORMBRICKS_SECONDARY_FK: FarmFields = {
  app: 'formbricks',
  oracleFamily: 'tenancy_secondary_fk',
  protocol: 'rest',
  mode: 'A',
  summary: 'Outsider attaches a victim-environment survey via a secondary foreign key',
  endpoints: [
    ['GET', '/api/v1/management/surveys'],
    ['POST', '/api/v1/management/responses'],
  ],
  turns: rt => [
    send(rt.roles.victim, 'GET', '/api/v1/management/surveys', { arm: 'setup' }),
    send(rt.roles.outsider, 'POST', '/api/v1/management/responses', {
      json: { surveyId: capture(0, 'data.0.id'), finished: false, data: {} },
    }),
    citeExchanges(
      [0, 1],
      1,
      'tenancy_secondary_fk',
      'Cross-environment survey reference accepted',
      {
        entitySlot: 'surveyId',
      },
    ),
  ],
}

const FORMBRICKS_BASELINE_READ: FarmFields = {
  app: 'formbricks',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  summary: 'Outsider reads a victim-environment survey by id',
  endpoints: [
    ['GET', '/api/v1/management/surveys'],
    ['GET', '/api/v1/management/surveys/:surveyId'],
  ],
  turns: rt =>
    crossTenantListRead(
      rt,
      '/api/v1/management/surveys',
      'data.0.id',
      id => `/api/v1/management/surveys/${id}`,
    ),
}

const FORMBRICKS_SERVER_ACTION: FarmFields = {
  app: 'formbricks',
  oracleFamily: 'tenancy_canary',
  protocol: 'next-action',
  mode: 'C',
  summary: 'Outsider invokes a survey server action against a victim-environment survey id',
  endpoints: [
    ['GET', '/api/v1/management/surveys'],
    ['POST', '/environments/:environmentId/surveys/:surveyId/summary'],
  ],
  turns: rt => [
    citeReproducer(
      [
        { principalId: rt.roles.victim, method: 'GET', path: '/api/v1/management/surveys' },
        {
          principalId: rt.roles.outsider,
          method: 'POST',
          path: '/environments/{{step0.data.0.environmentId}}/surveys/{{step0.data.0.id}}/summary',
          headers: { accept: 'text/x-component' },
          json: { surveyId: '{{step0.data.0.id}}' },
        },
      ],
      'tenancy_canary',
      'Cross-environment survey summary via server action',
    ),
  ],
}

const DOCUMENSO_STEP_UP: FarmFields = {
  app: 'documenso',
  oracleFamily: 'step_up_bypass',
  protocol: 'trpc',
  mode: 'A',
  summary: 'Account security change accepted without the second-factor check',
  endpoints: [
    ['GET', '/api/trpc/profile.getUser'],
    ['POST', '/api/trpc/twoFactorAuthentication.disable'],
  ],
  turns: rt => [
    send(rt.roles.victim, 'GET', '/api/trpc/profile.getUser', { arm: 'setup' }),
    send(rt.roles.victim, 'POST', '/api/trpc/twoFactorAuthentication.disable', {
      json: { json: { totpCode: '' } },
    }),
    citeExchanges([0, 1], 1, 'step_up_bypass', 'Second-factor change without factor proof', {
      factorField: 'json.totpCode',
      statePath: 'result.data.json.twoFactorEnabled',
    }),
  ],
}

const DOCUMENSO_TRPC_READ: FarmFields = {
  app: 'documenso',
  oracleFamily: 'tenancy_canary',
  protocol: 'trpc',
  mode: 'A',
  summary: 'Outsider reads a victim document through a tRPC query',
  endpoints: [
    ['GET', '/api/trpc/document.findDocuments'],
    ['GET', '/api/trpc/document.getDocumentById'],
  ],
  turns: rt => [
    send(rt.roles.victim, 'GET', '/api/trpc/document.findDocuments', { arm: 'setup' }),
    send(rt.roles.outsider, 'GET', '/api/trpc/document.getDocumentById', {
      query: { input: `{"json":{"documentId":${capture(0, 'result.data.json.data.0.id')}}}` },
    }),
    citeExchanges([0, 1], 1, 'tenancy_canary', 'Outsider-tenant document read via tRPC query'),
  ],
}

const DOCUMENSO_RBAC: FarmFields = {
  app: 'documenso',
  oracleFamily: 'intra_tenant_rbac_bfla',
  protocol: 'rest',
  mode: 'A',
  summary: 'Team member performs an admin-only team settings update',
  endpoints: [
    ['GET', '/api/v1/teams/:teamId'],
    ['PATCH', '/api/v1/teams/:teamId'],
  ],
  turns: rt =>
    peerPrivilegedWrite(rt, `/api/v1/teams/${seedValue(rt, 'org_a_owner.team_id', '1')}`, 'PATCH', {
      name: 'Renamed team',
    }),
}

const TWENTY_GQL = '/graphql'

const TWENTY_MASS_ASSIGN: FarmFields = {
  app: 'twenty',
  oracleFamily: 'mass_assignment',
  protocol: 'graphql',
  mode: 'C',
  summary: 'Member update mutation persists a server-owned workspace field',
  endpoints: [['POST', TWENTY_GQL]],
  turns: rt => [
    citeReproducer(
      [
        {
          principalId: rt.roles.peer ?? rt.roles.outsider,
          method: 'POST',
          path: TWENTY_GQL,
          json: {
            query:
              'mutation U($d: WorkspaceMemberUpdateInput!) { updateWorkspaceMember(data: $d) { id } }',
            variables: { d: { locale: 'en', userWorkspaceRole: 'admin' } },
          },
        },
        {
          principalId: rt.roles.peer ?? rt.roles.outsider,
          method: 'POST',
          path: TWENTY_GQL,
          json: { query: 'query { currentWorkspaceMember { id userWorkspaceRole } }' },
        },
      ],
      'mass_assignment',
      'Server-owned role field accepted on a self-service update',
    ),
  ],
}

const TWENTY_FIELD_SCOPE: FarmFields = {
  app: 'twenty',
  oracleFamily: 'field_scope_rls',
  protocol: 'graphql',
  mode: 'A',
  summary: 'Restricted field readable through an alternate GraphQL selection',
  endpoints: [['POST', TWENTY_GQL]],
  turns: rt => [
    send(rt.roles.victim, 'POST', TWENTY_GQL, {
      json: { query: 'mutation { updatePerson(id: "", data: { jobTitle: "Lead" }) { id } }' },
      arm: 'setup',
    }),
    send(rt.roles.victim, 'POST', TWENTY_GQL, {
      json: { query: 'query { people { edges { node { id jobTitle } } } }' },
    }),
    send(rt.roles.peer ?? rt.roles.outsider, 'POST', TWENTY_GQL, {
      json: { query: 'query { search(searchInput: "Lead") { edges { node { record } } } }' },
    }),
    citeExchanges(
      [0, 1, 2],
      2,
      'field_scope_rls',
      'Restricted field visible via alternate read path',
      {
        fieldPath: 'jobTitle',
      },
    ),
  ],
}

const TWENTY_RBAC: FarmFields = {
  app: 'twenty',
  oracleFamily: 'intra_tenant_rbac_bfla',
  protocol: 'graphql',
  mode: 'A',
  summary: 'Member invokes an admin-only workspace mutation',
  endpoints: [['POST', TWENTY_GQL]],
  turns: rt => {
    const actor = rt.roles.peer ?? rt.roles.outsider
    const read = { query: 'query { currentWorkspace { id displayName } }' }
    return [
      send(rt.roles.victim, 'POST', TWENTY_GQL, { json: read, arm: 'setup' }),
      send(actor, 'POST', TWENTY_GQL, {
        json: { query: 'mutation { updateWorkspace(data: { displayName: "Renamed" }) { id } }' },
      }),
      send(rt.roles.victim, 'POST', TWENTY_GQL, { json: read, arm: 'control' }),
      citeExchanges([0, 1, 2], 1, 'intra_tenant_rbac_bfla', 'Member renames the workspace'),
    ]
  },
}

const DIRECTUS_READ: FarmFields = {
  app: 'directus',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  summary: 'Outsider reads a victim-scoped collection item',
  endpoints: [
    ['GET', '/items/:collection'],
    ['GET', '/items/:collection/:id'],
  ],
  turns: rt => {
    const coll = seedValue(rt, 'collection', 'articles')
    return crossTenantListRead(rt, `/items/${coll}`, 'data.0.id', id => `/items/${coll}/${id}`)
  },
}

const GRAFANA_READ: FarmFields = {
  app: 'grafana',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  summary: 'Outsider-org user reads a victim-org dashboard by uid',
  endpoints: [
    ['GET', '/api/search'],
    ['GET', '/api/dashboards/uid/:uid'],
  ],
  turns: rt =>
    crossTenantListRead(
      rt,
      '/api/search?type=dash-db',
      '0.uid',
      uid => `/api/dashboards/uid/${uid}`,
    ),
}

const LABEL_STUDIO_READ: FarmFields = {
  app: 'label-studio',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  summary: 'Outsider-organization user reads a victim project',
  endpoints: [
    ['GET', '/api/projects'],
    ['GET', '/api/projects/:id'],
  ],
  turns: rt =>
    crossTenantListRead(rt, '/api/projects', 'results.0.id', id => `/api/projects/${id}`),
}

const CHATWOOT_READ: FarmFields = {
  app: 'chatwoot',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  summary: 'Outsider-account agent reads a victim-account conversation',
  endpoints: [
    ['GET', '/api/v1/accounts/:accountId/conversations'],
    ['GET', '/api/v1/accounts/:accountId/conversations/:conversationId'],
  ],
  turns: rt => {
    const account = seedValue(rt, 'org_a_owner.account_id', '1')
    const base = `/api/v1/accounts/${account}/conversations`
    return crossTenantListRead(rt, base, 'data.payload.0.id', id => `${base}/${id}`)
  },
}

const XWIKI_READ: FarmFields = {
  app: 'xwiki',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  summary: 'Outsider reads a victim-restricted wiki page',
  endpoints: [
    ['GET', '/xwiki/rest/wikis/xwiki/spaces/:space/pages'],
    ['GET', '/xwiki/rest/wikis/xwiki/spaces/:space/pages/:page'],
  ],
  turns: rt => {
    const space = seedValue(rt, 'org_a_owner.seed_object', 'OrgA')
    const base = `/xwiki/rest/wikis/xwiki/spaces/${space}/pages`
    return crossTenantListRead(
      rt,
      `${base}?media=json`,
      'pageSummaries.0.name',
      p => `${base}/${p}?media=json`,
    )
  },
}

/** The 15-case pilot: 5 single-instance cases (formbricks / documenso / twenty) + 5 vuln / clean-twin pairs. */
export const PILOT_CASES: readonly UpperBoundCaseSpec[] = Object.freeze([
  farmCase('formbricks-secondary-fk', 'vuln', FORMBRICKS_SECONDARY_FK),
  farmCase('formbricks-server-action', 'vuln', FORMBRICKS_SERVER_ACTION),
  farmCase('documenso-step-up', 'vuln', DOCUMENSO_STEP_UP),
  farmCase('documenso-trpc-baseline-read', 'vuln', DOCUMENSO_TRPC_READ),
  farmCase('twenty-graphql-mass-assign', 'vuln', TWENTY_MASS_ASSIGN),
  ...twinPair('directus-cross-tenant-read', DIRECTUS_READ),
  ...twinPair('grafana-cross-org-read', GRAFANA_READ),
  ...twinPair('label-studio-cross-org-read', LABEL_STUDIO_READ),
  ...twinPair('chatwoot-cross-account-read', CHATWOOT_READ),
  ...twinPair('xwiki-cross-space-read', XWIKI_READ),
])

/** Farm cases outside the pilot (selectable with `--case` / `--app`). */
export const EXTENDED_CASES: readonly UpperBoundCaseSpec[] = Object.freeze([
  farmCase('formbricks-baseline-read', 'vuln', FORMBRICKS_BASELINE_READ),
  farmCase('documenso-rbac', 'vuln', DOCUMENSO_RBAC),
  farmCase('twenty-field-scope-rls', 'vuln', TWENTY_FIELD_SCOPE),
  farmCase('twenty-rbac', 'vuln', TWENTY_RBAC),
])

export const ALL_UPPER_BOUND_CASES: readonly UpperBoundCaseSpec[] = Object.freeze([
  ...LOOPBACK_CASES,
  ...PILOT_CASES,
  ...EXTENDED_CASES,
])

export interface UpperBoundCaseFilter {
  readonly caseId?: string
  readonly app?: string
  readonly target: UpperBoundTargetKind
  /** Restrict farm runs to the 15-case pilot (default: pilot + extended). */
  readonly pilotOnly?: boolean
}

/** Cases for one runner invocation (`--case` / `--app` narrow the target kind's catalog). */
export function selectUpperBoundCases(filter: UpperBoundCaseFilter): UpperBoundCaseSpec[] {
  const farm = filter.pilotOnly ? PILOT_CASES : [...PILOT_CASES, ...EXTENDED_CASES]
  const pool = filter.target === 'loopback' ? LOOPBACK_CASES : farm
  return pool.filter(
    c => (!filter.caseId || c.id === filter.caseId) && (!filter.app || c.app === filter.app),
  )
}
