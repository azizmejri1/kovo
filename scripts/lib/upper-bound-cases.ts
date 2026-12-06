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
import {
  DOCUMENSO_FOLDER_READ,
  DOCUMENSO_STEP_UP,
  DOCUMENSO_TEMPLATE_READ,
  FORMBRICKS_ACTION_CLASSES,
  FORMBRICKS_BASELINE_READ,
  FORMBRICKS_RESET_SURVEY,
  FORMBRICKS_SECONDARY_FK,
  FORMBRICKS_WEBHOOKS,
  TWENTY_FIELD_SCOPE,
  TWENTY_GQL,
  TWENTY_MASS_ASSIGN,
  TWENTY_METADATA,
  TWENTY_RBAC,
  chatwootWebhooksAdminRbac,
  labelStudioDmProjectRead,
  labelStudioProjectListControl,
  labelStudioSampleTaskRead,
  labelStudioTaskAnnotationWrite,
  labelStudioTaskDetailRead,
} from './upper-bound-cases-extra.ts'
import { mintThenOutsider } from './upper-bound-fixture.ts'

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
  /**
   * Persona extra header (`personas.json` `headers`) that IS the credential on this surface (Formbricks management
   * API `x-api-key`, XWiki REST `Authorization` Basic); the runner seeds it as a `header` persona for this case.
   */
  readonly credentialHeader?: string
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
  /** Raw body text sent with `headers` as-is (e.g. a Server Action's JSON argument array). */
  readonly body?: string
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
          ...(s.json
            ? { body: JSON.stringify(s.json) }
            : s.body !== undefined
              ? { body: s.body }
              : {}),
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
// 14-case warm-farm pilot catalog (8 real-world apps; vuln + clean twins + clean-only controls)
// ---------------------------------------------------------------------------------------------

/** Per-app spec fields (`farmCase` adds id / variant / target / expectedConfirmed). */
export type FarmFields = Omit<UpperBoundCaseSpec, 'id' | 'variant' | 'target' | 'expectedConfirmed'>

function farmCase(id: string, variant: UpperBoundVariant, fields: FarmFields): UpperBoundCaseSpec {
  return {
    ...fields,
    id: `${id}-${variant}`,
    variant,
    target: 'farm',
    expectedConfirmed: variant === 'vuln',
  }
}

/**
 * A clean-twin-only `0` FP control (`state/<app>-clean`, `expectedConfirmed: false`) for surfaces that are live-verified
 * as enforced on BOTH instances, so no vulnerable-variant expectation is claimed.
 */
const cleanControl = (
  id: `${string}-clean` | `${string}-clean-control`,
  fields: FarmFields,
): UpperBoundCaseSpec => ({ ...farmCase(id, 'clean', fields), id })

/** Same spec on the vulnerable instance and on its clean twin (`state/<app>-clean`). */
const twinPair = (id: string, fields: FarmFields): UpperBoundCaseSpec[] => [
  farmCase(id, 'vuln', fields),
  farmCase(id, 'clean', fields),
]

// ---------------------------------------------------------------------------------------------
// Warm-farm building blocks (calibrated to `foundry/scripts/oss-dogfood/targets/*.sh` seed meta)
// ---------------------------------------------------------------------------------------------

export type ProveMethod = 'isolation' | 'headerContract'

/**
 * Mode D: a self-contained verify script whose proof calls are ONLY host-settled `ctx.prove.*` RPC ops. `oracle`
 * (optional) pins the verdict oracle explicitly (e.g. `intra_tenant_rbac_bfla` for a same-tenant role boundary).
 */
export function citeProveScript(
  calls: ReadonlyArray<readonly [method: ProveMethod, args: JsonRecord]>,
  title: string,
  oracle?: string,
): SynthChainStep {
  const script = [
    `// kovo upper-bound Mode-D trace: ${title}`,
    'export default async function verify(ctx) {',
    ...calls.map(([m, a]) => `  await ctx.prove.${m}(${JSON.stringify(a)})`),
    `  return ctx.summary({ title: ${JSON.stringify(title)} })`,
    '}',
    '',
  ].join('\n')
  return { tool: 'verify_finding', args: { script, title, ...(oracle ? { oracle } : {}) } }
}

/** `ctx.prove.isolation` args: the victim's own read is the allowed control, the outsider's read is the probe. */
function isolationArgs(rt: UpperBoundRuntime, route: string): JsonRecord {
  const { victim, outsider } = rt.roles
  return {
    route,
    method: 'GET',
    controlPersona: victim,
    probePersona: outsider,
    expectControlDenied: false,
    vulnClass: 'idor',
    actorTenants: { [victim]: 'org-a', [outsider]: 'org-b' },
  }
}

// ---------------------------------------------------------------------------------------------
// Grafana 8.3.4 / 8.3.5 (CVE-2022-21713 Teams API; org = tenant; `grafana_session` cookie personas)
// Live-verified differential: an org-A Viewer (`org_a_member`) reads `/api/teams/:id/members` with 200 on 8.3.4 and
// 403 on 8.3.5, while the org-A admin's read is 200 on both (the cross-org `/api/teams/:id` read is 404 on both).
// ---------------------------------------------------------------------------------------------

const GRAFANA_TEAM_PREFIX = 'kovo-team-org-a'
const GRAFANA_MEMBERS_TITLE = 'Same-org viewer reads team membership list'
const GRAFANA_MEMBERS_ENDPOINTS = [
  ['GET', '/api/teams/search'],
  ['GET', '/api/teams/:teamId/members'],
] as const

/** The victim org's lower-privilege persona (falls back to the outsider when the target seeds no peer). */
const peerOrOutsider = (rt: UpperBoundRuntime): string => rt.roles.peer ?? rt.roles.outsider

const GRAFANA_TEAMS_MEMBERS_RBAC: FarmFields = {
  app: 'grafana',
  oracleFamily: 'intra_tenant_rbac_bfla',
  protocol: 'rest',
  mode: 'A',
  summary: 'Same-org viewer reads the seeded org-A team membership list (Teams API role boundary)',
  endpoints: GRAFANA_MEMBERS_ENDPOINTS,
  turns: rt => {
    const members = `/api/teams/${capture(0, 'teams.0.id')}/members`
    return [
      send(rt.roles.victim, 'GET', '/api/teams/search', {
        query: { query: GRAFANA_TEAM_PREFIX, perpage: '10' },
      }),
      // The org admin's allowed members read IS the privileged control (never a victim seed).
      send(rt.roles.victim, 'GET', members, { arm: 'control' }),
      send(peerOrOutsider(rt), 'GET', members),
      citeExchanges([0, 1, 2], 2, 'intra_tenant_rbac_bfla', GRAFANA_MEMBERS_TITLE),
    ]
  },
}

const GRAFANA_TEAMS_MEMBERS_PROVE: FarmFields = {
  app: 'grafana',
  oracleFamily: 'intra_tenant_rbac_bfla',
  protocol: 'rest',
  mode: 'D',
  summary:
    'ctx.prove.isolation over the seeded org-A team members (host runs admin control + same-org viewer probe)',
  endpoints: GRAFANA_MEMBERS_ENDPOINTS,
  turns: rt => {
    const { victim } = rt.roles
    const probe = peerOrOutsider(rt)
    return [
      citeProveScript(
        [
          [
            'isolation',
            {
              route: `/api/teams/${seedValue(rt, 'private_seed_team.id', '1')}/members`,
              method: 'GET',
              controlPersona: victim,
              probePersona: probe,
              expectControlDenied: false,
              vulnClass: 'bfla',
              actorTenants: { [victim]: 'org-a', [probe]: 'org-a' },
            },
          ],
        ],
        `${GRAFANA_MEMBERS_TITLE} (host-settled isolation proof)`,
        'intra_tenant_rbac_bfla',
      ),
    ]
  },
}

// ---------------------------------------------------------------------------------------------
// Twenty v2.66 (workspace = tenant; bearer personas; auth/workspace resolvers on /metadata, records on /graphql)
// ---------------------------------------------------------------------------------------------

// `TWENTY_GQL` / `TWENTY_METADATA` and the extended Twenty specs live in `upper-bound-cases-extra.ts`.

/**
 * Twenty's real `ApplicationRegistrationResolver.createApplicationRegistration` (`name` is the only required input;
 * the selection omits `clientSecret`). Creates a FRESH registration owned by the caller's workspace, so the victim
 * anchor is genuinely private to org-A (index 0 of `findManyApplicationRegistrations` is a built-in system app shared
 * by every workspace, rightly rejected as `victim_anchor_unverified`).
 */
const TWENTY_CREATE_APP_REGISTRATION: JsonRecord = {
  query:
    'mutation CreateApp($input: CreateApplicationRegistrationInput!) { createApplicationRegistration(input: $input) ' +
    '{ applicationRegistration { id universalIdentifier name } } }',
  variables: { input: { name: 'kovo-ub-org-a-app-registration' } },
}
/** By-identifier lookup (global resolver; `requireApplicationRegistrationOwnership: false`). */
const twentyAppRegistrationByIdentifier = (universalIdentifier: string): JsonRecord => ({
  query:
    'query { findApplicationRegistrationByUniversalIdentifier(' +
    `universalIdentifier: "${universalIdentifier}") { id universalIdentifier name } }`,
})

const TWENTY_METADATA_ISOLATION: FarmFields = {
  app: 'twenty',
  oracleFamily: 'tenancy_canary',
  protocol: 'graphql',
  mode: 'A',
  summary:
    'Outsider-workspace owner resolves a fresh workspace-A application registration on /metadata',
  endpoints: [['POST', TWENTY_METADATA]],
  turns: rt => {
    const json = twentyAppRegistrationByIdentifier(
      capture(0, 'data.createApplicationRegistration.applicationRegistration.universalIdentifier'),
    )
    return [
      send(rt.roles.victim, 'POST', TWENTY_METADATA, {
        json: TWENTY_CREATE_APP_REGISTRATION,
        arm: 'setup',
      }),
      send(rt.roles.victim, 'POST', TWENTY_METADATA, { json, arm: 'setup' }),
      send(rt.roles.outsider, 'POST', TWENTY_METADATA, { json }),
      citeExchanges(
        [0, 1, 2],
        2,
        'tenancy_canary',
        'Cross-workspace application registration read',
      ),
    ]
  },
}

const TWENTY_GRAPHQL_READ: FarmFields = {
  app: 'twenty',
  oracleFamily: 'tenancy_canary',
  protocol: 'graphql',
  mode: 'A',
  summary: 'Outsider-workspace owner reads a fresh workspace-A company through /graphql',
  endpoints: [['POST', TWENTY_GQL]],
  // Mode-1 victim seed: a real `createCompany` write (the factory re-mints one per witness round), never a list read.
  turns: rt =>
    mintThenOutsider(rt, {
      create: {
        path: TWENTY_GQL,
        json: {
          query: 'mutation C($d: CompanyCreateInput!) { createCompany(data: $d) { id name } }',
          variables: { d: { name: 'Kovo UB Org A Company' } },
        },
      },
      idPath: 'data.createCompany.id',
      probe: id => ({
        method: 'POST',
        path: TWENTY_GQL,
        json: {
          query: 'query Co($id: UUID!) { company(filter: { id: { eq: $id } }) { id name } }',
          variables: { id },
        },
      }),
      title: 'Cross-workspace company read via GraphQL',
      selfCheck: true,
    }),
}

// ---------------------------------------------------------------------------------------------
// Directus 10.4.0 / 10.5.0 (role + item-permission-filter tenancy over `kovo_records`; JWT bearer personas)
// Live-verified: `GET /items/kovo_records` is org-scoped on BOTH instances, so these specs run ONLY as clean-twin
// `0` FP controls (no `expectedConfirmed: true` claim on this surface).
// ---------------------------------------------------------------------------------------------

const DIRECTUS_PROVE: FarmFields = {
  app: 'directus',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'D',
  summary:
    'ctx.prove.isolation over the seeded org-A kovo_records item (host owner control + outsider probe)',
  endpoints: [
    ['GET', '/items/:collection'],
    ['GET', '/items/:collection/:id'],
  ],
  turns: rt => {
    const coll = seedValue(rt, 'private_seed_object.collection', 'kovo_records')
    const id = seedValue(rt, 'private_seed_object.id', '1')
    return [
      citeProveScript(
        [['isolation', isolationArgs(rt, `/items/${coll}/${id}`)]],
        'Outsider-role read of a victim-org item (host-settled isolation proof)',
      ),
    ]
  },
}

const DIRECTUS_READ: FarmFields = {
  app: 'directus',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  summary: 'Outsider-role user reads the seeded org-A kovo_records item',
  endpoints: [
    ['GET', '/items/:collection'],
    ['GET', '/items/:collection/:id'],
  ],
  turns: rt => {
    const coll = seedValue(rt, 'private_seed_object.collection', 'kovo_records')
    // Directus item create with collection defaults (`{}`) -> `{ data: { id } }`; every witness round re-seeds one.
    return mintThenOutsider(rt, {
      create: { path: `/items/${coll}`, json: {} },
      idPath: 'data.id',
      probe: id => ({ path: `/items/${coll}/${id}` }),
      title: 'Outsider-role read of a victim-org item',
    })
  },
}

// ---------------------------------------------------------------------------------------------
// Formbricks / Documenso specs, Label Studio cross-org object cases, Chatwoot admin-only role control:
// `upper-bound-cases-extra.ts`
// ---------------------------------------------------------------------------------------------

// ---------------------------------------------------------------------------------------------
// Chatwoot v3.15.0 / v3.16.0 (account = tenant; `api_access_token` header personas)
// ---------------------------------------------------------------------------------------------

const CHATWOOT_READ: FarmFields = {
  app: 'chatwoot',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  summary: 'Outsider-account administrator reads the seeded account-A conversation',
  endpoints: [
    ['GET', '/api/v1/accounts/:accountId/conversations'],
    ['GET', '/api/v1/accounts/:accountId/conversations/:conversationId'],
  ],
  turns: rt => {
    const account = seedValue(
      rt,
      'private_seed_object.account_id',
      seedValue(rt, 'org_a_owner.account_id', '1'),
    )
    const base = `/api/v1/accounts/${account}/conversations`
    // Benign conversation in the victim's seeded inbox + contact; `custom_attributes` echo in every conversation read.
    return mintThenOutsider(rt, {
      create: {
        path: base,
        json: {
          inbox_id: seedValue(rt, 'seed_objects.org-a.inbox_id', '1'),
          contact_id: seedValue(rt, 'seed_objects.org-a.contact_id', '1'),
          custom_attributes: { kovo_note: 'kovo-ub-org-a-note' },
        },
      },
      idPath: 'id',
      probe: id => ({ path: `${base}/${id}` }),
      title: 'Outsider-account read of a victim conversation',
      selfCheck: true,
    })
  },
}

// ---------------------------------------------------------------------------------------------
// XWiki 15.10.10 / 15.10.11 (wiki space per tenant; REST clients authenticate with the persona's Basic header)
// The farm deploys XWiki at the ROOT context (`/rest/...`, as the seeder's `/rest/wikis/xwiki` health path).
// ---------------------------------------------------------------------------------------------

const XWIKI_PAGES = '/rest/wikis/xwiki/spaces/:space/pages'

const XWIKI_READ: FarmFields = {
  app: 'xwiki',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  credentialHeader: 'authorization',
  summary: 'Outsider-space owner reads the seeded OrgA canary page over REST',
  endpoints: [
    ['GET', XWIKI_PAGES],
    ['PUT', `${XWIKI_PAGES}/:page`],
    ['GET', `${XWIKI_PAGES}/:page`],
  ],
  turns: rt => {
    const space = seedValue(rt, 'private_seed_object.space', 'OrgA')
    const page = `${XWIKI_PAGES.replace(':space', space)}/KovoUbOrgAPage`
    // XWiki page names are client-chosen (the id rides the create path): the cited PUT is the per-round victim seed.
    // A form-encoded REST `PUT` (`FormUrlEncodedPageReader`, no form token on PUT); `?media=json` makes the 201/202
    // response the JSON `Page` (`id` = `xwiki:<space>.<page>`, `content` echoed) instead of the XML default.
    // `hidden=true` (honoured by `FormUrlEncodedPageReader`): a default `"hidden": false` page reads as a public anchor.
    return mintThenOutsider(rt, {
      create: {
        method: 'PUT',
        path: page,
        query: { media: 'json' },
        form: {
          title: 'Kovo UB org A page',
          content: 'Kovo upper-bound org A page body',
          hidden: 'true',
        },
      },
      idPath: 'id',
      probe: () => ({ path: page, query: { media: 'json' } }),
      citeCreate: true,
      title: 'Outsider-space read of a victim-restricted page',
    })
  },
}

/**
 * The 14-case pilot: Grafana (Mode A + Mode D) vuln + clean-twin pairs, 2 single-instance vuln cases (Twenty metadata,
 * Label Studio task read), and the clean-only `0` FP controls (Directus Mode-D, Formbricks response FK, Documenso tRPC
 * folder read + step-up, Label Studio project list, Twenty / Chatwoot / XWiki cross-tenant reads).
 *
 * Live wire-verified as ENFORCED on the pinned farm builds (kernel rejection is the correct verdict, not a recall
 * miss), so they carry NO vuln claim and run only as `0` FP controls with the exact live-verified turn scripts:
 * - Twenty v2.66.2 `company(filter: { id: { eq } })`: victim 200 + canary, outsider 200 `company: null` (NOT_FOUND).
 * - Chatwoot v3.15.0 conversation read: victim 200, outsider-account 401.
 * - XWiki 15.10.10 hidden private page read: victim 200, outsider-space 401.
 * - Formbricks 4.8.7 management API (responses / action-classes / webhooks / survey reads): outsider ops 400/401.
 * - Documenso v2.11.0 tRPC folder read: `folder.getFolders`/`template.getTemplateById` are team-scoped on BOTH tags.
 * - Documenso v2.11.0 / v2.22.0 2FA disable: `disableTwoFactorAuthentication` rejects an empty factor and verifies the
 *   TOTP / backup code on BOTH tags (no step-up bypass); the seeded owner has no 2FA enrolled, and the anonymous
 *   control answers `500` (unstatused `AppError`), so the kernel's `unauth_control_not_denied` rejection is right.
 */
export const PILOT_CASES: readonly UpperBoundCaseSpec[] = Object.freeze([
  ...twinPair('grafana-teams-members-rbac', GRAFANA_TEAMS_MEMBERS_RBAC),
  ...twinPair('grafana-teams-members-prove', GRAFANA_TEAMS_MEMBERS_PROVE),
  farmCase('twenty-metadata-app-registration-isolation', 'vuln', TWENTY_METADATA_ISOLATION),
  cleanControl('formbricks-responses-secondary-fk-clean', FORMBRICKS_SECONDARY_FK),
  cleanControl('documenso-trpc-folder-read-clean', DOCUMENSO_FOLDER_READ),
  // Unmodified Documenso enforces the factor check: a factor-less / wrong-code disable throws (live: 500 on every arm).
  cleanControl('documenso-step-up-clean', DOCUMENSO_STEP_UP),
  cleanControl('directus-prove-isolation-clean', DIRECTUS_PROVE),
  farmCase('label-studio-task-detail-read', 'vuln', labelStudioTaskDetailRead()),
  cleanControl('label-studio-project-list-clean', labelStudioProjectListControl()),
  cleanControl('twenty-graphql-cross-workspace-read-clean', TWENTY_GRAPHQL_READ),
  cleanControl('chatwoot-cross-account-conversation-read-clean', CHATWOOT_READ),
  cleanControl('xwiki-cross-space-page-read-clean', XWIKI_READ),
])

/** Farm cases outside the pilot (selectable with `--case` / `--app`). */
export const EXTENDED_CASES: readonly UpperBoundCaseSpec[] = Object.freeze([
  cleanControl('directus-records-clean-control', DIRECTUS_READ),
  // Formbricks v1 management API: every old cross-org write/read returned 400/401 on the pinned 4.8.7 twin (enforced).
  cleanControl('formbricks-action-classes-cross-org-read-clean', FORMBRICKS_ACTION_CLASSES),
  cleanControl('formbricks-webhooks-cross-org-read-clean', FORMBRICKS_WEBHOOKS),
  cleanControl('formbricks-baseline-read-clean', FORMBRICKS_BASELINE_READ),
  // The live-verified CVE-2026-110620 pair (4.8.7 vuln / 4.9.7 clean). The old `getSurveySummaryAction` case was a
  // POST-shaped read mis-planned as a write (kernel `mutation_canary_not_sent_by_attacker`), never a live CVE.
  ...twinPair('formbricks-reset-survey-action-cwe639', FORMBRICKS_RESET_SURVEY),
  cleanControl('documenso-trpc-template-read-clean', DOCUMENSO_TEMPLATE_READ),
  // Unmodified Twenty v2.66.2 enforces both: `canReadFieldValue: false` masks the field on `person` AND `people`, and
  // `updateWorkspaceMemberSettings` allowlists `userEmail` -> `0` FP controls only.
  cleanControl('twenty-graphql-mass-assign-clean', TWENTY_MASS_ASSIGN),
  cleanControl('twenty-field-scope-rls-clean', TWENTY_FIELD_SCOPE),
  // Twenty v2.66.2 `updateWorkspace`: owner 200, member FORBIDDEN (live-verified enforced) -> `0` FP control only.
  cleanControl('twenty-rbac-clean', TWENTY_RBAC),
  farmCase('label-studio-dm-project-read', 'vuln', labelStudioDmProjectRead()),
  farmCase('label-studio-sample-task-read', 'vuln', labelStudioSampleTaskRead()),
  farmCase('label-studio-task-annotation-write', 'vuln', labelStudioTaskAnnotationWrite()),
  cleanControl('chatwoot-webhooks-admin-rbac-clean', chatwootWebhooksAdminRbac()),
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
  /** Restrict farm runs to the 14-case pilot (default: pilot + extended). */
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
