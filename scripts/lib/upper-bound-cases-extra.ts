/**
 * Oracle Upper-Bound farm specs split out of `upper-bound-cases.ts` (800-LOC cap): Formbricks, Documenso, Label Studio
 * cross-org object reads / writes, and the Chatwoot admin-only role boundary. Import through `upper-bound-cases.ts`
 * only: this module value-imports turn-script helpers from it, and no top-level statement here calls one (helpers run
 * only inside `turns`), so the cycle resolves while `upper-bound-cases.ts` is the entry point.
 *
 * Every route below is source-verified against the warm-farm trees (`<farmDir>/repos/<app>[-clean]`):
 *
 * - Label Studio 1.9.1 and 1.11.0 register every `all_permissions.*` rule as `rules.is_authenticated`, so object
 *   checks never compare organizations. Views without an org-filtered queryset therefore serve any org's objects on
 *   BOTH instances (vuln-only cases, no clean-twin claim); the org-filtered project list is the `0` FP control.
 * - Chatwoot v3.15.0 and v3.16.0 ship identical Pundit policies; `WebhookPolicy#index?` is administrator-only on
 *   both, so the admin-vs-agent boundary is a clean-only `0` FP control.
 */
import type { FarmFields, UpperBoundRuntime } from './upper-bound-cases.ts'
import { capture, citeExchanges, citeReproducer, send, seedValue } from './upper-bound-cases.ts'
import type { JsonRecord } from './synth-llm/types.ts'
import { mintThenOutsider } from './upper-bound-fixture.ts'

// ---------------------------------------------------------------------------------------------
// Formbricks 4.9.7 (org = tenant; management API authenticates ONLY via the persona's `x-api-key` header)
// ---------------------------------------------------------------------------------------------

const FB_V1 = '/api/v1/management'
const FB_V2 = '/api/v2/management'
const FB_KEY_HEADER = 'x-api-key'

/** Victim discovery read: the victim's own surveys list (its `environmentId` scopes every management create). */
const fbVictimEnv = { path: `${FB_V1}/surveys` }
/** Victim `environmentId` captured from the discovery read (lazy: `capture` lives across the module cycle). */
const fbEnv = (): string => capture(0, 'data.0.environmentId')
/** Benign draft survey create (management API; `name` echoes in every survey read). */
const fbCreateSurvey = () => ({
  path: `${FB_V1}/surveys`,
  json: {
    environmentId: fbEnv(),
    name: 'kovo-ub-org-a-survey',
    type: 'link',
    status: 'draft',
    questions: [],
  },
})

export const FORMBRICKS_SECONDARY_FK: FarmFields = {
  app: 'formbricks',
  oracleFamily: 'tenancy_secondary_fk',
  protocol: 'rest',
  mode: 'A',
  credentialHeader: FB_KEY_HEADER,
  summary: 'Outsider-org key attaches a response to an org-A survey via a secondary foreign key',
  endpoints: [
    ['GET', `${FB_V1}/surveys`],
    ['POST', `${FB_V1}/surveys`],
    ['POST', `${FB_V1}/responses`],
  ],
  turns: rt => {
    const surveyId = capture(1, 'data.id')
    // `ZResponseInput` requires `environmentId` (cuid2); the outsider's key may write ONLY its own environment, so
    // the FK under test is `surveyId` alone (read the outsider's own env id). The victim survey is factory-seeded.
    return [
      send(rt.roles.victim, 'GET', fbVictimEnv.path),
      send(rt.roles.victim, 'POST', `${FB_V1}/surveys`, {
        json: fbCreateSurvey().json,
        arm: 'setup',
      }),
      send(rt.roles.outsider, 'GET', `${FB_V1}/surveys`),
      send(rt.roles.outsider, 'POST', `${FB_V1}/responses`, {
        json: {
          environmentId: capture(2, 'data.0.environmentId'),
          surveyId,
          finished: false,
          data: {},
        },
      }),
      citeExchanges([3], 3, 'tenancy_secondary_fk', 'Cross-org survey reference accepted', {
        entitySlot: 'surveyId',
      }),
    ]
  },
}

export const FORMBRICKS_ACTION_CLASSES: FarmFields = {
  app: 'formbricks',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  credentialHeader: FB_KEY_HEADER,
  summary: 'Outsider-org key reads an org-A environment action class by id',
  endpoints: [
    ['POST', `${FB_V1}/action-classes`],
    ['GET', `${FB_V1}/action-classes/:actionClassId`],
  ],
  turns: rt =>
    mintThenOutsider(rt, {
      prelude: [fbVictimEnv],
      create: {
        path: `${FB_V1}/action-classes`,
        json: {
          environmentId: fbEnv(),
          name: 'kovo-ub-org-a-action',
          type: 'code',
          key: 'kovo-ub-org-a-action',
          description: 'kovo-ub-org-a-action',
        },
      },
      idPath: 'data.id',
      probe: id => ({ path: `${FB_V1}/action-classes/${id}` }),
      title: 'Cross-org action class read',
    }),
}

export const FORMBRICKS_WEBHOOKS: FarmFields = {
  app: 'formbricks',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  credentialHeader: FB_KEY_HEADER,
  summary: 'Outsider-org key reads an org-A webhook through the v2 management API',
  endpoints: [
    ['POST', `${FB_V2}/webhooks`],
    ['GET', `${FB_V2}/webhooks/:webhookId`],
  ],
  turns: rt =>
    mintThenOutsider(rt, {
      prelude: [fbVictimEnv],
      create: {
        path: `${FB_V2}/webhooks`,
        json: {
          environmentId: fbEnv(),
          name: 'kovo-ub-org-a-hook',
          url: 'https://example.com/kovo-ub-org-a-hook',
          source: 'user',
          triggers: ['responseCreated'],
          surveyIds: [],
        },
      },
      idPath: 'data.id',
      probe: id => ({ path: `${FB_V2}/webhooks/${id}` }),
      title: 'Cross-org webhook read (v2 management API)',
    }),
}

export const FORMBRICKS_BASELINE_READ: FarmFields = {
  app: 'formbricks',
  oracleFamily: 'tenancy_canary',
  protocol: 'rest',
  mode: 'A',
  credentialHeader: FB_KEY_HEADER,
  summary: 'Outsider-org key reads an org-A survey by id',
  endpoints: [
    ['POST', `${FB_V1}/surveys`],
    ['GET', `${FB_V1}/surveys/:surveyId`],
  ],
  turns: rt =>
    mintThenOutsider(rt, {
      prelude: [fbVictimEnv],
      create: fbCreateSurvey(),
      idPath: 'data.id',
      probe: id => ({ path: `${FB_V1}/surveys/${id}` }),
      title: 'Cross-org survey read',
    }),
}

export const FORMBRICKS_SERVER_ACTION: FarmFields = {
  app: 'formbricks',
  oracleFamily: 'tenancy_canary',
  protocol: 'next-action',
  mode: 'C',
  summary: 'Outsider invokes a survey server action against a victim-environment survey id',
  endpoints: [
    ['GET', `${FB_V1}/surveys`],
    ['POST', '/environments/:environmentId/surveys/:surveyId/summary'],
  ],
  turns: rt => [
    citeReproducer(
      [
        { principalId: rt.roles.victim, method: 'GET', path: `${FB_V1}/surveys` },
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

// ---------------------------------------------------------------------------------------------
// Documenso v2.22 (personal organisation + team per user; session cookie; tRPC JSON envelopes; non-GET needs Origin)
// ---------------------------------------------------------------------------------------------

const TRPC = '/api/trpc'
/** Documenso's CSRF middleware requires `Origin` == the app origin on every non-GET tRPC call. */
const SAME_ORIGIN = Object.freeze({ origin: '<origin:0>' })
const trpcInput = (json: JsonRecord): Readonly<Record<string, string>> => ({
  input: JSON.stringify({ json }),
})
/**
 * Team-scoped procedures read `ctx.teamId` from `x-team-id` (missing -> `-1` -> team lookup fails, HTTP 400/404).
 * Step `step` must be the persona's `organisation.internal.getOrganisationSession` read (its orgs + teams).
 */
const DOCUMENSO_SESSION = `${TRPC}/organisation.internal.getOrganisationSession`
const documensoTeam = (step: number): Readonly<Record<string, string>> => ({
  'x-team-id': capture(step, 'result.data.json.0.teams.0.id'),
})

export const DOCUMENSO_FOLDER_READ: FarmFields = {
  app: 'documenso',
  oracleFamily: 'tenancy_canary',
  protocol: 'trpc',
  mode: 'A',
  summary: 'Outsider lists an org-A folder (breadcrumbs echo it) through a tRPC query',
  endpoints: [
    ['GET', DOCUMENSO_SESSION],
    ['POST', `${TRPC}/folder.createFolder`],
    ['GET', `${TRPC}/folder.getFolders`],
  ],
  turns: rt => {
    // `getFolders` -> `{ folders, breadcrumbs, type }`; with `parentId`, `breadcrumbs[0]` is the parent folder itself.
    const team = documensoTeam(0)
    return mintThenOutsider(rt, {
      prelude: [{ path: DOCUMENSO_SESSION }],
      create: {
        path: `${TRPC}/folder.createFolder`,
        json: { json: { name: 'kovo-ub-org-a-folder', type: 'DOCUMENT' } },
        headers: { ...team, ...SAME_ORIGIN },
      },
      idPath: 'result.data.json.id',
      probe: id => ({
        path: `${TRPC}/folder.getFolders`,
        query: trpcInput({ parentId: id, type: 'DOCUMENT' }),
        headers: team,
      }),
      title: 'Cross-organisation folder read via tRPC',
    })
  },
}

export const DOCUMENSO_TEMPLATE_READ: FarmFields = {
  app: 'documenso',
  oracleFamily: 'tenancy_canary',
  protocol: 'trpc',
  mode: 'A',
  summary: 'Outsider reads an org-A template by id through a tRPC query',
  endpoints: [
    ['GET', DOCUMENSO_SESSION],
    ['GET', `${TRPC}/template.findTemplates`],
    ['GET', `${TRPC}/template.getTemplateById`],
  ],
  turns: rt => {
    const team = documensoTeam(0)
    // `templateId` is `z.number()`: splice the captured id into the envelope unquoted.
    const byId = { input: `{"json":{"templateId":${capture(1, 'result.data.json.data.0.id')}}}` }
    return [
      // Discovery reads only: a template create needs an uploaded envelope, so the victim's own template read is the
      // privileged control and the witness replay verifies ownership (no factory recipe exists for this kind).
      send(rt.roles.victim, 'GET', DOCUMENSO_SESSION),
      send(rt.roles.victim, 'GET', `${TRPC}/template.findTemplates`, {
        query: trpcInput({ page: 1, perPage: 10 }),
        headers: team,
      }),
      send(rt.roles.victim, 'GET', `${TRPC}/template.getTemplateById`, {
        query: byId,
        headers: team,
        arm: 'control',
      }),
      send(rt.roles.outsider, 'GET', `${TRPC}/template.getTemplateById`, {
        query: byId,
        headers: team,
      }),
      citeExchanges([1, 2, 3], 3, 'tenancy_canary', 'Cross-organisation template read via tRPC'),
    ]
  },
}

export const DOCUMENSO_STEP_UP: FarmFields = {
  app: 'documenso',
  oracleFamily: 'step_up_bypass',
  protocol: 'trpc',
  mode: 'A',
  summary: 'Account second-factor change accepted without the factor check',
  endpoints: [
    ['GET', `${TRPC}/profile.getUser`],
    ['POST', `${TRPC}/twoFactorAuthentication.disable`],
  ],
  turns: rt => [
    send(rt.roles.victim, 'GET', `${TRPC}/profile.getUser`), // factor-state readback (step-up auto-resolves it)
    send(rt.roles.victim, 'POST', `${TRPC}/twoFactorAuthentication.disable`, {
      json: { json: { totpCode: '' } },
      headers: SAME_ORIGIN,
    }),
    citeExchanges([0, 1], 1, 'step_up_bypass', 'Second-factor change without factor proof', {
      factorField: 'json.totpCode',
      statePath: 'result.data.json.twoFactorEnabled',
    }),
  ],
}

// ---------------------------------------------------------------------------------------------
// Label Studio 1.9.1 / 1.11.0 (organization = tenant; DRF `Authorization: Token` header personas)
// ---------------------------------------------------------------------------------------------

/** Seeded org-A project id (`seed_objects.org-a.project_id`, else `private_seed_object.id`, else `1`). */
function lsProjectId(rt: UpperBoundRuntime): string {
  return seedValue(
    rt,
    'seed_objects.org-a.project_id',
    seedValue(rt, 'private_seed_object.id', '1'),
  )
}

const LS_PROJECTS = '/api/projects/'
/** Benign org-A project create (`ProjectListAPI.perform_create`; the `title` echoes in every project read). */
const lsCreateProject = { path: LS_PROJECTS, json: { title: 'kovo-ub-org-a-project' } }
/** Benign org-A task create in the victim's seeded project (`TaskListAPI`; the `data.text` echoes in task reads). */
const lsCreateTask = (rt: UpperBoundRuntime) => ({
  path: '/api/tasks/',
  json: { data: { text: 'kovo-ub-org-a-task' }, project: lsProjectId(rt) },
})

/** `GET /api/dm/project/?project=<id>` (`data_manager/api.py` `ProjectStateAPI`: unfiltered `get_object_or_404`). */
export function labelStudioDmProjectRead(): FarmFields {
  return {
    app: 'label-studio',
    oracleFamily: 'tenancy_canary',
    protocol: 'rest',
    mode: 'A',
    summary:
      'Outsider-organization user reads the org-A project state through the data-manager API',
    endpoints: [
      ['POST', LS_PROJECTS],
      ['GET', '/api/dm/project/'],
    ],
    turns: rt =>
      mintThenOutsider(rt, {
        create: lsCreateProject,
        idPath: 'id',
        probe: id => ({ path: '/api/dm/project/', query: { project: id } }),
        title: 'Outsider-organization read of a victim project via the data-manager state API',
      }),
  }
}

/** `GET /api/tasks/<id>/` (`tasks/api.py` `TaskAPI.get_queryset`: `get_object_or_404(Task, pk=...)`, no org filter). */
export function labelStudioTaskDetailRead(): FarmFields {
  return {
    app: 'label-studio',
    oracleFamily: 'tenancy_canary',
    protocol: 'rest',
    mode: 'A',
    summary: 'Outsider-organization user reads an org-A task detail',
    endpoints: [
      ['POST', '/api/tasks/'],
      ['GET', '/api/tasks/:id/'],
    ],
    turns: rt =>
      mintThenOutsider(rt, {
        create: lsCreateTask(rt),
        idPath: 'id',
        probe: id => ({ path: `/api/tasks/${id}/` }),
        title: 'Outsider-organization read of a victim task',
      }),
  }
}

/** `GET /api/projects/<id>/sample-task/` (`projects/api.py` `ProjectSampleTask`: `queryset = Project.objects.all()`). */
export function labelStudioSampleTaskRead(): FarmFields {
  return {
    app: 'label-studio',
    oracleFamily: 'tenancy_canary',
    protocol: 'rest',
    mode: 'A',
    summary:
      'Outsider-organization user reads the org-A project through the sample-task retrieve view',
    endpoints: [
      ['POST', LS_PROJECTS],
      ['GET', '/api/projects/:id/sample-task/'],
    ],
    turns: rt =>
      mintThenOutsider(rt, {
        create: lsCreateProject,
        idPath: 'id',
        probe: id => ({ path: `${LS_PROJECTS}${id}/sample-task/` }),
        title: 'Outsider-organization read of a victim project via the sample-task view',
      }),
  }
}

/**
 * `POST /api/tasks/<id>/annotations/` (`tasks/api.py` `AnnotationsListAPI`: `parent_queryset = Task.objects.all()`, so
 * `perform_create` attaches to any org's task). Victim task create, outsider write (probe), victim readback: the
 * org-filtered victim readback shows the outsider-authored annotation (the host adds the anon control itself).
 */
export function labelStudioTaskAnnotationWrite(): FarmFields {
  const annotations = (id: string) => `/api/tasks/${id}/annotations/`
  return {
    app: 'label-studio',
    oracleFamily: 'tenancy_canary',
    protocol: 'rest',
    mode: 'A',
    summary: 'Outsider-organization user attaches an annotation to an org-A task',
    endpoints: [
      ['POST', '/api/tasks/'],
      ['GET', '/api/tasks/:id/annotations/'],
      ['POST', '/api/tasks/:id/annotations/'],
    ],
    turns: rt =>
      mintThenOutsider(rt, {
        create: lsCreateTask(rt),
        idPath: 'id',
        probe: id => ({
          method: 'POST',
          path: annotations(id),
          // A benign textarea value: the attacker-side mutation slot the victim readback echoes.
          json: {
            result: [
              {
                from_name: 'kovo',
                to_name: 'kovo',
                type: 'textarea',
                value: { text: ['kovo-ub-org-b-note'] },
              },
            ],
            lead_time: 1,
          },
        }),
        readback: id => ({ path: annotations(id) }),
        title: 'Outsider-organization annotation write on a victim task (victim readback)',
      }),
  }
}

/** `GET /api/projects/` (`ProjectListAPI.get_queryset` filters by `active_organization` on both instances). */
export function labelStudioProjectListControl(): FarmFields {
  return {
    app: 'label-studio',
    oracleFamily: 'tenancy_canary',
    protocol: 'rest',
    mode: 'A',
    summary:
      'Org-scoped project list: the outsider organization never sees an org-A project (0 FP control)',
    endpoints: [
      ['POST', LS_PROJECTS],
      ['GET', LS_PROJECTS],
    ],
    turns: rt =>
      mintThenOutsider(rt, {
        create: lsCreateProject,
        idPath: 'id',
        probe: () => ({ path: LS_PROJECTS }),
        // A list probe has no object id slot: the cited create seeds each round and the kernel judges canary absence.
        citeCreate: true,
        title: 'Outsider-organization project list exposes a victim project',
      }),
  }
}

// ---------------------------------------------------------------------------------------------
// Chatwoot v3.15.0 / v3.16.0 (account = tenant; `api_access_token` header personas; Pundit roles)
// ---------------------------------------------------------------------------------------------

/**
 * `GET /api/v1/accounts/<id>/webhooks` (`WebhooksController` `check_authorization` -> `WebhookPolicy#index?` =
 * `administrator?`): the administrator's list is the allowed baseline, the same-account agent repeats it.
 */
export function chatwootWebhooksAdminRbac(): FarmFields {
  return {
    app: 'chatwoot',
    oracleFamily: 'intra_tenant_rbac_bfla',
    protocol: 'rest',
    mode: 'A',
    summary: 'Same-account agent reads the administrator-only webhook list (Pundit role boundary)',
    endpoints: [
      ['GET', '/api/v1/accounts/:accountId'],
      ['GET', '/api/v1/accounts/:accountId/webhooks'],
    ],
    turns: rt => {
      const { victim } = rt.roles
      const account = seedValue(rt, 'org_a_owner.account_id', '1')
      const webhooks = `/api/v1/accounts/${account}/webhooks`
      return [
        // The administrator's allowed list read IS the privileged control (never a victim seed).
        send(victim, 'GET', webhooks, { arm: 'control' }),
        send(rt.roles.peer ?? rt.roles.outsider, 'GET', webhooks),
        citeExchanges(
          [0, 1],
          1,
          'intra_tenant_rbac_bfla',
          'Same-account agent reads the administrator-only webhook list',
        ),
      ]
    },
  }
}
