/**
 * Ruby/Rails + Pundit grammar for the policy model: `config/routes.rb` (`namespace` / `scope module:` / nested
 * `resources` / `member` / `collection` / `on:` / `to:`) binds controller actions to full `METHOD /path` templates;
 * inherited `before_action` role filters and Pundit `<Model>Policy#<action>?` queries become white-box role premises.
 * Authentication-only filters and policies open to every signed-in member stay silent (0-FP).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  applyRailsRouteTable,
  collectRailsRouteTable,
  type RubyUnitShape,
} from '../src/server/discovery/audit/policy-ruby-routes.ts'

type Files = Readonly<Record<string, string>>

function modelOf(files: Files): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-rb-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return extractPolicyModel({ repoRoot: root, env: {} })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const ROUTES = [
  `Rails.application.routes.draw do`,
  `  root to: 'dashboard#index'`,
  `  namespace :api, defaults: { format: 'json' } do`,
  `    namespace :v1 do`,
  `      resources :accounts, only: [:create, :show, :update] do`,
  `        member do`,
  `          post :update_active_at`,
  `        end`,
  `        scope module: :accounts do`,
  `          resources :agents, only: [:index, :create, :update, :destroy] do`,
  `            post :bulk_create, on: :collection`,
  `          end`,
  `          resources :teams do`,
  `            resources :team_members, only: [:index, :create] do`,
  `              collection do`,
  `                delete :destroy`,
  `              end`,
  `            end`,
  `          end`,
  `          resource :settings, only: [:show, :update]`,
  `          get 'reports/summary', to: 'reports#summary'`,
  `        end`,
  `      end`,
  `    end`,
  `  end`,
  `end`,
].join('\n')

/** Shared base controller: an authentication filter, a deny-unless admin filter, and the Pundit filter helper. */
const BASE_CONTROLLER = [
  `class Api::V1::Accounts::BaseController < Api::BaseController`,
  `  before_action :authenticate_user!`,
  `  before_action :ensure_current_account`,
  ``,
  `  private`,
  ``,
  `  def ensure_current_account`,
  `    @current_account = Account.find(params[:account_id])`,
  `  end`,
  ``,
  `  def check_admin_authorization?`,
  `    raise Pundit::NotAuthorizedError unless Current.account_user.administrator?`,
  `  end`,
  ``,
  `  def check_authorization(model = nil)`,
  `    model ||= controller_name.classify.constantize`,
  `    authorize(model)`,
  `  end`,
  `end`,
].join('\n')
const API_BASE = [`class Api::BaseController < ApplicationController`, `end`].join('\n')

const teamsController = (filter: string): string =>
  [
    `class Api::V1::Accounts::TeamsController < Api::V1::Accounts::BaseController`,
    `  before_action :fetch_team, only: [:show, :update, :destroy]`,
    filter,
    ``,
    `  def index`,
    `    @teams = Current.account.teams`,
    `  end`,
    ``,
    `  def show; end`,
    ``,
    `  def create`,
    `    @team = Current.account.teams.create!(team_params)`,
    `  end`,
    ``,
    `  def update`,
    `    @team.update!(team_params)`,
    `  end`,
    ``,
    `  def destroy`,
    `    @team.destroy!`,
    `    head :ok`,
    `  end`,
    ``,
    `  private`,
    ``,
    `  def fetch_team`,
    `    @team = Current.account.teams.find(params[:id])`,
    `  end`,
    `end`,
  ].join('\n')

const AGENTS_CONTROLLER = [
  `class Api::V1::Accounts::AgentsController < Api::V1::Accounts::BaseController`,
  `  before_action :fetch_agent, except: [:create, :index, :bulk_create]`,
  `  before_action :check_authorization`,
  ``,
  `  def index`,
  `    @agents = Current.account.users`,
  `  end`,
  ``,
  `  def create`,
  `    @agent = Current.account.users.create!(agent_params)`,
  `  end`,
  ``,
  `  def update`,
  `    @agent.update!(agent_params)`,
  `  end`,
  ``,
  `  def destroy`,
  `    @agent.destroy!`,
  `  end`,
  ``,
  `  def bulk_create`,
  `    Current.account.users.insert_all(bulk_params)`,
  `  end`,
  ``,
  `  private`,
  ``,
  `  def check_authorization`,
  `    super(User)`,
  `  end`,
  ``,
  `  def fetch_agent`,
  `    @agent = Current.account.users.find(params[:id])`,
  `  end`,
  `end`,
].join('\n')

const userPolicy = (createBody: string): string =>
  [
    `class UserPolicy < ApplicationPolicy`,
    `  def index?`,
    `    true`,
    `  end`,
    ``,
    `  def create?`,
    `    ${createBody}`,
    `  end`,
    ``,
    `  def update?; @account_user.administrator?; end`,
    ``,
    `  def destroy?`,
    `    return true if @user.super_admin?`,
    `    @account_user.administrator?`,
    `  end`,
    ``,
    `  alias bulk_create? create?`,
    `end`,
  ].join('\n')
const APP_POLICY = [
  `class ApplicationPolicy`,
  `  def initialize(user_context, record)`,
  `    @user = user_context[:user]`,
  `    @account_user = user_context[:account_user]`,
  `    @record = record`,
  `  end`,
  `end`,
].join('\n')

const RAILS_APP: Files = {
  'config/routes.rb': ROUTES,
  'app/controllers/api/base_controller.rb': API_BASE,
  'app/controllers/api/v1/accounts/base_controller.rb': BASE_CONTROLLER,
  'app/policies/application_policy.rb': APP_POLICY,
}

const premisesOf = (m: PolicyModel, kind: string): string[] =>
  m.rolePremises
    .filter(p => p.kind === kind)
    .map(p => `${p.operationHint} [${p.requiredRoles.join('|')}]`)
    .sort()

test('Rails route table: namespace / scope module / nested resources / member / collection / on: / to: / root', () => {
  const table = collectRailsRouteTable([{ rel: 'config/routes.rb', ext: '.rb', text: ROUTES }])
  const hints = (ctrl: string): string[] =>
    table
      .filter(b => b.controller === ctrl)
      .map(b => `${b.action} ${b.method} ${b.path}`)
      .sort()
  assert.deepEqual(hints('dashboard'), ['index GET /'])
  assert.deepEqual(hints('api/v1/accounts'), [
    'create POST /api/v1/accounts',
    'show GET /api/v1/accounts/:id',
    'update PATCH /api/v1/accounts/:id',
    'update PUT /api/v1/accounts/:id',
    'update_active_at POST /api/v1/accounts/:id/update_active_at',
  ])
  assert.deepEqual(hints('api/v1/accounts/agents'), [
    'bulk_create POST /api/v1/accounts/:account_id/agents/bulk_create',
    'create POST /api/v1/accounts/:account_id/agents',
    'destroy DELETE /api/v1/accounts/:account_id/agents/:id',
    'index GET /api/v1/accounts/:account_id/agents',
    'update PATCH /api/v1/accounts/:account_id/agents/:id',
    'update PUT /api/v1/accounts/:account_id/agents/:id',
  ])
  assert.deepEqual(
    hints('api/v1/accounts/team_members'),
    [
      'create POST /api/v1/accounts/:account_id/teams/:team_id/team_members',
      'destroy DELETE /api/v1/accounts/:account_id/teams/:team_id/team_members',
      'index GET /api/v1/accounts/:account_id/teams/:team_id/team_members',
    ],
    'nested resources add a path prefix, never a module; collection routes bind to the nested controller',
  )
  assert.equal(
    hints('api/v1/accounts/teams').length,
    8,
    'full resources: 7 actions (update = PATCH + PUT)',
  )
  assert.deepEqual(hints('api/v1/accounts/settings'), [
    'show GET /api/v1/accounts/:account_id/settings',
    'update PATCH /api/v1/accounts/:account_id/settings',
    'update PUT /api/v1/accounts/:account_id/settings',
  ])
  assert.deepEqual(hints('api/v1/accounts/reports'), [
    'summary GET /api/v1/accounts/:account_id/reports/summary',
  ])
})

test('TP 1: inherited before_action deny-unless-admin filter (only:) emits whitebox premises on full Rails routes', () => {
  const m = modelOf({
    ...RAILS_APP,
    'app/controllers/api/v1/accounts/teams_controller.rb': teamsController(
      `  before_action :check_admin_authorization?, except: [:index, :show]`,
    ),
  })
  assert.deepEqual(premisesOf(m, 'whitebox_guard_premise'), [
    'DELETE /api/v1/accounts/:account_id/teams/:id [admin]',
    'PATCH /api/v1/accounts/:account_id/teams/:id [admin]',
    'POST /api/v1/accounts/:account_id/teams [admin]',
    'PUT /api/v1/accounts/:account_id/teams/:id [admin]',
  ])
  assert.ok(
    m.rolePremises.every(p => p.resource === 'teams'),
    'namespaced `class A::B::TeamsController` resolves to the `teams` resource',
  )
  assert.equal(
    m.missingGuardLeads.length,
    0,
    'index / show are open reads, not privileged siblings',
  )
})

test('TP 2: Pundit filter (super(Model) delegation) + administrator? policy binds premises to controller routes', () => {
  const m = modelOf({
    ...RAILS_APP,
    'app/controllers/api/v1/accounts/agents_controller.rb': AGENTS_CONTROLLER,
    'app/policies/user_policy.rb': userPolicy('@account_user.administrator?'),
  })
  assert.deepEqual(premisesOf(m, 'whitebox_guard_premise'), [
    'DELETE /api/v1/accounts/:account_id/agents/:id [superadmin|admin]',
    'PATCH /api/v1/accounts/:account_id/agents/:id [admin]',
    'POST /api/v1/accounts/:account_id/agents [admin]',
    'POST /api/v1/accounts/:account_id/agents/bulk_create [admin]',
    'PUT /api/v1/accounts/:account_id/agents/:id [admin]',
  ])
  assert.equal(
    m.rolePremises.some(p => p.operationHint.startsWith('GET ')),
    false,
    '`index? -> true` is open to every member: no premise',
  )
  assert.equal(m.missingGuardLeads.length, 0)
})

test('TP 3: explicit `authorize @team` in the action resolves TeamPolicy roles', () => {
  const m = modelOf({
    ...RAILS_APP,
    'app/controllers/api/v1/accounts/teams_controller.rb': teamsController(``).replace(
      `    @team.update!(team_params)`,
      `    authorize @team\n    @team.update!(team_params)`,
    ),
    'app/policies/team_policy.rb': [
      `class TeamPolicy < ApplicationPolicy`,
      `  def update?`,
      `    @account_user.administrator?`,
      `  end`,
      `end`,
    ].join('\n'),
  })
  assert.deepEqual(premisesOf(m, 'whitebox_guard_premise'), [
    'PATCH /api/v1/accounts/:account_id/teams/:id [admin]',
    'PUT /api/v1/accounts/:account_id/teams/:id [admin]',
  ])
})

test('TP 4: an unguarded privileged sibling action gets a sibling_handler_premise on its exact Rails route', () => {
  const m = modelOf({
    ...RAILS_APP,
    'app/controllers/api/v1/accounts/teams_controller.rb': teamsController(
      `  before_action :check_admin_authorization?, only: [:create, :update]`,
    ),
  })
  assert.deepEqual(premisesOf(m, 'sibling_handler_premise'), [
    'DELETE /api/v1/accounts/:account_id/teams/:id [admin]',
  ])
  const lead = m.missingGuardLeads.find(l => l.enclosingSymbol === 'destroy')
  assert.equal(lead?.routeHint, 'DELETE /api/v1/accounts/:account_id/teams/:id')
})

test('0-FP: authentication-only filters and member-open policies emit ZERO role premises', () => {
  const authnOnly = modelOf({
    ...RAILS_APP,
    'app/controllers/api/v1/accounts/teams_controller.rb': teamsController(
      `  before_action :authenticate_user!`,
    ),
  })
  assert.deepEqual(authnOnly.rolePremises, [])
  assert.deepEqual(authnOnly.missingGuardLeads, [])

  const openPolicy = modelOf({
    ...RAILS_APP,
    'app/controllers/api/v1/accounts/agents_controller.rb': AGENTS_CONTROLLER,
    'app/policies/user_policy.rb': [
      `class UserPolicy < ApplicationPolicy`,
      `  def index?; true; end`,
      `  def create?; true; end`,
      `  def update?`,
      `    @account_user.administrator? || @account_user.agent?`,
      `  end`,
      `  def destroy?`,
      `    return true if @record.owner?`,
      `    @account_user.administrator?`,
      `  end`,
      `  def bulk_create?`,
      `    @user.present?`,
      `  end`,
      `end`,
    ].join('\n'),
  })
  assert.deepEqual(
    openPolicy.rolePremises,
    [],
    'member / record-ownership disjuncts never imply a role',
  )
  assert.deepEqual(
    openPolicy.missingGuardLeads,
    [],
    'policy-checked actions are never unguarded siblings',
  )
})

test('0-FP: conditional and skipped admin filters never become premises', () => {
  const m = modelOf({
    ...RAILS_APP,
    'app/controllers/api/v1/accounts/teams_controller.rb': teamsController(
      [
        `  before_action :check_admin_authorization?, if: :restricted_mode?`,
        `  before_action :require_admin`,
        `  skip_before_action :require_admin`,
      ].join('\n'),
    ),
  })
  assert.deepEqual(m.rolePremises, [])
  assert.deepEqual(m.missingGuardLeads, [])
})

test('role-list filters: an all-privileged list proves its roles; a list admitting members proves none', () => {
  const app = (list: string): PolicyModel =>
    modelOf({
      ...RAILS_APP,
      'app/controllers/api/v1/accounts/teams_controller.rb': teamsController(
        `  before_action :require_manager_role, only: [:destroy]`,
      ).replace(
        `  def fetch_team`,
        [
          `  def require_manager_role`,
          `    head :forbidden unless ${list}.include?(Current.account_user.role)`,
          `  end`,
          ``,
          `  def fetch_team`,
        ].join('\n'),
      ),
    })
  assert.deepEqual(premisesOf(app('%w[owner admin]'), 'whitebox_guard_premise'), [
    'DELETE /api/v1/accounts/:account_id/teams/:id [owner|admin]',
  ])
  assert.deepEqual(app('%w[owner member]').rolePremises, [])
})

test('0-FP: filter names alone never prove roles (unindexed or body without a role deny)', () => {
  const m = modelOf({
    ...RAILS_APP,
    'app/controllers/api/v1/accounts/teams_controller.rb': teamsController(
      [`  before_action :require_admin`, `  before_action :ensure_owner_only`].join('\n'),
    ).replace(
      `  def fetch_team`,
      [`  def ensure_owner_only`, `    @owner_view = true`, `  end`, ``, `  def fetch_team`].join(
        '\n',
      ),
    ),
  })
  assert.deepEqual(m.rolePremises, [])
})

test('0-FP: only an exact `role` attribute is a role comparison (no `*role*` look-alikes)', () => {
  const app = (lhs: string): PolicyModel =>
    modelOf({
      ...RAILS_APP,
      'app/controllers/api/v1/accounts/teams_controller.rb': teamsController(
        `  before_action :gate, only: [:destroy]`,
      ).replace(
        `  def fetch_team`,
        [
          `  def gate`,
          `    head :forbidden unless ${lhs} == "admin"`,
          `  end`,
          ``,
          `  def fetch_team`,
        ].join('\n'),
      ),
    })
  assert.deepEqual(premisesOf(app('Current.account_user&.role'), 'whitebox_guard_premise'), [
    'DELETE /api/v1/accounts/:account_id/teams/:id [admin]',
  ])
  assert.deepEqual(app('params[:controller_role_label]').rolePremises, [])
  assert.deepEqual(app('user.roles_count').rolePremises, [])
})

test('mutually recursive policy helpers terminate without proving a role; deep helper chains still resolve', () => {
  const app = (helpers: string[]): PolicyModel =>
    modelOf({
      ...RAILS_APP,
      'app/controllers/api/v1/accounts/teams_controller.rb': teamsController(``).replace(
        `    @team.update!(team_params)`,
        `    authorize @team\n    @team.update!(team_params)`,
      ),
      'app/policies/team_policy.rb': [
        `class TeamPolicy < ApplicationPolicy`,
        `  def update?`,
        `    a?`,
        `  end`,
        ...helpers,
        `end`,
      ].join('\n'),
    })
  const cyclic = app([`  def a?`, `    b?`, `  end`, `  def b?`, `    a?`, `  end`])
  assert.deepEqual(cyclic.rolePremises, [])
  const deep = app(
    ['a', 'b', 'c', 'd', 'e', 'f'].flatMap((n, k, all) => [
      `  def ${n}?`,
      k + 1 < all.length ? `    ${all[k + 1]}?` : `    @account_user.administrator?`,
      `  end`,
    ]),
  )
  assert.deepEqual(premisesOf(deep, 'whitebox_guard_premise'), [
    'PATCH /api/v1/accounts/:account_id/teams/:id [admin]',
    'PUT /api/v1/accounts/:account_id/teams/:id [admin]',
  ])
})

/** Teams controller whose `gate` filter (declared by `decl`) runs `body`. */
const gateApp = (
  body: readonly string[],
  decl = `  before_action :gate, only: [:destroy]`,
): PolicyModel =>
  modelOf({
    ...RAILS_APP,
    'app/controllers/api/v1/accounts/teams_controller.rb': teamsController(decl).replace(
      `  def fetch_team`,
      [`  def gate`, ...body.map(s => `    ${s}`), `  end`, ``, `  def fetch_team`].join('\n'),
    ),
  })
const DELETE_TEAM = 'DELETE /api/v1/accounts/:account_id/teams/:id'
const ADMIN_DENY = `head :forbidden unless Current.account_user.administrator?`

test('0-FP: multi-line before_action options (only: / if:) stay attached to their filter', () => {
  const only = gateApp([ADMIN_DENY], `  before_action :gate,\n                only: %i[destroy]`)
  assert.deepEqual(premisesOf(only, 'whitebox_guard_premise'), [`${DELETE_TEAM} [admin]`])
  const paren = gateApp([ADMIN_DENY], `  before_action(\n    :gate,\n    only: [:destroy]\n  )`)
  assert.deepEqual(premisesOf(paren, 'whitebox_guard_premise'), [`${DELETE_TEAM} [admin]`])
  const cond = gateApp([ADMIN_DENY], `  before_action :gate,\n    if: :restricted_mode?`)
  assert.deepEqual(cond.rolePremises, [], 'a continued `if:` keeps the filter conditional')
})

test('0-FP: a non-halting `return` is never a deny, and it skips the denies after it', () => {
  const bare = gateApp([
    `return unless Current.account_user&.administrator?`,
    `@admin_banner = true`,
  ])
  assert.deepEqual(bare.rolePremises, [], '`return unless admin?` only skips instrumentation')
  const skip = gateApp([`return if request.format.json?`, ADMIN_DENY])
  assert.deepEqual(skip.rolePremises, [], 'an early non-halting return bypasses the later deny')
  const nested = gateApp([`if request.get?`, `  ${ADMIN_DENY}`, `end`])
  assert.deepEqual(nested.rolePremises, [], 'a deny nested in an unrelated block is conditional')
  for (const halting of [
    `return head :forbidden unless Current.account_user.administrator?`,
    `return redirect_to(root_path) unless Current.account_user.administrator?`,
    `throw :abort unless Current.account_user.administrator?`,
  ])
    assert.deepEqual(premisesOf(gateApp([halting]), 'whitebox_guard_premise'), [
      `${DELETE_TEAM} [admin]`,
    ])
  const block = gateApp([`unless Current.account_user.administrator?`, `  head :forbidden`, `end`])
  assert.deepEqual(premisesOf(block, 'whitebox_guard_premise'), [`${DELETE_TEAM} [admin]`])
  const guarded = gateApp([`return if Current.account_user.administrator?`, `head :forbidden`])
  assert.deepEqual(
    guarded.rolePremises,
    [],
    'an unconditional trailing deny is never read as a role proof',
  )
})

test('0-FP: has_any_role? is a disjunction; an all-privileged role set still proves its roles', () => {
  const anyMember = gateApp([`head :forbidden unless current_user.has_any_role?(:admin, :member)`])
  assert.deepEqual(anyMember.rolePremises, [])
  const allPriv = gateApp([
    `head :forbidden unless current_user.has_any_role?(:admin, :super_admin)`,
  ])
  assert.deepEqual(premisesOf(allPriv, 'whitebox_guard_premise'), [
    `${DELETE_TEAM} [superadmin|admin]`,
  ])
  const single = gateApp([`head :forbidden unless current_user.has_role?(:admin)`])
  assert.deepEqual(premisesOf(single, 'whitebox_guard_premise'), [`${DELETE_TEAM} [admin]`])
})

test('0-FP: negated compound deny conditions are evaluated as boolean expressions', () => {
  const u = 'Current.account_user'
  const both = gateApp([`head :forbidden if !${u}.administrator? && !${u}.member?`])
  assert.deepEqual(both.rolePremises, [], 'admin OR member is allowed: no exclusive role')
  const notOr = gateApp([`head :forbidden unless !(!${u}.administrator? && !${u}.agent?)`])
  assert.deepEqual(notOr.rolePremises, [])
  const kw = gateApp([
    `raise Pundit::NotAuthorizedError if not ${u}.administrator? and not ${u}.agent?`,
  ])
  assert.deepEqual(kw.rolePremises, [])
  const negAdmin = gateApp([`head :forbidden if !${u}.administrator?`])
  assert.deepEqual(premisesOf(negAdmin, 'whitebox_guard_premise'), [`${DELETE_TEAM} [admin]`])
  const privPair = gateApp([`head :forbidden if !${u}.administrator? && !${u}.super_admin?`])
  assert.deepEqual(premisesOf(privPair, 'whitebox_guard_premise'), [
    `${DELETE_TEAM} [superadmin|admin]`,
  ])
  const isMember = gateApp([`head :forbidden if ${u}.agent?`])
  assert.deepEqual(
    isMember.rolePremises,
    [],
    'denying a role never proves the complement is privileged',
  )
})

test('Rails guards carry the real guard source expression, not a synthesized role string', () => {
  const ctrl = gateApp([ADMIN_DENY])
  assert.ok(ctrl.rolePremises.length)
  const units: RubyUnitShape[] = [
    {
      name: 'destroy',
      lang: 'ruby',
      file: 'app/controllers/teams_controller.rb',
      start: 4,
      handlerLike: false,
      guards: [],
    },
  ]
  const files = [
    {
      rel: 'config/routes.rb',
      ext: '.rb',
      text: `Rails.application.routes.draw do\n  resources :teams\nend`,
    },
    {
      rel: 'app/controllers/teams_controller.rb',
      ext: '.rb',
      text: [
        `class TeamsController < ApplicationController`,
        `  before_action :gate,`,
        `    only: [:destroy]`,
        `  def destroy; end`,
        `  private`,
        `  def gate`,
        `    ${ADMIN_DENY}`,
        `  end`,
        `end`,
      ].join('\n'),
    },
  ]
  applyRailsRouteTable(units, files, n => (/admin/.test(n) ? ['admin'] : []))
  assert.equal(units[0]!.routeHint, DELETE_TEAM.replace('/api/v1/accounts/:account_id', ''))
  assert.deepEqual(
    units[0]!.guards.map(g => g.roles),
    [['admin']],
  )
  assert.match(units[0]!.guards[0]!.text, /Current\.account_user\.administrator\?/)
})
