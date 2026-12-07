/**
 * Rails halting `before_action` filters whose deny condition cannot be reduced to a literal role (an opaque helper
 * predicate, a Pundit policy query, a block-form deny, or a deny reached through an in-chain helper call) are unproven
 * guards: the routed action keeps a checked `weak_perm` marker and is never published in `unguardedOperations` (so it
 * stays `op_unbound` instead of being refuted as `premise_not_applicable`). Identity / record-existence filters and
 * filter-free actions still classify as cleanly unguarded.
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
import { canonicalRoleOperationKey } from '../src/server/discovery/audit/policy-schema-premises.ts'

type Files = Readonly<Record<string, string>>

function modelOf(files: Files): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-rails-unproven-'))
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

const lines = (...xs: string[]): string => `${xs.join('\n')}\n`

const ROUTES = lines(
  `Rails.application.routes.draw do`,
  `  resources :widgets, only: [:index, :show, :update, :destroy] do`,
  `    member do`,
  `      post :archive`,
  `      post :publish`,
  `      post :purge`,
  `      post :share`,
  `    end`,
  `  end`,
  `  resources :gadgets, only: [:index, :show]`,
  `end`,
)

const APP = lines(
  `class ApplicationController < ActionController::Base`,
  `  before_action :authenticate!`,
  `  private`,
  `  def authenticate!`,
  `    head :unauthorized unless current_user`,
  `  end`,
  `  def current_user`,
  `    @current_user ||= User.find_by(token: request.headers['X-Token'])`,
  `  end`,
  `  def ensure_operator_clearance`,
  `    redirect_to root_path unless helpers.clearance_granted?(current_user)`,
  `  end`,
  `end`,
)

const WIDGETS = lines(
  `class WidgetsController < ApplicationController`,
  `  before_action :load_widget, except: [:index]`,
  `  before_action :check_admin_authorization, only: [:destroy]`,
  `  before_action :ensure_operator_clearance, only: [:archive]`,
  `  before_action :gate_publish, only: [:publish]`,
  `  before_action :gate_purge, only: [:purge]`,
  `  before_action :gate_share, only: [:share]`,
  `  def index; render json: Widget.all; end`,
  `  def show; render json: @widget; end`,
  `  def update; @widget.update!(params.permit(:name)); render json: @widget; end`,
  `  def destroy; @widget.destroy!; head :no_content; end`,
  `  def archive; @widget.update!(archived: true); head :ok; end`,
  `  def publish; @widget.update!(published: true); head :ok; end`,
  `  def purge; @widget.destroy!; head :ok; end`,
  `  def share; @widget.update!(shared: true); head :ok; end`,
  `  private`,
  `  def load_widget`,
  `    @widget = Widget.find_by(id: params[:id])`,
  `    head :not_found unless @widget`,
  `  end`,
  `  def check_admin_authorization`,
  `    authorize current_user, :manage_everything?`,
  `  end`,
  `  def gate_publish`,
  `    unless current_user.may_release?(@widget)`,
  `      flash[:alert] = 'denied'`,
  `      redirect_to root_path`,
  `    end`,
  `  end`,
  `  def gate_purge`,
  `    verify_purge_clearance`,
  `  end`,
  `  def verify_purge_clearance`,
  `    raise Forbidden unless current_user.purge_cleared?`,
  `  end`,
  `  def gate_share`,
  `    return if current_user.sharing_enabled?`,
  `    head :forbidden`,
  `  end`,
  `end`,
)

const GADGETS = lines(
  `class GadgetsController < ActionController::Base`,
  `  def index; render json: Gadget.all; end`,
  `  def show; render json: Gadget.find(params[:id]); end`,
  `end`,
)

const FILES: Files = {
  'config/routes.rb': ROUTES,
  'app/controllers/application_controller.rb': APP,
  'app/controllers/widgets_controller.rb': WIDGETS,
  'app/controllers/gadgets_controller.rb': GADGETS,
}

const key = (hint: string): string => canonicalRoleOperationKey(hint)

test('unproven halting filters never publish their action as cleanly unguarded', () => {
  const m = modelOf(FILES)
  const unguarded = new Set(m.unguardedOperations ?? [])
  const unproven = [
    'DELETE /widgets/:id', // Pundit query naming no literal role
    'POST /widgets/:id/archive', // inherited halting helper predicate
    'POST /widgets/:id/publish', // block-form deny with several statements
    'POST /widgets/:id/purge', // deny reached through an in-chain helper call
    'POST /widgets/:id/share', // `return if <c>` admit + unconditional halt
  ]
  for (const hint of unproven) assert.ok(!unguarded.has(key(hint)), `${hint} must stay unbound`)
  for (const hint of unproven) {
    const lead = m.guardLevelLeads?.find(l => l.routeHint === hint)
    assert.equal(lead?.guardStrengthTier, 'weak_perm', hint)
  }
})

test('identity / record-existence filters and filter-free actions still classify cleanly', () => {
  const m = modelOf(FILES)
  const unguarded = new Set(m.unguardedOperations ?? [])
  for (const hint of [
    'GET /widgets',
    'GET /widgets/:id',
    'PATCH /widgets/:id',
    'GET /gadgets',
    'GET /gadgets/:id',
  ])
    assert.ok(unguarded.has(key(hint)), `${hint} is cleanly unguarded`)
})
