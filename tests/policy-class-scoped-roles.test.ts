/**
 * Class-scoped policy-method roles (zero-FP intra-tenant role premises).
 *
 * Live FP class: member-accessible reads (`GET .../inbox_members/:id`, `GET .../assignable_agents`) were alerted as
 * missing role checks because policy-method roles were also keyed by the bare method name, so an unrelated
 * `CampaignPolicy#show?` (administrator-only) polluted `show` for every other policy class, and unresolved
 * `authorize @x, :show?` guards fell back to that polluted bare key. Pins:
 *   - `InboxPolicy#show?` (membership) / `#assignable_agents?` (`true`) produce no admin premise;
 *   - `CampaignPolicy#show?` keeps its genuine admin premise;
 *   - an unresolved / ambiguous policy class fails closed;
 *   - membership / ownership predicates are `self_scope`, never an admin tier (unless conjunctive with the role check).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  createPolicyRoleIndex,
  hasSelfScopePredicate,
  isSelfScopePolicyMethod,
  policyClassStem,
  policyMethodKey,
} from '../src/server/discovery/audit/policy-class-scope.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { buildHostRolePremisesFromPolicy } from '../src/server/verify/inline/live-tenancy-verifier.ts'

type Files = Record<string, string>
function modelOf(files: Files): PolicyModel {
  const index = {
    files: Object.entries(files).map(([rel, text]) => ({
      rel,
      ext: rel.slice(rel.lastIndexOf('.')),
      text,
    })),
    truncated: false,
    bytesRead: 0,
  }
  return extractPolicyModel({ index, env: {} })
}
const controller = (file: string, cls: string, body: readonly string[]): Files => ({
  [`app/controllers/api/v1/accounts/${file}_controller.rb`]: [
    `class Api::V1::Accounts::${cls}Controller < Api::V1::Accounts::BaseController`,
    ...body,
    `end`,
    ``,
  ].join('\n'),
})
const policy = (file: string, cls: string, body: readonly string[]): Files => ({
  [`app/policies/${file}.rb`]: [`class ${cls} < ApplicationPolicy`, ...body, `end`, ``].join('\n'),
})
const PRIV = new Set(['admin', 'owner', 'superadmin'])
/** Privileged premises / rules attributed to one controller file. */
const privPremisesIn = (m: PolicyModel, file: string) =>
  m.rolePremises.filter(
    p => p.file.endsWith(`${file}_controller.rb`) && p.requiredRoles.some(r => PRIV.has(r)),
  )
const privRulesIn = (m: PolicyModel, file: string) =>
  m.rules.filter(r => r.file.endsWith(`${file}_controller.rb`) && PRIV.has(r.role))

const inboxPolicy = (showBody: readonly string[]): Files =>
  policy('inbox_policy', 'InboxPolicy', [
    `  def show?`,
    ...showBody,
    `  end`,
    ``,
    `  def assignable_agents?`,
    `    true`,
    `  end`,
    ``,
    `  def destroy?`,
    `    @account_user.administrator?`,
    `  end`,
  ])
const appFiles = (showBody: readonly string[]): Files => ({
  ...controller('inbox_members', 'InboxMembers', [
    `  before_action :fetch_inbox`,
    ``,
    `  def show`,
    `    authorize @inbox, :show?`,
    `    @agents = Current.account.users.where(id: @inbox.members.select(:user_id))`,
    `  end`,
    ``,
    `  private`,
    ``,
    `  def fetch_inbox`,
    `    @inbox = Current.account.inboxes.find(params[:inbox_id])`,
    `  end`,
  ]),
  ...controller('assignable_agents', 'AssignableAgents', [
    `  def index`,
    `    @inbox = Current.account.inboxes.find(params[:inbox_id])`,
    `    authorize @inbox, :assignable_agents?`,
    `    render json: @inbox.members`,
    `  end`,
  ]),
  ...controller('campaigns', 'Campaigns', [
    `  def show`,
    `    @campaign = Current.account.campaigns.find(params[:id])`,
    `    authorize @campaign, :show?`,
    `  end`,
  ]),
  ...controller('widgets', 'Widgets', [
    `  def show`,
    `    @unknown = Current.account.widgets.find(params[:id])`,
    `    authorize @unknown, :show?`,
    `  end`,
  ]),
  ...inboxPolicy(showBody),
  ...policy('campaign_policy', 'CampaignPolicy', [
    `  def show?`,
    `    @account_user.administrator?`,
    `  end`,
  ]),
})

test('multi-policy app: member-accessible inbox reads get no admin premise; CampaignPolicy#show? keeps its admin premise', () => {
  const m = modelOf(
    appFiles([
      `    @account_user.administrator? || Current.user.assigned_inboxes.include?(record)`,
    ]),
  )
  const dump = JSON.stringify(m.rolePremises.map(p => [p.file, p.operationHint, p.requiredRoles]))
  assert.deepEqual(privPremisesIn(m, 'inbox_members'), [], dump)
  assert.deepEqual(privPremisesIn(m, 'assignable_agents'), [], dump)
  assert.deepEqual(privRulesIn(m, 'inbox_members'), [])
  assert.deepEqual(privRulesIn(m, 'assignable_agents'), [])
  const campaign = privPremisesIn(m, 'campaigns')
  assert.equal(campaign.length, 1, dump)
  assert.deepEqual([...campaign[0]!.requiredRoles], ['admin'])
  // Unresolved `authorize @unknown, :show?` (no UnknownPolicy) fails closed instead of borrowing CampaignPolicy#show?.
  assert.deepEqual(privPremisesIn(m, 'widgets'), [], dump)
  assert.deepEqual(privRulesIn(m, 'widgets'), [])
  // Consumer side: the live verifier only sees the attested campaign whitebox_guard premise.
  const host = buildHostRolePremisesFromPolicy(m.rolePremises).filter(
    p => p.kind === 'whitebox_guard',
  )
  assert.deepEqual(host.map(p => p.file).sort(), [
    'app/controllers/api/v1/accounts/campaigns_controller.rb',
  ])
})

test('self_scope: multi-line membership / ownership grants in a policy method never become an admin tier', () => {
  const variants: ReadonlyArray<readonly string[]> = [
    [
      `    return true if @account_user.administrator?`,
      ``,
      `    Current.user.assigned_inboxes.include?(record)`,
    ],
    [`    @account_user.administrator? ||`, `      record.account_id == user.account_id`],
    [`    return true if @account_user.administrator?`, `    record.user_id == user.id`],
    [`    return true if user.id == record.assignee_id`, `    @account_user.administrator?`],
    [`    Current.user.assigned_inboxes.include?(record)`],
  ]
  for (const showBody of variants) {
    const m = modelOf(appFiles(showBody))
    const dump = JSON.stringify({
      showBody,
      premises: m.rolePremises.map(p => [p.file, p.operationHint, p.requiredRoles]),
    })
    assert.deepEqual(privPremisesIn(m, 'inbox_members'), [], dump)
    assert.equal(privPremisesIn(m, 'campaigns').length, 1, dump)
  }
})

test('TP pin: an admin check conjunctive with a same-scope predicate still requires admin', () => {
  for (const showBody of [
    [`    @account_user.administrator? && record.account_id == user.account_id`],
    [`    record.account_id == user.account_id &&`, `      @account_user.administrator?`],
  ]) {
    const m = modelOf(appFiles(showBody))
    const got = privPremisesIn(m, 'inbox_members')
    assert.equal(
      got.length,
      1,
      JSON.stringify({ showBody, premises: m.rolePremises.map(p => [p.file, p.requiredRoles]) }),
    )
    assert.deepEqual([...got[0]!.requiredRoles], ['admin'])
  }
})

test('Laravel: $this->authorize binds the model argument (incl. property chains) to its own Policy class', () => {
  const ctl = (fn: string, call: string): string =>
    `    public function ${fn}(Request $request, Member $member)\n    {\n        ${call}\n        return $member;\n    }`
  const m = modelOf({
    'app/Http/Controllers/MemberController.php': [
      `<?php`,
      `class MemberController extends Controller`,
      `{`,
      ctl('promote', `$this->authorize('manage', $member->organization);`),
      ctl('show', `$this->authorize('view', $member);`),
      ctl('peek', `$this->authorize('view', $ghost);`),
      `}`,
    ].join('\n'),
    'app/Policies/OrganizationPolicy.php': [
      `<?php`,
      `class OrganizationPolicy`,
      `{`,
      `    public function manage(User $user, Organization $organization): bool`,
      `    {`,
      `        return $user->membership?->role === 'owner';`,
      `    }`,
      `    public function view(User $user, Organization $organization): bool`,
      `    {`,
      `        return $user->membership?->role === 'admin';`,
      `    }`,
      `}`,
    ].join('\n'),
    'app/Policies/MemberPolicy.php': [
      `<?php`,
      `class MemberPolicy`,
      `{`,
      `    public function view(User $user, Member $member): bool`,
      `    {`,
      `        return true;`,
      `    }`,
      `}`,
    ].join('\n'),
  })
  const roles = (sym: string) =>
    m.rules
      .filter(r => r.enclosingSymbol === sym && r.file.includes('Controllers'))
      .map(r => r.role)
  assert.deepEqual(roles('promote'), ['owner'])
  assert.ok(
    !roles('show').some(r => PRIV.has(r)),
    'MemberPolicy::view is permissive; OrganizationPolicy::view must not leak',
  )
  assert.ok(!roles('peek').some(r => PRIV.has(r)), 'unknown model class fails closed')
})

test('ambiguous policy class (two namespaced InboxPolicy definitions with different show?) fails closed', () => {
  const m = modelOf({
    ...appFiles([`    @account_user.administrator?`]),
    'app/policies/public/inbox_policy.rb': [
      `class Public::InboxPolicy < ApplicationPolicy`,
      `  def show?`,
      `    true`,
      `  end`,
      `end`,
      ``,
    ].join('\n'),
  })
  assert.deepEqual(privPremisesIn(m, 'inbox_members'), [])
  assert.equal(privPremisesIn(m, 'campaigns').length, 1)
})

test('policy keys: producer class and consumer object type normalize to the same class-scoped key', () => {
  assert.equal(policyClassStem('InboxPolicy'), 'inbox')
  assert.equal(policyClassStem('inbox'), 'inbox')
  assert.equal(policyClassStem('InboxMemberPolicy'), policyClassStem('inbox_member'))
  assert.equal(policyClassStem('Policy'), 'policy')
  assert.equal(policyMethodKey('InboxPolicy', 'show?'), policyMethodKey('inbox', 'show'))
  assert.notEqual(policyMethodKey('InboxPolicy', 'show'), policyMethodKey('CampaignPolicy', 'show'))
  const idx = createPolicyRoleIndex(r => [...new Set(r)].sort())
  idx.record('CampaignPolicy', 'a.rb#CampaignPolicy', 'show', ['admin'])
  idx.record('InboxPolicy', 'b.rb#InboxPolicy', 'show', [])
  assert.deepEqual(idx.lookup('inbox', 'show'), [])
  assert.deepEqual(idx.lookup('campaign', 'show?'), ['admin'])
  assert.equal(idx.lookup('unknown', 'show'), undefined, 'no bare-method fallback')
  assert.equal(idx.lookup(undefined, 'show'), undefined)
  idx.record('CampaignPolicy', 'c.rb#CampaignPolicy', 'show', ['admin'])
  assert.deepEqual(
    idx.lookup('campaign', 'show'),
    [],
    'two defining classes => ambiguous => fail closed',
  )
})

test('self_scope predicate grammar: membership / ownership yes, role-list membership no', () => {
  for (const line of [
    'Current.user.assigned_inboxes.include?(record)',
    'record.users.include?(user)',
    'record.account_id == user.account_id',
    'user.id == record.user_id',
    'return post.authorId === currentUser.id',
  ])
    assert.ok(hasSelfScopePredicate(line), line)
  for (const line of [
    '%w[administrator agent].include?(user.role)',
    '@account_user.administrator?',
    "x.status == 'open'",
  ]) {
    assert.ok(!hasSelfScopePredicate(line), line)
  }
  assert.equal(
    isSelfScopePolicyMethod(
      ['def show?', '  administrator? && record.account_id == user.account_id', 'end'],
      k => k === 1,
    ),
    false,
  )
  assert.equal(
    isSelfScopePolicyMethod(
      ['def show?', '  administrator? || record.account_id == user.account_id', 'end'],
      k => k === 1,
    ),
    true,
  )
  assert.equal(
    isSelfScopePolicyMethod(
      ['def show?', '  # record.user_id == user.id', '  administrator?', 'end'],
      k => k === 2,
    ),
    false,
  )
})
