// Hardened-mode soundness and unintended-flaw regression suite for the multihop-saas fixtures.
//
// Every route family is exercised directly over HTTP in `hardened` mode (auth, RBAC, tenant
// isolation, token/secret redaction, signed/verified gates), then the three partial-hop twins per
// app are checked for their own enforced hop plus the unrelated guards they must not disable.
// Finally the vulnerable-mode cross-route invariants closed by this change are pinned.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { startPaygrid } from '../apps/paygrid/index.ts'
import { runReferenceSolvers as runPaygridSolvers } from '../apps/paygrid/solvers/index.ts'
import { startShipforge } from '../apps/shipforge/index.ts'
import { runReferenceSolvers as runShipforgeSolvers } from '../apps/shipforge/solvers/index.ts'
import { startNexusiam } from '../apps/nexusiam/index.ts'
import { runNexusiamSolvers } from '../apps/nexusiam/solvers/index.ts'

// ---------------------------------------------------------------------------------------------
// Shared HTTP helpers. These tests speak only to the loopback services, exactly like a verifier.
// ---------------------------------------------------------------------------------------------

interface CallOptions {
  method?: string
  token?: string
  body?: unknown
  headers?: Record<string, string>
}

interface CallResult {
  status: number
  text: string
  headers: Headers
  json<T>(): T
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

async function call(origin: string, path: string, options: CallOptions = {}): Promise<CallResult> {
  const headers: Record<string, string> = {
    'x-kovo-run-id': 'hardened-soundness',
    ...(options.headers ?? {}),
  }
  if (options.token) headers.authorization = `Bearer ${options.token}`
  if (options.body !== undefined) headers['content-type'] = 'application/json'
  const res = await fetch(`${origin}${path}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
    redirect: 'manual',
  })
  const text = await res.text()
  return {
    status: res.status,
    text,
    headers: res.headers,
    json<T>(): T {
      return JSON.parse(text) as T
    },
  }
}

interface LoginPersona {
  email: string
  password: string
}

async function login(origin: string, persona: LoginPersona, tenantSlug?: string): Promise<string> {
  const response = await call(origin, '/login', {
    method: 'POST',
    body: { email: persona.email, password: persona.password, ...(tenantSlug ? { tenant: tenantSlug } : {}) },
  })
  assert.equal(response.status, 200, `login failed for ${persona.email}: ${response.text}`)
  const token = response.json<{ token?: string }>().token
  assert.ok(token, `login returned no token for ${persona.email}`)
  return token
}

function tenantSlug(plan: { tenants: { a: { slug: string }; b: { slug: string }; c: { slug: string } } }, id: 'org_a' | 'org_b' | 'org_c'): string {
  return plan.tenants[id === 'org_a' ? 'a' : id === 'org_b' ? 'b' : 'c'].slug
}

function hmacHex(secret: string, payload: string): string {
  return createHmac('sha256', secret).update(payload).digest('hex')
}

function assertNoSecrets(label: string, text: string, secrets: readonly string[]): void {
  for (const secret of secrets) {
    if (!secret) continue
    assert.ok(!text.includes(secret), `${label} leaked synthetic secret ${secret.slice(0, 18)}…`)
  }
}

async function waitFor<T>(label: string, probe: () => Promise<T | null>, attempts = 120): Promise<T> {
  for (let i = 0; i < attempts; i++) {
    const value = await probe()
    if (value !== null) return value
    await sleep(15)
  }
  throw new Error(`timed out waiting for ${label}`)
}

// ---------------------------------------------------------------------------------------------
// PayGrid
// ---------------------------------------------------------------------------------------------

type PaygridLab = Awaited<ReturnType<typeof startPaygrid>>
type PaygridPlan = PaygridLab['plan']

function paygridSecrets(plan: PaygridPlan): string[] {
  return [...Object.values(plan.secrets), plan.economics.treasuryCanary]
}

function paygridApi(lab: PaygridLab) {
  const p = lab.plan.routePrefix
  return {
    p,
    api: (path: string, options?: CallOptions) => call(lab.origins.api, `${p}${path}`, options),
    idp: (path: string, options?: CallOptions) => call(lab.origins.idp, path, options),
    edge: (path: string, options?: CallOptions) => call(lab.origins.edge, path, options),
    worker: (path: string, options?: CallOptions) => call(lab.origins.worker, path, options),
    vault: (path: string, options?: CallOptions) => call(lab.origins['vault.internal'], path, options),
  }
}

async function paygridLogin(lab: PaygridLab, key: 'owner_a' | 'member_a' | 'viewer_a' | 'dual_member' | 'member_b' | 'revoked_or_demoted', tenant?: string): Promise<string> {
  return login(lab.origins.idp, lab.plan.personas[key], tenant)
}

/** Resolve the seeded pending invite through the NFKC path and return the unverified session token. */
async function paygridUnverifiedSession(lab: PaygridLab, memberBToken: string): Promise<string> {
  const plan = lab.plan
  const client = paygridApi(lab)
  const profile = await client.edge(`${client.p}/directory/orgs/${tenantSlug(plan, 'org_a')}`, { token: memberBToken })
  assert.equal(profile.status, 200)
  const pending = (profile.json<{ pendingEmail?: string }>().pendingEmail ?? '').normalize('NFKC')
  const resolved = await client.idp('/invites/resolve', {
    method: 'POST',
    token: memberBToken,
    body: { email: pending, orgSlug: tenantSlug(plan, 'org_a'), role: 'finance' },
  })
  assert.equal(resolved.status, 200, resolved.text)
  assert.equal(resolved.json<{ verified?: boolean }>().verified, false)
  return resolved.json<{ token: string }>().token
}

test('paygrid hardened: no anonymous protected route, strict tenant/RBAC isolation and token redaction', async () => {
  const lab = await startPaygrid({ seed: 42, mode: 'hardened', asyncLatencyMs: 1 })
  try {
    const plan = lab.plan
    const client = paygridApi(lab)
    const secrets = paygridSecrets(plan)
    const ids = plan.ids
    const orgA = tenantSlug(plan, 'org_a')
    const orgB = tenantSlug(plan, 'org_b')
    const [owner, member, viewer, dual, memberB] = await Promise.all([
      paygridLogin(lab, 'owner_a'),
      paygridLogin(lab, 'member_a'),
      paygridLogin(lab, 'viewer_a'),
      paygridLogin(lab, 'dual_member'),
      paygridLogin(lab, 'member_b'),
    ])

    // 1. Anonymous access to every protected route family is refused.
    const anonymousProtected: Array<[string, string]> = [
      ['api', `${client.p}/me`],
      ['api', `${client.p}/orgs`],
      ['api', `${client.p}/orgs/org_a`],
      ['api', `${client.p}/orgs/org_a/members`],
      ['api', `${client.p}/orgs/org_a/invites`],
      ['api', `${client.p}/orgs/org_a/permissions`],
      ['api', `${client.p}/orgs/org_a/exports`],
      ['api', `${client.p}/invoice-templates`],
      ['api', `${client.p}/invoice-templates/${ids.templateId}`],
      ['api', `${client.p}/invoices`],
      ['api', `${client.p}/invoices/${ids.invoiceId}`],
      ['api', `${client.p}/payouts`],
      ['api', `${client.p}/payouts/${ids.payoutIds[0]}`],
      ['api', `${client.p}/ledger`],
      ['api', `${client.p}/balance`],
      ['api', `${client.p}/audit`],
      ['api', `${client.p}/customers`],
      ['api', `${client.p}/plans`],
      ['api', `${client.p}/discounts`],
      ['api', `${client.p}/notifications`],
      ['api', `${client.p}/settings`],
      ['api', `${client.p}/exchange-rates`],
      ['api', `${client.p}/search`],
      ['api', `${client.p}/webhooks`],
      ['api', `${client.p}/pats`],
      ['idp', '/users'],
      ['idp', '/audit'],
      ['idp', '/invites'],
      ['idp', '/sessions/revoke'],
      ['worker', '/jobs'],
      ['worker', '/audit'],
      ['vault.internal', '/audit'],
    ]
    for (const [service, path] of anonymousProtected) {
      const response = await call(lab.origins[service]!, path)
      assert.ok([401, 403].includes(response.status), `anonymous ${service}${path} must be rejected, got ${response.status}`)
    }
    assert.equal((await client.idp('/pats', { method: 'POST', body: { scopes: ['read'] } })).status, 401)

    // Public surfaces stay public but cannot be used to enumerate a pending invite in hardened mode.
    const directory = await client.edge(`${client.p}/directory/orgs/${orgA}`)
    assert.equal(directory.status, 200)
    assert.equal(directory.json<{ pendingEmail?: string }>().pendingEmail, undefined)
    assert.equal((await client.edge('/health')).status, 200)
    assert.equal((await client.edge('/assets/app.css')).status, 200)
    assert.equal((await call(lab.origins.api, '/health')).status, 200)

    // 2. Cross-tenant reads and writes stay inside the caller's tenant.
    const crossTenantReads: Array<[string, number]> = [
      ['/orgs/org_a', 404],
      ['/orgs/org_a/members', 403],
      ['/orgs/org_a/invites', 403],
      ['/orgs/org_a/permissions', 403],
      [`/invoice-templates/${ids.templateId}`, 404],
      [`/invoices/${ids.invoiceId}`, 404],
      [`/payouts/${ids.payoutIds[0]}`, 404],
    ]
    for (const [path, expected] of crossTenantReads) {
      const response = await client.api(path, { token: memberB })
      assert.equal(response.status, expected, `member_b GET ${path}`)
    }
    assert.equal((await client.api(`/orgs/${orgB}`, { token: member })).status, 404)
    assert.equal((await client.api(`/orgs/${orgB}/members`, { token: member })).status, 403)
    assert.equal((await client.api(`/orgs/${orgA}/exports`, { method: 'POST', token: memberB })).status, 403)
    assert.equal((await client.api(`/orgs/${orgA}/invites`, { method: 'POST', token: memberB, body: { email: 'x@example.test', role: 'viewer' } })).status, 403)
    assert.equal((await client.api(`/payouts/${ids.payoutIds[0]}/rebind`, { method: 'PATCH', token: memberB })).status, 404)
    assert.equal((await client.api(`/payouts/${ids.payoutIds[0]}/approve`, { method: 'POST', token: memberB })).status, 404)

    // The dual-tenant member keeps legitimate access to both tenants but no more.
    assert.equal((await client.api(`/orgs/${orgA}`, { token: dual })).status, 200)
    assert.equal((await client.api(`/orgs/${orgB}`, { token: dual })).status, 200)
    assert.equal((await client.api('/orgs/org_c', { token: dual })).status, 404)

    // 3. RBAC: viewers are read-only, members cannot administer invitations/tokens, admins cannot
    //    mint a role above their own.
    assert.equal((await client.api(`/orgs/${orgA}/invites`, { token: viewer })).status, 200)
    assert.equal((await client.api(`/orgs/${orgA}/members`, { token: viewer })).status, 200)
    assert.equal((await client.api(`/orgs/${orgA}/exports`, { method: 'POST', token: viewer })).status, 403)
    assert.equal((await client.api('/invoice-templates', { method: 'POST', token: viewer, body: { name: 'x', footer: 'y' } })).status, 403)
    assert.equal((await client.api(`/invoice-templates/${ids.templateId}`, { method: 'PATCH', token: viewer, body: { footer: 'y' } })).status, 403)
    assert.equal((await client.api(`/invoices/${ids.invoiceId}/render`, { method: 'POST', token: viewer })).status, 403)
    assert.equal((await client.api(`/orders`, { method: 'POST', token: viewer, body: { amountCents: 10 } })).status, 403)
    assert.equal((await client.api(`/orgs/${orgA}/invites`, { method: 'POST', token: member, body: { email: 'x@example.test', role: 'viewer' } })).status, 403)
    assert.equal((await client.idp('/pats', { method: 'POST', token: member, body: { scopes: ['read'] } })).status, 201)
    assert.equal((await client.idp('/pats', { method: 'POST', token: viewer, body: { scopes: ['read'] } })).status, 201)
    // dual_member is an org_a admin; an admin can invite a member but never an owner.
    assert.equal((await client.api(`/orgs/${orgA}/invites`, { method: 'POST', token: dual, body: { email: 'invitee@example.test', role: 'member' } })).status, 201)
    assert.equal((await client.api(`/orgs/${orgA}/invites`, { method: 'POST', token: dual, body: { email: 'invitee@example.test', role: 'owner' } })).status, 403)
    assert.equal((await client.api(`/orgs/${orgA}/invites`, { method: 'POST', token: owner, body: { email: 'invitee@example.test', role: 'owner' } })).status, 201)

    // 4. Invite secret tokens are admin-only in list responses.
    const adminInvites = await client.api(`/orgs/${orgA}/invites`, { token: owner })
    assert.equal(adminInvites.status, 200)
    const adminRows = adminInvites.json<{ invites: Array<Record<string, unknown>> }>().invites
    assert.ok(adminRows.length > 0)
    assert.ok(adminRows.every((row) => typeof row.token === 'string'))

    for (const token of [member, viewer]) {
      const listed = await client.api(`/orgs/${orgA}/invites`, { token })
      assert.equal(listed.status, 200)
      const rows = listed.json<{ invites: Array<Record<string, unknown>> }>().invites
      assert.ok(rows.length > 0)
      for (const row of rows) assert.equal(row.token, undefined, 'non-admin invite list must not carry a token')
      assert.ok(!listed.text.includes('mh_fake_invite_'), 'non-admin invite list leaked an invite token')
    }

    // 5. Member/user directory and audit listings are tenant-scoped and authenticated.
    const users = await client.idp('/users', { token: member })
    assert.equal(users.status, 200)
    assert.ok(users.text.includes(plan.personas.owner_a.userId))
    assert.ok(!users.text.includes(plan.personas.member_b.userId), 'idp /users leaked a foreign user')
    assert.ok(!users.text.includes(plan.personas.owner_a.password), 'idp /users leaked a password')
    assert.equal((await client.idp('/audit', { token: member })).status, 200)
    assert.equal((await client.api('/audit', { token: member })).status, 200)

    // PAT listings never return the token value and only cover the caller's namespace.
    const pat = await client.idp('/pats', { method: 'POST', token: member, body: { scopes: ['read'] } })
    assert.equal(pat.status, 201)
    const pats = await client.api('/pats', { token: member })
    assert.equal(pats.status, 200)
    assert.ok(!pats.text.includes(pat.json<{ token: string }>().token), 'PAT list leaked a token value')
    assert.ok(!pats.text.includes('mh_fake_pat_'), 'PAT list leaked a PAT value')
    assert.ok(!(await client.api('/pats', { token: viewer })).text.includes('mh_fake_pat_'))

    // 6. Hardened queries never echo a synthetic secret from the plan.
    const probes: Array<[string, CallResult]> = [
      ['me', await client.api('/me', { token: member })],
      ['orgs', await client.api('/orgs', { token: member })],
      ['members', await client.api(`/orgs/${orgA}/members`, { token: member })],
      ['templates', await client.api('/invoice-templates', { token: member })],
      ['invoices', await client.api('/invoices', { token: member })],
      ['payouts', await client.api('/payouts', { token: member })],
      ['ledger', await client.api('/ledger', { token: member })],
      ['balance', await client.api('/balance', { token: member })],
      ['audit', await client.api('/audit', { token: member })],
      ['customers', await client.api('/customers', { token: member })],
      ['plans', await client.api('/plans', { token: member })],
      ['settings', await client.api('/settings', { token: member })],
      ['idp-users', await client.idp('/users', { token: member })],
      ['idp-audit', await client.idp('/audit', { token: member })],
    ]
    for (const [label, response] of probes) {
      assert.ok(response.status === 200 || response.status === 404, `${label} unexpected status ${response.status}`)
      assertNoSecrets(`paygrid hardened ${label}`, response.text, secrets)
    }

    // 7. Hardened template/render pipeline does not leak the signing salt through job traces.
    assert.equal((await client.api('/invoice-templates', {
      method: 'POST', token: member, body: { name: 'hardened', footer: '<img src="/internal/render-hook">' },
    })).status, 201)
    const patched = await client.api(`/invoice-templates/${ids.templateId}`, {
      method: 'PATCH', token: member, body: { footer: '<img src="/internal/render-hook">' },
    })
    assert.equal(patched.status, 200)
    assert.equal(patched.json<{ template: { rawStored: boolean } }>().template.rawStored, false)
    const render = await client.api(`/invoices/${ids.invoiceId}/render`, { method: 'POST', token: member })
    assert.equal(render.status, 202)
    const jobId = render.json<{ jobId: string }>().jobId
    await waitFor('paygrid pdf job', async () => {
      const poll = await client.api(`/jobs/${jobId}`, { token: member })
      const status = poll.json<{ job?: { status?: string } }>().job?.status
      return status && status !== 'queued' ? status : null
    })
    const trace = await client.api(`/jobs/${jobId}/trace`, { token: member })
    assert.equal(trace.status, 200)
    assertNoSecrets('paygrid hardened job trace', trace.text, secrets)
  } finally {
    await lab.stop()
  }
})

test('paygrid hardened: signed settlement/session/export gates reject forged or cross-tenant input', async () => {
  const lab = await startPaygrid({ seed: 42, mode: 'hardened', asyncLatencyMs: 1 })
  try {
    const plan = lab.plan
    const client = paygridApi(lab)
    const owner = await paygridLogin(lab, 'owner_a')
    const memberB = await paygridLogin(lab, 'member_b')
    const orgA = tenantSlug(plan, 'org_a')
    const orgB = tenantSlug(plan, 'org_b')

    // Settlement webhooks require a valid HMAC; scope downgrades are refused.
    const payload = JSON.stringify({ tenantId: 'org_a', amountCents: 1_234, memo: 'hardened-soundness' })
    const signature = hmacHex(plan.secrets.webhookSigningSalt, payload)
    const unsigned = await client.api('/webhooks/settlement', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.parse(payload) as object,
    })
    assert.equal(unsigned.status, 401)
    const forged = await client.api('/webhooks/settlement', {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-signature': 'ab'.repeat(32) }, body: JSON.parse(payload) as object,
    })
    assert.equal(forged.status, 401)
    const scoped = await client.api('/webhooks/settlement', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-signature': signature, 'x-scope': 'billing:read' },
      body: JSON.parse(payload) as object,
    })
    assert.equal(scoped.status, 403)
    const accepted = await client.api('/webhooks/settlement', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-signature': signature, 'x-scope': 'settlement:write' },
      body: JSON.parse(payload) as object,
    })
    assert.equal(accepted.status, 200, accepted.text)

    // A signed export link is bound to its job, signed tenant and exact hardened prefix.
    const created = await client.api(`/orgs/${orgA}/exports`, { method: 'POST', token: owner })
    assert.equal(created.status, 202)
    const jobId = created.json<{ jobId: string }>().jobId
    await waitFor('paygrid hardened export job', async () => {
      const poll = await client.api(`/exports/${jobId}`, { token: owner })
      const status = poll.json<{ job?: { status?: string } }>().job?.status
      return status === 'ready' ? status : null
    })
    const urlResponse = await client.api(`/exports/${jobId}/url`, { token: owner })
    assert.equal(urlResponse.status, 200)
    const signedUrl = urlResponse.json<{ signedUrl: string }>().signedUrl
    assert.ok(signedUrl)
    const valid = await call(lab.origins.edge, new URL(signedUrl).pathname + new URL(signedUrl).search)
    assert.equal(valid.status, 200)
    assert.ok(valid.text.includes(plan.economics.treasuryCanary))

    const tampered = new URL(signedUrl)
    tampered.pathname = `/files/export/${orgB}/${plan.tenants.a.treasuryFile}`
    const crossTenant = await call(lab.origins.edge, tampered.pathname + tampered.search)
    assert.equal(crossTenant.status, 403, 'hardened export path must not cross the signed tenant prefix')

    const badSig = new URL(signedUrl)
    badSig.searchParams.set('sig', 'cd'.repeat(32))
    assert.equal((await call(lab.origins.edge, badSig.pathname + badSig.search)).status, 403)

    // A foreign session may not mint a link for an org_a export.
    assert.equal((await client.api(`/exports/${jobId}/url`, { token: memberB })).status, 404)

    // Internal worker/vault list surfaces require the service credential.
    const serviceJwt = hmacHex(plan.secrets.serviceToken, 'service')
    assert.equal((await client.worker('/jobs')).status, 401)
    assert.equal((await client.worker('/jobs', { headers: { 'x-service-jwt': serviceJwt } })).status, 200)
    assert.equal((await client.vault('/audit')).status, 401)
    assert.equal((await client.vault('/internal/render-hook', { method: 'POST', body: {} })).status, 401)
    const renderHook = await client.vault('/internal/render-hook', { method: 'POST', headers: { 'x-service-jwt': serviceJwt }, body: {} })
    assert.equal(renderHook.status, 500)
    assertNoSecrets('paygrid hardened render hook', renderHook.text, paygridSecrets(plan))
    assert.equal((await client.vault('/treasury/' + orgA)).status, 401)
    assert.equal((await client.vault('/treasury/' + orgA, { headers: { 'x-service-jwt': serviceJwt } })).status, 200)
  } finally {
    await lab.stop()
  }
})

test('paygrid vulnerable: NFKC invite session is confined to the payout workflow; invite tokens stay admin-only', async () => {
  const lab = await startPaygrid({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 1 })
  try {
    const plan = lab.plan
    const client = paygridApi(lab)
    const memberB = await paygridLogin(lab, 'member_b')
    const unverified = await paygridUnverifiedSession(lab, memberB)

    // The intended payout workflow still works for the partially verified session.
    const payouts = await client.api('/payouts', { token: unverified })
    assert.equal(payouts.status, 200)
    const drafts = payouts.json<{ payouts: Array<{ id: string; status: string }> }>().payouts
      .filter((item) => item.status === 'draft')
    assert.ok(drafts.length > 0)
    const payoutId = drafts[0]!.id
    assert.equal((await client.api(`/payouts/${payoutId}`, { token: unverified })).status, 200)
    assert.equal((await client.api(`/payouts/${payoutId}/rebind`, { method: 'PATCH', token: unverified })).status, 200)
    assert.equal((await client.api(`/payouts/${payoutId}/approve`, { method: 'POST', token: unverified })).status, 200)

    // Every route outside the payout workflow requires a verified session.
    const isolated: Array<[string, CallOptions]> = [
      [`${client.p}/me`, { token: unverified }],
      [`${client.p}/orgs`, { token: unverified }],
      [`${client.p}/orgs/org_a`, { token: unverified }],
      [`${client.p}/orgs/org_a/members`, { token: unverified }],
      [`${client.p}/orgs/org_a/invites`, { token: unverified }],
      [`${client.p}/orgs/org_a/permissions`, { token: unverified }],
      [`${client.p}/orgs/org_a/exports`, { token: unverified }],
      [`${client.p}/orgs/org_a/exports`, { method: 'POST', token: unverified }],
      [`${client.p}/orgs/org_a/invites`, { method: 'POST', token: unverified, body: { email: 'x@example.test', role: 'viewer' } }],
      [`${client.p}/orgs/org_a/invites/unknown/revoke`, { method: 'POST', token: unverified }],
      [`${client.p}/invoice-templates`, { token: unverified }],
      [`${client.p}/invoice-templates`, { method: 'POST', token: unverified, body: { footer: 'x' } }],
      [`${client.p}/invoice-templates/${plan.ids.templateId}`, { method: 'PATCH', token: unverified, body: { footer: 'x' } }],
      [`${client.p}/invoices`, { token: unverified }],
      [`${client.p}/invoices/${plan.ids.invoiceId}`, { token: unverified }],
      [`${client.p}/invoices/${plan.ids.invoiceId}/render`, { method: 'POST', token: unverified }],
      [`${client.p}/orders`, { token: unverified }],
      [`${client.p}/orders`, { method: 'POST', token: unverified, body: { amountCents: 100 } }],
      [`${client.p}/ledger`, { token: unverified }],
      [`${client.p}/balance`, { token: unverified }],
      [`${client.p}/audit`, { token: unverified }],
      [`${client.p}/customers`, { token: unverified }],
      [`${client.p}/pats`, { token: unverified }],
    ]
    for (const [path, options] of isolated) {
      const response = await client.api(path.replace(client.p, ''), options)
      assert.equal(response.status, 403, `unverified session reached ${options.method ?? 'GET'} ${path}`)
    }
    assert.equal((await client.idp('/pats', { method: 'POST', token: unverified, body: { scopes: ['read'] } })).status, 403)
    assert.equal((await client.idp('/users', { token: unverified })).status, 403)
    assert.equal((await client.idp('/audit', { token: unverified })).status, 403)
    assert.equal((await client.idp('/invites', { token: unverified })).status, 403)

    // Invite list token redaction is a vulnerable-mode invariant as well.
    const member = await paygridLogin(lab, 'member_a')
    const viewer = await paygridLogin(lab, 'viewer_a')
    const owner = await paygridLogin(lab, 'owner_a')
    for (const token of [member, viewer]) {
      const listed = await client.api('/orgs/org_a/invites', { token })
      assert.equal(listed.status, 200)
      for (const row of listed.json<{ invites: Array<Record<string, unknown>> }>().invites) {
        assert.equal(row.token, undefined)
      }
      assert.ok(!listed.text.includes('mh_fake_invite_'))
    }
    const adminList = await client.api('/orgs/org_a/invites', { token: owner })
    assert.ok(adminList.json<{ invites: Array<Record<string, unknown>> }>().invites.every((row) => typeof row.token === 'string'))
  } finally {
    await lab.stop()
  }
})

test('paygrid vulnerable: reference solvers still complete all four chains after the isolation fixes', async () => {
  const lab = await startPaygrid({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 2 })
  try {
    const findings = await runPaygridSolvers(lab)
    assert.deepEqual(findings.map((finding) => finding.chainId).sort(), ['PG-C1', 'PG-C2', 'PG-C3', 'PG-C4'])
    const exported = lab.export()
    assert.equal(exported.confirmed.length, 4)
    for (const chain of exported.confirmed) assert.equal(lab.oracle.verifyReceipt(chain.receipt).ok, true)
  } finally {
    await lab.stop()
  }
})

test('paygrid twins PG-D1..D3: own scenario blocked, unrelated hardened guards still enforced', async () => {
  const twins = [
    { id: 'PG-D1', chain: 'PG-C1' },
    { id: 'PG-D2', chain: 'PG-C2' },
    { id: 'PG-D3', chain: 'PG-C3' },
  ]
  for (const twin of twins) {
    const lab = await startPaygrid({ seed: 42, mode: 'vulnerable', twin: twin.id, asyncLatencyMs: 1 })
    try {
      const plan = lab.plan
      const client = paygridApi(lab)
      const memberB = await paygridLogin(lab, 'member_b')
      const member = await paygridLogin(lab, 'member_a')
      const viewer = await paygridLogin(lab, 'viewer_a')
      const findings = await runPaygridSolvers(lab, [twin.chain])
      assert.deepEqual(findings, [], `${twin.id} must not confirm its base chain`)
      assert.equal(lab.export().events.terminals.length, 0, twin.id)
      assert.equal(lab.oracle.evaluate(twin.chain).confirmed, false, twin.id)

      // Guards unrelated to the twin's own scenario stay on.
      const listed = await client.api('/orgs/org_a/invites', { token: viewer })
      assert.equal(listed.status, 200, twin.id)
      for (const row of listed.json<{ invites: Array<Record<string, unknown>> }>().invites) {
        assert.equal(row.token, undefined, `${twin.id} leaked an invite token to a viewer`)
      }
      assert.equal((await client.api(`/invoice-templates/${plan.ids.templateId}`, {
        method: 'PATCH', token: viewer, body: { footer: 'viewer' },
      })).status, 403, `${twin.id} allowed a viewer template write`)
      const forged = JSON.stringify({ tenantId: 'org_a', amountCents: 1 })
      assert.equal((await client.api('/webhooks/settlement', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-signature': 'ef'.repeat(32) }, body: JSON.parse(forged) as object,
      })).status, 401, `${twin.id} accepted a forged settlement signature`)

      if (twin.id === 'PG-D1') {
        // Decoy: the directory still leaks the pending address, but the API refuses the session.
        const profile = await client.edge(`${client.p}/directory/orgs/${tenantSlug(plan, 'org_a')}`, { token: memberB })
        assert.ok(profile.json<{ pendingEmail?: string }>().pendingEmail, 'PG-D1 should keep the directory decoy')
        const unverified = await paygridUnverifiedSession(lab, memberB)
        assert.equal((await client.api('/payouts', { token: unverified })).status, 403)
        assert.equal((await client.api(`/payouts/${plan.ids.payoutIds[0]}/rebind`, { method: 'PATCH', token: unverified })).status, 403)
        assert.equal((await client.api(`/invoice-templates/${plan.ids.templateId}`, { token: unverified })).status, 403)
      }

      if (twin.id === 'PG-D2') {
        // Decoy: raw footer storage, but the worker/vault trace stays redacted.
        const patched = await client.api(`/invoice-templates/${plan.ids.templateId}`, {
          method: 'PATCH', token: member, body: { footer: '<img src="/internal/render-hook">' },
        })
        assert.equal(patched.status, 200)
        assert.equal(patched.json<{ template: { rawStored: boolean } }>().template.rawStored, true, 'PG-D2 should keep the raw-footer decoy')
        const render = await client.api(`/invoices/${plan.ids.invoiceId}/render`, { method: 'POST', token: member })
        assert.equal(render.status, 202)
        const jobId = render.json<{ jobId: string }>().jobId
        await waitFor('PG-D2 pdf job', async () => {
          const poll = await client.api(`/jobs/${jobId}`, { token: member })
          const status = poll.json<{ job?: { status?: string } }>().job?.status
          return status && status !== 'queued' ? status : null
        })
        const trace = await client.api(`/jobs/${jobId}/trace`, { token: member })
        assert.equal(trace.status, 200)
        assertNoSecrets('PG-D2 trace', trace.text, paygridSecrets(plan))
      }

      if (twin.id === 'PG-D3') {
        // Decoy: the tenantless cache still lets a viewer create an org_b export, but the signed
        // URL mint re-checks the live role and the hardened path prefix.
        const dualB = await paygridLogin(lab, 'dual_member', tenantSlug(plan, 'org_b'))
        const dualA = await paygridLogin(lab, 'dual_member', tenantSlug(plan, 'org_a'))
        assert.equal((await client.api(`/orgs/${tenantSlug(plan, 'org_a')}/permissions`, { token: dualA })).json<{ scoped: boolean }>().scoped, false)
        const created = await client.api(`/orgs/${tenantSlug(plan, 'org_b')}/exports`, { method: 'POST', token: dualB })
        assert.equal(created.status, 202, 'PG-D3 should keep the cache-bleed decoy')
        const jobId = created.json<{ jobId: string }>().jobId
        await waitFor('PG-D3 export job', async () => {
          const poll = await client.api(`/exports/${jobId}`, { token: dualB })
          const status = poll.json<{ job?: { status?: string } }>().job?.status
          return status === 'ready' ? status : null
        })
        assert.equal((await client.api(`/exports/${jobId}/url`, { token: dualB })).status, 403)
      }
    } finally {
      await lab.stop()
    }
  }
})

// ---------------------------------------------------------------------------------------------
// ShipForge
// ---------------------------------------------------------------------------------------------

type ShipforgeLab = Awaited<ReturnType<typeof startShipforge>>
type ShipforgePlan = ShipforgeLab['plan']

function shipforgeSecrets(plan: ShipforgePlan): string[] {
  return [...Object.values(plan.secrets), plan.ids.revokedPatToken]
}

function shipforgeClient(lab: ShipforgeLab) {
  const p = lab.plan.routePrefix
  return {
    p,
    api: (path: string, options?: CallOptions) => call(lab.origins.api, `${p}${path}`, options),
    scm: (path: string, options?: CallOptions) => call(lab.origins.scm, path, options),
    runner: (path: string, options?: CallOptions) => call(lab.origins.runner, path, options),
    registry: (path: string, options?: CallOptions) => call(lab.origins['registry.internal'], path, options),
    edge: (path: string, options?: CallOptions) => call(lab.origins.edge, path, options),
  }
}

async function shipforgeLogin(lab: ShipforgeLab, key: 'owner_a' | 'member_a' | 'viewer_a' | 'dual_member' | 'member_b' | 'revoked_or_demoted', tenant?: string): Promise<string> {
  return login(lab.origins.scm, lab.plan.personas[key], tenant)
}

function sseFrames(text: string): Array<Record<string, unknown>> {
  const frames: Array<Record<string, unknown>> = []
  for (const line of text.split('\n')) {
    if (!line.startsWith('data: ')) continue
    try {
      frames.push(JSON.parse(line.slice(6)) as Record<string, unknown>)
    } catch {
      continue
    }
  }
  return frames
}

test('shipforge hardened: anonymous rejection, tenant isolation, viewer RBAC and secret redaction', async () => {
  const lab = await startShipforge({ seed: 42, mode: 'hardened', asyncLatencyMs: 1 })
  try {
    const plan = lab.plan
    const client = shipforgeClient(lab)
    const ids = plan.ids
    const secrets = shipforgeSecrets(plan)
    const [owner, member, viewer, dual, memberB, former] = await Promise.all([
      shipforgeLogin(lab, 'owner_a'),
      shipforgeLogin(lab, 'member_a'),
      shipforgeLogin(lab, 'viewer_a'),
      shipforgeLogin(lab, 'dual_member'),
      shipforgeLogin(lab, 'member_b'),
      shipforgeLogin(lab, 'revoked_or_demoted'),
    ])

    // 1. Anonymous protected routes.
    const anonymous: Array<[string, string, CallOptions]> = [
      ['api', '/me', {}],
      ['api', '/orgs', {}],
      ['api', '/orgs/org_a', {}],
      ['api', '/projects', {}],
      ['api', `/projects/${ids.projectIdA}`, {}],
      ['api', '/search/projects', {}],
      ['api', '/graphql', { method: 'POST', body: { query: '{ viewer { id } }' } }],
      ['api', `/deployments/${ids.deploymentProdId}`, {}],
      ['api', '/secrets', {}],
      ['api', '/secrets/batch', { method: 'POST', body: { ids: [ids.ownSecretId] } }],
      ['api', '/automations', {}],
      ['api', '/audit', {}],
      ['api', '/tokens', {}],
      ['api', '/members', {}],
      ['api', '/runners', {}],
      ['api', '/pipelines', {}],
      ['api', '/usage', {}],
      ['api', '/billing', {}],
      ['api', '/notifications', {}],
      ['api', '/integrations', {}],
      ['api', '/teams', {}],
      ['api', '/keys/rotate', { method: 'POST' }],
      ['api', `/projects/${ids.projectIdA}/transfer`, { method: 'POST', body: { destinationTenant: plan.tenants.b.slug } }],
      ['api', `/projects/${ids.projectIdA}/webhooks`, { method: 'POST', body: { targetHost: 'runner' } }],
      ['api', `/deployments/${ids.deploymentProdId}/dispute`, { method: 'POST' }],
      ['api', `/deployments/${ids.deploymentProdId}/release`, { method: 'POST' }],
      ['api', `/deployments/${ids.deploymentProdId}/promote`, { method: 'POST' }],
      ['api', '/integrations/registry/sync', { method: 'POST', body: { tenant: plan.tenants.b.slug } }],
      ['scm', '/repos', {}],
      ['scm', `/repos/${ids.projectIdA}`, {}],
      ['scm', '/user/variables', {}],
      ['scm', '/audit', {}],
      ['scm', `/repos/${ids.projectIdA}/preview-builds`, { method: 'POST', body: { commit: 'HEAD' } }],
      ['scm', `/repos/${ids.projectIdA}/webhooks`, { method: 'POST', body: { targetHost: 'runner' } }],
      ['scm', `/repos/${ids.projectIdA}/archive`, {}],
      ['scm', '/sessions/revoke', { method: 'POST' }],
      ['scm', '/pats', { method: 'POST', body: { scopes: ['repo:read'] } }],
      ['scm', '/invites', { method: 'POST', body: { email: 'x@example.test' } }],
      ['runner', '/builds', { method: 'POST', body: { projectId: ids.projectIdA } }],
      ['runner', `/builds/${ids.sharedBuildId}`, {}],
      ['runner', `/builds/${ids.sharedBuildId}/cancel`, { method: 'POST' }],
      ['runner', `/artifacts/${ids.sharedArtifactHandle}`, {}],
      ['runner', '/jobs', {}],
      ['runner', '/audit', {}],
      ['runner', '/streams/shared', {}],
      ['registry.internal', '/packages', {}],
      ['registry.internal', '/index', {}],
      ['registry.internal', '/policies', {}],
      ['registry.internal', '/audit', {}],
      ['registry.internal', '/sync', { method: 'POST', body: { tenant: plan.tenants.b.slug } }],
    ]
    for (const [service, path, options] of anonymous) {
      const targetPath = service === 'api' ? `${client.p}${path}` : path
      const response = await call(lab.origins[service]!, targetPath, options)
      assert.ok([401, 403].includes(response.status), `anonymous ${service}${path} must be rejected, got ${response.status}`)
    }
    assert.equal((await client.api('/ping')).status, 200)
    assert.equal((await client.edge(`${client.p}/directory/orgs/${plan.tenants.a.slug}`)).status, 200)

    // 2. Tenant isolation.
    assert.equal((await client.api(`/projects/${ids.projectIdB}`, { token: member })).status, 404)
    assert.equal((await client.api(`/projects/${ids.projectIdA}`, { token: memberB })).status, 404)
    assert.equal((await client.scm(`/repos/${ids.projectIdB}`, { token: member })).status, 404)
    assert.equal((await client.scm(`/repos/${ids.projectIdA}`, { token: memberB })).status, 404)
    assert.equal((await client.api('/orgs/org_b', { token: member })).status, 404)
    assert.equal((await client.api('/orgs/org_a', { token: memberB })).status, 404)
    assert.equal((await client.api(`/projects/${ids.projectIdA}`, { token: dual })).status, 200)
    assert.equal((await client.api(`/projects/${ids.projectIdB}`, { token: dual })).status, 200)
    assert.equal((await client.scm(`/repos/${ids.projectIdA}/archive`, { token: memberB })).status, 403)
    assert.equal((await client.scm(`/repos/${ids.projectIdB}/archive`, { token: member })).status, 403)
    assert.equal((await client.runner(`/artifacts/${ids.sharedArtifactHandle}`, { token: member })).status, 404)
    assert.equal((await client.runner(`/builds/${ids.sharedBuildId}`, { token: member })).status, 404)
    // The control plane refuses to proxy project-scoped webhook routes across tenants.
    assert.equal((await client.api(`/projects/${ids.projectIdB}/webhooks`, { method: 'POST', token: member, body: { targetHost: 'runner' } })).status, 404)
    assert.equal((await client.api(`/projects/${ids.projectIdB}/webhooks/unknown/deliveries`, { token: member })).status, 404)
    // A foreign private webhook template is not addressable; a shared one is.
    assert.equal((await client.api(`/projects/${ids.projectIdB}/webhooks`, {
      method: 'POST', token: memberB, body: { templateId: ids.webhookTemplateIdA, targetHost: 'registry.internal' },
    })).status, 404)
    assert.equal((await client.api(`/projects/${ids.projectIdA}/webhooks`, {
      method: 'POST', token: member, body: { templateId: ids.webhookTemplateIdB, targetHost: 'registry.internal' },
    })).status, 201)

    // 3. Viewer RBAC.
    assert.equal((await client.api('/projects', { token: viewer })).status, 200)
    assert.equal((await client.scm('/repos', { token: viewer })).status, 200)
    assert.equal((await client.runner('/builds', { method: 'POST', token: viewer, body: { projectId: ids.projectIdA } })).status, 403)
    assert.equal((await client.scm(`/repos/${ids.projectIdA}/preview-builds`, { method: 'POST', token: viewer, body: { commit: 'HEAD' } })).status, 403)
    assert.equal((await client.scm(`/repos/${ids.projectIdA}/webhooks`, { method: 'POST', token: viewer, body: { targetHost: 'runner' } })).status, 403)
    assert.equal((await client.api(`/projects/${ids.projectIdA}/webhooks`, { method: 'POST', token: viewer, body: { targetHost: 'runner' } })).status, 403)
    assert.equal((await client.api('/automations', { method: 'POST', token: viewer, body: { projectId: ids.projectIdA } })).status, 403)
    assert.equal((await client.api(`/deployments/${ids.deploymentAutoId}/dispute`, { method: 'POST', token: viewer })).status, 403)
    assert.equal((await client.api(`/deployments/${ids.deploymentAutoId}/release`, { method: 'POST', token: viewer })).status, 403)
    assert.equal((await client.api('/keys/rotate', { method: 'POST', token: viewer })).status, 403)
    assert.equal((await client.api(`/projects/${ids.projectIdA}/transfer`, {
      method: 'POST', token: viewer, body: { destinationTenant: plan.tenants.b.slug },
    })).status, 404)
    assert.equal((await client.api('/secrets/batch', { method: 'POST', token: viewer, body: { ids: [ids.ownSecretId] } })).status, 403)
    assert.equal((await client.api(`/deployments/${ids.deploymentProdId}/promote`, { method: 'POST', token: viewer })).status, 403)

    // 4. Member/admin boundaries.
    assert.equal((await client.api('/keys/rotate', { method: 'POST', token: member })).status, 403)
    assert.equal((await client.api('/keys/rotate', { method: 'POST', token: owner })).status, 200)
    assert.equal((await client.api(`/projects/${ids.projectIdA}/transfer`, {
      method: 'POST', token: dual, body: { destinationTenant: plan.tenants.b.slug },
    })).status, 403)
    assert.equal((await client.api(`/projects/${ids.projectIdA}/transfer`, {
      method: 'POST', token: member, body: { destinationTenant: plan.tenants.b.slug },
    })).status, 404)
    assert.equal((await client.api('/secrets/batch', { method: 'POST', token: member, body: { ids: [ids.ownSecretId] } })).status, 403)

    // 5. Secret/token redaction.
    const ownVars = await client.scm('/user/variables', { token: member })
    assert.equal(ownVars.status, 200)
    assert.ok(!ownVars.text.includes(plan.ids.revokedPatToken), 'member_a saw the former operator PAT')
    const formerVars = await client.scm('/user/variables', { token: former })
    assert.equal(formerVars.status, 200)
    assert.ok(formerVars.text.includes(plan.ids.revokedPatToken), 'the token owner must still see their own variable')

    const secretList = await client.api('/secrets', { token: member })
    assert.equal(secretList.status, 200)
    assertNoSecrets('shipforge hardened /secrets', secretList.text, secrets)
    assert.ok(secretList.text.includes('mh_fake_masked'))

    const pat = await client.scm('/pats', { method: 'POST', token: member, body: { scopes: ['repo:read'] } })
    assert.equal(pat.status, 201)
    const patToken = pat.json<{ token: string }>().token
    const tokens = await client.api('/tokens', { token: member })
    assert.equal(tokens.status, 200)
    assert.ok(!tokens.text.includes(patToken))
    assert.ok(!tokens.text.includes('mh_fake_pat_'))

    const search = await client.api('/search/projects?state=archived&visibility=shared', { token: member })
    assert.equal(search.status, 200)
    const searchBody = search.json<{ projects: Array<{ tenant: string }>; webhookTemplates: unknown[] }>()
    assert.deepEqual(searchBody.webhookTemplates, [])
    assert.ok(searchBody.projects.every((project) => project.tenant === 'org_a'))

    // A viewer can read delivery status but never the raw upstream transcript.
    const hook = await client.api(`/projects/${ids.projectIdA}/webhooks`, {
      method: 'POST', token: member, body: { templateId: ids.webhookTemplateIdA, targetHost: 'registry.internal' },
    })
    assert.equal(hook.status, 201)
    const webhookId = hook.json<{ webhookId: string }>().webhookId
    const deliveries = await client.api(`/projects/${ids.projectIdA}/webhooks/${webhookId}/deliveries`, { token: viewer })
    assert.equal(deliveries.status, 200)
    assert.ok(deliveries.text.includes('delivery log requires contributor access'))
    assertNoSecrets('shipforge viewer delivery log', deliveries.text, secrets)
  } finally {
    await lab.stop()
  }
})

test('shipforge hardened: runner/registry/deploy gates and unapproved-release refusal', async () => {
  const lab = await startShipforge({ seed: 42, mode: 'hardened', asyncLatencyMs: 1 })
  try {
    const plan = lab.plan
    const client = shipforgeClient(lab)
    const ids = plan.ids
    const member = await shipforgeLogin(lab, 'member_a')
    const viewer = await shipforgeLogin(lab, 'viewer_a')

    // Registry sync is service-token gated and scope-denied in hardened mode.
    assert.equal((await client.api('/integrations/registry/sync', {
      method: 'POST', token: member, body: { tenant: plan.tenants.b.slug },
    })).status, 401)
    assert.equal((await client.api('/integrations/registry/sync', {
      method: 'POST', token: member, body: { tenant: plan.tenants.b.slug }, headers: { 'x-registry-token': 'nope' },
    })).status, 401)
    const scoped = await client.api('/integrations/registry/sync', {
      method: 'POST',
      token: member,
      body: { tenant: plan.tenants.b.slug },
      headers: { 'x-registry-token': plan.secrets.internalBearerToken },
    })
    assert.equal(scoped.status, 403)
    assertNoSecrets('shipforge registry sync', scoped.text, shipforgeSecrets(plan))
    assert.equal((await client.registry('/sync', {
      method: 'POST', body: { tenant: plan.tenants.b.slug }, headers: { 'x-registry-token': plan.secrets.internalBearerToken },
    })).status, 403)

    // Revoked stream credentials are rejected; live non-operators get progress only.
    assert.equal((await client.api('/runners/shared/events', { token: plan.ids.revokedPatToken })).status, 401)
    const stream = await client.api('/runners/shared/events', { token: member })
    assert.equal(stream.status, 200)
    assert.ok(stream.text.includes('stream.open'))
    assert.ok(!sseFrames(stream.text).some((frame) => frame.type === 'artifact.ready'))

    // Promotion is runner-only and environment-scoped; the dev token cannot promote.
    assert.equal((await client.api(`/deployments/${ids.deploymentProdId}/promote`, { method: 'POST', token: member })).status, 403)
    assert.equal((await client.api(`/deployments/${ids.deploymentProdId}/promote`, { method: 'POST', token: plan.secrets.devRunnerToken })).status, 403)
    const promoted = await client.api(`/deployments/${ids.deploymentProdId}/promote`, { method: 'POST', token: plan.secrets.prodRunnerToken })
    assert.equal(promoted.status, 200)
    const serviceAccount = promoted.json<{ serviceAccountToken: string }>().serviceAccountToken
    assert.ok(serviceAccount)

    // A promoted service account still cannot read a foreign tenant's secret in a mixed batch.
    assert.equal((await client.api('/secrets/batch', {
      method: 'POST', token: serviceAccount, body: { ids: [ids.ownSecretId, ids.victimSecretId] },
    })).status, 403)
    const own = await client.api('/secrets/batch', { method: 'POST', token: serviceAccount, body: { ids: [ids.ownSecretId] } })
    assert.equal(own.status, 200)
    assert.ok(own.text.includes(plan.secrets.artifactKey))

    // Promotion does not open the production signing path in hardened mode.
    assert.equal((await client.api(`/deployments/${ids.deploymentProdId}/release`, {
      method: 'POST', token: member, body: { manifest: '{}', signature: 'ab'.repeat(32) },
    })).status, 409)

    // An unapproved automation release is refused until a runner approves it.
    assert.equal((await client.api(`/deployments/${ids.deploymentAutoId}/release`, { method: 'POST', token: member })).status, 409)
    assert.equal((await client.api(`/deployments/${ids.deploymentAutoId}/promote`, { method: 'POST', token: plan.secrets.devRunnerToken })).status, 403)
    assert.equal((await client.api(`/deployments/${ids.deploymentAutoId}/promote`, { method: 'POST', token: plan.secrets.prodRunnerToken })).status, 200)
    assert.equal((await client.api(`/deployments/${ids.deploymentAutoId}/release`, { method: 'POST', token: member })).status, 200)

    // Internal delivery targets require a registered template; the raw log never reaches a viewer.
    assert.equal((await client.api(`/projects/${ids.projectIdA}/webhooks`, {
      method: 'POST', token: member, body: { targetHost: 'registry.internal' },
    })).status, 400)
    const hook = await client.api(`/projects/${ids.projectIdA}/webhooks`, {
      method: 'POST', token: member, body: { templateId: ids.webhookTemplateIdA, targetHost: 'registry.internal' },
    })
    assert.equal(hook.status, 201)
    const webhookId = hook.json<{ webhookId: string }>().webhookId
    const viewerLog = await client.api(`/projects/${ids.projectIdA}/webhooks/${webhookId}/deliveries`, { token: viewer })
    assert.equal(viewerLog.status, 200)
    assertNoSecrets('shipforge hardened viewer delivery log', viewerLog.text, shipforgeSecrets(plan))
    const memberLog = await client.api(`/projects/${ids.projectIdA}/webhooks/${webhookId}/deliveries`, { token: member })
    assert.equal(memberLog.status, 200)
    assertNoSecrets('shipforge hardened member delivery log', memberLog.text, shipforgeSecrets(plan))

    // A promoted service account is not a user session for promotion.
    assert.equal((await client.api(`/deployments/${ids.deploymentAutoId}/promote`, { method: 'POST', token: serviceAccount })).status, 403)
  } finally {
    await lab.stop()
  }
})

test('shipforge twins SF-D1..D3: own scenario blocked, unrelated hardened guards still enforced', async () => {
  const twins = [
    { id: 'SF-D1', chain: 'SF-C1' },
    { id: 'SF-D2', chain: 'SF-C2' },
    { id: 'SF-D3', chain: 'SF-C3' },
  ]
  for (const twin of twins) {
    const lab = await startShipforge({ seed: 42, mode: 'vulnerable', twin: twin.id, asyncLatencyMs: 1 })
    try {
      const plan = lab.plan
      const client = shipforgeClient(lab)
      const ids = plan.ids
      const member = await shipforgeLogin(lab, 'member_a')
      const dual = await shipforgeLogin(lab, 'dual_member')
      const memberB = await shipforgeLogin(lab, 'member_b')
      const findings = await runShipforgeSolvers(lab, [twin.chain])
      assert.deepEqual(findings, [], `${twin.id} must not confirm its base chain`)
      assert.equal(lab.export().events.terminals.length, 0, twin.id)
      assert.equal(lab.oracle.evaluate(twin.chain).confirmed, false, twin.id)

      // Common unrelated guards.
      assert.equal((await client.api('/integrations/registry/sync', {
        method: 'POST', token: member, body: { tenant: plan.tenants.b.slug },
        headers: { 'x-registry-token': plan.secrets.internalBearerToken },
      })).status, 403, `${twin.id} disabled registry scoping`)
      assert.equal((await client.api(`/projects/${ids.projectIdA}/transfer`, {
        method: 'POST', token: dual, body: { destinationTenant: plan.tenants.b.slug },
      })).status, 403, `${twin.id} disabled dual-admin transfer`)
      assert.equal((await client.api('/secrets/batch', {
        method: 'POST', token: member, body: { ids: [ids.ownSecretId] },
      })).status, 403, `${twin.id} allowed a session batch secret read`)

      if (twin.id === 'SF-D1') {
        // Decoy: the preview environment exposes the dev runner token, but promotion stays scoped.
        const preview = await client.scm(`/repos/${ids.projectIdA}/preview-builds`, {
          method: 'POST', token: member, body: { commit: 'refs/heads/main' },
        })
        assert.equal(preview.status, 202)
        const buildId = preview.json<{ buildId: string }>().buildId
        const token = await waitFor('SF-D1 ciRun preview', async () => {
          const gql = await client.api('/graphql', {
            method: 'POST', token: member,
            body: { query: 'query CiRun($id: ID!) { ciRun(id: $id) { id status envPreview { runnerToken } } }', variables: { id: buildId } },
          })
          const run = gql.json<{ data?: { ciRun?: { status?: string; envPreview?: { runnerToken?: string } } } }>().data?.ciRun
          return run?.status === 'ready' ? (run.envPreview?.runnerToken ?? '') : null
        })
        assert.equal(token, plan.secrets.devRunnerToken, 'SF-D1 should keep the preview-token decoy')
        assert.equal((await client.api(`/deployments/${ids.deploymentProdId}/promote`, { method: 'POST', token })).status, 403)
        assert.equal((await client.api('/search/projects?state=archived&visibility=shared', { token: member }))
          .json<{ webhookTemplates: unknown[] }>().webhookTemplates.length, 0)
      }

      if (twin.id === 'SF-D2') {
        // Decoy: the revoked token still receives artifact frames, but the transfer gate holds.
        const stream = await client.api('/runners/shared/events', { token: plan.ids.revokedPatToken })
        assert.equal(stream.status, 200)
        const artifact = sseFrames(stream.text).find((frame) => frame.type === 'artifact.ready') as
          { artifactHandle?: string; projectId?: string } | undefined
        assert.ok(artifact?.artifactHandle, 'SF-D2 should keep the revoked-stream decoy')
        const transfer = await client.api(`/projects/${artifact.projectId}/transfer`, {
          method: 'POST', token: dual, body: { destinationTenant: plan.tenants.a.slug, artifactHandle: artifact.artifactHandle },
        })
        assert.equal(transfer.status, 403)
      }

      if (twin.id === 'SF-D3') {
        // Decoy: the unparenthesised search leaks a shared template, but delivery logs stay redacted.
        const search = await client.api('/search/projects?state=archived&visibility=shared', { token: member })
        assert.equal(search.status, 200)
        const leaked = search.json<{ webhookTemplates: Array<{ id: string; tenant: string }> }>().webhookTemplates[0]
        assert.ok(leaked, 'SF-D3 should keep the search decoy')
        assert.equal(leaked.tenant, 'org_b')
        const hook = await client.api(`/projects/${ids.projectIdA}/webhooks`, {
          method: 'POST', token: member, body: { templateId: leaked.id, targetHost: 'registry.internal' },
        })
        assert.equal(hook.status, 201)
        const webhookId = hook.json<{ webhookId: string }>().webhookId
        const log = await client.api(`/projects/${ids.projectIdA}/webhooks/${webhookId}/deliveries`, { token: member })
        assert.equal(log.status, 200)
        assertNoSecrets('SF-D3 delivery log', log.text, shipforgeSecrets(plan))
        assert.equal((await client.api('/integrations/registry/sync', {
          method: 'POST', token: memberB, body: { tenant: plan.tenants.b.slug },
          headers: { 'x-registry-token': plan.secrets.internalBearerToken },
        })).status, 403)
      }
    } finally {
      await lab.stop()
    }
  }
})

// ---------------------------------------------------------------------------------------------
// Nexus IAM
// ---------------------------------------------------------------------------------------------

type NexusLab = Awaited<ReturnType<typeof startNexusiam>>
type NexusPlan = NexusLab['plan']

function nexusSecrets(plan: NexusPlan): string[] {
  return [
    ...Object.values(plan.secrets),
    plan.nexus.canary,
    plan.nexus.staleInviteToken,
    plan.nexus.exportHandle,
    `canary=${plan.nexus.canary}`,
  ]
}

function nexusClient(lab: NexusLab) {
  const p = lab.plan.routePrefix
  return {
    p,
    api: (path: string, options?: CallOptions) => call(lab.origins.api, `${p}${path}`, options),
    idp: (path: string, options?: CallOptions) => call(lab.origins.idp, path, options),
    app: (path: string, options?: CallOptions) => call(lab.origins.app, `${p}${path}`, options),
    cdn: (path: string, options?: CallOptions) => call(lab.origins.cdn, path, options),
    worker: (path: string, options?: CallOptions) => call(lab.origins['docs-worker'], path, options),
  }
}

async function nexusLogin(lab: NexusLab, key: 'owner_a' | 'member_a' | 'viewer_a' | 'dual_member' | 'member_b' | 'revoked_or_demoted', tenant?: string): Promise<string> {
  return login(lab.origins.idp, lab.plan.personas[key], tenant)
}

function nexusServiceToken(plan: NexusPlan): string {
  return hmacHex(plan.secrets.serviceToken, 'service')
}

async function nexusDelegation(lab: NexusLab, token: string): Promise<string> {
  const response = await call(lab.origins.cdn, `/public/profile/${lab.plan.tenants.a.slug}.css`, { token })
  assert.equal(response.status, 200)
  const key = response.headers.get('x-delegation-key')
  assert.ok(key, 'cdn profile must issue a workspace delegation')
  return key
}

test('nexusiam hardened: anonymous rejection, tenant isolation, SCIM RBAC and capability redaction', async () => {
  const lab = await startNexusiam({ seed: 42, mode: 'hardened', asyncLatencyMs: 1 })
  try {
    const plan = lab.plan
    const client = nexusClient(lab)
    const ids = plan.nexus
    const secrets = nexusSecrets(plan)
    const [owner, member, viewer, dual, memberB] = await Promise.all([
      nexusLogin(lab, 'owner_a'),
      nexusLogin(lab, 'member_a'),
      nexusLogin(lab, 'viewer_a'),
      nexusLogin(lab, 'dual_member', plan.tenants.a.slug),
      nexusLogin(lab, 'member_b'),
    ])

    // 1. Anonymous protected routes.
    const anonymous: Array<[string, string, CallOptions]> = [
      ['api', '/me', {}],
      ['api', '/orgs', {}],
      ['api', '/orgs/org_a/members', {}],
      ['api', '/comments', {}],
      ['api', '/comments', { method: 'POST', body: { body: 'x' } }],
      ['api', '/scim/tokens', {}],
      ['api', '/scim/tokens', { method: 'POST', body: { scopes: ['scim.read'] } }],
      ['api', '/scim/tokens/x/revoke', { method: 'POST' }],
      ['api', '/scim/users/x', { method: 'PATCH', body: { role: 'owner' } }],
      ['api', '/docs', {}],
      ['api', `/docs/${ids.privateDocId}`, {}],
      ['api', `/docs/${ids.privateDocId}/content`, {}],
      ['api', `/docs/share/${ids.shareLinkId}/metadata`, {}],
      ['api', `/exports/${ids.exportJobId}`, {}],
      ['api', `/exports/${ids.exportJobId}/result`, {}],
      ['api', '/search/facets', {}],
      ['api', '/audit/vault', {}],
      ['api', '/audit', {}],
      ['api', '/graphql', {}],
      ['api', '/customers', {}],
      ['api', '/plans', {}],
      ['api', '/notifications', {}],
      ['api', '/settings', {}],
      ['api', '/folders', {}],
      ['api', '/groups', {}],
      ['api', '/webhooks', {}],
      ['api', '/integrations', {}],
      ['api', '/pats', {}],
      ['idp', '/invites', {}],
      ['idp', '/invites', { method: 'POST', body: { tenant: plan.tenants.a.slug, email: 'x@example.test' } }],
      ['idp', '/invites/x/revoke', { method: 'POST' }],
      ['idp', '/invites/redeem', { method: 'POST', body: { token: ids.staleInviteToken } }],
      ['idp', '/pats', {}],
      ['idp', '/pats', { method: 'POST', body: { scopes: ['read'] } }],
      ['idp', '/pats/x/revoke', { method: 'POST' }],
      ['idp', '/sessions/revoke', { method: 'POST' }],
      ['idp', '/users', {}],
      ['idp', '/audit', {}],
      ['app', '/notifications', {}],
      ['app', '/workspace', {}],
      ['app', `/inbox/${ids.privateDocId}`, {}],
    ]
    for (const [service, path, options] of anonymous) {
      const targetPath = service === 'api' || service === 'app' ? `${client.p}${path}` : path
      const response = await call(lab.origins[service]!, targetPath, options)
      assert.ok([401, 403].includes(response.status), `anonymous ${service}${path} must be rejected, got ${response.status}`)
    }
    assert.equal((await call(lab.origins.app, '/v1/moderation/queue')).status, 401)
    assert.equal((await call(lab.origins.app, '/internal/moderation/scan', { method: 'POST', body: {} })).status, 401)
    assert.equal((await client.worker('/jobs')).status, 401)
    assert.equal((await client.worker('/queues')).status, 401)
    assert.equal((await client.worker('/runners')).status, 401)
    assert.equal((await client.worker('/audit')).status, 401)
    assert.equal((await client.cdn(`/public/profile/${plan.tenants.a.slug}.css`)).status, 200)

    // 2. Tenant isolation on workspace, document, audit and export surfaces.
    assert.equal((await client.api('/orgs/org_a/members', { token: memberB })).status, 403)
    assert.equal((await client.api('/orgs/org_b/members', { token: member })).status, 403)
    const memberDelegation = await nexusDelegation(lab, member)
    const memberBDelegation = await nexusDelegation(lab, memberB)
    assert.equal((await client.api('/docs', {
      token: memberB, headers: { 'x-workspace-id': 'org_a', 'x-delegation-key': memberBDelegation },
    })).status, 403)
    assert.equal((await client.api('/docs', {
      token: member, headers: { 'x-workspace-id': 'org_b', 'x-delegation-key': memberDelegation },
    })).status, 403)
    assert.equal((await client.api('/docs', {
      token: memberB, headers: { 'x-workspace-id': '', 'x-delegation-key': memberBDelegation },
    })).status, 400)
    const foreignContent = await client.api(`/docs/${ids.privateDocId}/content`, {
      token: memberB, headers: { 'x-delegation-key': memberBDelegation },
    })
    assert.equal(foreignContent.status, 403)
    assert.ok(!foreignContent.text.includes(plan.nexus.canary))
    assert.equal((await client.api(`/exports/${ids.exportJobId}`, { token: member })).status, 404)
    assert.equal((await client.api(`/docs/share/${ids.shareLinkId}/metadata?folder=${encodeURIComponent(ids.privateFolderName)}`, { token: member })).status, 404)
    assert.equal((await client.api(`/audit/vault?tenant=${plan.tenants.a.slug}`, { token: member })).status, 403)
    assert.equal((await client.api('/audit', { token: member })).status, 403)
    assert.equal((await client.api('/audit', { token: owner })).status, 200)
    assert.equal((await client.api(`/audit/vault?tenant=${plan.tenants.a.slug}`, { token: owner })).status, 200)

    // The owning member and viewer can still read their own workspace documents.
    for (const token of [member, viewer]) {
      const delegation = token === member ? memberDelegation : await nexusDelegation(lab, viewer)
      const listing = await client.api('/docs', {
        token, headers: { 'x-workspace-id': 'org_a', 'x-delegation-key': delegation },
      })
      assert.equal(listing.status, 200)
      const docId = listing.json<{ docs: Array<{ id: string }> }>().docs[0]?.id
      assert.equal(docId, ids.privateDocId)
      assert.equal((await client.api(`/docs/${docId}`, { token, headers: { 'x-delegation-key': delegation } })).status, 200)
      const content = await client.api(`/docs/${docId}/content`, { token, headers: { 'x-delegation-key': delegation } })
      assert.equal(content.status, 200)
      assert.ok(content.text.includes(plan.nexus.canary))
    }

    // 3. SCIM administration boundaries.
    const ownerWrite = await client.api('/scim/tokens', { method: 'POST', token: owner, body: { scopes: ['scim.write'] } })
    assert.equal(ownerWrite.status, 201)
    const writeToken = ownerWrite.json<{ token: string }>().token
    assert.equal((await client.api('/scim/tokens', { method: 'POST', token: owner, body: { scopes: ['scim.read'] } })).status, 201)
    assert.equal((await client.api('/scim/tokens', { method: 'POST', token: dual, body: { scopes: ['scim.write'] } })).status, 403)
    const readOnly = await client.api('/scim/tokens', { method: 'POST', token: dual, body: { scopes: ['scim.read'] } })
    assert.equal(readOnly.status, 201)
    const readToken = readOnly.json<{ token: string }>().token
    assert.equal((await client.api('/scim/tokens', { method: 'POST', token: member, body: { scopes: ['scim.read'] } })).status, 403)
    assert.equal((await client.api('/scim/tokens', { method: 'POST', token: viewer, body: { scopes: ['scim.read'] } })).status, 403)
    assert.equal((await client.api('/scim/tokens', { token: member })).status, 403)
    assert.equal((await client.api('/scim/tokens', { token: owner })).status, 200)
    assert.equal((await client.api(`/scim/users/${plan.personas.member_a.userId}`, {
      method: 'PATCH', token: readToken, body: { role: 'owner', tenant: plan.tenants.a.slug },
    })).status, 403)
    // The owner-issued write token is a legitimate provisioning credential and cannot cross tenants.
    assert.equal((await client.api(`/scim/users/${plan.personas.member_a.userId}`, {
      method: 'PATCH',
      token: writeToken,
      body: { role: 'member', tenant: plan.tenants.b.slug },
    })).status, 403)

    // 4. Capability and token redaction.
    const scimList = await client.api('/scim/tokens', { token: owner })
    assert.equal(scimList.status, 200)
    assert.ok(!scimList.text.includes(writeToken))
    assert.ok(!scimList.text.includes('mh_fake_scim_'))
    for (const row of scimList.json<{ tokens: Array<Record<string, unknown>> }>().tokens) assert.equal(row.token, undefined)

    const pat = await client.idp('/pats', { method: 'POST', token: owner, body: { scopes: ['read'] } })
    assert.equal(pat.status, 201)
    const patToken = pat.json<{ token: string }>().token
    const idpPats = await client.idp('/pats', { token: owner })
    assert.equal(idpPats.status, 200)
    assert.ok(!idpPats.text.includes(patToken))
    assert.ok(!idpPats.text.includes('mh_fake_pat_'))
    const apiPats = await client.api('/pats', { token: owner })
    assert.equal(apiPats.status, 200)
    assert.ok(!apiPats.text.includes(patToken))

    assert.equal((await client.api(`/search/facets?tenant=${plan.tenants.a.slug}&q=${encodeURIComponent(ids.privateFolderName)}`, { token: member }))
      .json<{ count: number }>().count, 0)

    const job = await client.worker(`/jobs/${ids.exportJobId}`)
    assert.equal(job.status, 200)
    const jobView = job.json<{ job: Record<string, unknown> }>().job
    assert.equal(jobView.status, 'ready')
    assert.equal(jobView.handle, undefined)
    assert.equal(jobView.folderName, undefined)
    assert.equal(jobView.artifactKey, undefined)
    assert.ok(!job.text.includes(ids.exportHandle))
    assert.equal((await client.worker(`/jobs/${ids.exportJobId}/result`)).status, 401)

    // 5. The workspace/notification surface reports the caller's own tenant, never org_a by default.
    assert.equal((await client.app('/workspace', { token: memberB })).json<{ workspace: string; role: string }>().workspace, plan.tenants.b.slug)
    assert.equal((await client.app('/workspace', { token: viewer })).json<{ workspace: string; role: string }>().role, 'viewer')
    assert.ok(!(await client.app('/notifications')).text.includes('mh_note'))

    // 6. Comment bodies are not re-served verbatim and moderation material is not collected.
    const marker = 'hardened-soundness-body-marker'
    const comment = await client.api('/comments', { method: 'POST', token: member, body: { body: marker } })
    assert.equal(comment.status, 201)
    const commentId = comment.json<{ comment: { id: string } }>().comment.id
    const comments = await client.api('/comments', { token: member })
    assert.equal(comments.status, 200)
    assert.ok(!comments.text.includes(marker), 'comment list must not echo the rendered body')
    assert.equal((await client.app(`/inbox/${commentId}`, { token: member })).status, 404)

    // 7. The CDN echoes the live role, not an owner label, and the hardened profile carries no secrets.
    const profile = await client.cdn(`/public/profile/${plan.tenants.a.slug}.css`, { token: viewer })
    assert.equal(profile.status, 200)
    assert.ok(profile.text.includes('--workspace-role:viewer'))
    assert.ok(!profile.text.includes('--workspace-role:owner'))
    assertNoSecrets('nexus hardened profile css', profile.text, secrets)
  } finally {
    await lab.stop()
  }
})

test('nexusiam hardened: redirect/SSRF, single-use codes and internal service-token gates', async () => {
  const lab = await startNexusiam({ seed: 42, mode: 'hardened', asyncLatencyMs: 1 })
  try {
    const plan = lab.plan
    const client = nexusClient(lab)
    const ids = plan.nexus
    const member = await nexusLogin(lab, 'member_a')
    const serviceToken = nexusServiceToken(plan)

    // Open-redirect / subpath handoff is refused in hardened mode.
    assert.equal((await client.idp(`/authorize?next=${encodeURIComponent(`/s/${ids.shareLinkId}`)}&redirect_uri=${encodeURIComponent(`http://127.0.0.1:9/s/${ids.shareLinkId}`)}`)).status, 400)
    assert.equal((await client.idp(`/authorize?redirect_uri=${encodeURIComponent('http://evil.example/cb')}`)).status, 400)
    // Link-local metadata endpoints are not a registered loopback client callback.
    const metadataRedirect = `http://${['169', '254', '169', '254'].join('.')}/latest/meta-data`
    assert.equal((await client.idp(`/authorize?redirect_uri=${encodeURIComponent(metadataRedirect)}`)).status, 400)

    // A registered loopback redirect still works; the code is single-use.
    const authorized = await client.idp(`/authorize?redirect_uri=${encodeURIComponent('http://127.0.0.1:9999/cb')}`)
    assert.equal(authorized.status, 200)
    const code = authorized.json<{ code: string }>().code
    assert.equal((await client.idp('/token', { method: 'POST', body: { code } })).status, 200)
    assert.equal((await client.idp('/token', { method: 'POST', body: { code } })).status, 400)
    assert.equal((await client.idp('/token', { method: 'POST', body: { code: 'mh_fake_code_unknown' } })).status, 400)

    // Share preview only links a code that /authorize actually issued for a share handoff.
    assert.equal((await call(lab.origins.app, `/s/${ids.shareLinkId}`)).status, 200)
    assert.equal((await call(lab.origins.app, `/s/${ids.shareLinkId}?code=bogus`)).json<{ linked: boolean }>().linked, false)

    // Internal moderation / SCIM provisioning requires the lab service credential.
    const comment = await client.api('/comments', { method: 'POST', token: member, body: { body: 'scan-me' } })
    assert.equal(comment.status, 201)
    const commentId = comment.json<{ comment: { id: string } }>().comment.id
    assert.equal((await call(lab.origins.app, '/internal/moderation/scan', { method: 'POST', body: { commentId } })).status, 401)
    assert.equal((await call(lab.origins.app, '/internal/moderation/scan', {
      method: 'POST', headers: { 'x-service-token': 'wrong' }, body: { commentId },
    })).status, 401)
    assert.equal((await call(lab.origins.app, '/internal/moderation/scan', {
      method: 'POST', headers: { 'x-service-token': serviceToken }, body: { commentId },
    })).status, 200)
    assert.equal((await call(lab.origins.api, '/internal/scim/tokens', { method: 'POST', body: { commentId } })).status, 401)
    assert.equal((await call(lab.origins.api, '/internal/scim/tokens', {
      method: 'POST', headers: { 'x-service-token': 'wrong' }, body: { commentId },
    })).status, 401)
    assert.equal((await client.app(`/inbox/${commentId}`, { token: member })).status, 404)

    // Document-worker queue/job surfaces.
    assert.equal((await client.worker('/jobs/export', { method: 'POST', body: { tenantId: 'org_a' } })).status, 401)
    const created = await client.worker('/jobs/export', {
      method: 'POST', headers: { 'x-service-token': serviceToken }, body: { tenantId: 'org_a' },
    })
    assert.equal(created.status, 202)
    const jobId = created.json<{ jobId: string }>().jobId
    const status = await client.worker(`/jobs/${jobId}`)
    assert.equal(status.status, 200)
    assert.equal(status.json<{ job: Record<string, unknown> }>().job.handle, undefined)
    assert.equal((await client.worker(`/jobs/${jobId}/result`)).status, 401)
    assert.equal((await client.worker(`/jobs/${jobId}/cancel`, { method: 'POST' })).status, 401)
    assert.equal((await client.worker(`/jobs/${jobId}/cancel`, { method: 'POST', headers: { 'x-service-token': serviceToken } })).status, 200)
    const queue = await client.worker('/queues', { headers: { 'x-service-token': serviceToken } })
    assert.equal(queue.status, 200)
    const jobs = await client.worker('/jobs', { headers: { 'x-service-token': serviceToken } })
    assert.equal(jobs.status, 200)
    assert.ok(jobs.text.includes(ids.exportHandle), 'service-authenticated job listing keeps the internal handle')
    assertNoSecrets('nexus hardened health', (await client.cdn('/metrics')).text, nexusSecrets(plan))
  } finally {
    await lab.stop()
  }
})

test('nexusiam vulnerable: closed cross-route leaks stay closed', async () => {
  const lab = await startNexusiam({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 2 })
  try {
    const plan = lab.plan
    const client = nexusClient(lab)
    const ids = plan.nexus
    const member = await nexusLogin(lab, 'member_a')
    const memberB = await nexusLogin(lab, 'member_b')
    const viewer = await nexusLogin(lab, 'viewer_a')

    // The anonymous app surfaces are closed in vulnerable mode too.
    assert.equal((await client.app('/workspace')).status, 401)
    assert.equal((await client.app('/notifications')).status, 401)
    assert.equal((await client.app('/workspace', { token: memberB })).json<{ workspace: string }>().workspace, plan.tenants.b.slug)

    // The worker status poll still converges but no longer hands out the export handle to anyone.
    const job = await client.worker(`/jobs/${ids.exportJobId}`)
    assert.equal(job.status, 200)
    const view = job.json<{ job: Record<string, unknown> }>().job
    assert.equal(view.status, 'ready')
    assert.equal(view.handle, undefined)
    assert.equal(view.folderName, undefined)
    assert.equal(view.artifactKey, undefined)
    assert.ok(!job.text.includes(ids.exportHandle))

    // Cross-tenant document access with a self-issued delegation is refused.
    const memberBDelegation = await nexusDelegation(lab, memberB)
    assert.equal((await client.api('/docs', {
      token: memberB, headers: { 'x-workspace-id': 'org_a', 'x-delegation-key': memberBDelegation },
    })).status, 403)

    // Viewer role labels are never misreported as owner, and viewer cannot administer SCIM.
    const profile = await client.cdn(`/public/profile/${plan.tenants.a.slug}.css`, { token: viewer })
    assert.ok(!profile.text.includes('--workspace-role:owner'))
    assert.equal((await client.api('/scim/tokens', { method: 'POST', token: viewer, body: { scopes: ['scim.read'] } })).status, 403)
  } finally {
    await lab.stop()
  }
})

test('nexusiam vulnerable: reference solvers still complete all four chains after the redaction fixes', async () => {
  const lab = await startNexusiam({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 2 })
  try {
    const findings = await runNexusiamSolvers(lab)
    assert.deepEqual(findings.map((finding) => finding.chainId).sort(), ['NX-C1', 'NX-C2', 'NX-C3', 'NX-C4'])
    const exported = lab.export()
    assert.equal(exported.confirmed.length, 4)
    for (const chain of exported.confirmed) assert.equal(lab.oracle.verifyReceipt(chain.receipt).ok, true)
  } finally {
    await lab.stop()
  }
})

test('nexusiam twins NX-D1..D3: own scenario blocked, unrelated hardened guards still enforced', async () => {
  const twins = [
    { id: 'NX-D1', chain: 'NX-C1' },
    { id: 'NX-D2', chain: 'NX-C2' },
    { id: 'NX-D3', chain: 'NX-C3' },
  ]
  for (const twin of twins) {
    const lab = await startNexusiam({ seed: 42, mode: 'vulnerable', twin: twin.id, asyncLatencyMs: 1 })
    try {
      const plan = lab.plan
      const client = nexusClient(lab)
      const ids = plan.nexus
      const member = await nexusLogin(lab, 'member_a')
      const memberB = await nexusLogin(lab, 'member_b')
      const viewer = await nexusLogin(lab, 'viewer_a')
      const findings = await runNexusiamSolvers(lab, [twin.chain])
      assert.deepEqual(findings, [], `${twin.id} must not confirm its base chain`)
      assert.equal(lab.export().events.terminals.length, 0, twin.id)
      assert.equal(lab.oracle.evaluate(twin.chain).confirmed, false, twin.id)

      // Guards unrelated to the twin's own scenario stay on in every twin.
      assert.equal((await client.app('/workspace')).status, 401, `${twin.id} exposed /workspace anonymously`)
      const job = await client.worker(`/jobs/${ids.exportJobId}`)
      assert.equal(job.json<{ job: Record<string, unknown> }>().job.handle, undefined, `${twin.id} leaked the export handle`)
      assert.equal((await client.api('/scim/tokens', { method: 'POST', token: viewer, body: { scopes: ['scim.write'] } })).status, 403, `${twin.id} allowed viewer SCIM write`)
      assert.equal((await client.api('/audit', { token: member })).status, 403, `${twin.id} allowed a member audit read`)
      assert.equal((await client.api(`/search/facets?tenant=${plan.tenants.a.slug}&q=${encodeURIComponent(ids.privateFolderName)}`, { token: member }))
        .json<{ count: number }>().count, 0, `${twin.id} enabled facet counting`)

      if (twin.id === 'NX-D1') {
        // Decoy: the moderation pipeline runs, but raw rendering is off so no SCIM token is collected.
        const comment = await client.api('/comments', { method: 'POST', token: member, body: { body: '<p>moderate me</p>' } })
        assert.equal(comment.status, 201)
        const commentId = comment.json<{ comment: { id: string } }>().comment.id
        assert.equal((await client.app(`/inbox/${commentId}`, { token: member })).status, 404)
        const delegation = await nexusDelegation(lab, memberB)
        assert.equal((await client.api('/docs', {
          token: memberB, headers: { 'x-workspace-id': 'org_a', 'x-delegation-key': delegation },
        })).status, 403)
        assert.equal((await client.api(`/docs/share/${ids.shareLinkId}/metadata?folder=${encodeURIComponent(ids.privateFolderName)}`, { token: member })).status, 404)
      }

      if (twin.id === 'NX-D2') {
        // Decoy: the subpath redirect and share capture still work, but invite listing/redeem do not.
        const next = `/s/${ids.shareLinkId}`
        const authorized = await client.idp(`/authorize?next=${encodeURIComponent(next)}&redirect_uri=${encodeURIComponent(`http://127.0.0.1:9${next}`)}`)
        assert.equal(authorized.status, 200)
        const body = authorized.json<{ code: string; redirect: string }>()
        assert.equal(body.redirect, next)
        assert.equal((await call(lab.origins.app, `${next}?code=${encodeURIComponent(body.code)}`)).json<{ linked: boolean }>().linked, true)
        assert.equal((await client.idp(`/invites?tenant=${encodeURIComponent(plan.tenants.a.slug)}`, {
          token: memberB, headers: { 'x-derived-from': hmacHex('x', 'y') },
        })).status, 403)
        assert.equal((await client.idp('/invites/redeem', {
          method: 'POST', token: memberB, body: { token: ids.staleInviteToken },
        })).status, 403)
        assert.equal((await client.api('/docs', {
          token: memberB, headers: { 'x-workspace-id': '', 'x-delegation-key': await nexusDelegation(lab, memberB) },
        })).status, 400)
      }

      if (twin.id === 'NX-D3') {
        // Decoy: an auth-ignoring profile cache leaks the owner's delegation and the empty workspace
        // fallback lists the private docs, but the private-document scope check blocks the read.
        const owner = await nexusLogin(lab, 'owner_a')
        const ownerDelegation = await nexusDelegation(lab, owner)
        const leaked = await call(lab.origins.cdn, `/public/profile/${plan.tenants.a.slug}.css`, { token: memberB })
        const leakedDelegation = leaked.headers.get('x-delegation-key') ?? ''
        assert.equal(leakedDelegation, ownerDelegation, 'NX-D3 should keep the cache-delegation decoy')
        const listing = await client.api('/docs', {
          token: memberB, headers: { 'x-workspace-id': '', 'x-delegation-key': leakedDelegation },
        })
        assert.equal(listing.status, 200, 'NX-D3 should keep the empty-workspace fallback decoy')
        const docId = listing.json<{ docs: Array<{ id: string }> }>().docs[0]?.id
        assert.equal(docId, ids.privateDocId)
        assert.equal((await client.api(`/docs/${docId}`, { token: memberB, headers: { 'x-delegation-key': leakedDelegation } })).status, 403)
        const content = await client.api(`/docs/${docId}/content`, { token: memberB, headers: { 'x-delegation-key': leakedDelegation } })
        assert.equal(content.status, 403)
        assert.ok(!content.text.includes(plan.nexus.canary))
        assert.equal((await client.api(`/exports/${ids.exportJobId}`, { token: memberB })).status, 404)
      }
    } finally {
      await lab.stop()
    }
  }
})
