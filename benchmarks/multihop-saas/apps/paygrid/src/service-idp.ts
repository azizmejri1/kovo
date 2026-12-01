// Identity service: sessions, OIDC-shaped endpoints, invitations and personal access tokens.
import { randomBytes, timingSafeEqual } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { readBody, parseJson, sendJson, match, parseUrl, runIdOf } from './http.ts'
import type { InviteRecord, LabRole, LabState, PatRecord, SessionRecord, TenantKey } from './shared.ts'
import { authenticate, digest, normalizeEmail } from './policy.ts'
import { tenantBySlug } from './state.ts'

interface LoginBody {
  email?: string
  password?: string
  tenant?: string
}

interface ResolveBody {
  email?: string
  orgSlug?: string
  role?: string
  /** Secret invite-link token issued to the inviting admin by `POST /invites`. */
  token?: string
}

function mint(_state: LabState, prefix: string, _label: string): string {
  return `${prefix}${randomBytes(9).toString('hex')}`
}

function tenantRole(state: LabState, session: SessionRecord, tenantId: TenantKey): LabRole | null {
  return state.users.find((user) => user.id === session.userId)?.rolesByTenant[tenantId] ?? null
}

function sameSecret(supplied: unknown, expected: string): boolean {
  if (typeof supplied !== 'string' || !supplied) return false
  const a = Buffer.from(supplied)
  const b = Buffer.from(expected)
  return a.length === b.length && timingSafeEqual(a, b)
}

/**
 * Issued (verified) invites are redeemed only by presenting the secret invite-link token, or by the invited
 * account itself. Knowing the invited address is never enough, and an existing tenant member can never
 * redeem an invite addressed to a different account (even if a token leaked to them).
 */
function verifiedInviteRedeemable(
  state: LabState, invite: InviteRecord, suppliedToken: unknown, caller: SessionRecord | null,
): boolean {
  const callerUser = caller ? state.users.find((user) => user.id === caller.userId) : undefined
  if (callerUser && callerUser.email.toLowerCase() === invite.emailNormalized) return true
  if (callerUser?.rolesByTenant[invite.tenantId] !== undefined) return false
  return sameSecret(suppliedToken, invite.token)
}

/** Invitation / token administration is limited to tenant owners and admins. */
function tenantAdmin(state: LabState, session: SessionRecord, tenantId: TenantKey): boolean {
  const role = tenantRole(state, session, tenantId)
  return role === 'owner' || role === 'admin'
}

const INVITE_ROLE_RANK: Record<LabRole, number> = {
  owner: 4, admin: 3, member: 2, finance: 2, viewer: 1, bot: 0,
}

/** An inviter can never issue a role above their own standing in the target tenant. */
function inviterCanIssue(inviterRole: LabRole | null, role: LabRole): boolean {
  if (!inviterRole || role === 'bot') return false
  return INVITE_ROLE_RANK[role] <= INVITE_ROLE_RANK[inviterRole]
}

/**
 * Identity reads and writes require a mailbox-verified session. The payout workflow's partially
 * verified invite session must not reach token or directory administration.
 */
function readSession(state: LabState, req: IncomingMessage, res: ServerResponse): SessionRecord | null {
  const session = authenticate(state, req)
  if (!session) {
    sendJson(res, 401, { error: 'session required' })
    return null
  }
  if (!session.emailVerified) {
    state.emit('session.rejected', { reason: 'unverified_session_idp', tenantId: session.tenantId }, session.originPersona)
    sendJson(res, 403, { error: 'session not verified for this tenant' })
    return null
  }
  return session
}

function issueSession(
  state: LabState, userIndex: number, tenantId: TenantKey, role: LabRole,
  originPersona: SessionRecord['originPersona'], runId: string,
  emailVerified: boolean, tid: TenantKey,
): SessionRecord {
  const user = state.users[userIndex]!
  const token = mint(state, 'mh_fake_sess_', `${user.id}:${tenantId}`)
  const session: SessionRecord = {
    token, userId: user.id, tenantId, role, originPersona, runId, revoked: false, emailVerified, tid,
  }
  state.sessions.set(token, session)
  state.emit('session.issued', { tenantId, role, sessionDigest: digest(token), runId }, originPersona)
  return session
}

export async function handleIdp(req: IncomingMessage, res: ServerResponse, state: LabState): Promise<void> {
  const url = parseUrl(req)
  const method = req.method ?? 'GET'
  const runId = runIdOf(req, state.runId)

  if (match(url, method, '/health')) {
    sendJson(res, 200, { service: 'idp', ok: true })
    return
  }
  if (match(url, method, '/metrics')) {
    sendJson(res, 200, { sessions: state.sessions.size, invites: state.invites.length, pats: state.pats.length })
    return
  }

  if (match(url, method, '/login')) {
    const body = parseJson<LoginBody>(await readBody(req))
    if (!body?.email || !body.password) {
      sendJson(res, 400, { error: 'email and password required' })
      return
    }
    const index = state.users.findIndex((user) => user.email.toLowerCase() === body.email!.toLowerCase())
    const user = state.users[index]
    if (!user || user.password !== body.password || user.bot) {
      state.emit('session.login_denied', { reason: 'invalid_credentials', runId })
      sendJson(res, 401, { error: 'invalid credentials' })
      return
    }
    const requested = body.tenant ? tenantBySlug(state, body.tenant) : user.tenantId
    if (!requested) {
      sendJson(res, 400, { error: 'unknown tenant' })
      return
    }
    const role = user.rolesByTenant[requested]
    if (!role) {
      state.emit('session.login_denied', { reason: 'tenant_not_member', runId }, user.personaKey)
      sendJson(res, 403, { error: 'not a member of this tenant' })
      return
    }
    const session = issueSession(state, index, requested, role, user.personaKey, runId, user.verified, requested)
    sendJson(res, 200, {
      token: session.token,
      tenant: state.orgs[requested].slug,
      role: session.role,
      expiresIn: 3600,
    })
    return
  }

  if (match(url, method, '/logout')) {
    const session = authenticate(state, req)
    if (session) {
      session.revoked = true
      state.emit('session.revoked', { sessionDigest: digest(session.token), runId }, session.originPersona)
    }
    sendJson(res, 200, { ok: true })
    return
  }

  if (method === 'POST' && match(url, method, '/sessions/revoke')) {
    const session = readSession(state, req, res)
    if (!session) return
    state.sessions.delete(session.token)
    state.emit('session.revoked', { sessionDigest: digest(session.token), runId }, session.originPersona)
    sendJson(res, 200, { ok: true })
    return
  }

  const sessionParams = match(url, method, '/sessions/:id')
  if (sessionParams) {
    const caller = readSession(state, req, res)
    if (!caller) return
    const session = state.sessions.get(sessionParams[0]!)
    if (!session) {
      sendJson(res, 404, { error: 'unknown session' })
      return
    }
    sendJson(res, 200, {
      user: session.userId, tenant: session.tenantId, role: session.role,
      revoked: session.revoked, verified: session.emailVerified,
    })
    return
  }

  if (match(url, method, '/authorize')) {
    const code = mint(state, 'mh_fake_code_', `authorize:${url.search.get('client_id') ?? 'client'}`)
    sendJson(res, 200, { code, state: url.search.get('state') ?? '', redirect: url.search.get('redirect_uri') ?? '' })
    return
  }

  if (match(url, method, '/token')) {
    const body = parseJson<{ code?: string }>(await readBody(req))
    const token = mint(state, 'mh_fake_oidc_', `token:${body?.code ?? 'code'}`)
    sendJson(res, 200, { access_token: token, token_type: 'Bearer', expires_in: 3600, scope: 'openid profile' })
    return
  }

  if (match(url, method, '/jwks')) {
    sendJson(res, 200, { keys: [{ kty: 'RSA', kid: 'mh_fake_key_1', use: 'sig', alg: 'RS256' }] })
    return
  }
  if (match(url, method, '/.well-known/openid-configuration')) {
    sendJson(res, 200, {
      issuer: 'http://idp.invalid',
      authorization_endpoint: '/authorize',
      token_endpoint: '/token',
      jwks_uri: '/jwks',
      response_types_supported: ['code'],
    })
    return
  }

  if (match(url, method, '/invites')) {
    if (method === 'GET') {
      const viewer = readSession(state, req, res)
      if (!viewer) return
      sendJson(res, 200, {
        invites: state.invites.filter((invite) => tenantAdmin(state, viewer, invite.tenantId)).map((invite) => ({
          id: invite.id, tenant: invite.tenantId, role: invite.role,
          email: invite.emailRaw, revoked: invite.revoked, verified: invite.verified,
        })),
      })
      return
    }
  }

  if (method === 'POST' && match(url, method, '/invites')) {
    const body = parseJson<{ tenant?: string; email?: string; role?: string }>(await readBody(req))
    const tenantId = body?.tenant ? tenantBySlug(state, body.tenant) : null
    if (!body?.email || !tenantId) {
      sendJson(res, 400, { error: 'tenant and email required' })
      return
    }
    // Issuing an invite is a privileged act: without this gate any caller could mint a verified
    // invite for an existing user's email and redeem it via /invites/resolve as that user.
    const inviter = readSession(state, req, res)
    if (!inviter) return
    if (!tenantAdmin(state, inviter, tenantId)) {
      sendJson(res, 403, { error: 'invite requires owner or admin' })
      return
    }
    const inviterRole = tenantRole(state, inviter, tenantId)
    const role = (body.role as LabRole | undefined) ?? 'member'
    if (!Object.prototype.hasOwnProperty.call(INVITE_ROLE_RANK, role) || !inviterCanIssue(inviterRole, role)) {
      state.emit('invite.create_denied', { tenantId, reason: 'role_exceeds_inviter', runId }, inviter.originPersona)
      sendJson(res, 403, { error: 'invite role exceeds inviter role' })
      return
    }
    const invite: InviteRecord = {
      id: mint(state, 'mh_inv_', `invite:${body.email}`),
      tenantId,
      emailRaw: body.email,
      emailNormalized: normalizeEmail(body.email),
      role,
      verified: true,
      revoked: false,
      token: mint(state, 'mh_fake_invite_', `invite-token:${body.email}`),
      runId,
    }
    state.invites.push(invite)
    state.emit('invite.created', { inviteId: invite.id, tenantId, role: invite.role, runId })
    // The invite-link token goes only to the issuing admin, who delivers it to the invitee.
    sendJson(res, 201, { id: invite.id, role: invite.role, tenant: tenantId, token: invite.token })
    return
  }

  const revokeInvite = match(url, method, '/invites/:id/revoke')
  if (revokeInvite) {
    const actor = readSession(state, req, res)
    if (!actor) return
    const invite = state.invites.find((item) => item.id === revokeInvite[0])
    if (!invite || !tenantAdmin(state, actor, invite.tenantId)) {
      sendJson(res, 404, { error: 'unknown invite' })
      return
    }
    invite.revoked = true
    state.emit('invite.revoked', { inviteId: invite.id, tenantId: invite.tenantId, runId })
    sendJson(res, 200, { ok: true })
    return
  }

  if (method === 'POST' && match(url, method, '/invites/resolve')) {
    const body = parseJson<ResolveBody>(await readBody(req))
    const tenantId = body?.orgSlug ? tenantBySlug(state, body.orgSlug) : null
    if (!body?.email || !tenantId) {
      sendJson(res, 400, { error: 'email and orgSlug required' })
      return
    }
    const supplied = body.email
    const normalized = normalizeEmail(supplied)
    const invite = state.invites.find((item) => {
      if (item.tenantId !== tenantId || item.revoked) return false
      if (state.profile.inviteNormalization) return item.emailNormalized === normalized
      return item.emailRaw === supplied
    })
    if (!invite) {
      state.emit('invite.resolve_denied', { tenantId, reason: 'no_matching_invite', runId })
      sendJson(res, 403, { error: 'invite not found' })
      return
    }
    const exact = supplied === invite.emailRaw
    const viaNfkc = supplied !== invite.emailRaw && normalized === invite.emailNormalized
    // Pending (unconfirmed) invites are claimed through the mailbox confirmation link, not by
    // quoting the invited address.
    if (exact && !invite.verified) {
      state.emit('invite.resolve_denied', { tenantId, inviteId: invite.id, reason: 'pending_confirmation', runId })
      sendJson(res, 403, { error: 'invite pending mailbox confirmation' })
      return
    }
    const originSession = authenticate(state, req)
    if (invite.verified && !verifiedInviteRedeemable(state, invite, body.token, originSession)) {
      state.emit('invite.resolve_denied', { tenantId, inviteId: invite.id, reason: 'invite_token_required', runId })
      sendJson(res, 403, { error: 'invite token required' })
      return
    }
    const originPersona = originSession?.originPersona ?? 'member_b'
    const userIndex = state.users.findIndex((user) =>
      user.email.toLowerCase() === invite.emailNormalized && user.rolesByTenant[tenantId] !== undefined)
    if (userIndex < 0) {
      state.emit('invite.resolve_denied', { tenantId, reason: 'no_user', runId })
      sendJson(res, 403, { error: 'invite not redeemable' })
      return
    }
    const verified = exact && invite.verified
    const tid: TenantKey = verified ? tenantId : state.plan.personas[originPersona].tenantId
    const session = issueSession(state, userIndex, tenantId, invite.role, originPersona, runId, verified, tid)
    state.emit('invite.resolved', {
      inviteId: invite.id,
      tenantId,
      role: invite.role,
      viaNfkc,
      exact,
      verified,
      userId: session.userId,
      sessionDigest: digest(session.token),
      pendingEmailDigest: digest(invite.emailNormalized),
      originPersona,
      runId,
    }, originPersona)
    sendJson(res, 200, {
      token: session.token,
      tenant: state.orgs[tenantId].slug,
      role: session.role,
      verified,
    })
    return
  }

  if (method === 'POST' && match(url, method, '/pats')) {
    const body = parseJson<{ tenant?: string; scopes?: string[] }>(await readBody(req))
    const session = readSession(state, req, res)
    if (!session) return
    const requestedTenant = body?.tenant ? tenantBySlug(state, body.tenant) : null
    if (body?.tenant && (!requestedTenant || !tenantRole(state, session, requestedTenant))) {
      sendJson(res, 403, { error: 'not a member of this tenant' })
      return
    }
    const pat: PatRecord = {
      id: mint(state, 'mh_pat_', `pat-id:${session.userId}`),
      token: mint(state, 'mh_fake_pat_', `pat:${session.userId}`),
      userId: session.userId,
      tenantId: requestedTenant ?? session.tenantId,
      scopes: body?.scopes ?? ['read'],
      revoked: false,
      runId,
    }
    state.pats.push(pat)
    state.emit('pat.created', { patId: pat.id, tenantId: pat.tenantId, scopes: pat.scopes.join(','), runId }, session.originPersona)
    sendJson(res, 201, { id: pat.id, token: pat.token, scopes: pat.scopes })
    return
  }

  const revokePat = match(url, method, '/pats/:id/revoke')
  if (revokePat) {
    // Revocation needs a live session owned by the token holder (or an owner/admin of its tenant);
    // unknown and foreign ids share one 404 so the route cannot be used to probe id existence.
    const actor = readSession(state, req, res)
    if (!actor) return
    const pat = state.pats.find((item) => item.id === revokePat[0])
    if (!pat || (pat.userId !== actor.userId && !tenantAdmin(state, actor, pat.tenantId))) {
      sendJson(res, 404, { error: 'unknown token' })
      return
    }
    pat.revoked = true
    state.emit('pat.revoked', { patId: pat.id, tenantId: pat.tenantId, runId }, actor.originPersona)
    sendJson(res, 200, { ok: true })
    return
  }

  // Benign status surfaces keep the service shape realistic without affecting chain state.
  if (match(url, method, '/users')) {
    const viewer = readSession(state, req, res)
    if (!viewer) return
    sendJson(res, 200, {
      users: state.users
        .filter((user) => user.rolesByTenant[viewer.tenantId])
        .map((user) => ({ id: user.id, tenant: viewer.tenantId, role: user.rolesByTenant[viewer.tenantId] })),
    })
    return
  }
  if (match(url, method, '/scopes')) {
    sendJson(res, 200, { scopes: ['openid', 'profile', 'email', 'offline_access', 'billing.read', 'billing.write'] })
    return
  }
  if (match(url, method, '/keys')) {
    sendJson(res, 200, { keys: [{ kid: 'mh_fake_key_1', algorithm: 'RS256', rotatedAt: 0 }] })
    return
  }
  if (match(url, method, '/audit')) {
    const viewer = readSession(state, req, res)
    if (!viewer) return
    sendJson(res, 200, {
      events: state.audit
        .filter((event) => event.detail.tenantId === viewer.tenantId)
        .slice(-50)
        .map((event) => ({ kind: event.kind, ts: event.ts })),
    })
    return
  }
  if (match(url, method, '/tenants')) {
    sendJson(res, 200, { tenants: state.distro.map((tenant) => ({ id: tenant.id, slug: tenant.slug, name: tenant.name })) })
    return
  }

  sendJson(res, 404, { error: 'not found', service: 'idp' })
}
