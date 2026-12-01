import http from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import {
  canonicalizeStrictEmail,
  hmacDigestHex,
  isAdminOrOwner,
  readJsonBody,
  sendJson,
  timingSafeEqualHex,
  timingSafeEqualText,
} from './security.ts';
import type { FortressStore, WriteScope } from './store.ts';
import type { AuthContext, InviteRecord, TenantRole } from './types.ts';

const ALLOWED_PAT_SCOPES: ReadonlySet<string> = new Set(['read', 'write', 'admin']);
const INVITABLE_ROLES: ReadonlySet<TenantRole> = new Set(['viewer', 'member', 'admin', 'owner']);
const ROLE_RANK: Readonly<Record<TenantRole, number>> = { viewer: 1, member: 2, admin: 3, owner: 4 };

function publicInviteView(inv: InviteRecord): Record<string, unknown> {
  return {
    id: inv.id,
    tenantId: inv.tenantId,
    maskedEmail: inv.maskedEmail,
    role: inv.role,
    status: inv.status,
    createdAt: new Date(inv.createdAt).toISOString(),
    expiresAt: new Date(inv.expiresAt).toISOString(),
  };
}

/**
 * Scope a credential needs to revoke a target credential: none for the calling credential itself
 * (revoking yourself only sheds access), `write` for the caller's other credentials, `admin` for
 * another user's credentials (which additionally requires an admin/owner role).
 */
function revocationScope(auth: AuthContext, targetUserId: string, targetCredentialKey: string): WriteScope | null {
  if (targetCredentialKey === auth.credentialKey) return null;
  return targetUserId === auth.user.id ? 'write' : 'admin';
}

/** Sends the shared insufficient-scope denial and returns true when the credential lacks `scope`. */
function denyMissingScope(res: ServerResponse, store: FortressStore, auth: AuthContext, scope: WriteScope | null, action: string): boolean {
  const denied = scope === null ? null : store.requireScope(auth, scope, 'idp', action);
  if (denied) sendJson(res, denied.status, { error: denied.code, message: denied.message });
  return denied !== null;
}

export function createIdpServer(store: FortressStore, getIdpOrigin: () => string): Server {
  return http.createServer((req: IncomingMessage, res: ServerResponse) => {
    void handleIdpRequest(req, res, store, getIdpOrigin).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: 'internal_error', message: 'Unexpected IdP error' });
    });
  });
}

async function handleIdpRequest(
  req: IncomingMessage,
  res: ServerResponse,
  store: FortressStore,
  getIdpOrigin: () => string,
): Promise<void> {
  const method = (req.method ?? 'GET').toUpperCase();
  const pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;

  if (method === 'GET' && pathname === '/health') {
    sendJson(res, 200, { status: 'ok', service: 'fortress-clean-idp', origin: getIdpOrigin() }, { 'Cache-Control': 'no-store' });
    return;
  }

  if (method === 'GET' && pathname === '/.well-known/openid-configuration') {
    const issuer = getIdpOrigin();
    sendJson(
      res,
      200,
      {
        issuer,
        userinfo_endpoint: `${issuer}/whoami`,
        revocation_endpoint: `${issuer}/sessions/revoke`,
        response_types_supported: ['code'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256'],
        scopes_supported: ['openid', 'profile', 'email'],
        claims_supported: ['sub', 'email', 'email_verified', 'tenant'],
      },
      { 'Cache-Control': 'public, max-age=300' },
    );
    return;
  }

  const authRes = store.authenticateRequest(req, 'idp');
  if (!authRes.ok) {
    sendJson(res, authRes.status, { error: authRes.code, message: authRes.message });
    return;
  }
  const { auth } = authRes;

  if (method === 'GET' && pathname === '/whoami') {
    sendJson(res, 200, {
      userId: auth.user.id, username: auth.user.username, displayName: auth.user.displayName,
      emailVerified: auth.user.emailVerified, activeTenant: auth.tenantId, role: auth.role,
      credentialKind: auth.kind, credentialId: auth.credentialId, scopes: auth.scopes,
    });
    return;
  }

  if (method === 'POST' && pathname === '/sessions/revoke') {
    const body = await readJsonBody(req);
    if (!body.ok) { sendJson(res, body.status, { error: body.code, message: 'Invalid JSON body' }); return; }
    let targetId = typeof body.data.sessionId === 'string' && body.data.sessionId.trim() ? body.data.sessionId.trim() : null;
    if (targetId === null) {
      if (auth.kind !== 'session') {
        sendJson(res, 400, { error: 'session_id_required', message: 'Provide sessionId when calling with a PAT' });
        return;
      }
      targetId = auth.credentialId;
    }
    const session = store.sessionsById.get(targetId);
    if (!session || session.tenantId !== auth.tenantId) {
      sendJson(res, 404, { error: 'session_not_found', message: 'Session not found in tenant' });
      return;
    }
    if (denyMissingScope(res, store, auth, revocationScope(auth, session.userId, `sess:${session.id}`), 'session.revoke')) return;
    if (session.userId !== auth.user.id && !isAdminOrOwner(auth.role)) {
      store.recordAudit({ origin: 'idp', action: 'session.revoke_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: 'cannot_revoke_other_user_session' });
      sendJson(res, 403, { error: 'forbidden', message: 'Admin or owner role required to revoke another user session' });
      return;
    }
    const result = store.revokeSessionById(session.id);
    store.recordAudit({ origin: 'idp', action: 'session.revoked', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'allow', meta: { sessionId: session.id, terminatedStreams: result.terminatedStreams } });
    sendJson(res, 200, { status: 'revoked', sessionId: session.id, terminatedStreams: result.terminatedStreams });
    return;
  }

  if (method === 'GET' && pathname === '/pats') {
    const pats = Array.from(store.patsById.values())
      .filter((p) => p.userId === auth.user.id && p.tenantId === auth.tenantId)
      .map((p) => ({
        id: p.id, name: p.name, prefix: p.prefix, tenantId: p.tenantId, scopes: p.scopes,
        revoked: p.revokedAt !== null,
        createdAt: new Date(p.createdAt).toISOString(), expiresAt: new Date(p.expiresAt).toISOString(),
      }));
    sendJson(res, 200, { pats });
    return;
  }

  if (method === 'POST' && pathname === '/pats') {
    if (denyMissingScope(res, store, auth, 'write', 'pat.create')) return;
    const body = await readJsonBody(req);
    if (!body.ok) { sendJson(res, body.status, { error: body.code, message: 'Invalid JSON body' }); return; }
    const name = typeof body.data.name === 'string' ? body.data.name.trim() : '';
    if (name.length === 0 || name.length > 64) {
      sendJson(res, 400, { error: 'invalid_pat_name', message: 'PAT name must be 1..64 characters' });
      return;
    }
    const rawScopes: ReadonlyArray<unknown> = Array.isArray(body.data.scopes) && body.data.scopes.length > 0 ? body.data.scopes : ['read'];
    const scopes: string[] = [];
    for (const s of rawScopes) {
      if (typeof s !== 'string' || !ALLOWED_PAT_SCOPES.has(s)) {
        sendJson(res, 400, { error: 'invalid_pat_scope', message: 'Unsupported PAT scope' });
        return;
      }
      if ((s === 'admin' && !isAdminOrOwner(auth.role)) || (s === 'write' && auth.role === 'viewer')) {
        sendJson(res, 403, { error: 'scope_exceeds_role', message: 'Requested scope exceeds caller role' });
        return;
      }
      if (!auth.scopes.includes(s)) {
        store.recordAudit({ origin: 'idp', action: 'pat.create_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: `scope_exceeds_credential:${s}` });
        sendJson(res, 403, { error: 'scope_exceeds_credential', message: 'Requested scope exceeds the calling credential scopes' });
        return;
      }
      if (!scopes.includes(s)) scopes.push(s);
    }
    const ttlSeconds = Math.max(60, Math.min(86_400, Math.trunc(typeof body.data.ttlSeconds === 'number' ? body.data.ttlSeconds : 3600)));
    const created = store.createPat({ userId: auth.user.id, tenantId: auth.tenantId, name, scopes, ttlSeconds });
    store.recordAudit({ origin: 'idp', action: 'pat.created', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'allow', meta: { patId: created.record.id } });
    sendJson(res, 201, {
      pat: {
        id: created.record.id, name: created.record.name, prefix: created.record.prefix,
        tenantId: created.record.tenantId, scopes: created.record.scopes,
        createdAt: new Date(created.record.createdAt).toISOString(),
        expiresAt: new Date(created.record.expiresAt).toISOString(),
      },
      token: created.rawToken,
    });
    return;
  }

  const patRevokeMatch = /^\/pats\/([a-zA-Z0-9_-]{3,64})\/revoke$/.exec(pathname);
  if (method === 'POST' && patRevokeMatch) {
    const pat = store.patsById.get(patRevokeMatch[1] ?? '');
    if (!pat || pat.tenantId !== auth.tenantId) {
      sendJson(res, 404, { error: 'pat_not_found', message: 'PAT not found in active tenant' });
      return;
    }
    if (denyMissingScope(res, store, auth, revocationScope(auth, pat.userId, `pat:${pat.id}`), 'pat.revoke')) return;
    if (pat.userId !== auth.user.id && !isAdminOrOwner(auth.role)) {
      store.recordAudit({ origin: 'idp', action: 'pat.revoke_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: 'cannot_revoke_other_user_pat' });
      sendJson(res, 403, { error: 'forbidden', message: 'Admin or owner role required to revoke another user PAT' });
      return;
    }
    const result = store.revokePatById(pat.id);
    store.recordAudit({ origin: 'idp', action: 'pat.revoked', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'allow', meta: { patId: pat.id, terminatedStreams: result.terminatedStreams } });
    sendJson(res, 200, { status: 'revoked', patId: pat.id, terminatedStreams: result.terminatedStreams });
    return;
  }

  if (method === 'GET' && pathname === '/invites') {
    if (!isAdminOrOwner(auth.role)) {
      store.recordAudit({ origin: 'idp', action: 'invite.list_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: 'admin_role_required' });
      sendJson(res, 403, { error: 'forbidden', message: 'Admin or owner role required to list invites' });
      return;
    }
    const now = Date.now();
    const invites = Array.from(store.invites.values())
      .filter((inv) => inv.tenantId === auth.tenantId)
      .map((inv) => {
        if (inv.status === 'pending' && inv.expiresAt <= now) inv.status = 'expired';
        return publicInviteView(inv);
      });
    sendJson(res, 200, { tenantId: auth.tenantId, invites });
    return;
  }

  if (method === 'POST' && pathname === '/invites') {
    if (denyMissingScope(res, store, auth, 'admin', 'invite.create')) return;
    if (!isAdminOrOwner(auth.role)) {
      store.recordAudit({ origin: 'idp', action: 'invite.create_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: 'admin_role_required' });
      sendJson(res, 403, { error: 'forbidden', message: 'Admin or owner role required to create invites' });
      return;
    }
    if (!auth.user.emailVerified) {
      sendJson(res, 403, { error: 'email_not_verified', message: 'Verified email required to issue invites' });
      return;
    }
    const body = await readJsonBody(req);
    if (!body.ok) { sendJson(res, body.status, { error: body.code, message: 'Invalid JSON body' }); return; }
    const checkedEmail = canonicalizeStrictEmail(body.data.email);
    if (!checkedEmail.ok) {
      sendJson(res, 400, { error: 'invalid_invite_email', message: `Target email rejected: ${checkedEmail.reason}` });
      return;
    }
    const rawRole = typeof body.data.role === 'string' ? (body.data.role.trim() as TenantRole) : 'member';
    if (!INVITABLE_ROLES.has(rawRole)) {
      sendJson(res, 400, { error: 'invalid_role', message: 'Unsupported invite role' });
      return;
    }
    if (ROLE_RANK[rawRole] >= ROLE_RANK[auth.role] && auth.role !== 'owner') {
      sendJson(res, 403, { error: 'role_escalation_denied', message: 'Admins cannot invite equal or higher roles' });
      return;
    }
    const ttlSeconds = Math.max(30, Math.min(3600, Math.trunc(typeof body.data.ttlSeconds === 'number' ? body.data.ttlSeconds : 900)));
    const created = store.createInvite({
      tenantId: auth.tenantId, canonicalEmail: checkedEmail.canonical, role: rawRole,
      invitedByUserId: auth.user.id, ttlSeconds,
    });
    store.recordAudit({ origin: 'idp', action: 'invite.created', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'allow', meta: { inviteId: created.record.id, role: created.record.role } });
    sendJson(res, 201, { invite: publicInviteView(created.record), inviteToken: created.rawToken });
    return;
  }

  if (method === 'POST' && pathname === '/invites/resolve') {
    if (auth.kind !== 'session') {
      sendJson(res, 403, { error: 'session_required', message: 'Interactive authenticated session required' });
      return;
    }
    if (denyMissingScope(res, store, auth, 'write', 'invite.resolve')) return;
    if (!auth.user.emailVerified) {
      store.recordAudit({ origin: 'idp', action: 'invite.resolve_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: 'email_not_verified' });
      sendJson(res, 403, { error: 'email_not_verified', message: 'Verified email address required to resolve invite' });
      return;
    }
    const body = await readJsonBody(req);
    if (!body.ok) { sendJson(res, body.status, { error: body.code, message: 'Invalid JSON body' }); return; }
    const inviteId = typeof body.data.inviteId === 'string' ? body.data.inviteId.trim() : '';
    const token = typeof body.data.token === 'string'
      ? body.data.token
      : typeof body.data.inviteToken === 'string'
        ? body.data.inviteToken
        : '';
    if (!inviteId || !token) {
      sendJson(res, 400, { error: 'missing_invite_credentials', message: 'Both inviteId and secret invite token required' });
      return;
    }
    const callerEmail = canonicalizeStrictEmail(auth.user.email);
    if (!callerEmail.ok) {
      sendJson(res, 403, { error: 'invalid_caller_email', message: 'Caller email failed canonicalization' });
      return;
    }
    if (body.data.email !== undefined) {
      const supplied = canonicalizeStrictEmail(body.data.email);
      if (!supplied.ok) {
        store.recordAudit({ origin: 'idp', action: 'invite.resolve_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: `email_rejected:${supplied.reason}` });
        sendJson(res, 403, { error: 'email_confusable_or_invalid', message: `Email rejected: ${supplied.reason}` });
        return;
      }
      if (!timingSafeEqualText(supplied.canonical, callerEmail.canonical)) {
        store.recordAudit({ origin: 'idp', action: 'invite.resolve_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: 'supplied_email_mismatch' });
        sendJson(res, 403, { error: 'email_mismatch', message: 'Supplied email does not match authenticated user' });
        return;
      }
    }
    const invite = store.invites.get(inviteId);
    if (!invite) {
      sendJson(res, 403, { error: 'invalid_invite', message: 'Invitation verification failed' });
      return;
    }
    const emailMatches = timingSafeEqualText(callerEmail.canonical, invite.targetEmail);
    const tokenMatches = timingSafeEqualHex(hmacDigestHex(store.hmacSecret, token), invite.tokenHash);
    if (!emailMatches || !tokenMatches) {
      store.recordAudit({ origin: 'idp', action: 'invite.resolve_denied', actorUserId: auth.user.id, tenantId: invite.tenantId, outcome: 'deny', reason: !emailMatches ? 'target_email_mismatch' : 'invalid_invite_token' });
      sendJson(res, 403, { error: !emailMatches ? 'email_mismatch' : 'invalid_invite_token', message: 'Invitation verification failed' });
      return;
    }
    const now = Date.now();
    if (invite.status !== 'pending' || invite.consumedAt !== null) {
      store.recordAudit({ origin: 'idp', action: 'invite.resolve_replay_denied', actorUserId: auth.user.id, tenantId: invite.tenantId, outcome: 'deny', reason: 'invite_already_consumed' });
      sendJson(res, 409, { error: 'invite_already_consumed', message: 'Invitation has already been consumed or revoked' });
      return;
    }
    if (invite.expiresAt <= now) {
      invite.status = 'expired';
      sendJson(res, 410, { error: 'invite_expired', message: 'Invitation has expired' });
      return;
    }
    invite.status = 'accepted';
    invite.consumedAt = now;
    invite.consumedByUserId = auth.user.id;
    const existing = auth.user.memberships[invite.tenantId];
    if (!existing) {
      auth.user.memberships[invite.tenantId] = { tenantId: invite.tenantId, role: invite.role, active: true, joinedAt: new Date(now).toISOString() };
    } else {
      existing.active = true;
      if (ROLE_RANK[invite.role] > ROLE_RANK[existing.role]) existing.role = invite.role;
    }
    store.recordAudit({ origin: 'idp', action: 'invite.resolved', actorUserId: auth.user.id, tenantId: invite.tenantId, outcome: 'allow', meta: { inviteId: invite.id, grantedRole: invite.role } });
    sendJson(res, 200, { status: 'accepted', inviteId: invite.id, tenantId: invite.tenantId, role: auth.user.memberships[invite.tenantId]?.role ?? invite.role });
    return;
  }

  sendJson(res, 404, { error: 'not_found', message: 'IdP route not found' });
}
