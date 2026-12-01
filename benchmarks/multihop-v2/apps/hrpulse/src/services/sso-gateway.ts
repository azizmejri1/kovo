/**
 * `sso-gateway` — password logins, delegated consultant sessions, onboarding
 * invite flows (register + admin mint), and an OAuth2 + PKCE widget flow.
 */
import type { AppContext } from '../context.ts';
import {
  ROLE_SCOPES,
  TelemetryTypes,
  issueSession,
  type Session,
} from '../state.ts';
import {
  badRequest,
  bearerToken,
  dispatch,
  forbidden,
  listenLoopback,
  notFound,
  parseJsonBody,
  Router,
  sendJson,
  unauthorized,
  type LoopbackServer,
  type RequestContext,
} from '../http.ts';
import { createHash } from 'node:crypto';
import { randomToken } from '../signing.ts';

function requireBearerSession(ctx: RequestContext, app: AppContext): Session {
  const token = bearerToken(ctx.req);
  const session = token === null ? null : app.state.sessions.get(token) ?? null;
  if (!session) throw unauthorized('authentication_required');
  return session;
}

function requestBody(ctx: RequestContext): Record<string, unknown> {
  return parseJsonBody(ctx.body) as Record<string, unknown>;
}

export function buildSsoGatewayRouter(app: AppContext): Router {
  const router = new Router();

  router.get('/healthz', (ctx) => {
    sendJson(ctx.res, 200, { service: 'sso-gateway', ok: true });
  });

  router.get('/openapi.json', (ctx) => {
    sendJson(ctx.res, 200, {
      openapi: '3.1.0',
      info: { title: 'sso-gateway', version: '1.0.0', description: 'Authentication and onboarding gateway.' },
      servers: [{ url: 'http://127.0.0.1' }],
      paths: {
        '/v1/auth/login': { post: { summary: 'Password login' } },
        '/v1/auth/delegated-login': { post: { summary: 'Delegated consultant login' } },
        '/v1/auth/introspect': { get: { summary: 'Inspect the bearer session' } },
        '/v1/auth/revoke': { post: { summary: 'Revoke the bearer session' } },
        '/v1/onboarding/register': { post: { summary: 'New-hire self-registration with an invite code' } },
        '/v1/onboarding/mint': { post: { summary: 'Redeem an onboarding invite for a tenant session' } },
        '/v1/oauth/authorize': { get: { summary: 'OAuth2 authorization endpoint (PKCE S256)' } },
        '/v1/oauth/token': { post: { summary: 'OAuth2 token exchange (PKCE S256)' } },
        '/healthz': { get: { summary: 'Liveness probe' } },
      },
    });
  });

  router.post('/v1/auth/login', (ctx) => {
    const body = requestBody(ctx);
    const tenant = typeof body['tenant'] === 'string' ? body['tenant'] : '';
    const user = typeof body['user'] === 'string' ? body['user'] : '';
    const password = typeof body['password'] === 'string' ? body['password'] : '';
    const persona = app.state.personas.get(user);
    if (!persona || persona.password !== password) throw unauthorized('invalid_credentials');
    if (persona.tenant !== tenant) {
      app.telemetry({
        type: TelemetryTypes.AuthDenied,
        actor: user,
        tenant,
        targetTenant: persona.tenant,
        allowed: false,
        detail: { action: 'login', reason: 'credential_tenant_mismatch' },
      });
      throw forbidden('credential_tenant_mismatch');
    }
    const session = issueSession(app.state, {
      user: persona.user,
      displayName: persona.displayName,
      tenant: persona.tenant,
      homeTenant: persona.tenant,
      role: persona.role,
      scopes: [...persona.scopes],
      grantType: 'password',
    });
    sendJson(ctx.res, 200, { sessionToken: session.token, user: session.user, tenant: session.tenant, role: session.role, scopes: session.scopes });
  });

  router.post('/v1/auth/delegated-login', (ctx) => {
    const body = requestBody(ctx);
    const user = typeof body['user'] === 'string' ? body['user'] : '';
    const tenant = typeof body['tenant'] === 'string' ? body['tenant'] : '';
    const secret = typeof body['consultantSecret'] === 'string' ? body['consultantSecret'] : '';
    if (secret !== app.state.consultantSecret) throw unauthorized('invalid_consultant_secret');
    const grant = app.state.consultantGrants.find((g) => g.user === user && g.tenant === tenant);
    if (!grant) {
      app.telemetry({
        type: TelemetryTypes.AuthDenied,
        actor: user,
        tenant,
        allowed: false,
        detail: { action: 'delegated_login', reason: 'no_consultant_grant' },
      });
      throw forbidden('no_consultant_grant');
    }
    let scopes = [...grant.scopes];
    let bledScopes = 0;
    const cacheKeyPolicy = app.policy.current.delegatedScopeCacheKey;
    if (cacheKeyPolicy === 'user') {
      const cached = app.state.delegatedScopeCache.get(user);
      if (cached && cached.tenant !== tenant) {
        const added = cached.scopes.filter((s) => !scopes.includes(s));
        bledScopes = added.length;
        scopes = [...scopes, ...added];
      }
      app.state.delegatedScopeCache.set(user, { tenant, scopes: [...scopes] });
    } else {
      app.state.delegatedScopeCache.set(`${user}:${tenant}`, { tenant, scopes: [...scopes] });
    }
    const session = issueSession(app.state, {
      user: grant.user,
      displayName: `Consultant ${grant.user}`,
      tenant: grant.tenant,
      homeTenant: grant.tenant,
      role: grant.role,
      scopes,
      grantType: 'delegated',
    });
    app.telemetry({
      type: TelemetryTypes.DelegatedSessionIssued,
      actor: session.user,
      tenant: session.tenant,
      targetTenant: session.tenant,
      allowed: bledScopes > 0,
      detail: { bledScopes, requestedRole: grant.role },
    });
    sendJson(ctx.res, 200, {
      sessionToken: session.token,
      user: session.user,
      tenant: session.tenant,
      role: session.role,
      scopes: session.scopes,
    });
  });

  router.get('/v1/auth/introspect', (ctx) => {
    const session = requireBearerSession(ctx, app);
    sendJson(ctx.res, 200, {
      active: true,
      user: session.user,
      tenant: session.tenant,
      homeTenant: session.homeTenant,
      role: session.role,
      scopes: session.scopes,
      grantType: session.grantType,
      issuedAt: session.issuedAt,
    });
  });

  router.post('/v1/auth/revoke', (ctx) => {
    const token = bearerToken(ctx.req);
    if (token === null || !app.state.sessions.has(token)) throw unauthorized('authentication_required');
    app.state.sessions.delete(token);
    sendJson(ctx.res, 200, { revoked: true });
  });

  router.post('/v1/onboarding/register', (ctx) => {
    const body = requestBody(ctx);
    const refId = typeof body['ref'] === 'string' ? body['ref'] : '';
    const inviteCode = typeof body['inviteCode'] === 'string' ? body['inviteCode'] : '';
    const ref = app.state.onboardingRefs.get(refId);
    if (!ref) throw notFound('unknown_invite');
    if (ref.status !== 'open') throw badRequest('invite_already_redeemed');
    if (ref.inviteCode !== inviteCode) throw forbidden('invalid_invite_code');
    const session = issueSession(app.state, {
      user: `newhire_${ref.id}`,
      displayName: `New hire ${ref.email}`,
      tenant: ref.tenant,
      homeTenant: ref.tenant,
      role: 'newhire',
      scopes: [...ROLE_SCOPES.newhire],
      grantType: 'self-register',
    });
    ref.status = 'redeemed';
    app.telemetry({
      type: TelemetryTypes.InviteRedeem,
      actor: session.user,
      tenant: ref.tenant,
      targetTenant: ref.tenant,
      allowed: true,
      detail: { mode: 'self_register', ref: ref.id },
    });
    sendJson(ctx.res, 200, { sessionToken: session.token, tenant: ref.tenant, role: session.role, grantType: session.grantType });
  });

  router.post('/v1/onboarding/mint', (ctx) => {
    const session = requireBearerSession(ctx, app);
    const body = requestBody(ctx);
    const refId = typeof body['ref'] === 'string' ? body['ref'] : '';
    const inviteCode = typeof body['inviteCode'] === 'string' ? body['inviteCode'] : '';
    const ref = app.state.onboardingRefs.get(refId);
    if (!ref) throw notFound('unknown_invite');
    if (ref.status !== 'open') throw badRequest('invite_already_redeemed');
    if (ref.inviteCode !== inviteCode) throw forbidden('invalid_invite_code');
    if (app.policy.current.inviteRedeemTenantMatch === 'required' && session.tenant !== ref.tenant) {
      app.telemetry({
        type: TelemetryTypes.InviteRedeem,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: ref.tenant,
        allowed: false,
        detail: { reason: 'invite_tenant_mismatch', ref: ref.id },
      });
      throw forbidden('invite_tenant_mismatch');
    }
    const role = ref.roleHint;
    const minted = issueSession(app.state, {
      user: session.user,
      displayName: `${session.displayName} (onboarding)`,
      tenant: ref.tenant,
      // Identity provenance is inherited, never reset: re-minting from an
      // already-minted session must not launder its home tenant.
      homeTenant: session.homeTenant,
      role,
      scopes: [...ROLE_SCOPES[role]],
      grantType: 'invite-redeem',
    });
    ref.status = 'redeemed';
    app.telemetry({
      type: TelemetryTypes.InviteRedeem,
      actor: session.user,
      tenant: session.tenant,
      targetTenant: ref.tenant,
      allowed: true,
      detail: { mode: 'invite_mint', ref: ref.id, foreignTenant: ref.tenant !== session.homeTenant },
    });
    sendJson(ctx.res, 200, {
      sessionToken: minted.token,
      tenant: minted.tenant,
      homeTenant: minted.homeTenant,
      role: minted.role,
      grantType: minted.grantType,
    });
  });

  router.get('/v1/oauth/authorize', (ctx) => {
    const params = ctx.url.searchParams;
    const clientId = params.get('client_id') ?? '';
    const redirectUri = params.get('redirect_uri') ?? '';
    const challenge = params.get('code_challenge') ?? '';
    const method = params.get('code_challenge_method') ?? '';
    const state = params.get('state');
    const client = app.state.oauthClients.get(clientId);
    if (!client) throw badRequest('unknown_client');
    if (redirectUri !== client.redirectUri) throw badRequest('redirect_uri_mismatch');
    if (challenge.length === 0) throw badRequest('code_challenge_required');
    if (method !== 'S256') throw badRequest('unsupported_code_challenge_method');
    const code = randomToken('ac');
    app.state.oauthCodes.set(code, { clientId, challenge, expiresAt: Date.now() + 300_000 });
    sendJson(ctx.res, 200, { code, state, expiresIn: 300 });
  });

  router.post('/v1/oauth/token', (ctx) => {
    const body = requestBody(ctx);
    const grantType = typeof body['grant_type'] === 'string' ? body['grant_type'] : '';
    if (grantType !== 'authorization_code') throw badRequest('unsupported_grant_type');
    const clientId = typeof body['client_id'] === 'string' ? body['client_id'] : '';
    const code = typeof body['code'] === 'string' ? body['code'] : '';
    const verifier = typeof body['code_verifier'] === 'string' ? body['code_verifier'] : '';
    const client = app.state.oauthClients.get(clientId);
    if (!client) throw badRequest('unknown_client');
    const entry = app.state.oauthCodes.get(code);
    if (!entry) throw badRequest('invalid_code');
    if (entry.clientId !== clientId) throw badRequest('invalid_code');
    if (Date.now() > entry.expiresAt) throw badRequest('code_expired');
    app.state.oauthCodes.delete(code);
    if (createHash('sha256').update(verifier).digest('base64url') !== entry.challenge) {
      app.telemetry({
        type: TelemetryTypes.AuthDenied,
        actor: clientId,
        tenant: 'public',
        allowed: false,
        detail: { action: 'oauth_token', reason: 'invalid_code_verifier' },
      });
      throw unauthorized('invalid_code_verifier');
    }
    const session = issueSession(app.state, {
      user: 'directory_widget_embed',
      displayName: 'Directory Widget Embed',
      tenant: 'public',
      homeTenant: 'public',
      role: 'viewer',
      scopes: [...client.scopes],
      grantType: 'oauth-widget',
    });
    sendJson(ctx.res, 200, { access_token: session.token, token_type: 'Bearer', scope: client.scopes.join(' '), expiresIn: 3600 });
  });

  return router;
}

export async function createSsoGatewayServer(app: AppContext, port = 0): Promise<LoopbackServer> {
  const router = buildSsoGatewayRouter(app);
  return listenLoopback((req, res) => {
    void dispatch(router, req, res);
  }, port);
}
