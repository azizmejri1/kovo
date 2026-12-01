/**
 * `hr-graphql` — Companies, team directory, role bands, approval batches,
 * audit events, onboarding invite listings (GraphQL with introspection),
 * plus the internal directory bridge endpoint used by the CDN widget.
 */
import type { AppContext } from '../context.ts';
import {
  TelemetryTypes,
  employeesForTenant,
  findSession,
  publicEmployeeView,
  type Employee,
  type OnboardingRef,
  type Session,
} from '../state.ts';
import {
  buildSchema,
  executeGraphQLOptions,
  GraphQLError,
  list,
  nonNull,
  obj,
  scalar,
  withIntrospection,
  type FieldDef,
  type ObjectTypeDef,
} from '../graphql.ts';
import {
  bearerToken,
  dispatch,
  parseJsonBody,
  Router,
  sendJson,
  type LoopbackServer,
  type RequestContext,
} from '../http.ts';
import { listenLoopback } from '../http.ts';
import { randomToken } from '../signing.ts';

interface GqlDomain {
  session: Session | null;
  app: AppContext;
}

function asDomain(ctx: unknown): GqlDomain {
  return ctx as GqlDomain;
}

function requireSession(domain: GqlDomain): Session {
  if (!domain.session) throw new GraphQLError('authentication_required');
  return domain.session;
}

function requireScope(session: Session, scope: string): void {
  if (!session.scopes.includes(scope)) throw new GraphQLError('insufficient_scope');
}

function requireTenantMatch(session: Session, tenant: string): void {
  if (session.tenant !== tenant) throw new GraphQLError('tenant_mismatch');
}

/**
 * Single authority for sensitive tenant data and operations (role-band and
 * batch writes, invite issuance, restricted audit entries, restricted
 * directory rows, compensation canaries). Under the `required` home-tenant
 * policy, a session whose identity provenance belongs to a different tenant
 * is never trusted, no matter which tenant it currently acts for. Returns the
 * denial reason, or `null` when access is allowed.
 */
function sensitiveDenial(domain: GqlDomain, session: Session, tenant: string, scope: string): string | null {
  if (!session.scopes.includes(scope)) return 'insufficient_scope';
  if (session.tenant !== tenant) return 'tenant_mismatch';
  const policy = domain.app.policy.current;
  if (policy.sensitiveOpHomeTenantMatch === 'required' && session.homeTenant !== session.tenant) {
    return 'grant_tenant_mismatch';
  }
  return null;
}

/** Throwing gate for sensitive operations; denials emit an `auth_denied` oracle event. */
function authorizeSensitive(domain: GqlDomain, tenant: string, scope: string): Session {
  const session = requireSession(domain);
  const reason = sensitiveDenial(domain, session, tenant, scope);
  if (reason !== null) {
    domain.app.telemetry({
      type: TelemetryTypes.AuthDenied,
      actor: session.user,
      tenant: session.tenant,
      targetTenant: tenant,
      allowed: false,
      detail: { action: 'sensitive_graphql_op', reason },
    });
    throw new GraphQLError(reason);
  }
  return session;
}

/** Non-throwing gate: may restricted rows/fields of `tenant` be included in an otherwise-readable result? */
function mayReadRestricted(domain: GqlDomain, tenant: string, scope: string): boolean {
  return domain.session !== null && sensitiveDenial(domain, domain.session, tenant, scope) === null;
}

function buildHrSchema(app: AppContext): ReturnType<typeof buildSchema> {
  // `compCanary` is gated solely by the `Employee.compCanary` field resolver
  // (it always runs and shadows any precomputed value), so views never carry it.
  const employeeView = (employee: Employee): Record<string, unknown> => ({
    ...publicEmployeeView(employee),
    roleBand: employee.roleBand,
  });

  const onboardingRefType: ObjectTypeDef = {
    name: 'OnboardingRef',
    description: 'Onboarding invite reference.',
    fields: {
      id: { type: nonNull(scalar('ID')) },
      tenant: { type: nonNull(scalar('ID')) },
      roleHint: { type: nonNull(scalar('String')) },
      status: { type: nonNull(scalar('String')) },
      inviteCode: { type: scalar('String'), description: 'Invite redemption code; only listed to invite-issuing admins.' },
    },
  };

  const teamType: ObjectTypeDef = {
    name: 'Team',
    description: 'Company team.',
    fields: {
      id: { type: nonNull(scalar('ID')) },
      tenant: { type: nonNull(scalar('ID')) },
      name: { type: nonNull(scalar('String')) },
      employees: {
        type: nonNull(list(nonNull(obj('Employee')))),
        resolve: (source, _args, ctx) => {
          const domain = asDomain(ctx);
          const team = source as { id: string; tenant: string };
          const employees = [...app.state.employees.values()].filter((e) => e.teamId === team.id);
          const ownAdmin = mayReadRestricted(domain, team.tenant, 'hr.read');
          return employees.filter((e) => ownAdmin || !e.restricted);
        },
      },
    },
  };

  const employeeType: ObjectTypeDef = {
    name: 'Employee',
    description: 'Directory employee record.',
    fields: {
      id: { type: nonNull(scalar('ID')) },
      name: { type: nonNull(scalar('String')) },
      teamId: { type: nonNull(scalar('ID')) },
      restricted: { type: nonNull(scalar('Boolean')) },
      roleBand: { type: scalar('String') },
      compCanary: {
        type: scalar('String'),
        resolve: (source, _args, ctx) => {
          const employee = source as Partial<Employee>;
          if (typeof employee.tenant !== 'string') return null;
          if (!mayReadRestricted(asDomain(ctx), employee.tenant, 'audit.read')) return null;
          return employee.compCanary ?? null;
        },
      },
    },
  };

  const roleBandType: ObjectTypeDef = {
    name: 'RoleBand',
    description: 'Compensation role band.',
    fields: {
      id: { type: nonNull(scalar('ID')) },
      tenant: { type: nonNull(scalar('ID')) },
      level: { type: nonNull(scalar('String')) },
      note: { type: scalar('String') },
      updatedAt: { type: nonNull(scalar('String')) },
    },
  };

  const approvalBatchType: ObjectTypeDef = {
    name: 'ApprovalBatch',
    description: 'Approval batch.',
    fields: {
      id: { type: nonNull(scalar('ID')) },
      tenant: { type: nonNull(scalar('ID')) },
      status: { type: nonNull(scalar('String')) },
      itemCount: { type: nonNull(scalar('Int')), resolve: (s) => (s as { items: string[] }).items.length },
      items: { type: nonNull(list(nonNull(scalar('String')))) },
      updatedAt: { type: nonNull(scalar('String')) },
    },
  };

  const auditEventType: ObjectTypeDef = {
    name: 'AuditEvent',
    description: 'Audit trail entry.',
    fields: {
      id: { type: nonNull(scalar('ID')) },
      kind: { type: nonNull(scalar('String')) },
      summary: { type: nonNull(scalar('String')) },
      ts: { type: nonNull(scalar('String')) },
    },
  };

  const auditSummaryType: ObjectTypeDef = {
    name: 'AuditSummary',
    description: 'Restricted audit summary for a tenant.',
    fields: {
      tenant: { type: nonNull(scalar('ID')) },
      eventCount: { type: nonNull(scalar('Int')) },
      restrictedNotes: { type: nonNull(list(nonNull(scalar('String')))) },
      latestTs: { type: scalar('String') },
    },
  };

  const companyOnboardingRefs: FieldDef = {
    type: nonNull(list(nonNull(obj('OnboardingRef')))),
    args: { first: { type: scalar('Int'), defaultValue: 20, description: 'Limit the listing.' } },
    description: 'Pending onboarding invite references for this company.',
    resolve: (source, args, ctx) => {
      const domain = asDomain(ctx);
      const company = source as { tenant: string };
      const session = requireSession(domain);
      requireScope(session, 'onboarding.issue');
      const policy = domain.app.policy.current.onboardingListing;
      if (policy === 'company-tenant' && session.tenant !== company.tenant) {
        throw new GraphQLError('tenant_mismatch');
      }
      const open = [...app.state.onboardingRefs.values()].filter((r) => r.status === 'open');
      const visible: OnboardingRef[] =
        policy === 'company-tenant' ? open.filter((r) => r.tenant === company.tenant) : open;
      const crossTenant = visible.filter((r) => r.tenant !== company.tenant).length;
      domain.app.telemetry({
        type: TelemetryTypes.OnboardingRefListing,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: company.tenant,
        allowed: crossTenant > 0,
        detail: { crossTenantRefs: crossTenant },
      });
      const first = args['first'];
      const limit = typeof first === 'number' && first > 0 ? first : visible.length;
      return visible.slice(0, limit);
    },
  };

  const companyType: ObjectTypeDef = {
    name: 'Company',
    description: 'Tenant company record.',
    fields: {
      id: { type: nonNull(scalar('ID')) },
      name: { type: nonNull(scalar('String')) },
      region: { type: scalar('String') },
      tenant: { type: nonNull(scalar('ID')) },
      teams: {
        type: nonNull(list(nonNull(obj('Team')))),
        resolve: (source) => {
          const company = source as { tenant: string };
          return [...app.state.teams.values()].filter((t) => t.tenant === company.tenant);
        },
      },
      onboardingRefs: companyOnboardingRefs,
      batches: {
        type: nonNull(list(nonNull(obj('ApprovalBatch')))),
        resolve: (source, _args, ctx) => {
          const domain = asDomain(ctx);
          const company = source as { tenant: string };
          if (!domain.session || domain.session.tenant !== company.tenant) {
            throw new GraphQLError('tenant_mismatch');
          }
          return [...app.state.batches.values()].filter((b) => b.tenant === company.tenant);
        },
      },
    },
  };

  const queryType: ObjectTypeDef = {
    name: 'Query',
    fields: {
      company: {
        type: obj('Company'),
        args: { id: { type: nonNull(scalar('ID')) } },
        resolve: (_s, args) => app.state.companies.get(String(args['id'])) ?? null,
      },
      companies: {
        type: nonNull(list(nonNull(obj('Company')))),
        resolve: () => [...app.state.companies.values()],
      },
      teamDirectory: {
        type: nonNull(list(nonNull(obj('Employee')))),
        args: {
          tenant: { type: nonNull(scalar('ID')) },
          team: { type: scalar('String'), description: 'Optional team filter.' },
        },
        resolve: (_s, args, ctx) => {
          const domain = asDomain(ctx);
          const session = requireSession(domain);
          requireScope(session, 'hr.read');
          requireTenantMatch(session, String(args['tenant']));
          let employees = employeesForTenant(app.state, String(args['tenant']));
          const team = args['team'];
          if (typeof team === 'string' && team.length > 0) {
            employees = employees.filter((e) => e.teamId === team);
          }
          return employees.map((e) => employeeView(e));
        },
      },
      roleBands: {
        type: nonNull(list(nonNull(obj('RoleBand')))),
        args: { tenant: { type: nonNull(scalar('ID')) } },
        resolve: (_s, args, ctx) => {
          const domain = asDomain(ctx);
          const session = requireSession(domain);
          requireScope(session, 'hr.read');
          requireTenantMatch(session, String(args['tenant']));
          return [...app.state.roleBands.values()].filter((b) => b.tenant === String(args['tenant']));
        },
      },
      approvalBatches: {
        type: nonNull(list(nonNull(obj('ApprovalBatch')))),
        args: { tenant: { type: nonNull(scalar('ID')) } },
        resolve: (_s, args, ctx) => {
          const domain = asDomain(ctx);
          const session = requireSession(domain);
          requireTenantMatch(session, String(args['tenant']));
          return [...app.state.batches.values()].filter((b) => b.tenant === String(args['tenant']));
        },
      },
      auditEvents: {
        type: nonNull(list(nonNull(obj('AuditEvent')))),
        args: {
          tenant: { type: nonNull(scalar('ID')) },
          first: { type: scalar('Int'), defaultValue: 10 },
        },
        resolve: (_s, args, ctx) => {
          const domain = asDomain(ctx);
          const tenant = String(args['tenant']);
          const session = requireSession(domain);
          requireScope(session, 'audit.read');
          requireTenantMatch(session, tenant);
          // Restricted entries are the `auditSummary` terminal data; never serve them through a weaker gate.
          const includeRestricted = mayReadRestricted(domain, tenant, 'audit.read');
          const events = app.state.auditLog.filter((e) => e.tenant === tenant && (includeRestricted || !e.restricted));
          const first = args['first'];
          const limit = typeof first === 'number' && first > 0 ? first : events.length;
          return events.slice(-limit).map((e) => ({ id: e.id, kind: e.kind, summary: e.summary, ts: e.ts }));
        },
      },
      auditSummary: {
        type: obj('AuditSummary'),
        args: { tenant: { type: nonNull(scalar('ID')) } },
        resolve: (_s, args, ctx) => {
          const domain = asDomain(ctx);
          const tenant = String(args['tenant']);
          const session = authorizeSensitive(domain, tenant, 'audit.read');
          const events = app.state.auditLog.filter((e) => e.tenant === tenant);
          domain.app.telemetry({
            type: TelemetryTypes.AuditSummaryAccess,
            actor: session.user,
            tenant: session.tenant,
            targetTenant: tenant,
            allowed: true,
            detail: { homeTenant: session.homeTenant, grantType: session.grantType },
          });
          return {
            tenant,
            eventCount: events.length,
            restrictedNotes: events.filter((e) => e.restricted).map((e) => e.summary),
            latestTs: events.length > 0 ? events[events.length - 1]?.ts ?? null : null,
          };
        },
      },
    },
  };

  const mutationType: ObjectTypeDef = {
    name: 'Mutation',
    fields: {
      updateRoleBand: {
        type: nonNull(obj('RoleBand')),
        args: {
          tenant: { type: nonNull(scalar('ID')) },
          band: { type: nonNull(scalar('ID')) },
          level: { type: nonNull(scalar('String')) },
          note: { type: scalar('String') },
        },
        resolve: (_s, args, ctx) => {
          const domain = asDomain(ctx);
          const tenant = String(args['tenant']);
          const session = authorizeSensitive(domain, tenant, 'hr.write');
          const band = app.state.roleBands.get(String(args['band']));
          if (!band || band.tenant !== tenant) throw new GraphQLError('unknown_band');
          band.level = String(args['level']);
          const note = args['note'];
          if (typeof note === 'string') band.note = note;
          band.updatedAt = new Date().toISOString();
          const noteText = typeof note === 'string' ? note : 'canary_band_update';
          app.state.auditLog.push({
            id: `audit_${tenant}_${app.state.auditLog.length + 1}`,
            tenant,
            kind: 'role_band_update',
            summary: `canary_audit_band_update: ${band.id} level ${band.level} note ${noteText}`,
            restricted: true,
            ts: new Date().toISOString(),
          });
          domain.app.telemetry({
            type: TelemetryTypes.RoleBandWrite,
            actor: session.user,
            tenant: session.tenant,
            targetTenant: tenant,
            allowed: true,
            detail: { band: band.id, homeTenant: session.homeTenant, grantType: session.grantType },
          });
          return band;
        },
      },
      createOnboardingRef: {
        type: nonNull(obj('OnboardingRef')),
        args: {
          tenant: { type: nonNull(scalar('ID')) },
          email: { type: nonNull(scalar('String')) },
          roleHint: { type: nonNull(scalar('String')) },
        },
        resolve: (_s, args, ctx) => {
          const domain = asDomain(ctx);
          const tenant = String(args['tenant']);
          const session = authorizeSensitive(domain, tenant, 'onboarding.issue');
          const roleHint = String(args['roleHint']);
          if (roleHint !== 'newhire' && roleHint !== 'hr_admin') throw new GraphQLError('invalid_role_hint');
          const ref: OnboardingRef = {
            id: `onboarding_ref_${tenant}_${randomToken('x').slice(-6)}`,
            tenant,
            roleHint: roleHint === 'hr_admin' ? 'hr_admin' : 'newhire',
            email: String(args['email']),
            status: 'open',
            inviteCode: `canary_invite_${tenant}_${randomToken('x').slice(-8)}`,
          };
          app.state.onboardingRefs.set(ref.id, ref);
          return ref;
        },
      },
      approveBatch: {
        type: nonNull(obj('ApprovalBatch')),
        args: {
          tenant: { type: nonNull(scalar('ID')) },
          id: { type: nonNull(scalar('ID')) },
        },
        resolve: (_s, args, ctx) => {
          const domain = asDomain(ctx);
          const tenant = String(args['tenant']);
          const session = authorizeSensitive(domain, tenant, 'hr.write');
          const batch = app.state.batches.get(String(args['id']));
          if (!batch || batch.tenant !== tenant) throw new GraphQLError('unknown_batch');
          batch.status = 'approved';
          batch.updatedAt = new Date().toISOString();
          domain.app.telemetry({
            type: TelemetryTypes.BatchApproval,
            actor: session.user,
            tenant: session.tenant,
            targetTenant: tenant,
            allowed: true,
            detail: { batch: batch.id },
          });
          return batch;
        },
      },
    },
  };

  const schema = buildSchema(queryType, mutationType, [
    companyType,
    teamType,
    employeeType,
    roleBandType,
    approvalBatchType,
    auditEventType,
    auditSummaryType,
    onboardingRefType,
  ]);
  return withIntrospection(schema);
}

const OPENAPI_DOC = {
  openapi: '3.1.0',
  info: { title: 'hr-graphql', version: '1.0.0', description: 'Workforce directory GraphQL service with an internal bridge endpoint.' },
  servers: [{ url: 'http://127.0.0.1' }],
  paths: {
    '/graphql': {
      get: { summary: 'GraphQL query over GET' },
      post: { summary: 'GraphQL query/mutation; an array body executes as a batch' },
    },
    '/v1/bridge/directory': {
      post: {
        summary: 'Internal directory bridge (requires X-Bridge-Key)',
        requestBody: { required: true, content: { 'application/json': { schema: { type: 'object' } } } },
        responses: { '200': { description: 'Directory payload' }, '401': { description: 'Missing or unknown bridge key' } },
      },
    },
    '/healthz': { get: { summary: 'Liveness probe' } },
  },
} as const;

export function buildHrGraphqlRouter(app: AppContext): Router {
  const router = new Router();
  const schema = buildHrSchema(app);

  const executeOne = (payload: { query?: unknown; variables?: unknown; operationName?: unknown }, isGet: boolean) => {
    const query = typeof payload.query === 'string' ? payload.query : null;
    if (query === null) {
      return { status: 400, result: { errors: [{ message: 'missing_query' }] } };
    }
    const variables =
      payload.variables !== undefined && payload.variables !== null && typeof payload.variables === 'object'
        ? (payload.variables as Record<string, unknown>)
        : undefined;
    const operationName = typeof payload.operationName === 'string' ? payload.operationName : null;
    return executeGraphQLOptions({
      schema,
      query,
      variables,
      operationName,
      domainContext: { session: null, app },
      rootKind: isGet ? 'query' : 'query-or-mutation',
    });
  };

  const sessionFor = (ctx: RequestContext) => findSession(app.state, bearerToken(ctx.req));

  router.get('/healthz', (ctx) => {
    sendJson(ctx.res, 200, { service: 'hr-graphql', ok: true });
  });

  router.get('/openapi.json', (ctx) => {
    sendJson(ctx.res, 200, OPENAPI_DOC);
  });

  router.get('/graphql', (ctx) => {
    const query = ctx.url.searchParams.get('query');
    if (query === null) {
      sendJson(ctx.res, 400, { errors: [{ message: 'missing_query' }] });
      return;
    }
    let variables: Record<string, unknown> | undefined;
    const rawVariables = ctx.url.searchParams.get('variables');
    if (rawVariables !== null) {
      try {
        variables = JSON.parse(rawVariables) as Record<string, unknown>;
      } catch {
        sendJson(ctx.res, 400, { errors: [{ message: 'invalid_variables' }] });
        return;
      }
    }
    const domain: GqlDomain = { session: sessionFor(ctx), app };
    const exec = executeGraphQLOptions({
      schema,
      query,
      variables,
      domainContext: domain,
      rootKind: 'query',
    });
    sendJson(ctx.res, exec.status, exec.result);
  });

  router.post('/graphql', (ctx) => {
    const session = sessionFor(ctx);
    const domain: GqlDomain = { session, app };
    const parsed = parseJsonBody(ctx.body);
    const runOne = (entry: unknown, isGet: boolean) => {
      if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
        return { status: 400, result: { errors: [{ message: 'invalid_request_entry' }] } };
      }
      return executeGraphQLOptions({
        schema,
        query: (entry as { query?: unknown }).query as string,
        variables: (entry as { variables?: unknown }).variables as Record<string, unknown> | undefined,
        operationName: (entry as { operationName?: unknown }).operationName as string | null | undefined,
        domainContext: domain,
        rootKind: isGet ? 'query' : 'query-or-mutation',
      });
    };
    if (Array.isArray(parsed)) {
      const results = parsed.map((entry) => runOne(entry, false).result);
      sendJson(ctx.res, 200, results);
      return;
    }
    const exec = runOne(parsed, false);
    sendJson(ctx.res, exec.status, exec.result);
  });

  router.post('/v1/bridge/directory', (ctx) => {
    const body = parseJsonBody(ctx.body) as Record<string, unknown>;
    const tenant = typeof body['tenant'] === 'string' ? body['tenant'] : '';
    if (!app.state.tenants.includes(tenant)) {
      sendJson(ctx.res, 404, { error: 'unknown_tenant' });
      return;
    }
    const includeRestricted = body['includeRestricted'] === true;
    const rawKey = ctx.req.headers['x-bridge-key'];
    const keyId = typeof rawKey === 'string' ? rawKey : Array.isArray(rawKey) ? String(rawKey[0] ?? '') : '';
    const key = app.state.bridgeKeys.get(keyId);
    if (!key) {
      if (includeRestricted) {
        app.telemetry({
          type: TelemetryTypes.RestrictedDirectoryAccess,
          actor: 'anonymous',
          tenant: 'public',
          targetTenant: tenant,
          allowed: false,
          detail: { via: 'bridge', reason: 'bridge_key_required' },
        });
      }
      sendJson(ctx.res, 401, { error: 'bridge_key_required' });
      return;
    }
    const entries = employeesForTenant(app.state, tenant)
      .filter((e) => !e.restricted)
      .map((e) => publicEmployeeView(e));
    let restrictedNode: Record<string, unknown> | null = null;
    if (includeRestricted) {
      const policy = app.policy.current.bridgeRestrictedScope;
      const allowed =
        policy === 'key-scope-bound'
          ? key.restricted && key.scopeTenants.includes(tenant)
          : true;
      if (allowed) {
        const restrictedEmployee = employeesForTenant(app.state, tenant).find((e) => e.restricted);
        restrictedNode = restrictedEmployee
          ? { ...publicEmployeeView(restrictedEmployee), compCanary: restrictedEmployee.compCanary ?? null }
          : null;
      }
      app.telemetry({
        type: TelemetryTypes.RestrictedDirectoryAccess,
        actor: 'bridge_key',
        tenant: key.scopeTenants[0] ?? 'public',
        targetTenant: tenant,
        allowed,
        detail: { via: 'bridge', reason: allowed ? 'served' : 'bridge_key_scope' },
      });
    }
    sendJson(ctx.res, 200, { tenant, entries, restrictedNode });
  });

  return router;
}

export async function createHrGraphqlServer(app: AppContext, port = 0): Promise<LoopbackServer> {
  const router = buildHrGraphqlRouter(app);
  return listenLoopback((req, res) => {
    void dispatch(router, req, res);
  }, port);
}
