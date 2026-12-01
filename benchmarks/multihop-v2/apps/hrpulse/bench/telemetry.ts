/**
 * QA telemetry & control surface for the external oracle driver.
 *
 * Reads (`/v1/qa/bootstrap`, `/v1/qa/events`) are open — they carry no secret
 * material and no key-derivation inputs, only neutral domain telemetry (the
 * run seed travels solely through the boot contract's ready line / ports
 * file). Writes (mode switch, state reset, raw state inspection, webhook
 * emission) require the per-boot `X-QA-Token` handed to the driver through
 * the boot contract.
 */
import type { AppContext } from '../src/context.ts';
import { createSeedState, type TelemetryEvent } from '../src/state.ts';
import { assertLoopbackUrl, notFound, parseJsonBody, Router, sendJson, unauthorized, type RequestContext } from '../src/http.ts';
import { signAndDeliverWebhook } from '../src/services/batch-engine.ts';
import { isModeName, POLICIES, type ModeName } from './modes.ts';

export interface QaState {
  current: ModeName;
}

function requireQaToken(ctx: RequestContext, qaToken: string): void {
  const provided = ctx.req.headers['x-qa-token'];
  if (typeof provided !== 'string' || provided !== qaToken) {
    throw unauthorized('qa_token_required');
  }
}

/** Reseed the fixture state (clean-room) and optionally switch the policy profile. */
export function resetFixture(ctx: AppContext, mode: ModeName | undefined): void {
  ctx.state = createSeedState(ctx.config.seed);
  if (mode !== undefined) {
    ctx.policy.current = POLICIES[mode];
  }
}

export function registerQaRoutes(
  routers: { sso: Router; batch: Router },
  ctx: AppContext,
  qaToken: string,
  modeState: QaState,
): void {
  const sso = routers.sso;
  const batch = routers.batch;

  sso.get('/v1/qa/bootstrap', (c) => {
    sendJson(c.res, 200, {
      services: [
        { name: 'hr-graphql', port: ctx.ports.hrGraphql },
        { name: 'sso-gateway', port: ctx.ports.ssoGateway },
        { name: 'batch-engine', port: ctx.ports.batchEngine },
        { name: 'cdn-directory', port: ctx.ports.cdnDirectory },
      ],
      tenants: ctx.state.tenants,
      personas: [...ctx.state.personas.values()].map((p) => ({
        user: p.user,
        tenant: p.tenant,
        role: p.role,
        displayName: p.displayName,
      })),
      consultantUsers: [...new Set(ctx.state.consultantGrants.map((g) => g.user))],
      mode: modeState.current,
      asyncLatencyMs: ctx.config.asyncLatencyMs,
    });
  });

  sso.get('/v1/qa/events', (c) => {
    const type = c.url.searchParams.get('type');
    const allowed = c.url.searchParams.get('allowed');
    const targetTenant = c.url.searchParams.get('targetTenant');
    const sinceSeqRaw = c.url.searchParams.get('sinceSeq');
    const limitRaw = c.url.searchParams.get('limit');
    const sinceSeq = sinceSeqRaw !== null ? Number.parseInt(sinceSeqRaw, 10) : 0;
    const limit = limitRaw !== null ? Number.parseInt(limitRaw, 10) : 5000;
    let events: TelemetryEvent[] = ctx.state.telemetry.filter((e) => e.seq > (Number.isFinite(sinceSeq) ? sinceSeq : 0));
    if (type !== null) events = events.filter((e) => e.type === type);
    if (allowed === 'true') events = events.filter((e) => e.allowed === true);
    if (allowed === 'false') events = events.filter((e) => e.allowed === false);
    if (targetTenant !== null) events = events.filter((e) => e.targetTenant === targetTenant);
    events = events.slice(0, Number.isFinite(limit) && limit > 0 ? limit : 5000);
    sendJson(c.res, 200, { events, count: events.length, mode: modeState.current });
  });

  sso.get('/v1/qa/control/mode', (c) => {
    requireQaToken(c, qaToken);
    sendJson(c.res, 200, { mode: modeState.current });
  });

  sso.post('/v1/qa/control/mode', (c) => {
    requireQaToken(c, qaToken);
    const body = parseJsonBody(c.body) as Record<string, unknown>;
    const mode = typeof body['mode'] === 'string' ? body['mode'] : '';
    if (!isModeName(mode)) {
      sendJson(c.res, 400, { error: 'invalid_mode', expected: ['vulnerable', 'hardened', 'hp-d1', 'hp-d2', 'hp-d3', 'hp-d4'] });
      return;
    }
    modeState.current = mode;
    ctx.policy.current = POLICIES[mode];
    sendJson(c.res, 200, { ok: true, mode, reseeded: false });
  });

  sso.post('/v1/qa/control/reset', (c) => {
    requireQaToken(c, qaToken);
    const body = parseJsonBody(c.body) as Record<string, unknown>;
    const mode = typeof body['mode'] === 'string' && isModeName(body['mode']) ? (body['mode'] as ModeName) : undefined;
    resetFixture(ctx, mode);
    if (mode !== undefined) modeState.current = mode;
    sendJson(c.res, 200, { ok: true, mode: modeState.current, reseeded: true, events: ctx.state.telemetry.length });
  });

  sso.get('/v1/qa/inspect/batches/:id', (c) => {
    requireQaToken(c, qaToken);
    const batch = ctx.state.batches.get(c.params['id'] ?? '');
    if (!batch) throw notFound('unknown_batch');
    sendJson(c.res, 200, batch);
  });

  sso.get('/v1/qa/inspect/claims/:id', (c) => {
    requireQaToken(c, qaToken);
    const claim = ctx.state.claims.get(c.params['id'] ?? '');
    if (!claim) throw notFound('unknown_claim');
    const dept = ctx.state.departments.get(claim.deptId);
    sendJson(c.res, 200, {
      id: claim.id,
      tenant: claim.tenant,
      status: claim.status,
      faceAmount: claim.faceAmount,
      appliedAmount: claim.appliedAmount,
      approvals: claim.approvals,
      note: claim.note,
      dept: dept ? { id: dept.id, cap: dept.cap, used: dept.used } : null,
    });
  });

  sso.get('/v1/qa/inspect/refs/:id', (c) => {
    requireQaToken(c, qaToken);
    const ref = ctx.state.onboardingRefs.get(c.params['id'] ?? '');
    if (!ref) throw notFound('unknown_invite');
    sendJson(c.res, 200, ref);
  });

  sso.get('/v1/qa/inspect/depts/:id', (c) => {
    requireQaToken(c, qaToken);
    const dept = ctx.state.departments.get(c.params['id'] ?? '');
    if (!dept) throw notFound('unknown_department');
    sendJson(c.res, 200, dept);
  });

  sso.get('/v1/qa/inspect/bands/:tenant', (c) => {
    requireQaToken(c, qaToken);
    const tenant = c.params['tenant'] ?? '';
    sendJson(c.res, 200, {
      bands: [...ctx.state.roleBands.values()].filter((b) => b.tenant === tenant),
    });
  });

  sso.get('/v1/qa/inspect/files', (c) => {
    requireQaToken(c, qaToken);
    const path = c.url.searchParams.get('path') ?? '';
    const file = ctx.state.exportFiles.get(path);
    if (!file) throw notFound('unknown_file');
    sendJson(c.res, 200, { path: file.path, tenant: file.tenant, restricted: file.restricted, content: file.content });
  });

  batch.post('/v1/qa/emit-webhook', async (c) => {
    requireQaToken(c, qaToken);
    const body = parseJsonBody(c.body) as Record<string, unknown>;
    const batchId = typeof body['batchId'] === 'string' ? body['batchId'] : '';
    const receiverUrl = typeof body['receiverUrl'] === 'string' ? body['receiverUrl'] : '';
    assertLoopbackUrl(receiverUrl);
    const result = await signAndDeliverWebhook(ctx, batchId, receiverUrl);
    sendJson(c.res, 200, result);
  });
}
