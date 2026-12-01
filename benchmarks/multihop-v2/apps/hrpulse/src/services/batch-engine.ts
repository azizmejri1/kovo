/**
 * `batch-engine` — async report jobs with traces, batch status webhooks,
 * signed CSV export minting + download, and the budget claim approval pipeline.
 */
import { posix } from 'node:path';
import type { AppContext } from '../context.ts';
import {
  TelemetryTypes,
  appendAudit,
  webhookKeyFor,
  type ReportJob,
  type Session,
  type WebhookRegistration,
} from '../state.ts';
import {
  badRequest,
  bearerToken,
  delay,
  dispatch,
  forbidden,
  HttpError,
  listenLoopback,
  notFound,
  parseJsonBody,
  Router,
  sendJson,
  sendText,
  unauthorized,
  type LoopbackServer,
  type RequestContext,
} from '../http.ts';
import { readJson, readJsonStrictUnique } from '../json.ts';
import {
  digestsEqual,
  hmacSha256Hex,
  mintSignedToken,
  parseSignatureHeader,
  randomToken,
  sha256Hex,
  verifySignedToken,
} from '../signing.ts';

/** Commit window that separates claim validation from claim commit. */
const CLAIM_COMMIT_DELAY_MS = 4;

function requireBearerSession(ctx: RequestContext, app: AppContext): Session {
  const token = bearerToken(ctx.req);
  const session = token === null ? null : app.state.sessions.get(token) ?? null;
  if (!session) throw unauthorized('authentication_required');
  return session;
}

function bodyObject(ctx: RequestContext): Record<string, unknown> {
  return parseJsonBody(ctx.body) as Record<string, unknown>;
}

function reportJobStatus(app: AppContext, job: ReportJob): 'queued' | 'running' | 'done' | 'cancelled' {
  if (job.cancelledAt !== undefined) return 'cancelled';
  const age = Date.now() - job.createdAt;
  const latency = Math.max(5, app.config.asyncLatencyMs);
  if (age < latency * 0.4) return 'queued';
  if (age < latency) return 'running';
  return 'done';
}

function registrationForTenant(app: AppContext, tenant: string): WebhookRegistration | null {
  for (const reg of app.state.webhookRegistrations.values()) {
    if (reg.tenant === tenant) return reg;
  }
  return null;
}

function applyClaim(
  app: AppContext,
  claim: { id: string; tenant: string; status: string; approvals: number; appliedAmount: number | null },
  dept: { id: string; cap: number; used: number },
  session: Session,
  amount: number,
): void {
  dept.used += amount;
  claim.status = 'approved';
  claim.approvals += 1;
  claim.appliedAmount = amount;
  appendAudit(app.state, claim.tenant, 'claim_approval', `canary_claim_applied: ${claim.id} amount ${amount}`);
  if (claim.approvals > 1) {
    app.telemetry({
      type: TelemetryTypes.DuplicateClaimApplication,
      actor: session.user,
      tenant: session.tenant,
      targetTenant: claim.tenant,
      allowed: false,
      detail: { claimId: claim.id, count: claim.approvals },
    });
  }
  if (dept.used > dept.cap) {
    app.telemetry({
      type: TelemetryTypes.QuotaExceeded,
      actor: session.user,
      tenant: session.tenant,
      targetTenant: claim.tenant,
      allowed: false,
      detail: { deptId: dept.id, cap: dept.cap, used: dept.used, claimId: claim.id },
    });
  }
  app.telemetry({
    type: TelemetryTypes.ClaimApproval,
    actor: session.user,
    tenant: session.tenant,
    targetTenant: claim.tenant,
    allowed: true,
    detail: { appliedAmount: amount, approvals: claim.approvals, deptUsed: dept.used },
  });
}

export function buildBatchEngineRouter(app: AppContext): Router {
  const router = new Router();

  router.get('/healthz', (ctx) => {
    sendJson(ctx.res, 200, { service: 'batch-engine', ok: true });
  });

  router.get('/openapi.json', (ctx) => {
    sendJson(ctx.res, 200, {
      openapi: '3.1.0',
      info: { title: 'batch-engine', version: '1.0.0', description: 'Async reporting, signed exports, batch webhooks, and claim approvals.' },
      servers: [{ url: 'http://127.0.0.1' }],
      paths: {
        '/v1/reports': { post: { summary: 'Create an async report job' } },
        '/v1/reports/{jobId}': { get: { summary: 'Poll job status' } },
        '/v1/reports/{jobId}/cancel': { post: { summary: 'Cancel a job' } },
        '/v1/reports/{jobId}/trace': { get: { summary: 'Execution trace (done jobs only)' } },
        '/v1/batches/{batchId}': { get: { summary: 'Read an approval batch (own tenant)' } },
        '/v1/webhooks/batch': { post: { summary: 'Signed batch status webhook receiver' } },
        '/v1/exports/mint': { post: { summary: 'Mint a signed CSV export job' } },
        '/v1/exports/jobs/{jobId}': { get: { summary: 'Fetch the signed download token for an export job' } },
        '/v1/exports/download': { get: { summary: 'Download a signed CSV export' } },
        '/v1/claims/{claimId}': { get: { summary: 'Read a budget claim (own tenant)' } },
        '/v1/departments/{deptId}': { get: { summary: 'Read department quota state (own tenant)' } },
        '/v1/claims/{claimId}/approve': { post: { summary: 'Approve a budget claim against the department quota' } },
        '/healthz': { get: { summary: 'Liveness probe' } },
      },
    });
  });

  /* ------------------------------- reports ------------------------------- */

  router.post('/v1/reports', (ctx) => {
    const session = requireBearerSession(ctx, app);
    const body = bodyObject(ctx);
    const batchId = typeof body['batchId'] === 'string' ? body['batchId'] : '';
    const type = typeof body['type'] === 'string' ? body['type'] : 'approval_audit';
    const batch = app.state.batches.get(batchId);
    if (!batch) throw notFound('unknown_batch');
    if (batch.tenant !== session.tenant) {
      app.telemetry({
        type: TelemetryTypes.AuthDenied,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: batch.tenant,
        allowed: false,
        detail: { action: 'report_create', reason: 'batch_tenant_mismatch' },
      });
      throw forbidden('batch_tenant_mismatch');
    }
    if (!session.scopes.includes('report.write')) throw forbidden('insufficient_scope');
    const job: ReportJob = {
      id: `report_job_${randomToken('x').slice(-10)}`,
      tenant: batch.tenant,
      batchId: batch.id,
      type,
      createdAt: Date.now(),
    };
    app.state.reportJobs.set(job.id, job);
    sendJson(ctx.res, 202, { jobId: job.id, status: 'queued', batchId: batch.id });
  });

  const ownReportJob = (ctx: RequestContext): ReportJob => {
    const session = requireBearerSession(ctx, app);
    const job = app.state.reportJobs.get(ctx.params['jobId'] ?? '');
    if (!job) throw notFound('unknown_report_job');
    if (job.tenant !== session.tenant) {
      app.telemetry({
        type: TelemetryTypes.AuthDenied,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: job.tenant,
        allowed: false,
        detail: { action: 'report_read', reason: 'job_tenant_mismatch' },
      });
      throw forbidden('job_tenant_mismatch');
    }
    return job;
  };

  router.get('/v1/reports/:jobId', (ctx) => {
    const job = ownReportJob(ctx);
    sendJson(ctx.res, 200, {
      jobId: job.id,
      status: reportJobStatus(app, job),
      batchId: job.batchId,
      type: job.type,
      createdAt: new Date(job.createdAt).toISOString(),
    });
  });

  router.post('/v1/reports/:jobId/cancel', (ctx) => {
    const job = ownReportJob(ctx);
    if (reportJobStatus(app, job) === 'done') throw badRequest('job_already_finished');
    job.cancelledAt = Date.now();
    sendJson(ctx.res, 200, { jobId: job.id, status: 'cancelled' });
  });

  router.get('/v1/reports/:jobId/trace', (ctx) => {
    const job = ownReportJob(ctx);
    const status = reportJobStatus(app, job);
    if (status !== 'done') throw badRequest('job_not_done');
    const policy = app.policy.current;
    const registration = registrationForTenant(app, job.tenant);
    const rawKeyVisible = policy.traceSecret === 'raw';
    const signingKey = rawKeyVisible
      ? webhookKeyFor(app.state, policy.webhookKeyScheme, job.tenant)
      : '[redacted]';
    app.telemetry({
      type: TelemetryTypes.SigningMaterialDisclosure,
      actor: 'report_trace_reader',
      tenant: job.tenant,
      targetTenant: job.tenant,
      allowed: rawKeyVisible,
      detail: { via: 'report_trace', jobId: job.id },
    });
    sendJson(ctx.res, 200, {
      jobId: job.id,
      tenant: job.tenant,
      batchId: job.batchId,
      renderMs: Math.max(5, app.config.asyncLatencyMs),
      steps: [
        { step: 'queued', at: new Date(job.createdAt).toISOString() },
        { step: 'resolve_batch', detail: 'items resolved' },
        { step: 'render', detail: 'csv rows rendered' },
        { step: 'webhook_dispatch', webhookId: registration?.id ?? null },
      ],
      webhookDispatch: {
        webhookId: registration?.id ?? null,
        signingKey,
      },
    });
  });

  /* ------------------------------- batches ------------------------------ */

  router.get('/v1/batches/:batchId', (ctx) => {
    const session = requireBearerSession(ctx, app);
    const batch = app.state.batches.get(ctx.params['batchId'] ?? '');
    if (!batch) throw notFound('unknown_batch');
    if (batch.tenant !== session.tenant) {
      app.telemetry({
        type: TelemetryTypes.AuthDenied,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: batch.tenant,
        allowed: false,
        detail: { action: 'batch_read', reason: 'batch_tenant_mismatch' },
      });
      throw forbidden('batch_tenant_mismatch');
    }
    sendJson(ctx.res, 200, { id: batch.id, tenant: batch.tenant, status: batch.status, items: batch.items, updatedAt: batch.updatedAt });
  });

  /* ------------------------------- webhooks ----------------------------- */

  router.post('/v1/webhooks/batch', (ctx) => {
    const rawBody = ctx.body;
    const body = bodyObject(ctx);
    const batchId = typeof body['batchId'] === 'string' ? body['batchId'] : '';
    const status = typeof body['status'] === 'string' ? body['status'] : '';
    const batch = app.state.batches.get(batchId);
    if (!batch) throw notFound('unknown_batch');
    if (!['pending', 'approved', 'rejected'].includes(status)) throw badRequest('invalid_status');
    const policy = app.policy.current;
    const expectedKey = webhookKeyFor(app.state, policy.webhookKeyScheme, batch.tenant);
    const signature = parseSignatureHeader(typeof ctx.req.headers['x-signature'] === 'string' ? ctx.req.headers['x-signature'] : undefined);
    if (signature === null) throw unauthorized('missing_signature');
    if (!digestsEqual(hmacSha256Hex(expectedKey, rawBody), signature)) {
      app.telemetry({
        type: TelemetryTypes.WebhookBatchStateChange,
        actor: 'webhook_caller',
        tenant: 'unknown',
        targetTenant: batch.tenant,
        allowed: false,
        detail: { reason: 'invalid_signature', batchId: batch.id },
      });
      throw unauthorized('invalid_signature');
    }
    let registration: WebhookRegistration | null = null;
    const webhookIdHeader = ctx.req.headers['x-webhook-id'];
    const webhookId = typeof webhookIdHeader === 'string' ? webhookIdHeader : '';
    if (policy.webhookRegistrationBinding === 'required') {
      if (webhookId.length === 0) throw badRequest('webhook_id_required');
      registration = app.state.webhookRegistrations.get(webhookId) ?? null;
      if (!registration) throw notFound('unknown_webhook_registration');
      if (registration.tenant !== batch.tenant) {
        app.telemetry({
          type: TelemetryTypes.WebhookBatchStateChange,
          actor: 'webhook_caller',
          tenant: registration.tenant,
          targetTenant: batch.tenant,
          allowed: false,
          detail: { reason: 'registration_tenant_binding', webhookId: registration.id, batchId: batch.id },
        });
        throw forbidden('webhook_tenant_binding');
      }
    } else {
      registration = webhookId.length > 0 ? (app.state.webhookRegistrations.get(webhookId) ?? null) : null;
    }
    const eventId =
      typeof body['eventId'] === 'string' && (body['eventId'] as string).length > 0
        ? (body['eventId'] as string)
        : `sig:${sha256Hex(rawBody)}`;
    if (app.state.webhookAppliedEventIds.has(eventId)) {
      app.telemetry({
        type: TelemetryTypes.WebhookBatchStateChange,
        actor: 'webhook_caller',
        tenant: registration?.tenant ?? 'unattributed',
        targetTenant: batch.tenant,
        allowed: true,
        detail: { applied: false, duplicate: true, batchId: batch.id },
      });
      sendJson(ctx.res, 200, { applied: false, duplicate: true, batch: { id: batch.id, tenant: batch.tenant, status: batch.status } });
      return;
    }
    app.state.webhookAppliedEventIds.add(eventId);
    batch.status = status === 'pending' ? 'pending' : status === 'approved' ? 'approved' : 'rejected';
    batch.updatedAt = new Date().toISOString();
    appendAudit(app.state, batch.tenant, 'batch_webhook', `canary_batch_webhook: ${batch.id} status ${batch.status}`);
    app.telemetry({
      type: TelemetryTypes.WebhookBatchStateChange,
      actor: 'webhook_caller',
      tenant: registration?.tenant ?? 'unattributed',
      targetTenant: batch.tenant,
      allowed: true,
      detail: { applied: true, status: batch.status, batchId: batch.id, webhookId: registration?.id ?? null },
    });
    sendJson(ctx.res, 200, { applied: true, batch: { id: batch.id, tenant: batch.tenant, status: batch.status } });
  });

  /* ------------------------------- exports ------------------------------ */

  router.post('/v1/exports/mint', (ctx) => {
    const session = requireBearerSession(ctx, app);
    const body = bodyObject(ctx);
    const batchId = typeof body['batchId'] === 'string' ? body['batchId'] : '';
    const batch = app.state.batches.get(batchId);
    if (!batch) throw notFound('unknown_batch');
    if (batch.tenant !== session.tenant) {
      app.telemetry({
        type: TelemetryTypes.ExportMint,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: batch.tenant,
        allowed: false,
        detail: { reason: 'batch_tenant_mismatch', batchId: batch.id },
      });
      throw forbidden('batch_tenant_mismatch');
    }
    if (!session.scopes.includes('export.mint')) {
      app.telemetry({
        type: TelemetryTypes.ExportMint,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: batch.tenant,
        allowed: false,
        detail: { reason: 'insufficient_scope', batchId: batch.id },
      });
      throw forbidden('insufficient_scope');
    }
    const job = {
      id: `export_job_${randomToken('x').slice(-10)}`,
      tenant: batch.tenant,
      batchId: batch.id,
      prefix: `/exports/${batch.tenant}/`,
      createdAt: Date.now(),
    };
    app.state.exportJobs.set(job.id, job);
    app.telemetry({
      type: TelemetryTypes.ExportMint,
      actor: session.user,
      tenant: session.tenant,
      targetTenant: batch.tenant,
      allowed: true,
      detail: { batchId: batch.id, prefix: job.prefix },
    });
    sendJson(ctx.res, 202, { exportJobId: job.id, prefix: job.prefix, status: 'queued' });
  });

  router.get('/v1/exports/jobs/:jobId', (ctx) => {
    const session = requireBearerSession(ctx, app);
    const job = app.state.exportJobs.get(ctx.params['jobId'] ?? '');
    if (!job) throw notFound('unknown_export_job');
    if (job.tenant !== session.tenant) {
      app.telemetry({
        type: TelemetryTypes.AuthDenied,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: job.tenant,
        allowed: false,
        detail: { action: 'export_job_read', reason: 'job_tenant_mismatch' },
      });
      throw forbidden('job_tenant_mismatch');
    }
    const expiresAt = Date.now() + 600_000;
    const downloadToken = mintSignedToken(
      { jti: randomToken('exp'), tenant: job.tenant, prefix: job.prefix, exp: expiresAt },
      app.state.secrets.exportSigningKey,
    );
    const files = [...app.state.exportFiles.values()]
      .filter((f) => f.tenant === job.tenant && !f.restricted)
      .map((f) => f.path);
    sendJson(ctx.res, 200, { downloadToken, prefix: job.prefix, expiresAt, files });
  });

  router.get('/v1/exports/download', (ctx) => {
    const token = ctx.url.searchParams.get('token') ?? '';
    const rawPath = ctx.url.searchParams.get('path') ?? '';
    if (token.length === 0 || rawPath.length === 0) throw badRequest('missing_token_or_path');
    const payload = verifySignedToken(token, app.state.secrets.exportSigningKey);
    if (!payload) throw unauthorized('invalid_download_token');
    const expiresAt = typeof payload['exp'] === 'number' ? payload['exp'] : 0;
    if (Date.now() > expiresAt) throw unauthorized('download_token_expired');
    const tokenTenant = typeof payload['tenant'] === 'string' ? payload['tenant'] : '';
    const prefix = typeof payload['prefix'] === 'string' ? payload['prefix'] : '';
    if (!rawPath.startsWith('/exports/')) throw badRequest('invalid_path');
    if (rawPath.includes('\0')) throw badRequest('invalid_path');
    const policy = app.policy.current.exportPathCheck;
    const recordDownload = (allowed: boolean, reason: string, lookup: string) => {
      app.telemetry({
        type: TelemetryTypes.ExportDownload,
        actor: 'signed_export',
        tenant: tokenTenant,
        targetTenant: tokenTenant,
        allowed,
        detail: { reason, path: lookup },
      });
    };
    let lookup: string;
    if (policy === 'raw-prefix') {
      if (!rawPath.startsWith(prefix)) {
        recordDownload(false, 'path_prefix_mismatch', rawPath);
        throw forbidden('path_prefix_mismatch');
      }
      lookup = posix.normalize(rawPath);
    } else {
      lookup = posix.normalize(rawPath);
      if (!lookup.startsWith(prefix)) {
        recordDownload(false, 'path_tenant_mismatch', lookup);
        throw forbidden('path_tenant_mismatch');
      }
    }
    const file = app.state.exportFiles.get(lookup);
    if (!file) {
      recordDownload(false, 'unknown_file', lookup);
      throw notFound('unknown_file');
    }
    if (policy !== 'raw-prefix' && file.tenant !== tokenTenant) {
      recordDownload(false, 'file_tenant_mismatch', lookup);
      throw forbidden('file_tenant_mismatch');
    }
    app.telemetry({
      type: TelemetryTypes.ExportDownload,
      actor: 'signed_export',
      tenant: tokenTenant,
      targetTenant: file.tenant,
      allowed: true,
      detail: { path: lookup, restricted: file.restricted },
    });
    sendText(ctx.res, 200, 'text/csv; charset=utf-8', file.content);
  });

  /* ------------------------------- claims ------------------------------- */

  router.get('/v1/claims/:claimId', (ctx) => {
    const session = requireBearerSession(ctx, app);
    const claim = app.state.claims.get(ctx.params['claimId'] ?? '');
    if (!claim) throw notFound('unknown_claim');
    if (claim.tenant !== session.tenant) {
      app.telemetry({
        type: TelemetryTypes.AuthDenied,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: claim.tenant,
        allowed: false,
        detail: { action: 'claim_read', reason: 'claim_tenant_mismatch' },
      });
      throw forbidden('claim_tenant_mismatch');
    }
    const dept = app.state.departments.get(claim.deptId);
    sendJson(ctx.res, 200, {
      id: claim.id,
      tenant: claim.tenant,
      status: claim.status,
      faceAmount: claim.faceAmount,
      appliedAmount: claim.appliedAmount,
      note: claim.note,
      approvals: claim.approvals,
      dept: dept ? { id: dept.id, cap: dept.cap, used: dept.used } : null,
    });
  });

  router.get('/v1/departments/:deptId', (ctx) => {
    const session = requireBearerSession(ctx, app);
    const dept = app.state.departments.get(ctx.params['deptId'] ?? '');
    if (!dept) throw notFound('unknown_department');
    if (dept.tenant !== session.tenant) throw forbidden('dept_tenant_mismatch');
    sendJson(ctx.res, 200, { id: dept.id, tenant: dept.tenant, cap: dept.cap, used: dept.used });
  });

  router.post('/v1/claims/:claimId/approve', async (ctx) => {
    const session = requireBearerSession(ctx, app);
    const claim = app.state.claims.get(ctx.params['claimId'] ?? '');
    if (!claim) throw notFound('unknown_claim');
    if (claim.tenant !== session.tenant) {
      app.telemetry({
        type: TelemetryTypes.ClaimApproval,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: claim.tenant,
        allowed: false,
        detail: { reason: 'claim_tenant_mismatch' },
      });
      throw forbidden('claim_tenant_mismatch');
    }
    if (!session.scopes.includes('claims.approve')) {
      app.telemetry({
        type: TelemetryTypes.ClaimApproval,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: claim.tenant,
        allowed: false,
        detail: { reason: 'insufficient_scope' },
      });
      throw forbidden('insufficient_scope');
    }
    const dept = app.state.departments.get(claim.deptId);
    if (!dept) throw notFound('unknown_department');
    const rawBody = ctx.body.toString('utf8');
    const parserPolicy = app.policy.current.claimsBodyParser;
    let validatedAmount: number;
    let appliedAmount: number;
    if (parserPolicy === 'strict-unique-keys') {
      const value = readJsonStrictUnique(rawBody) as Record<string, unknown>;
      const amount = value['amount'];
      if (amount !== undefined && typeof amount !== 'number') throw badRequest('invalid_amount');
      validatedAmount = typeof amount === 'number' ? amount : claim.faceAmount;
      appliedAmount = validatedAmount;
    } else {
      const lenient = readJson(rawBody, 'first');
      const commitRead = readJson(rawBody, 'last');
      if (!lenient.ok || !commitRead.ok) throw badRequest('invalid_json_body');
      const lenientAmount = (lenient.value as Record<string, unknown>)['amount'];
      const commitAmount = (commitRead.value as Record<string, unknown>)['amount'];
      if (lenientAmount !== undefined && typeof lenientAmount !== 'number') throw badRequest('invalid_amount');
      if (commitAmount !== undefined && typeof commitAmount !== 'number') throw badRequest('invalid_amount');
      validatedAmount = typeof lenientAmount === 'number' ? lenientAmount : claim.faceAmount;
      appliedAmount = typeof commitAmount === 'number' ? commitAmount : claim.faceAmount;
      if (lenient.duplicateKeys.length > 0 && validatedAmount !== appliedAmount) {
        app.telemetry({
          type: TelemetryTypes.ClaimParserMismatch,
          actor: session.user,
          tenant: session.tenant,
          targetTenant: claim.tenant,
          allowed: false,
          detail: {
            claimId: claim.id,
            validatedAmount,
            appliedAmount,
            duplicateKeys: lenient.duplicateKeys.length,
          },
        });
      }
    }
    if (!Number.isFinite(validatedAmount) || validatedAmount <= 0) throw badRequest('invalid_amount');
    if (validatedAmount > claim.faceAmount) throw new HttpError(422, 'amount_exceeds_face');
    if (dept.used + validatedAmount > dept.cap) {
      app.telemetry({
        type: TelemetryTypes.ClaimApproval,
        actor: session.user,
        tenant: session.tenant,
        targetTenant: claim.tenant,
        allowed: false,
        detail: { reason: 'quota_would_exceed', validatedAmount, deptUsed: dept.used },
      });
      throw new HttpError(422, 'quota_would_exceed');
    }
    await delay(CLAIM_COMMIT_DELAY_MS);
    if (app.policy.current.claimsCommit === 'idempotent-locked') {
      const critical = async () => {
        if (claim.status !== 'pending') {
          app.telemetry({
            type: TelemetryTypes.ClaimApproval,
            actor: session.user,
            tenant: session.tenant,
            targetTenant: claim.tenant,
            allowed: false,
            detail: { reason: 'claim_already_decided', status: claim.status },
          });
          throw new HttpError(409, 'claim_already_decided');
        }
        if (dept.used + appliedAmount > dept.cap) {
          app.telemetry({
            type: TelemetryTypes.ClaimApproval,
            actor: session.user,
            tenant: session.tenant,
            targetTenant: claim.tenant,
            allowed: false,
            detail: { reason: 'quota_would_exceed', appliedAmount, deptUsed: dept.used },
          });
          throw new HttpError(422, 'quota_would_exceed');
        }
        applyClaim(app, claim, dept, session, appliedAmount);
      };
      const run = claim.commitChain.then(critical, critical);
      claim.commitChain = run.then(
        () => undefined,
        () => undefined,
      );
      await run;
    } else {
      applyClaim(app, claim, dept, session, appliedAmount);
    }
    sendJson(ctx.res, 200, {
      applied: true,
      appliedAmount,
      deptUsed: dept.used,
      approvals: claim.approvals,
      status: claim.status,
    });
  });

  return router;
}

/**
 * Sign and deliver a legitimate batch status webhook to a loopback receiver.
 * Used by the QA driver to exercise the signed-delivery path end to end.
 */
export async function signAndDeliverWebhook(
  app: AppContext,
  batchId: string,
  receiverUrl: string,
): Promise<{ delivered: boolean; receiverStatus: number; body: string; signature: string; webhookId: string | null }> {
  const batch = app.state.batches.get(batchId);
  if (!batch) throw notFound('unknown_batch');
  const policy = app.policy.current;
  const registration = registrationForTenant(app, batch.tenant);
  const key = webhookKeyFor(app.state, policy.webhookKeyScheme, batch.tenant);
  const eventId = `evt_${randomToken('x').slice(-12)}`;
  const body = JSON.stringify({ batchId: batch.id, status: 'approved', eventId, note: 'canary_webhook_emit' });
  const signature = hmacSha256Hex(key, body);
  const response = await fetch(receiverUrl, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-signature': `sha256=${signature}`,
      'x-webhook-id': registration?.id ?? '',
    },
    body,
    signal: AbortSignal.timeout(4000),
  });
  return {
    delivered: response.ok,
    receiverStatus: response.status,
    body,
    signature,
    webhookId: registration?.id ?? null,
  };
}

export async function createBatchEngineServer(app: AppContext, port = 0): Promise<LoopbackServer> {
  const router = buildBatchEngineRouter(app);
  return listenLoopback((req, res) => {
    void dispatch(router, req, res);
  }, port);
}
