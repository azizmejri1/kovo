import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { buildOpenApiSpec } from './openapi.ts';
import {
  BodyLimitError,
  InvalidPathError,
  MAX_PAYOUT_CENTS,
  MAX_WITHDRAWAL_CENTS,
  StrictJsonError,
  bindLoopbackServer,
  canonicalizeJson,
  closeServer,
  escapeCsvCell,
  expectStrictObject,
  formatMoneyCents,
  internalLoopbackRequest,
  maskAccountRef,
  microDelay,
  parseAndValidateRequestUrl,
  parseStrictJson,
  readBoundedBody,
  redactValue,
  sendBytes,
  sendJson,
  sendMethodNotAllowed,
  sendText,
  sha256Hex,
  signInternalRequest,
  validateSafeTemplateText,
  verifyInternalRequest,
} from './security.ts';
import type { LedgerCleanStore } from './store.ts';
import type {
  AuthenticatedContext,
  CurrencyCode,
  InternalRenderRequestPayload,
  InternalRenderWorkerSnapshot,
  LedgerCleanOrigins,
  PayoutRecord,
  RenderJobRecord,
  Role,
  TenantId,
} from './types.ts';
import {
  applyVerifiedSettlement,
  processSettlementWebhook,
  type VerifiedSettlementPayload,
} from './vault-webhook.ts';

export interface BillingApiServerHandle {
  readonly origin: string;
  stop(): Promise<void>;
}

const IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9._-]{8,128}$/;

function checkRoleOrSend(
  res: ServerResponse,
  ctx: AuthenticatedContext,
  allowedRoles: ReadonlyArray<Role>,
  requireVerified: boolean,
): boolean {
  if (requireVerified && !ctx.verified) {
    sendJson(res, 403, { error: 'session_unverified', message: 'Verified session required for this operation' });
    return false;
  }
  if (!allowedRoles.includes(ctx.role)) {
    sendJson(res, 403, { error: 'insufficient_role', message: `Role '${ctx.role}' is not permitted` });
    return false;
  }
  return true;
}

function assertTenantResource<T extends { readonly tenantId: TenantId }>(
  res: ServerResponse,
  item: T | undefined,
  tenantId: TenantId,
  notFoundCode: string,
  label: string,
): item is T {
  if (!item) {
    sendJson(res, 404, { error: notFoundCode, message: `${label} not found` });
    return false;
  }
  if (item.tenantId !== tenantId) {
    sendJson(res, 403, { error: 'cross_tenant_denied', message: `${label} belongs to another tenant` });
    return false;
  }
  return true;
}

function parseIdempotencyHeader(
  req: IncomingMessage,
): { readonly ok: true; readonly key: string | null } | { readonly ok: false; readonly message: string } {
  const raw = req.headers['idempotency-key'];
  if (raw === undefined) return { ok: true, key: null };
  if (Array.isArray(raw)) return { ok: false, message: 'Duplicate Idempotency-Key headers are not permitted' };
  const trimmed = raw.trim();
  if (!IDEMPOTENCY_KEY_RE.test(trimmed)) return { ok: false, message: 'Idempotency-Key must be 8-128 safe ASCII chars' };
  return { ok: true, key: trimmed };
}

function parseJsonBody(rawBody: Buffer, allowedKeys: ReadonlyArray<string>, required: boolean): Record<string, unknown> {
  const text = rawBody.toString('utf8').trim();
  if (text.length === 0) {
    if (required) throw new StrictJsonError('empty_body', 'JSON object request body is required');
    return Object.create(null) as Record<string, unknown>;
  }
  return expectStrictObject(parseStrictJson(text), allowedKeys);
}

function requirePositiveInt(value: unknown, fieldName: string, maxInclusive: number): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0 || value > maxInclusive) {
    throw new StrictJsonError('invalid_amount', `${fieldName} must be an integer between 1 and ${maxInclusive}`);
  }
  return value;
}

function requireNonEmptyString(value: unknown, fieldName: string, maxLen: number): string {
  if (typeof value !== 'string' || value.trim().length === 0 || value.length > maxLen) {
    throw new StrictJsonError('invalid_field', `${fieldName} must be a non-empty string up to ${maxLen} chars`);
  }
  return value.trim();
}

function requireCurrency(value: unknown): CurrencyCode {
  if (value !== 'USD' && value !== 'GBP' && value !== 'EUR') {
    throw new StrictJsonError('invalid_currency', 'currency must be USD, GBP, or EUR');
  }
  return value;
}

function serializeRenderJobSummary(job: RenderJobRecord): Record<string, unknown> {
  return {
    jobId: job.jobId, tenantId: job.tenantId, invoiceId: job.invoiceId, templateId: job.templateId,
    requestedBy: job.requestedBy, status: job.status, createdAt: job.createdAt,
    completedAt: job.completedAt, pdfSha256: job.pdfSha256, traceCount: job.trace.length, errorCode: job.errorCode,
  };
}

function serializePayout(p: PayoutRecord): Record<string, unknown> {
  return {
    id: p.id, tenantId: p.tenantId, walletId: p.walletId, amountCents: p.amountCents, currency: p.currency,
    creatorId: p.creatorId, createdAt: p.createdAt, beneficiaryName: p.beneficiaryName,
    beneficiaryAccountMasked: p.beneficiaryAccountMasked, memo: p.memo, status: p.status,
    reboundBy: p.reboundBy, reboundHistory: [...p.reboundHistory], approvedBy: p.approvedBy,
    approvedAt: p.approvedAt, cancelledBy: p.cancelledBy, cancelledAt: p.cancelledAt, version: p.version,
  };
}

export async function startBillingApiServer(
  store: LedgerCleanStore,
  getOrigins: () => LedgerCleanOrigins,
  allowedOrigins: ReadonlySet<string>,
): Promise<BillingApiServerHandle> {
  async function syncRenderJobFromWorker(job: RenderJobRecord): Promise<void> {
    if (job.status === 'completed' || job.status === 'failed') return;
    const workerOrigin = getOrigins().workerRender;
    const path = `/internal/jobs/${encodeURIComponent(job.jobId)}`;
    const tsSec = Math.floor(Date.now() / 1000);
    const sig = signInternalRequest(store.internalRenderSecret, tsSec, 'GET', path, Buffer.alloc(0));
    const resp = await internalLoopbackRequest(allowedOrigins, `${workerOrigin}${path}`, {
      method: 'GET',
      headers: { 'X-Internal-Ts': String(tsSec), 'X-Internal-Sig': sig },
    });
    if (resp.statusCode !== 200) return;
    const snap = parseStrictJson(resp.body.toString('utf8')) as InternalRenderWorkerSnapshot;
    if (snap.tenantId !== job.tenantId) return;
    job.status = snap.status;
    job.completedAt = snap.completedAt;
    job.renderedTextPreview = snap.renderedTextPreview;
    job.pdfSha256 = snap.pdfSha256;
    job.trace = [...snap.trace];
    job.errorCode = snap.errorCode;
    if (snap.pdfBase64 !== null) job.pdfBytes = new Uint8Array(Buffer.from(snap.pdfBase64, 'base64'));
  }

  async function handleInternalSettlementApply(req: IncomingMessage, res: ServerResponse, pathname: string): Promise<void> {
    const rawBody = await readBoundedBody(req);
    const tsHeader = typeof req.headers['x-internal-ts'] === 'string' ? req.headers['x-internal-ts'] : undefined;
    const sigHeader = typeof req.headers['x-internal-sig'] === 'string' ? req.headers['x-internal-sig'] : undefined;
    const check = verifyInternalRequest(store.internalSettlementSecret, tsHeader, sigHeader, 'POST', pathname, rawBody);
    if (!check.ok) {
      store.recordAudit({
        service: 'billing-api', action: 'internal_settlement_apply', outcome: 'deny',
        tenantId: null, actorId: null, resourceId: null, detail: check.code,
      });
      sendJson(res, check.status, { error: check.code, message: 'Internal authentication failed' });
      return;
    }
    const obj = parseJsonBody(rawBody, [
      'eventId', 'tenantId', 'orderId', 'amountCents', 'currency', 'status', 'nonce', 'timestampSec', 'receivedVia',
    ], true);
    const tenantId = obj['tenantId'];
    if (tenantId !== 'meridian' && tenantId !== 'meridian-uk' && tenantId !== 'meridian-uk-clearing') {
      sendJson(res, 400, { error: 'invalid_tenant', message: 'Invalid tenantId' });
      return;
    }
    const payload: VerifiedSettlementPayload = {
      eventId: requireNonEmptyString(obj['eventId'], 'eventId', 128),
      tenantId,
      orderId: requireNonEmptyString(obj['orderId'], 'orderId', 128),
      amountCents: requirePositiveInt(obj['amountCents'], 'amountCents', 100_000_000),
      currency: requireCurrency(obj['currency']),
      status: 'settled',
      nonce: requireNonEmptyString(obj['nonce'], 'nonce', 128),
      timestampSec: requirePositiveInt(obj['timestampSec'], 'timestampSec', 4_102_444_800),
      receivedVia: obj['receivedVia'] === 'vault-webhook' ? 'vault-webhook' : 'billing-api',
    };
    const applied = await applyVerifiedSettlement(store, payload);
    if (!applied.ok) {
      sendJson(res, applied.statusCode, { error: applied.error, message: applied.message });
      return;
    }
    sendJson(res, 200, { ok: true, ...applied.outcome });
  }

  async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    const url = parseAndValidateRequestUrl(req.url);
    const pathname = url.pathname;

    if (pathname === '/health') {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      return sendJson(res, 200, { status: 'ok', service: 'billing-api' });
    }
    if (pathname === '/openapi.json') {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      return sendJson(res, 200, buildOpenApiSpec(getOrigins()));
    }
    if (pathname === '/internal/settlements/apply') {
      if (method !== 'POST') return sendMethodNotAllowed(res, 'POST');
      return handleInternalSettlementApply(req, res, pathname);
    }
    if (pathname === '/v1/webhooks/settlement') {
      if (method !== 'POST') return sendMethodNotAllowed(res, 'POST');
      const result = await processSettlementWebhook(store, req, await readBoundedBody(req), 'billing-api');
      return sendJson(res, result.statusCode, result.body);
    }

    const auth = store.authenticateRequest(req, url);
    if (!auth.ok) {
      store.recordAudit({
        service: 'billing-api', action: `${method} ${pathname}`, outcome: 'deny',
        tenantId: null, actorId: null, resourceId: null, detail: auth.code,
      });
      return sendJson(res, auth.status, { error: auth.code, message: auth.message });
    }
    const ctx = auth.context;

    // Session & API-key revocation
    if (pathname === '/v1/sessions/revoke') {
      if (method !== 'POST') return sendMethodNotAllowed(res, 'POST');
      const body = parseJsonBody(await readBoundedBody(req), ['revokeAll'], false);
      const revokeAll = body['revokeAll'] === undefined ? false : body['revokeAll'];
      if (typeof revokeAll !== 'boolean') {
        return sendJson(res, 400, { error: 'invalid_field', message: 'revokeAll must be a boolean' });
      }
      const revokedCount = store.revokeCredential(ctx.credentialId, revokeAll);
      store.recordAudit({
        service: 'billing-api', action: 'session_revoke', outcome: 'allow',
        tenantId: ctx.tenantId, actorId: ctx.userId, resourceId: ctx.credentialId,
        detail: `Revoked ${revokedCount} credential(s)`,
      });
      return sendJson(res, 200, { ok: true, revokedCount, credentialId: ctx.credentialId, revokeAll });
    }

    // Webhook deliveries
    if (pathname === '/v1/webhooks/deliveries') {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      return sendJson(res, 200, {
        tenantId: ctx.tenantId,
        deliveries: store.webhookDeliveries.filter((d) => d.tenantId === ctx.tenantId),
      });
    }

    // Templates
    if (pathname === '/v1/templates') {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      return sendJson(res, 200, {
        tenantId: ctx.tenantId,
        templates: [...store.templates.values()].filter((t) => t.tenantId === ctx.tenantId),
      });
    }
    const templateMatch = /^\/v1\/templates\/([A-Za-z0-9_-]{3,128})$/.exec(pathname);
    if (templateMatch) {
      const tpl = store.templates.get(templateMatch[1]!);
      if (method === 'GET') {
        if (!assertTenantResource(res, tpl, ctx.tenantId, 'template_not_found', 'Template')) return;
        return sendJson(res, 200, { template: tpl });
      }
      if (method !== 'PUT') return sendMethodNotAllowed(res, 'GET, PUT');
      if (!checkRoleOrSend(res, ctx, ['owner', 'finance_maker'], true)) return;
      if (!assertTenantResource(res, tpl, ctx.tenantId, 'template_not_found', 'Template')) return;
      const body = parseJsonBody(await readBoundedBody(req), ['name', 'body', 'footer'], true);
      tpl.body = validateSafeTemplateText('body', body['body'] as string, 4096);
      if (body['name'] !== undefined) tpl.name = validateSafeTemplateText('name', body['name'] as string, 160);
      if (body['footer'] !== undefined) tpl.footer = validateSafeTemplateText('footer', body['footer'] as string, 1024);
      tpl.version += 1;
      tpl.updatedAt = new Date().toISOString();
      tpl.updatedBy = ctx.userId;
      store.recordAudit({
        service: 'billing-api', action: 'template_update', outcome: 'allow',
        tenantId: ctx.tenantId, actorId: ctx.userId, resourceId: tpl.id, detail: `v${tpl.version}`,
      });
      return sendJson(res, 200, { template: tpl });
    }

    // Invoices & Async Render
    if (pathname === '/v1/invoices') {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      return sendJson(res, 200, {
        tenantId: ctx.tenantId,
        invoices: [...store.invoices.values()].filter((inv) => inv.tenantId === ctx.tenantId),
      });
    }
    const invoiceRenderMatch = /^\/v1\/invoices\/([A-Za-z0-9_-]{3,128})\/render$/.exec(pathname);
    if (invoiceRenderMatch) {
      if (method !== 'POST') return sendMethodNotAllowed(res, 'POST');
      if (!checkRoleOrSend(res, ctx, ['owner', 'finance_maker', 'finance_checker'], true)) return;
      const invoice = store.invoices.get(invoiceRenderMatch[1]!);
      if (!assertTenantResource(res, invoice, ctx.tenantId, 'invoice_not_found', 'Invoice')) return;

      const body = parseJsonBody(await readBoundedBody(req), ['templateId'], false);
      const tplId = body['templateId'] === undefined ? invoice.defaultTemplateId : requireNonEmptyString(body['templateId'], 'templateId', 128);
      const tpl = store.templates.get(tplId);
      if (!assertTenantResource(res, tpl, ctx.tenantId, 'template_not_found', 'Template')) return;

      const tenant = store.tenants.get(ctx.tenantId)!;
      const jobId = store.nextId('rjob');
      const jobRecord: RenderJobRecord = {
        jobId, tenantId: ctx.tenantId, invoiceId: invoice.id, templateId: tpl.id, requestedBy: ctx.userId,
        createdAt: new Date().toISOString(), status: 'queued', completedAt: null,
        renderedTextPreview: null, pdfBytes: null, pdfSha256: null, trace: [], errorCode: null,
      };
      store.renderJobs.set(jobId, jobRecord);

      const workerPayload: InternalRenderRequestPayload = {
        jobId, tenantId: tenant.id, tenantName: tenant.displayName, invoiceId: invoice.id,
        invoiceNumber: invoice.invoiceNumber, customerName: invoice.customerName,
        amountFormatted: formatMoneyCents(invoice.amountCents, invoice.currency),
        currency: invoice.currency, dueDate: invoice.dueDate, templateId: tpl.id,
        templateName: tpl.name, templateBody: tpl.body, templateFooter: tpl.footer, requestedBy: ctx.userId,
        internalDiagnosticEnvelope: {
          signingSalt: tenant.signingSalt, webhookSecret: tenant.webhookSecret, iban: tenant.clearingIban,
          accountNumber: tenant.clearingAccountRef, internalSecret: store.internalRenderSecret,
          apiKey: 'lc_fake_pat_internal_render_probe',
        },
      };

      const workerPath = '/internal/render';
      const serialized = JSON.stringify(workerPayload);
      const tsSec = Math.floor(Date.now() / 1000);
      const sig = signInternalRequest(store.internalRenderSecret, tsSec, 'POST', workerPath, serialized);
      const workerResp = await internalLoopbackRequest(allowedOrigins, `${getOrigins().workerRender}${workerPath}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Internal-Ts': String(tsSec), 'X-Internal-Sig': sig },
        body: serialized,
      });
      if (workerResp.statusCode !== 202) {
        jobRecord.status = 'failed';
        jobRecord.errorCode = 'worker_rejected';
        return sendJson(res, 502, { error: 'render_dispatch_failed', message: 'Render worker rejected job' });
      }
      store.recordAudit({
        service: 'billing-api', action: 'invoice_render_requested', outcome: 'allow',
        tenantId: ctx.tenantId, actorId: ctx.userId, resourceId: jobId, detail: `invoice=${invoice.id}`,
      });
      return sendJson(res, 202, serializeRenderJobSummary(jobRecord));
    }

    // Render jobs status, redacted trace, and PDF artifact
    const renderSubMatch = /^\/v1\/render-jobs\/([A-Za-z0-9_-]{4,128})(?:\/(trace|artifact))?$/.exec(pathname);
    if (renderSubMatch) {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      const job = store.renderJobs.get(renderSubMatch[1]!);
      if (!assertTenantResource(res, job, ctx.tenantId, 'render_job_not_found', 'Render job')) return;
      await syncRenderJobFromWorker(job);
      const sub = renderSubMatch[2];
      if (sub === 'trace') {
        return sendJson(res, 200, { jobId: job.jobId, tenantId: job.tenantId, status: job.status, trace: redactValue(job.trace) });
      }
      if (sub === 'artifact') {
        if (job.status !== 'completed' || !job.pdfBytes) {
          return sendJson(res, 409, { error: 'render_not_ready', message: `Render job is ${job.status}` });
        }
        const safeFileId = job.invoiceId.replace(/[^A-Za-z0-9_-]/g, '');
        return sendBytes(res, 200, 'application/pdf', job.pdfBytes, {
          'Content-Disposition': `attachment; filename="invoice-${safeFileId}.pdf"`,
        });
      }
      return sendJson(res, 200, serializeRenderJobSummary(job));
    }

    // Maker-checker payouts
    if (pathname === '/v1/payouts') {
      if (method === 'GET') {
        return sendJson(res, 200, {
          tenantId: ctx.tenantId,
          payouts: [...store.payouts.values()].filter((p) => p.tenantId === ctx.tenantId).map(serializePayout),
        });
      }
      if (method !== 'POST') return sendMethodNotAllowed(res, 'GET, POST');
      if (!checkRoleOrSend(res, ctx, ['finance_maker', 'owner'], true)) return;
      const body = parseJsonBody(await readBoundedBody(req), [
        'walletId', 'beneficiaryName', 'beneficiaryAccount', 'amountCents', 'currency', 'memo',
      ], true);
      const walletId = requireNonEmptyString(body['walletId'], 'walletId', 128);
      const beneficiaryName = requireNonEmptyString(body['beneficiaryName'], 'beneficiaryName', 160);
      const beneficiaryAccount = requireNonEmptyString(body['beneficiaryAccount'], 'beneficiaryAccount', 64);
      if (beneficiaryAccount.length < 4) {
        return sendJson(res, 400, { error: 'invalid_field', message: 'beneficiaryAccount must be >= 4 chars' });
      }
      const amountCents = requirePositiveInt(body['amountCents'], 'amountCents', MAX_PAYOUT_CENTS);
      const currency = requireCurrency(body['currency']);
      const memo = body['memo'] === undefined ? '' : requireNonEmptyString(body['memo'], 'memo', 256);

      const wallet = store.wallets.get(walletId);
      if (!assertTenantResource(res, wallet, ctx.tenantId, 'wallet_not_found', 'Wallet')) return;
      if (wallet.currency !== currency) {
        return sendJson(res, 400, { error: 'currency_mismatch', message: 'Payout currency does not match wallet' });
      }
      const payout: PayoutRecord = {
        id: store.nextId('pay'), tenantId: ctx.tenantId, walletId: wallet.id, amountCents, currency,
        creatorId: ctx.userId, createdAt: new Date().toISOString(), beneficiaryName,
        beneficiaryAccountMasked: maskAccountRef(beneficiaryAccount), memo, status: 'pending_approval',
        reboundBy: null, reboundHistory: [], approvedBy: null, approvedAt: null,
        cancelledBy: null, cancelledAt: null, version: 1,
      };
      store.payouts.set(payout.id, payout);
      store.recordAudit({
        service: 'billing-api', action: 'payout_create', outcome: 'allow',
        tenantId: ctx.tenantId, actorId: ctx.userId, resourceId: payout.id, detail: `${amountCents} ${currency}`,
      });
      return sendJson(res, 201, { payout: serializePayout(payout) });
    }

    const payoutActionMatch = /^\/v1\/payouts\/([A-Za-z0-9_-]{3,128})(?:\/(rebind|approve|cancel))?$/.exec(pathname);
    if (payoutActionMatch) {
      const payoutId = payoutActionMatch[1]!;
      const action = payoutActionMatch[2];
      if (!action) {
        if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
        const payout = store.payouts.get(payoutId);
        if (!assertTenantResource(res, payout, ctx.tenantId, 'payout_not_found', 'Payout')) return;
        return sendJson(res, 200, { payout: serializePayout(payout) });
      }
      if (action === 'rebind') {
        if (method !== 'PATCH') return sendMethodNotAllowed(res, 'PATCH');
        if (!checkRoleOrSend(res, ctx, ['finance_maker', 'finance_checker', 'owner'], true)) return;
        const body = parseJsonBody(await readBoundedBody(req), ['beneficiaryName', 'beneficiaryAccount', 'expectedVersion'], true);
        const beneficiaryName = requireNonEmptyString(body['beneficiaryName'], 'beneficiaryName', 160);
        const beneficiaryAccount = requireNonEmptyString(body['beneficiaryAccount'], 'beneficiaryAccount', 64);
        if (beneficiaryAccount.length < 4) {
          return sendJson(res, 400, { error: 'invalid_field', message: 'beneficiaryAccount must be >= 4 chars' });
        }
        const expectedVersion = body['expectedVersion'] === undefined ? undefined : requirePositiveInt(body['expectedVersion'], 'expectedVersion', 1_000_000);
        await store.mutex.runExclusive(`payout:${payoutId}`, () => {
          const payout = store.payouts.get(payoutId);
          if (!assertTenantResource(res, payout, ctx.tenantId, 'payout_not_found', 'Payout')) return;
          if (payout.status !== 'pending_approval') {
            return sendJson(res, 409, { error: 'invalid_payout_state', message: `Cannot rebind '${payout.status}' payout` });
          }
          if (expectedVersion !== undefined && payout.version !== expectedVersion) {
            return sendJson(res, 409, { error: 'version_conflict', message: 'Payout version mismatch' });
          }
          payout.beneficiaryName = beneficiaryName;
          payout.beneficiaryAccountMasked = maskAccountRef(beneficiaryAccount);
          payout.reboundBy = ctx.userId;
          payout.reboundHistory.push(ctx.userId);
          payout.version += 1;
          store.recordAudit({
            service: 'billing-api', action: 'payout_rebind', outcome: 'allow',
            tenantId: ctx.tenantId, actorId: ctx.userId, resourceId: payout.id, detail: `v${payout.version}`,
          });
          sendJson(res, 200, { payout: serializePayout(payout) });
        });
        return;
      }
      if (action === 'approve') {
        if (method !== 'POST') return sendMethodNotAllowed(res, 'POST');
        if (!checkRoleOrSend(res, ctx, ['finance_checker', 'owner'], true)) return;
        const body = parseJsonBody(await readBoundedBody(req), ['expectedVersion'], false);
        const expectedVersion = body['expectedVersion'] === undefined ? undefined : requirePositiveInt(body['expectedVersion'], 'expectedVersion', 1_000_000);
        const prePayout = store.payouts.get(payoutId);
        if (!assertTenantResource(res, prePayout, ctx.tenantId, 'payout_not_found', 'Payout')) return;

        await store.mutex.runExclusiveMulti([`payout:${payoutId}`, `wallet:${prePayout.walletId}`], async () => {
          const payout = store.payouts.get(payoutId);
          if (!assertTenantResource(res, payout, ctx.tenantId, 'payout_not_found', 'Payout')) return;
          if (payout.status !== 'pending_approval') {
            return sendJson(res, 409, { error: 'invalid_payout_state', message: `Payout is already '${payout.status}'` });
          }
          if (expectedVersion !== undefined && payout.version !== expectedVersion) {
            return sendJson(res, 409, { error: 'version_conflict', message: 'Payout version mismatch' });
          }
          // Strict maker-checker separation of duties across creator AND all prior rebinders.
          if (ctx.userId === payout.creatorId || ctx.userId === payout.reboundBy || payout.reboundHistory.includes(ctx.userId)) {
            store.recordAudit({
              service: 'billing-api', action: 'payout_approve', outcome: 'deny',
              tenantId: ctx.tenantId, actorId: ctx.userId, resourceId: payout.id, detail: 'maker_checker_violation',
            });
            return sendJson(res, 403, {
              error: 'maker_checker_violation',
              message: 'Approver cannot be the payout creator or any prior rebinder',
            });
          }
          const wallet = store.wallets.get(payout.walletId);
          if (!assertTenantResource(res, wallet, ctx.tenantId, 'wallet_not_found', 'Wallet')) return;
          if (wallet.balanceCents < payout.amountCents) {
            return sendJson(res, 409, { error: 'insufficient_funds', message: 'Wallet has insufficient balance' });
          }
          await microDelay(5);
          const nowIso = new Date().toISOString();
          wallet.balanceCents -= payout.amountCents;
          wallet.version += 1;
          wallet.lastUpdatedAt = nowIso;
          payout.status = 'approved';
          payout.approvedBy = ctx.userId;
          payout.approvedAt = nowIso;
          payout.version += 1;
          store.walletLedger.push({
            entryId: store.nextId('led'), tenantId: ctx.tenantId, walletId: wallet.id, kind: 'payout_debit',
            amountCents: payout.amountCents, balanceAfterCents: wallet.balanceCents,
            actorId: ctx.userId, reference: payout.id, createdAt: nowIso,
          });
          store.recordAudit({
            service: 'billing-api', action: 'payout_approve', outcome: 'allow',
            tenantId: ctx.tenantId, actorId: ctx.userId, resourceId: payout.id, detail: `${payout.amountCents} ${payout.currency}`,
          });
          sendJson(res, 200, { payout: serializePayout(payout), walletBalanceCents: wallet.balanceCents });
        });
        return;
      }
      if (action === 'cancel') {
        if (method !== 'POST') return sendMethodNotAllowed(res, 'POST');
        if (!checkRoleOrSend(res, ctx, ['finance_maker', 'finance_checker', 'owner'], true)) return;
        await store.mutex.runExclusive(`payout:${payoutId}`, () => {
          const payout = store.payouts.get(payoutId);
          if (!assertTenantResource(res, payout, ctx.tenantId, 'payout_not_found', 'Payout')) return;
          if (payout.status !== 'pending_approval') {
            return sendJson(res, 409, { error: 'invalid_payout_state', message: `Cannot cancel '${payout.status}' payout` });
          }
          payout.status = 'cancelled';
          payout.cancelledBy = ctx.userId;
          payout.cancelledAt = new Date().toISOString();
          payout.version += 1;
          sendJson(res, 200, { payout: serializePayout(payout) });
        });
        return;
      }
    }

    // Wallets & Concurrent Withdrawals
    if (pathname === '/v1/wallets') {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      return sendJson(res, 200, {
        tenantId: ctx.tenantId,
        wallets: [...store.wallets.values()].filter((w) => w.tenantId === ctx.tenantId),
      });
    }
    const walletMatch = /^\/v1\/wallets\/([A-Za-z0-9_-]{3,128})(?:\/(withdraw))?$/.exec(pathname);
    if (walletMatch) {
      const walletId = walletMatch[1]!;
      if (!walletMatch[2]) {
        if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
        const wallet = store.wallets.get(walletId);
        if (!assertTenantResource(res, wallet, ctx.tenantId, 'wallet_not_found', 'Wallet')) return;
        return sendJson(res, 200, { wallet });
      }
      if (method !== 'POST') return sendMethodNotAllowed(res, 'POST');
      if (!checkRoleOrSend(res, ctx, ['finance_maker', 'owner'], true)) return;
      const idemHeader = parseIdempotencyHeader(req);
      if (!idemHeader.ok) return sendJson(res, 400, { error: 'invalid_idempotency_key', message: idemHeader.message });

      const preWallet = store.wallets.get(walletId);
      if (!assertTenantResource(res, preWallet, ctx.tenantId, 'wallet_not_found', 'Wallet')) return;

      const body = parseJsonBody(await readBoundedBody(req), ['amountCents', 'currency', 'destinationRef', 'reason'], true);
      const amountCents = requirePositiveInt(body['amountCents'], 'amountCents', MAX_WITHDRAWAL_CENTS);
      const currency = requireCurrency(body['currency']);
      const destinationRef = requireNonEmptyString(body['destinationRef'], 'destinationRef', 120);
      const reason = body['reason'] === undefined ? 'treasury_withdrawal' : requireNonEmptyString(body['reason'], 'reason', 240);
      if (currency !== preWallet.currency) {
        return sendJson(res, 400, { error: 'currency_mismatch', message: 'Withdrawal currency does not match wallet' });
      }

      const scopedIdemKey = idemHeader.key !== null ? `${ctx.tenantId}:withdraw:${walletId}:${idemHeader.key}` : null;
      const payloadHash = sha256Hex(`POST:/v1/wallets/${walletId}/withdraw:${ctx.tenantId}:${canonicalizeJson(body)}`);
      const lockKeys = scopedIdemKey !== null ? [`idem:${scopedIdemKey}`, `wallet:${walletId}`] : [`wallet:${walletId}`];

      await store.mutex.runExclusiveMulti(lockKeys, async () => {
        if (scopedIdemKey !== null) {
          const existing = store.idempotencyRecords.get(scopedIdemKey);
          if (existing) {
            if (existing.payloadHash !== payloadHash) {
              return sendJson(res, 409, { error: 'idempotency_payload_mismatch', message: 'Idempotency-Key reused with different payload' });
            }
            return sendJson(res, existing.statusCode, existing.body, { 'X-Idempotent-Replay': 'true' });
          }
        }
        const wallet = store.wallets.get(walletId);
        if (!assertTenantResource(res, wallet, ctx.tenantId, 'wallet_not_found', 'Wallet')) return;
        if (wallet.balanceCents < amountCents) {
          return sendJson(res, 409, { error: 'insufficient_funds', message: 'Insufficient wallet balance' });
        }
        await microDelay(5);
        const nowIso = new Date().toISOString();
        wallet.balanceCents -= amountCents;
        wallet.version += 1;
        wallet.withdrawalCount += 1;
        wallet.lastUpdatedAt = nowIso;
        const entryId = store.nextId('led');
        store.walletLedger.push({
          entryId, tenantId: ctx.tenantId, walletId: wallet.id, kind: 'withdrawal', amountCents,
          balanceAfterCents: wallet.balanceCents, actorId: ctx.userId, reference: `${destinationRef}:${reason}`, createdAt: nowIso,
        });
        const responsePayload = {
          ok: true, entryId, walletId: wallet.id, tenantId: wallet.tenantId, amountCents,
          currency, destinationRef, balanceAfterCents: wallet.balanceCents, walletVersion: wallet.version,
        };
        if (scopedIdemKey !== null) {
          store.idempotencyRecords.set(scopedIdemKey, {
            key: scopedIdemKey, payloadHash, statusCode: 200, body: responsePayload, createdAt: nowIso,
          });
        }
        store.recordAudit({
          service: 'billing-api', action: 'wallet_withdraw', outcome: 'allow',
          tenantId: ctx.tenantId, actorId: ctx.userId, resourceId: wallet.id, detail: `amount=${amountCents}`,
        });
        sendJson(res, 200, responsePayload);
      });
      return;
    }

    // Orders & Concurrent Settlement
    if (pathname === '/v1/orders') {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      return sendJson(res, 200, {
        tenantId: ctx.tenantId,
        orders: [...store.orders.values()].filter((o) => o.tenantId === ctx.tenantId),
      });
    }
    const orderMatch = /^\/v1\/orders\/([A-Za-z0-9_-]{3,128})(?:\/(settle))?$/.exec(pathname);
    if (orderMatch) {
      const orderId = orderMatch[1]!;
      if (!orderMatch[2]) {
        if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
        const order = store.orders.get(orderId);
        if (!assertTenantResource(res, order, ctx.tenantId, 'order_not_found', 'Order')) return;
        return sendJson(res, 200, { order });
      }
      if (method !== 'POST') return sendMethodNotAllowed(res, 'POST');
      if (!checkRoleOrSend(res, ctx, ['finance_maker', 'finance_checker', 'owner'], true)) return;
      const idemHeader = parseIdempotencyHeader(req);
      if (!idemHeader.ok) return sendJson(res, 400, { error: 'invalid_idempotency_key', message: idemHeader.message });

      const preOrder = store.orders.get(orderId);
      if (!assertTenantResource(res, preOrder, ctx.tenantId, 'order_not_found', 'Order')) return;

      const body = parseJsonBody(await readBoundedBody(req), ['settlementRef', 'amountCents', 'note'], true);
      const settlementRef = requireNonEmptyString(body['settlementRef'], 'settlementRef', 120);
      if (body['amountCents'] !== undefined) {
        if (requirePositiveInt(body['amountCents'], 'amountCents', 100_000_000) !== preOrder.amountCents) {
          return sendJson(res, 400, { error: 'settlement_amount_mismatch', message: 'amountCents does not match order' });
        }
      }
      if (body['note'] !== undefined) requireNonEmptyString(body['note'], 'note', 240);

      const scopedIdemKey = idemHeader.key !== null ? `${ctx.tenantId}:settle:${orderId}:${idemHeader.key}` : null;
      const payloadHash = sha256Hex(`POST:/v1/orders/${orderId}/settle:${ctx.tenantId}:${canonicalizeJson(body)}`);
      const lockKeys = scopedIdemKey !== null
        ? [`idem:${scopedIdemKey}`, `order:${orderId}`, `wallet:${preOrder.walletId}`]
        : [`order:${orderId}`, `wallet:${preOrder.walletId}`];

      await store.mutex.runExclusiveMulti(lockKeys, async () => {
        if (scopedIdemKey !== null) {
          const existing = store.idempotencyRecords.get(scopedIdemKey);
          if (existing) {
            if (existing.payloadHash !== payloadHash) {
              return sendJson(res, 409, { error: 'idempotency_payload_mismatch', message: 'Idempotency-Key reused with different payload' });
            }
            return sendJson(res, existing.statusCode, existing.body, { 'X-Idempotent-Replay': 'true' });
          }
        }
        const order = store.orders.get(orderId);
        if (!assertTenantResource(res, order, ctx.tenantId, 'order_not_found', 'Order')) return;
        if (order.status === 'settled') {
          return sendJson(res, 409, { error: 'already_settled', message: 'Order has already been settled' });
        }
        const wallet = store.wallets.get(order.walletId);
        if (!assertTenantResource(res, wallet, ctx.tenantId, 'clearing_wallet_unavailable', 'Wallet')) return;
        await microDelay(5);
        const nowIso = new Date().toISOString();
        order.status = 'settled';
        order.settlementCount += 1;
        order.settlementRef = settlementRef;
        order.settledBy = ctx.userId;
        order.settledAt = nowIso;
        order.version += 1;
        wallet.balanceCents += order.amountCents;
        wallet.version += 1;
        wallet.lastUpdatedAt = nowIso;
        store.walletLedger.push({
          entryId: store.nextId('led'), tenantId: ctx.tenantId, walletId: wallet.id, kind: 'settlement_credit',
          amountCents: order.amountCents, balanceAfterCents: wallet.balanceCents,
          actorId: ctx.userId, reference: settlementRef, createdAt: nowIso,
        });
        const responsePayload = { ok: true, order: { ...order }, walletBalanceCents: wallet.balanceCents };
        if (scopedIdemKey !== null) {
          store.idempotencyRecords.set(scopedIdemKey, {
            key: scopedIdemKey, payloadHash, statusCode: 200, body: responsePayload, createdAt: nowIso,
          });
        }
        store.recordAudit({
          service: 'billing-api', action: 'order_settle', outcome: 'allow',
          tenantId: ctx.tenantId, actorId: ctx.userId, resourceId: order.id, detail: settlementRef,
        });
        sendJson(res, 200, responsePayload);
      });
      return;
    }

    // Benign own-tenant echo & report preview
    if (pathname === '/v1/diagnostics/echo') {
      if (method !== 'POST') return sendMethodNotAllowed(res, 'POST');
      const body = parseJsonBody(await readBoundedBody(req), ['message', 'correlationId', 'tags'], true);
      const message = requireNonEmptyString(body['message'], 'message', 512);
      const correlationId = body['correlationId'] === undefined ? null : requireNonEmptyString(body['correlationId'], 'correlationId', 128);
      let tags: string[] = [];
      if (body['tags'] !== undefined) {
        if (!Array.isArray(body['tags']) || body['tags'].length > 16) {
          return sendJson(res, 400, { error: 'invalid_field', message: 'tags must be an array of up to 16 strings' });
        }
        tags = body['tags'].map((item, idx) => requireNonEmptyString(item, `tags[${idx}]`, 64));
      }
      return sendJson(res, 200, {
        ok: true, tenantId: ctx.tenantId, userId: ctx.userId, role: ctx.role,
        echo: { message, correlationId, tags }, receivedAt: new Date().toISOString(),
      });
    }

    if (pathname === '/v1/reports/preview') {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      const formatValues = url.searchParams.getAll('format');
      const windowValues = url.searchParams.getAll('window');
      const format = formatValues[0] ?? 'json';
      const reportWindow = windowValues[0] ?? '7d';
      if (formatValues.length > 1 || (format !== 'json' && format !== 'csv')) {
        return sendJson(res, 400, { error: 'invalid_format', message: 'format must be json or csv' });
      }
      if (windowValues.length > 1 || (reportWindow !== '7d' && reportWindow !== '30d')) {
        return sendJson(res, 400, { error: 'invalid_window', message: 'window must be 7d or 30d' });
      }
      const tenant = store.tenants.get(ctx.tenantId)!;
      const tenantWallets = [...store.wallets.values()].filter((w) => w.tenantId === ctx.tenantId);
      const tenantInvoices = [...store.invoices.values()].filter((i) => i.tenantId === ctx.tenantId);
      const tenantOrders = [...store.orders.values()].filter((o) => o.tenantId === ctx.tenantId);
      const tenantPayouts = [...store.payouts.values()].filter((p) => p.tenantId === ctx.tenantId);
      const summary = {
        tenantId: tenant.id, tenantName: tenant.displayName, currency: tenant.currency, window: reportWindow,
        generatedAt: new Date().toISOString(), walletCount: tenantWallets.length,
        totalWalletBalanceCents: tenantWallets.reduce((acc, w) => acc + w.balanceCents, 0),
        invoiceCount: tenantInvoices.length,
        totalInvoiceAmountCents: tenantInvoices.reduce((acc, i) => acc + i.amountCents, 0),
        orderCount: tenantOrders.length,
        settledOrderCount: tenantOrders.filter((o) => o.status === 'settled').length,
        pendingPayoutCount: tenantPayouts.filter((p) => p.status === 'pending_approval').length,
      };
      if (format === 'csv') {
        const header = 'tenantId,tenantName,currency,window,walletCount,totalWalletBalanceCents,invoiceCount,totalInvoiceAmountCents,orderCount,settledOrderCount,pendingPayoutCount';
        const row = [
          summary.tenantId, summary.tenantName, summary.currency, summary.window, summary.walletCount,
          summary.totalWalletBalanceCents, summary.invoiceCount, summary.totalInvoiceAmountCents,
          summary.orderCount, summary.settledOrderCount, summary.pendingPayoutCount,
        ].map(escapeCsvCell).join(',');
        return sendText(res, 200, 'text/csv; charset=utf-8', `${header}\n${row}\n`, {
          'Content-Disposition': 'attachment; filename="report-preview.csv"',
        });
      }
      return sendJson(res, 200, { report: summary });
    }

    sendJson(res, 404, { error: 'not_found', message: 'Unknown billing-api route' });
  }

  const server = http.createServer((req, res) => {
    void handleRequest(req, res).catch((err: unknown) => {
      if (err instanceof StrictJsonError || err instanceof BodyLimitError || err instanceof InvalidPathError) {
        sendJson(res, err.statusCode, { error: err.code, message: err.message });
        return;
      }
      sendJson(res, 500, { error: 'internal_error', message: 'Unexpected billing-api error' });
    });
  });

  const origin = await bindLoopbackServer(server);
  return { origin, async stop(): Promise<void> { await closeServer(server); } };
}
