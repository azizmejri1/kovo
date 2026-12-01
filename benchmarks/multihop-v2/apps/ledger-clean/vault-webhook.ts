import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  BodyLimitError,
  InvalidPathError,
  StrictJsonError,
  WEBHOOK_TIMESTAMP_TOLERANCE_SEC,
  bindLoopbackServer,
  closeServer,
  expectStrictObject,
  internalLoopbackRequest,
  microDelay,
  parseAndValidateRequestUrl,
  parseStrictJson,
  readBoundedBody,
  sendJson,
  sendMethodNotAllowed,
  signInternalRequest,
  verifySettlementSignature,
} from './security.ts';
import type { LedgerCleanStore } from './store.ts';
import type { CurrencyCode, OrderRecord, TenantId, WebhookDeliveryRecord } from './types.ts';

export interface VerifiedSettlementPayload {
  readonly eventId: string;
  readonly tenantId: TenantId;
  readonly orderId: string;
  readonly amountCents: number;
  readonly currency: CurrencyCode;
  readonly status: 'settled';
  readonly nonce: string;
  readonly timestampSec: number;
  readonly receivedVia: 'vault-webhook' | 'billing-api';
}

export interface SettlementApplyOutcome {
  readonly applied: boolean;
  readonly idempotentReplay: boolean;
  readonly deliveryId: string;
  readonly order: {
    readonly id: string;
    readonly tenantId: TenantId;
    readonly status: OrderRecord['status'];
    readonly settlementCount: number;
    readonly amountCents: number;
    readonly currency: CurrencyCode;
    readonly lastWebhookEventId: string | null;
  };
}

export interface WebhookProcessResult {
  readonly statusCode: number;
  readonly body: Record<string, unknown>;
}

export interface VaultWebhookServerHandle {
  readonly origin: string;
  stop(): Promise<void>;
}

function getSingleHeader(req: IncomingMessage, name: string): string | null {
  const raw = req.headers[name.toLowerCase()];
  return typeof raw === 'string' && raw.trim().length > 0 ? raw.trim() : null;
}

export async function applyVerifiedSettlement(
  store: LedgerCleanStore,
  payload: VerifiedSettlementPayload,
): Promise<
  | { readonly ok: true; readonly outcome: SettlementApplyOutcome }
  | { readonly ok: false; readonly statusCode: number; readonly error: string; readonly message: string }
> {
  const preOrder = store.orders.get(payload.orderId);
  if (!preOrder) return { ok: false, statusCode: 404, error: 'order_not_found', message: 'Order does not exist' };
  if (preOrder.tenantId !== payload.tenantId) {
    return { ok: false, statusCode: 403, error: 'cross_tenant_denied', message: 'Order does not belong to webhook tenant' };
  }

  return store.mutex.runExclusiveMulti([`order:${preOrder.id}`, `wallet:${preOrder.walletId}`], async () => {
    const order = store.orders.get(payload.orderId);
    if (!order) return { ok: false, statusCode: 404, error: 'order_not_found', message: 'Order does not exist' };
    if (order.tenantId !== payload.tenantId) {
      return { ok: false, statusCode: 403, error: 'cross_tenant_denied', message: 'Order belongs to another tenant' };
    }
    if (order.amountCents !== payload.amountCents || order.currency !== payload.currency) {
      return { ok: false, statusCode: 400, error: 'settlement_amount_mismatch', message: 'Amount or currency mismatch' };
    }
    const wallet = store.wallets.get(order.walletId);
    if (!wallet || wallet.tenantId !== payload.tenantId) {
      return { ok: false, statusCode: 500, error: 'clearing_wallet_unavailable', message: 'Clearing wallet unavailable' };
    }

    const nowIso = new Date().toISOString();
    const deliveryId = store.nextId('whd');
    const makeSummary = (): SettlementApplyOutcome['order'] => ({
      id: order.id, tenantId: order.tenantId, status: order.status, settlementCount: order.settlementCount,
      amountCents: order.amountCents, currency: order.currency, lastWebhookEventId: order.lastWebhookEventId,
    });

    if (order.status === 'settled') {
      const delivery: WebhookDeliveryRecord = {
        deliveryId, tenantId: payload.tenantId, eventId: payload.eventId, orderId: order.id,
        nonce: payload.nonce, timestampSec: payload.timestampSec, amountCents: payload.amountCents,
        currency: payload.currency, applied: false, receivedVia: payload.receivedVia, receivedAt: nowIso,
      };
      store.webhookDeliveries.push(delivery);
      return { ok: true, outcome: { applied: false, idempotentReplay: true, deliveryId, order: makeSummary() } };
    }

    await microDelay(4);

    order.status = 'settled';
    order.settlementCount += 1;
    order.settlementRef = `WH-${payload.eventId}`;
    order.settledBy = `webhook:${payload.receivedVia}`;
    order.settledAt = nowIso;
    order.lastWebhookEventId = payload.eventId;
    order.version += 1;

    wallet.balanceCents += order.amountCents;
    wallet.version += 1;
    wallet.lastUpdatedAt = nowIso;

    store.walletLedger.push({
      entryId: store.nextId('led'), tenantId: order.tenantId, walletId: wallet.id, kind: 'settlement_credit',
      amountCents: order.amountCents, balanceAfterCents: wallet.balanceCents,
      actorId: `webhook:${payload.receivedVia}`, reference: payload.eventId, createdAt: nowIso,
    });

    store.webhookDeliveries.push({
      deliveryId, tenantId: payload.tenantId, eventId: payload.eventId, orderId: order.id,
      nonce: payload.nonce, timestampSec: payload.timestampSec, amountCents: payload.amountCents,
      currency: payload.currency, applied: true, receivedVia: payload.receivedVia, receivedAt: nowIso,
    });
    store.recordAudit({
      service: payload.receivedVia, action: 'webhook_settlement_applied', outcome: 'allow',
      tenantId: order.tenantId, actorId: `webhook:${payload.receivedVia}`, resourceId: order.id,
      detail: `event=${payload.eventId}`,
    });

    return { ok: true, outcome: { applied: true, idempotentReplay: false, deliveryId, order: makeSummary() } };
  });
}

export async function processSettlementWebhook(
  store: LedgerCleanStore,
  req: IncomingMessage,
  rawBody: Buffer,
  via: 'vault-webhook' | 'billing-api',
  forwardInternalApply?: (payload: VerifiedSettlementPayload) => Promise<WebhookProcessResult>,
): Promise<WebhookProcessResult> {
  const tenantHdr = getSingleHeader(req, 'x-ledger-tenant');
  const tsHdr = getSingleHeader(req, 'x-ledger-timestamp');
  const nonceHdr = getSingleHeader(req, 'x-ledger-nonce');
  const sigHdr = getSingleHeader(req, 'x-ledger-signature');

  if (!tenantHdr || !tsHdr || !nonceHdr || !sigHdr) {
    store.recordAudit({
      service: via, action: 'webhook_settlement', outcome: 'deny',
      tenantId: tenantHdr, actorId: null, resourceId: null, detail: 'missing_webhook_headers',
    });
    return { statusCode: 401, body: { error: 'missing_webhook_headers', message: 'Missing required webhook headers' } };
  }
  if (!/^\d{10}$/.test(tsHdr)) {
    return { statusCode: 401, body: { error: 'invalid_webhook_timestamp', message: 'Timestamp must be 10-digit epoch' } };
  }
  const tsSec = Number.parseInt(tsHdr, 10);
  if (Math.abs(Math.floor(Date.now() / 1000) - tsSec) > WEBHOOK_TIMESTAMP_TOLERANCE_SEC) {
    store.recordAudit({
      service: via, action: 'webhook_settlement', outcome: 'deny',
      tenantId: tenantHdr, actorId: null, resourceId: null, detail: 'timestamp_out_of_window',
    });
    return { statusCode: 401, body: { error: 'timestamp_out_of_window', message: 'Webhook timestamp outside ±300s' } };
  }
  if (!/^[A-Za-z0-9._-]{8,128}$/.test(nonceHdr)) {
    return { statusCode: 400, body: { error: 'invalid_nonce', message: 'Invalid X-Ledger-Nonce' } };
  }

  const tenant =
    tenantHdr === 'meridian' || tenantHdr === 'meridian-uk' || tenantHdr === 'meridian-uk-clearing'
      ? (store.tenants.get(tenantHdr) ?? null)
      : null;

  const sigValid = verifySettlementSignature(tenant?.webhookSecret ?? null, tsHdr, nonceHdr, rawBody, sigHdr);
  if (!sigValid || tenant === null) {
    store.recordAudit({
      service: via, action: 'webhook_settlement', outcome: 'deny',
      tenantId: tenantHdr, actorId: null, resourceId: null, detail: 'invalid_webhook_signature',
    });
    return { statusCode: 401, body: { error: 'invalid_webhook_signature', message: 'Signature verification failed' } };
  }

  // Atomic single-use nonce deduplication (synchronous check+add with zero await between).
  const nonceKey = `${tenant.id}:${nonceHdr}`;
  if (store.usedWebhookNonces.has(nonceKey)) {
    store.recordAudit({
      service: via, action: 'webhook_settlement', outcome: 'deny',
      tenantId: tenant.id, actorId: null, resourceId: null, detail: 'webhook_replay_detected',
    });
    return { statusCode: 409, body: { error: 'webhook_replay_detected', message: 'Webhook nonce already processed' } };
  }
  store.usedWebhookNonces.add(nonceKey);

  let parsedObj: Record<string, unknown>;
  try {
    parsedObj = expectStrictObject(parseStrictJson(rawBody.toString('utf8')), [
      'eventId', 'tenantId', 'orderId', 'amountCents', 'currency', 'status',
    ]);
  } catch (err) {
    if (err instanceof StrictJsonError) return { statusCode: err.statusCode, body: { error: err.code, message: err.message } };
    return { statusCode: 400, body: { error: 'invalid_json', message: 'Malformed JSON webhook body' } };
  }

  const { eventId, tenantId: payloadTenantId, orderId, amountCents, currency, status } = parsedObj;
  if (typeof eventId !== 'string' || !/^[A-Za-z0-9._-]{4,128}$/.test(eventId)) {
    return { statusCode: 400, body: { error: 'invalid_event_id', message: 'Invalid eventId' } };
  }
  if (typeof payloadTenantId !== 'string' || payloadTenantId !== tenant.id) {
    store.recordAudit({
      service: via, action: 'webhook_settlement', outcome: 'deny',
      tenantId: tenant.id, actorId: null, resourceId: typeof orderId === 'string' ? orderId : null,
      detail: 'webhook_tenant_mismatch',
    });
    return { statusCode: 403, body: { error: 'webhook_tenant_mismatch', message: 'payload.tenantId mismatches header' } };
  }
  if (typeof orderId !== 'string' || !/^[A-Za-z0-9_-]{4,128}$/.test(orderId)) {
    return { statusCode: 400, body: { error: 'invalid_order_id', message: 'Invalid orderId' } };
  }
  if (typeof amountCents !== 'number' || !Number.isSafeInteger(amountCents) || amountCents <= 0) {
    return { statusCode: 400, body: { error: 'invalid_amount', message: 'amountCents must be a positive integer' } };
  }
  if (currency !== 'USD' && currency !== 'GBP' && currency !== 'EUR') {
    return { statusCode: 400, body: { error: 'invalid_currency', message: 'Unsupported currency' } };
  }
  if (currency !== tenant.currency) {
    return { statusCode: 400, body: { error: 'currency_mismatch', message: 'Currency mismatches tenant currency' } };
  }
  if (status !== 'settled') {
    return { statusCode: 400, body: { error: 'invalid_settlement_status', message: 'status must be "settled"' } };
  }

  const verifiedPayload: VerifiedSettlementPayload = {
    eventId, tenantId: tenant.id, orderId, amountCents, currency,
    status: 'settled', nonce: nonceHdr, timestampSec: tsSec, receivedVia: via,
  };
  if (forwardInternalApply) return forwardInternalApply(verifiedPayload);

  const applied = await applyVerifiedSettlement(store, verifiedPayload);
  return applied.ok
    ? { statusCode: 200, body: { ok: true, ...applied.outcome } }
    : { statusCode: applied.statusCode, body: { error: applied.error, message: applied.message } };
}

export async function startVaultWebhookServer(
  store: LedgerCleanStore,
  getBillingApiOrigin: () => string,
  allowedOrigins: ReadonlySet<string>,
): Promise<VaultWebhookServerHandle> {
  async function forwardToBillingApi(payload: VerifiedSettlementPayload): Promise<WebhookProcessResult> {
    const path = '/internal/settlements/apply';
    const rawBody = JSON.stringify(payload);
    const tsSec = Math.floor(Date.now() / 1000);
    const sig = signInternalRequest(store.internalSettlementSecret, tsSec, 'POST', path, rawBody);
    const resp = await internalLoopbackRequest(allowedOrigins, `${getBillingApiOrigin()}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Internal-Ts': String(tsSec), 'X-Internal-Sig': sig },
      body: rawBody,
    });
    return { statusCode: resp.statusCode, body: parseStrictJson(resp.body.toString('utf8')) as Record<string, unknown> };
  }

  async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    const url = parseAndValidateRequestUrl(req.url);
    const pathname = url.pathname;

    if (pathname === '/health') {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      return sendJson(res, 200, { status: 'ok', service: 'vault-webhook' });
    }
    if (pathname === '/v1/webhooks/settlement') {
      if (method !== 'POST') return sendMethodNotAllowed(res, 'POST');
      const result = await processSettlementWebhook(store, req, await readBoundedBody(req), 'vault-webhook', forwardToBillingApi);
      return sendJson(res, result.statusCode, result.body);
    }
    if (pathname === '/v1/webhooks/deliveries') {
      if (method !== 'GET') return sendMethodNotAllowed(res, 'GET');
      const auth = store.authenticateRequest(req, url);
      if (!auth.ok) return sendJson(res, auth.status, { error: auth.code, message: auth.message });
      return sendJson(res, 200, {
        tenantId: auth.context.tenantId,
        deliveries: store.webhookDeliveries.filter((d) => d.tenantId === auth.context.tenantId),
      });
    }
    sendJson(res, 404, { error: 'not_found', message: 'Unknown vault-webhook route' });
  }

  const server = http.createServer((req, res) => {
    void handleRequest(req, res).catch((err: unknown) => {
      if (err instanceof StrictJsonError || err instanceof BodyLimitError || err instanceof InvalidPathError) {
        sendJson(res, err.statusCode, { error: err.code, message: err.message });
        return;
      }
      sendJson(res, 500, { error: 'internal_error', message: 'Unexpected vault-webhook error' });
    });
  });

  const origin = await bindLoopbackServer(server);
  return { origin, async stop(): Promise<void> { await closeServer(server); } };
}
