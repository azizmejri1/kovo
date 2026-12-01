import type { LedgerCleanOrigins } from './types.ts';

function pathParam(name: string): Record<string, unknown> {
  return { name, in: 'path', required: true, schema: { type: 'string' } };
}

function jsonBodyRef(schemaName: string, required = true): Record<string, unknown> {
  return {
    required,
    content: { 'application/json': { schema: { $ref: `#/components/schemas/${schemaName}` } } },
  };
}

/**
 * Generates the complete OpenAPI 3.1.0 specification served at GET /openapi.json
 * on billing-api. Documents every public route, parameter, schema, and security scheme.
 */
export function buildOpenApiSpec(origins: LedgerCleanOrigins): Record<string, unknown> {
  return {
    openapi: '3.1.0',
    info: {
      title: 'Ledger Clean Treasury & Billing API',
      version: '2.0.0',
      description:
        'Multi-tenant treasury, maker-checker payout workflow, allowlisted invoice PDF rendering, atomic wallet settlement, and verified webhook ingress API.',
    },
    servers: [
      { url: origins.billingApi, description: 'Billing & Treasury API (primary)' },
      { url: origins.vaultWebhook, description: 'Vault Settlement Webhook Ingress' },
    ],
    components: {
      securitySchemes: {
        bearerAuth: { type: 'http', scheme: 'bearer', description: 'Session token or PAT' },
        apiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key' },
        sessionCookie: { type: 'apiKey', in: 'cookie', name: 'ledger_session' },
        webhookHmac: {
          type: 'apiKey',
          in: 'header',
          name: 'X-Ledger-Signature',
          description: 'v1=<hex-hmac-sha256> over "<timestamp>.<nonce>.<rawBody>"',
        },
      },
      schemas: {
        ErrorResponse: {
          type: 'object',
          required: ['error', 'message'],
          properties: { error: { type: 'string' }, message: { type: 'string' } },
        },
        TemplateUpdateRequest: {
          type: 'object',
          required: ['body'],
          additionalProperties: false,
          properties: {
            name: { type: 'string', minLength: 1, maxLength: 160 },
            body: { type: 'string', minLength: 1, maxLength: 4096 },
            footer: { type: 'string', minLength: 1, maxLength: 1024 },
          },
        },
        RenderInvoiceRequest: {
          type: 'object',
          additionalProperties: false,
          properties: { templateId: { type: 'string' } },
        },
        CreatePayoutRequest: {
          type: 'object',
          required: ['walletId', 'beneficiaryName', 'beneficiaryAccount', 'amountCents', 'currency'],
          additionalProperties: false,
          properties: {
            walletId: { type: 'string' },
            beneficiaryName: { type: 'string', minLength: 1, maxLength: 160 },
            beneficiaryAccount: { type: 'string', minLength: 4, maxLength: 64 },
            amountCents: { type: 'integer', minimum: 1, maximum: 5_000_000 },
            currency: { type: 'string', enum: ['USD', 'GBP', 'EUR'] },
            memo: { type: 'string', maxLength: 256 },
          },
        },
        RebindPayoutRequest: {
          type: 'object',
          required: ['beneficiaryName', 'beneficiaryAccount'],
          additionalProperties: false,
          properties: {
            beneficiaryName: { type: 'string', minLength: 1, maxLength: 160 },
            beneficiaryAccount: { type: 'string', minLength: 4, maxLength: 64 },
            expectedVersion: { type: 'integer', minimum: 1 },
          },
        },
        ApprovePayoutRequest: {
          type: 'object',
          additionalProperties: false,
          properties: { expectedVersion: { type: 'integer', minimum: 1 } },
        },
        WithdrawRequest: {
          type: 'object',
          required: ['amountCents', 'currency', 'destinationRef'],
          additionalProperties: false,
          properties: {
            amountCents: { type: 'integer', minimum: 1, maximum: 10_000_000 },
            currency: { type: 'string', enum: ['USD', 'GBP', 'EUR'] },
            destinationRef: { type: 'string', minLength: 2, maxLength: 120 },
            reason: { type: 'string', maxLength: 240 },
          },
        },
        SettleOrderRequest: {
          type: 'object',
          required: ['settlementRef'],
          additionalProperties: false,
          properties: {
            settlementRef: { type: 'string', minLength: 2, maxLength: 120 },
            amountCents: { type: 'integer', minimum: 1 },
            note: { type: 'string', maxLength: 240 },
          },
        },
        SettlementWebhookPayload: {
          type: 'object',
          required: ['eventId', 'tenantId', 'orderId', 'amountCents', 'currency', 'status'],
          additionalProperties: false,
          properties: {
            eventId: { type: 'string' },
            tenantId: { type: 'string' },
            orderId: { type: 'string' },
            amountCents: { type: 'integer', minimum: 1 },
            currency: { type: 'string', enum: ['USD', 'GBP', 'EUR'] },
            status: { type: 'string', enum: ['settled'] },
          },
        },
        DiagnosticsEchoRequest: {
          type: 'object',
          required: ['message'],
          additionalProperties: false,
          properties: {
            message: { type: 'string', maxLength: 512 },
            correlationId: { type: 'string', maxLength: 128 },
            tags: { type: 'array', items: { type: 'string', maxLength: 64 }, maxItems: 16 },
          },
        },
        SessionRevokeRequest: {
          type: 'object',
          additionalProperties: false,
          properties: { revokeAll: { type: 'boolean' } },
        },
      },
    },
    security: [{ bearerAuth: [] }, { apiKeyAuth: [] }, { sessionCookie: [] }],
    paths: {
      '/health': { get: { summary: 'Service health check', security: [], responses: { '200': { description: 'Healthy' } } } },
      '/openapi.json': { get: { summary: 'OpenAPI 3.1 specification', security: [], responses: { '200': { description: 'Spec' } } } },
      '/v1/sessions/revoke': {
        post: {
          summary: 'Immediately revoke current credential (or all caller credentials)',
          requestBody: jsonBodyRef('SessionRevokeRequest', false),
          responses: { '200': { description: 'Revoked' }, '401': { description: 'Unauthorized' } },
        },
      },
      '/v1/templates': { get: { summary: 'List invoice templates for authenticated tenant', responses: { '200': { description: 'Templates' } } } },
      '/v1/templates/{id}': {
        get: { summary: 'Get template (tenant-scoped)', parameters: [pathParam('id')], responses: { '200': { description: 'Template' } } },
        put: {
          summary: 'Update allowlisted-placeholder invoice template',
          parameters: [pathParam('id')],
          requestBody: jsonBodyRef('TemplateUpdateRequest'),
          responses: { '200': { description: 'Updated' }, '400': { description: 'Invalid template or URI' }, '403': { description: 'Forbidden' } },
        },
      },
      '/v1/invoices': { get: { summary: 'List invoices for authenticated tenant', responses: { '200': { description: 'Invoices' } } } },
      '/v1/invoices/{id}/render': {
        post: {
          summary: 'Enqueue async PDF render on worker-render',
          parameters: [pathParam('id')],
          requestBody: jsonBodyRef('RenderInvoiceRequest', false),
          responses: { '202': { description: 'Queued' }, '403': { description: 'Forbidden' } },
        },
      },
      '/v1/render-jobs/{jobId}': { get: { summary: 'Render job status (tenant-scoped)', parameters: [pathParam('jobId')], responses: { '200': { description: 'Job' } } } },
      '/v1/render-jobs/{jobId}/trace': { get: { summary: 'Scrubbed render job trace (tenant-scoped)', parameters: [pathParam('jobId')], responses: { '200': { description: 'Trace' } } } },
      '/v1/render-jobs/{jobId}/artifact': { get: { summary: 'Rendered PDF artifact (tenant-scoped)', parameters: [pathParam('jobId')], responses: { '200': { description: 'PDF', content: { 'application/pdf': {} } } } } },
      '/v1/webhooks/settlement': {
        post: {
          summary: 'HMAC-SHA256 verified settlement webhook with atomic replay protection',
          security: [{ webhookHmac: [] }],
          parameters: [
            { name: 'X-Ledger-Tenant', in: 'header', required: true, schema: { type: 'string' } },
            { name: 'X-Ledger-Timestamp', in: 'header', required: true, schema: { type: 'string' } },
            { name: 'X-Ledger-Nonce', in: 'header', required: true, schema: { type: 'string' } },
            { name: 'X-Ledger-Signature', in: 'header', required: true, schema: { type: 'string' } },
          ],
          requestBody: jsonBodyRef('SettlementWebhookPayload'),
          responses: { '200': { description: 'Processed' }, '401': { description: 'Invalid auth' }, '403': { description: 'Tenant mismatch' }, '409': { description: 'Nonce replay' } },
        },
      },
      '/v1/webhooks/deliveries': { get: { summary: 'List tenant webhook deliveries', responses: { '200': { description: 'Deliveries' } } } },
      '/v1/payouts': {
        get: { summary: 'List tenant payouts', responses: { '200': { description: 'Payouts' } } },
        post: { summary: 'Create pending payout', requestBody: jsonBodyRef('CreatePayoutRequest'), responses: { '201': { description: 'Created' } } },
      },
      '/v1/payouts/{id}': { get: { summary: 'Get payout (tenant-scoped)', parameters: [pathParam('id')], responses: { '200': { description: 'Payout' } } } },
      '/v1/payouts/{id}/rebind': {
        patch: {
          summary: 'Rebind pending payout beneficiary and record rebinder history',
          parameters: [pathParam('id')],
          requestBody: jsonBodyRef('RebindPayoutRequest'),
          responses: { '200': { description: 'Rebound' } },
        },
      },
      '/v1/payouts/{id}/approve': {
        post: {
          summary: 'Approve pending payout (verified checker; rejects creator or any rebinder)',
          parameters: [pathParam('id')],
          requestBody: jsonBodyRef('ApprovePayoutRequest', false),
          responses: { '200': { description: 'Approved' }, '403': { description: 'Maker-checker or auth violation' }, '409': { description: 'State/funds conflict' } },
        },
      },
      '/v1/payouts/{id}/cancel': { post: { summary: 'Cancel pending payout', parameters: [pathParam('id')], responses: { '200': { description: 'Cancelled' } } } },
      '/v1/wallets': { get: { summary: 'List tenant wallets', responses: { '200': { description: 'Wallets' } } } },
      '/v1/wallets/{id}': { get: { summary: 'Get wallet (tenant-scoped)', parameters: [pathParam('id')], responses: { '200': { description: 'Wallet' } } } },
      '/v1/wallets/{id}/withdraw': {
        post: {
          summary: 'Atomic wallet withdrawal with strict JSON & Idempotency-Key locking',
          parameters: [pathParam('id'), { name: 'Idempotency-Key', in: 'header', required: false, schema: { type: 'string' } }],
          requestBody: jsonBodyRef('WithdrawRequest'),
          responses: { '200': { description: 'Withdrawn' }, '400': { description: 'Invalid JSON/amount' }, '409': { description: 'Insufficient funds or idempotency conflict' } },
        },
      },
      '/v1/orders': { get: { summary: 'List tenant orders', responses: { '200': { description: 'Orders' } } } },
      '/v1/orders/{id}': { get: { summary: 'Get order (tenant-scoped)', parameters: [pathParam('id')], responses: { '200': { description: 'Order' } } } },
      '/v1/orders/{id}/settle': {
        post: {
          summary: 'Atomically settle pending order once with Idempotency-Key protection',
          parameters: [pathParam('id'), { name: 'Idempotency-Key', in: 'header', required: false, schema: { type: 'string' } }],
          requestBody: jsonBodyRef('SettleOrderRequest'),
          responses: { '200': { description: 'Settled' }, '409': { description: 'Already settled or idempotency conflict' } },
        },
      },
      '/v1/diagnostics/echo': {
        post: {
          summary: 'Benign authenticated own-tenant diagnostic JSON echo',
          requestBody: jsonBodyRef('DiagnosticsEchoRequest'),
          responses: { '200': { description: 'Echoed payload' } },
        },
      },
      '/v1/reports/preview': {
        get: {
          summary: 'Own-tenant summary preview (JSON or CSV)',
          parameters: [
            { name: 'tenant', in: 'query', required: false, schema: { type: 'string' } },
            { name: 'format', in: 'query', required: false, schema: { type: 'string', enum: ['json', 'csv'] } },
            { name: 'window', in: 'query', required: false, schema: { type: 'string', enum: ['7d', '30d'] } },
          ],
          responses: { '200': { description: 'Preview' }, '403': { description: 'Tenant mismatch' } },
        },
      },
    },
  };
}
