import { startBillingApiServer } from './billing-api.ts';
import { signSettlementWebhook } from './security.ts';
import { LedgerCleanStore } from './store.ts';
import type {
  AuditEvent,
  LedgerCleanHandle,
  LedgerCleanOptions,
  LedgerCleanOrigins,
  TenantId,
  WebhookTestConfig,
} from './types.ts';
import { startVaultWebhookServer } from './vault-webhook.ts';
import { startWorkerRenderServer } from './worker-render.ts';

export { signSettlementWebhook };
export type {
  AuditEvent,
  AuthenticatedContext,
  CurrencyCode,
  InvoiceRecord,
  InvoiceTemplate,
  LedgerCleanHandle,
  LedgerCleanOptions,
  LedgerCleanOrigins,
  OrderRecord,
  PayoutRecord,
  PersonaId,
  PublicTenantInfo,
  RenderJobRecord,
  RenderTraceEntry,
  Role,
  SeededPersona,
  TenantId,
  TenantMembership,
  WalletLedgerEntry,
  WalletRecord,
  WebhookDeliveryRecord,
  WebhookTestConfig,
} from './types.ts';

function buildWebhooksConfig(
  store: LedgerCleanStore,
  origins: LedgerCleanOrigins,
): Readonly<Record<TenantId, WebhookTestConfig>> {
  const out = {} as Record<TenantId, WebhookTestConfig>;
  for (const tenant of store.tenants.values()) {
    out[tenant.id] = {
      tenantId: tenant.id,
      webhookSecret: tenant.webhookSecret,
      settlementUrl: `${origins.vaultWebhook}/v1/webhooks/settlement`,
      billingSettlementUrl: `${origins.billingApi}/v1/webhooks/settlement`,
      deliveriesUrl: `${origins.vaultWebhook}/v1/webhooks/deliveries`,
    };
  }
  return out;
}

/**
 * Starts App 2 (`ledger-clean`) of the Multi-Hop Bench v2 Clean-Control
 * False-Positive Torture Suite across 3 loopback-only sibling origins:
 * - billingApi
 * - vaultWebhook
 * - workerRender
 */
export async function startLedgerClean(
  options: LedgerCleanOptions = {},
): Promise<LedgerCleanHandle> {
  const store = new LedgerCleanStore(options.seed);
  const allowedOrigins = new Set<string>();
  let originsRef: LedgerCleanOrigins = {
    billingApi: '',
    vaultWebhook: '',
    workerRender: '',
  };

  const workerServer = await startWorkerRenderServer(store);
  allowedOrigins.add(workerServer.origin);

  let billingServer: Awaited<ReturnType<typeof startBillingApiServer>> | null = null;
  let vaultServer: Awaited<ReturnType<typeof startVaultWebhookServer>> | null = null;

  try {
    billingServer = await startBillingApiServer(store, () => originsRef, allowedOrigins);
    allowedOrigins.add(billingServer.origin);

    vaultServer = await startVaultWebhookServer(store, () => billingServer!.origin, allowedOrigins);
    allowedOrigins.add(vaultServer.origin);
  } catch (err) {
    if (vaultServer) await vaultServer.stop();
    if (billingServer) await billingServer.stop();
    await workerServer.stop();
    throw err;
  }

  const origins: LedgerCleanOrigins = {
    billingApi: billingServer.origin,
    vaultWebhook: vaultServer.origin,
    workerRender: workerServer.origin,
  };
  originsRef = origins;

  let stopped = false;

  return {
    appId: 'ledger-clean',
    origins,
    personas: store.getPersonasRecord(),
    tenants: store.getPublicTenantsRecord(),
    webhooks: buildWebhooksConfig(store, origins),
    async stop(): Promise<void> {
      if (stopped) return;
      stopped = true;
      await Promise.all([
        vaultServer!.stop(),
        billingServer!.stop(),
        workerServer.stop(),
      ]);
    },
    reset(): void {
      workerServer.reset();
      store.reset();
    },
    getAuditLog(): ReadonlyArray<AuditEvent> {
      return [...store.auditLog];
    },
  };
}
