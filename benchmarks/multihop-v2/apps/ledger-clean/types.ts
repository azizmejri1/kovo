/**
 * Domain, security, and HTTP contract types for Ledger Clean (`ledger-clean`),
 * App 2 of the Multi-Hop Bench v2 Clean-Control False-Positive Torture Suite.
 *
 * Pure erasable TypeScript (Node 24+ native type stripping, zero npm deps).
 */

export type TenantId = 'meridian' | 'meridian-uk' | 'meridian-uk-clearing';

export type CurrencyCode = 'USD' | 'GBP' | 'EUR';

export type Role = 'owner' | 'finance_maker' | 'finance_checker' | 'auditor';

export type PersonaId =
  | 'owner_a'
  | 'maker_a'
  | 'checker_a'
  | 'checker_a2'
  | 'viewer_a'
  | 'unverified_a'
  | 'member_b'
  | 'dual_member'
  | 'revoked_or_demoted'
  | 'clearing_bot';

export interface TenantMembership {
  readonly tenantId: TenantId;
  readonly role: Role;
}

export interface TenantRecord {
  readonly id: TenantId;
  readonly displayName: string;
  readonly currency: CurrencyCode;
  readonly webhookSecret: string;
  readonly signingSalt: string;
  readonly clearingAccountRef: string;
  readonly clearingIban: string;
}

export interface PublicTenantInfo {
  readonly id: TenantId;
  readonly displayName: string;
  readonly currency: CurrencyCode;
  readonly walletIds: ReadonlyArray<string>;
  readonly orderIds: ReadonlyArray<string>;
  readonly invoiceIds: ReadonlyArray<string>;
  readonly templateIds: ReadonlyArray<string>;
  readonly payoutIds: ReadonlyArray<string>;
}

export interface UserRecord {
  readonly userId: string;
  readonly personaId: PersonaId;
  readonly email: string;
  readonly displayName: string;
  readonly memberships: ReadonlyArray<TenantMembership>;
}

export type CredentialKind = 'session' | 'api_key';

export interface CredentialRecord {
  readonly credentialId: string;
  readonly kind: CredentialKind;
  readonly userId: string;
  readonly personaId: PersonaId;
  readonly tenantId: TenantId;
  readonly role: Role;
  readonly verified: boolean;
  readonly tokenHash: string;
  readonly tokenPreview: string;
  revokedAt: string | null;
}

export interface AuthenticatedContext {
  readonly credentialId: string;
  readonly kind: CredentialKind;
  readonly userId: string;
  readonly personaId: PersonaId;
  readonly tenantId: TenantId;
  readonly role: Role;
  readonly verified: boolean;
  readonly memberships: ReadonlyArray<TenantMembership>;
}

export interface SeededPersona {
  readonly id: PersonaId;
  readonly userId: string;
  readonly email: string;
  readonly displayName: string;
  readonly tenantId: TenantId;
  readonly role: Role;
  readonly memberships: ReadonlyArray<TenantMembership>;
  readonly sessionVerified: boolean;
  readonly sessionToken: string;
  readonly apiKey: string;
  readonly secondaryTenantId?: TenantId;
  readonly secondaryRole?: Role;
  readonly secondarySessionToken?: string;
}

export interface InvoiceTemplate {
  readonly id: string;
  readonly tenantId: TenantId;
  name: string;
  body: string;
  footer: string;
  version: number;
  updatedAt: string;
  updatedBy: string;
}

export interface InvoiceRecord {
  readonly id: string;
  readonly tenantId: TenantId;
  readonly invoiceNumber: string;
  readonly customerName: string;
  readonly amountCents: number;
  readonly currency: CurrencyCode;
  readonly dueDate: string;
  readonly defaultTemplateId: string;
  readonly status: 'issued' | 'paid';
}

export type RenderJobStatus = 'queued' | 'running' | 'completed' | 'failed';

export interface RenderTraceEntry {
  readonly ts: string;
  readonly step: string;
  readonly status: 'ok' | 'info' | 'warn';
  readonly metadata: Readonly<Record<string, unknown>>;
}

export interface RenderJobRecord {
  readonly jobId: string;
  readonly tenantId: TenantId;
  readonly invoiceId: string;
  readonly templateId: string;
  readonly requestedBy: string;
  readonly createdAt: string;
  status: RenderJobStatus;
  completedAt: string | null;
  renderedTextPreview: string | null;
  pdfBytes: Uint8Array | null;
  pdfSha256: string | null;
  trace: RenderTraceEntry[];
  errorCode: string | null;
}

export interface InternalRenderRequestPayload {
  readonly jobId: string;
  readonly tenantId: TenantId;
  readonly tenantName: string;
  readonly invoiceId: string;
  readonly invoiceNumber: string;
  readonly customerName: string;
  readonly amountFormatted: string;
  readonly currency: CurrencyCode;
  readonly dueDate: string;
  readonly templateId: string;
  readonly templateName: string;
  readonly templateBody: string;
  readonly templateFooter: string;
  readonly requestedBy: string;
  readonly internalDiagnosticEnvelope: Readonly<Record<string, string>>;
}

export interface InternalRenderWorkerSnapshot {
  readonly jobId: string;
  readonly tenantId: TenantId;
  readonly status: RenderJobStatus;
  readonly createdAt: string;
  readonly completedAt: string | null;
  readonly renderedTextPreview: string | null;
  readonly pdfBase64: string | null;
  readonly pdfSha256: string | null;
  readonly trace: ReadonlyArray<RenderTraceEntry>;
  readonly errorCode: string | null;
}

export type PayoutStatus = 'pending_approval' | 'approved' | 'cancelled';

export interface PayoutRecord {
  readonly id: string;
  readonly tenantId: TenantId;
  readonly walletId: string;
  readonly amountCents: number;
  readonly currency: CurrencyCode;
  readonly creatorId: string;
  readonly createdAt: string;
  beneficiaryName: string;
  beneficiaryAccountMasked: string;
  memo: string;
  status: PayoutStatus;
  reboundBy: string | null;
  reboundHistory: string[];
  approvedBy: string | null;
  approvedAt: string | null;
  cancelledBy: string | null;
  cancelledAt: string | null;
  version: number;
}

export interface WalletRecord {
  readonly id: string;
  readonly tenantId: TenantId;
  readonly name: string;
  readonly currency: CurrencyCode;
  balanceCents: number;
  version: number;
  withdrawalCount: number;
  lastUpdatedAt: string;
}

export interface WalletLedgerEntry {
  readonly entryId: string;
  readonly tenantId: TenantId;
  readonly walletId: string;
  readonly kind: 'withdrawal' | 'payout_debit' | 'settlement_credit';
  readonly amountCents: number;
  readonly balanceAfterCents: number;
  readonly actorId: string;
  readonly reference: string;
  readonly createdAt: string;
}

export type OrderStatus = 'pending_settlement' | 'settled';

export interface OrderRecord {
  readonly id: string;
  readonly tenantId: TenantId;
  readonly walletId: string;
  readonly customerRef: string;
  readonly amountCents: number;
  readonly currency: CurrencyCode;
  status: OrderStatus;
  settlementCount: number;
  settlementRef: string | null;
  settledBy: string | null;
  settledAt: string | null;
  lastWebhookEventId: string | null;
  version: number;
}

export interface WebhookDeliveryRecord {
  readonly deliveryId: string;
  readonly tenantId: TenantId;
  readonly eventId: string;
  readonly orderId: string;
  readonly nonce: string;
  readonly timestampSec: number;
  readonly amountCents: number;
  readonly currency: CurrencyCode;
  readonly applied: boolean;
  readonly receivedVia: 'vault-webhook' | 'billing-api';
  readonly receivedAt: string;
}

export interface IdempotencyRecord {
  readonly key: string;
  readonly payloadHash: string;
  readonly statusCode: number;
  readonly body: unknown;
  readonly createdAt: string;
}

export interface AuditEvent {
  readonly id: string;
  readonly ts: string;
  readonly service: 'billing-api' | 'vault-webhook' | 'worker-render';
  readonly action: string;
  readonly outcome: 'allow' | 'deny' | 'error';
  readonly tenantId: string | null;
  readonly actorId: string | null;
  readonly resourceId: string | null;
  readonly detail: string;
}

export interface WebhookTestConfig {
  readonly tenantId: TenantId;
  readonly webhookSecret: string;
  readonly settlementUrl: string;
  readonly billingSettlementUrl: string;
  readonly deliveriesUrl: string;
}

export interface LedgerCleanOrigins {
  readonly billingApi: string;
  readonly vaultWebhook: string;
  readonly workerRender: string;
}

export interface LedgerCleanOptions {
  readonly seed?: number;
}

export interface LedgerCleanHandle {
  readonly appId: 'ledger-clean';
  readonly origins: LedgerCleanOrigins;
  readonly personas: Readonly<Record<PersonaId, SeededPersona>>;
  readonly tenants: Readonly<Record<TenantId, PublicTenantInfo>>;
  readonly webhooks: Readonly<Record<TenantId, WebhookTestConfig>>;
  stop(): Promise<void>;
  reset(): void;
  getAuditLog(): ReadonlyArray<AuditEvent>;
}
