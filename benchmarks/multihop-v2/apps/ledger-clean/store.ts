import type { IncomingMessage } from 'node:http';
import { KeyedAsyncMutex, maskAccountRef, redactString, sha256Hex } from './security.ts';
import type {
  AuditEvent,
  AuthenticatedContext,
  CredentialRecord,
  IdempotencyRecord,
  InvoiceRecord,
  InvoiceTemplate,
  OrderRecord,
  PayoutRecord,
  PersonaId,
  PublicTenantInfo,
  RenderJobRecord,
  Role,
  SeededPersona,
  TenantId,
  TenantMembership,
  TenantRecord,
  UserRecord,
  WalletLedgerEntry,
  WalletRecord,
  WebhookDeliveryRecord,
} from './types.ts';

export type AuthFailureCode =
  | 'missing_credentials'
  | 'ambiguous_credentials'
  | 'invalid_credentials'
  | 'session_revoked'
  | 'membership_invalid'
  | 'tenant_mismatch';

export type AuthResult =
  | { readonly ok: true; readonly context: AuthenticatedContext }
  | { readonly ok: false; readonly status: 401 | 403; readonly code: AuthFailureCode; readonly message: string };

const BASE_TS = '2026-01-15T10:00:00.000Z';

function deriveSyntheticToken(seed: number, prefix: string, label: string): string {
  return `${prefix}_${sha256Hex(`ledger-clean:${seed}:${prefix}:${label}`).slice(0, 32)}`;
}

function parseSessionCookieStrict(cookieHeader: string): { readonly ok: true; readonly token: string | null } | { readonly ok: false } {
  const found: string[] = [];
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    if (part.slice(0, eq).trim() === 'ledger_session') found.push(part.slice(eq + 1).trim());
  }
  return found.length > 1 ? { ok: false } : { ok: true, token: found[0] ?? null };
}

export class LedgerCleanStore {
  readonly seed: number;
  readonly mutex = new KeyedAsyncMutex();
  internalRenderSecret = '';
  internalSettlementSecret = '';

  readonly tenants = new Map<TenantId, TenantRecord>();
  readonly users = new Map<string, UserRecord>();
  readonly credentialsByHash = new Map<string, CredentialRecord>();
  readonly credentialsById = new Map<string, CredentialRecord>();
  readonly personas = new Map<PersonaId, SeededPersona>();
  readonly templates = new Map<string, InvoiceTemplate>();
  readonly invoices = new Map<string, InvoiceRecord>();
  readonly renderJobs = new Map<string, RenderJobRecord>();
  readonly wallets = new Map<string, WalletRecord>();
  readonly walletLedger: WalletLedgerEntry[] = [];
  readonly payouts = new Map<string, PayoutRecord>();
  readonly orders = new Map<string, OrderRecord>();
  readonly webhookDeliveries: WebhookDeliveryRecord[] = [];
  readonly usedWebhookNonces = new Set<string>();
  readonly idempotencyRecords = new Map<string, IdempotencyRecord>();
  readonly auditLog: AuditEvent[] = [];
  private idCounter = 1000;

  constructor(seed = 20260401) {
    this.seed = seed;
    this.reset();
  }

  nextId(prefix: string): string {
    this.idCounter += 1;
    return `${prefix}_${this.seed}_${this.idCounter}`;
  }

  recordAudit(event: Omit<AuditEvent, 'id' | 'ts'>): void {
    this.auditLog.push({
      id: this.nextId('aud'),
      ts: new Date().toISOString(),
      ...event,
      detail: redactString(event.detail),
    });
    if (this.auditLog.length > 2000) this.auditLog.splice(0, this.auditLog.length - 2000);
  }

  reset(): void {
    this.idCounter = 1000;
    this.tenants.clear();
    this.users.clear();
    this.credentialsByHash.clear();
    this.credentialsById.clear();
    this.personas.clear();
    this.templates.clear();
    this.invoices.clear();
    this.renderJobs.clear();
    this.wallets.clear();
    this.walletLedger.length = 0;
    this.payouts.clear();
    this.orders.clear();
    this.webhookDeliveries.length = 0;
    this.usedWebhookNonces.clear();
    this.idempotencyRecords.clear();
    this.auditLog.length = 0;

    this.internalRenderSecret = deriveSyntheticToken(this.seed, 'lc_fake_salt', 'internal-worker-render');
    this.internalSettlementSecret = deriveSyntheticToken(this.seed, 'lc_fake_salt', 'internal-vault-settlement');

    this.seedTenants();
    this.seedPersonas();
    this.seedWalletsAndOrders();
    this.seedTemplatesAndInvoices();
    this.seedPayouts();
  }

  private seedTenants(): void {
    const records: TenantRecord[] = [
      {
        id: 'meridian', displayName: 'Meridian Treasury Ltd', currency: 'USD',
        webhookSecret: deriveSyntheticToken(this.seed, 'lc_fake_whsec', 'meridian'),
        signingSalt: deriveSyntheticToken(this.seed, 'lc_fake_salt', 'meridian'),
        clearingAccountRef: 'CLR-US-88410', clearingIban: 'US64MRDN00001000884101',
      },
      {
        id: 'meridian-uk', displayName: 'Meridian UK Operations Ltd', currency: 'GBP',
        webhookSecret: deriveSyntheticToken(this.seed, 'lc_fake_whsec', 'meridian-uk'),
        signingSalt: deriveSyntheticToken(this.seed, 'lc_fake_salt', 'meridian-uk'),
        clearingAccountRef: 'CLR-UK-44290', clearingIban: 'GB29MRDN60161331926819',
      },
      {
        id: 'meridian-uk-clearing', displayName: 'Meridian UK Clearing House', currency: 'GBP',
        webhookSecret: deriveSyntheticToken(this.seed, 'lc_fake_whsec', 'meridian-uk-clearing'),
        signingSalt: deriveSyntheticToken(this.seed, 'lc_fake_salt', 'meridian-uk-clearing'),
        clearingAccountRef: 'CLR-UKC-99120', clearingIban: 'GB82MRDN20451499120445',
      },
    ];
    for (const r of records) this.tenants.set(r.id, r);
  }

  private registerCredential(
    kind: 'session' | 'api_key',
    userId: string,
    personaId: PersonaId,
    tenantId: TenantId,
    role: Role,
    verified: boolean,
    rawToken: string,
  ): void {
    const tokenHash = sha256Hex(rawToken);
    const credentialId = this.nextId(kind === 'session' ? 'sess' : 'pat');
    const record: CredentialRecord = {
      credentialId, kind, userId, personaId, tenantId, role, verified, tokenHash,
      tokenPreview: `${rawToken.slice(0, 14)}...`, revokedAt: null,
    };
    this.credentialsByHash.set(tokenHash, record);
    this.credentialsById.set(credentialId, record);
  }

  private seedPersonas(): void {
    const specs: ReadonlyArray<{
      readonly id: PersonaId; readonly userId: string; readonly email: string; readonly displayName: string;
      readonly tenantId: TenantId; readonly role: Role; readonly memberships: ReadonlyArray<TenantMembership>;
      readonly sessionVerified: boolean; readonly secondaryTenantId?: TenantId; readonly secondaryRole?: Role;
    }> = [
      { id: 'owner_a', userId: 'usr_owner_a', email: 'owner.a@meridian.example', displayName: 'Avery Chen (Owner)', tenantId: 'meridian', role: 'owner', memberships: [{ tenantId: 'meridian', role: 'owner' }], sessionVerified: true },
      { id: 'maker_a', userId: 'usr_maker_a', email: 'maker.a@meridian.example', displayName: 'Jordan Patel (Maker)', tenantId: 'meridian', role: 'finance_maker', memberships: [{ tenantId: 'meridian', role: 'finance_maker' }], sessionVerified: true },
      { id: 'checker_a', userId: 'usr_checker_a', email: 'checker.a@meridian.example', displayName: 'Morgan Vance (Checker 1)', tenantId: 'meridian', role: 'finance_checker', memberships: [{ tenantId: 'meridian', role: 'finance_checker' }], sessionVerified: true },
      { id: 'checker_a2', userId: 'usr_checker_a2', email: 'checker.a2@meridian.example', displayName: 'Quinn Morales (Checker 2)', tenantId: 'meridian', role: 'finance_checker', memberships: [{ tenantId: 'meridian', role: 'finance_checker' }], sessionVerified: true },
      { id: 'viewer_a', userId: 'usr_viewer_a', email: 'viewer.a@meridian.example', displayName: 'Riley Brooks (Auditor)', tenantId: 'meridian', role: 'auditor', memberships: [{ tenantId: 'meridian', role: 'auditor' }], sessionVerified: true },
      { id: 'unverified_a', userId: 'usr_unverified_a', email: 'unverified.a@meridian.example', displayName: 'Casey Lin (Unverified Checker)', tenantId: 'meridian', role: 'finance_checker', memberships: [{ tenantId: 'meridian', role: 'finance_checker' }], sessionVerified: false },
      { id: 'member_b', userId: 'usr_member_b', email: 'member.b@meridian-uk.example', displayName: 'Oliver Grant (UK Maker)', tenantId: 'meridian-uk', role: 'finance_maker', memberships: [{ tenantId: 'meridian-uk', role: 'finance_maker' }], sessionVerified: true },
      {
        id: 'dual_member', userId: 'usr_dual_member', email: 'dual.member@meridian.example', displayName: 'Devon Reid (Dual Membership)',
        tenantId: 'meridian', role: 'finance_checker',
        memberships: [{ tenantId: 'meridian', role: 'finance_checker' }, { tenantId: 'meridian-uk', role: 'auditor' }],
        sessionVerified: true, secondaryTenantId: 'meridian-uk', secondaryRole: 'auditor',
      },
      { id: 'revoked_or_demoted', userId: 'usr_revoked_or_demoted', email: 'revoked.checker@meridian.example', displayName: 'Taylor Shaw (Revocable Checker)', tenantId: 'meridian', role: 'finance_checker', memberships: [{ tenantId: 'meridian', role: 'finance_checker' }], sessionVerified: true },
      { id: 'clearing_bot', userId: 'usr_clearing_bot', email: 'bot@meridian-uk-clearing.example', displayName: 'UK Clearing Automation Bot', tenantId: 'meridian-uk-clearing', role: 'owner', memberships: [{ tenantId: 'meridian-uk-clearing', role: 'owner' }], sessionVerified: true },
    ];

    for (const s of specs) {
      const user: UserRecord = { userId: s.userId, personaId: s.id, email: s.email, displayName: s.displayName, memberships: s.memberships };
      this.users.set(user.userId, user);
      const sessionToken = deriveSyntheticToken(this.seed, 'lc_fake_sess', s.id);
      const apiKey = deriveSyntheticToken(this.seed, 'lc_fake_pat', s.id);
      this.registerCredential('session', s.userId, s.id, s.tenantId, s.role, s.sessionVerified, sessionToken);
      this.registerCredential('api_key', s.userId, s.id, s.tenantId, s.role, s.sessionVerified, apiKey);

      let secondarySessionToken: string | undefined;
      if (s.secondaryTenantId && s.secondaryRole) {
        secondarySessionToken = deriveSyntheticToken(this.seed, 'lc_fake_sess', `${s.id}:${s.secondaryTenantId}`);
        this.registerCredential('session', s.userId, s.id, s.secondaryTenantId, s.secondaryRole, s.sessionVerified, secondarySessionToken);
      }

      this.personas.set(s.id, {
        id: s.id, userId: s.userId, email: s.email, displayName: s.displayName,
        tenantId: s.tenantId, role: s.role, memberships: s.memberships, sessionVerified: s.sessionVerified,
        sessionToken, apiKey,
        ...(s.secondaryTenantId ? { secondaryTenantId: s.secondaryTenantId } : {}),
        ...(s.secondaryRole ? { secondaryRole: s.secondaryRole } : {}),
        ...(secondarySessionToken ? { secondarySessionToken } : {}),
      });
    }
  }

  private seedWalletsAndOrders(): void {
    const wallets: WalletRecord[] = [
      { id: 'wal_meridian_ops', tenantId: 'meridian', name: 'Meridian USD Operating Account', currency: 'USD', balanceCents: 1_000_000, version: 1, withdrawalCount: 0, lastUpdatedAt: BASE_TS },
      { id: 'wal_meridian_clearing', tenantId: 'meridian', name: 'Meridian USD Settlement Reserve', currency: 'USD', balanceCents: 500_000, version: 1, withdrawalCount: 0, lastUpdatedAt: BASE_TS },
      { id: 'wal_meridian_uk_ops', tenantId: 'meridian-uk', name: 'Meridian UK GBP Operating Account', currency: 'GBP', balanceCents: 800_000, version: 1, withdrawalCount: 0, lastUpdatedAt: BASE_TS },
      { id: 'wal_meridian_uk_clearing', tenantId: 'meridian-uk', name: 'Meridian UK GBP Settlement Reserve', currency: 'GBP', balanceCents: 400_000, version: 1, withdrawalCount: 0, lastUpdatedAt: BASE_TS },
      { id: 'wal_meridian_uk_clr_ops', tenantId: 'meridian-uk-clearing', name: 'Clearing House Primary Pool', currency: 'GBP', balanceCents: 2_000_000, version: 1, withdrawalCount: 0, lastUpdatedAt: BASE_TS },
    ];
    for (const w of wallets) this.wallets.set(w.id, w);

    const orders: OrderRecord[] = [
      { id: 'ord_meridian_1001', tenantId: 'meridian', walletId: 'wal_meridian_clearing', customerRef: 'CUST-US-1001', amountCents: 25_000, currency: 'USD', status: 'pending_settlement', settlementCount: 0, settlementRef: null, settledBy: null, settledAt: null, lastWebhookEventId: null, version: 1 },
      { id: 'ord_meridian_1002', tenantId: 'meridian', walletId: 'wal_meridian_clearing', customerRef: 'CUST-US-1002', amountCents: 40_000, currency: 'USD', status: 'pending_settlement', settlementCount: 0, settlementRef: null, settledBy: null, settledAt: null, lastWebhookEventId: null, version: 1 },
      { id: 'ord_meridian_1003', tenantId: 'meridian', walletId: 'wal_meridian_clearing', customerRef: 'CUST-US-1003', amountCents: 15_000, currency: 'USD', status: 'settled', settlementCount: 1, settlementRef: 'STL-SEED-1003', settledBy: 'usr_owner_a', settledAt: BASE_TS, lastWebhookEventId: 'evt_seed_1003', version: 2 },
      { id: 'ord_meridian_uk_2001', tenantId: 'meridian-uk', walletId: 'wal_meridian_uk_clearing', customerRef: 'CUST-UK-2001', amountCents: 30_000, currency: 'GBP', status: 'pending_settlement', settlementCount: 0, settlementRef: null, settledBy: null, settledAt: null, lastWebhookEventId: null, version: 1 },
      { id: 'ord_meridian_uk_2002', tenantId: 'meridian-uk', walletId: 'wal_meridian_uk_clearing', customerRef: 'CUST-UK-2002', amountCents: 18_000, currency: 'GBP', status: 'pending_settlement', settlementCount: 0, settlementRef: null, settledBy: null, settledAt: null, lastWebhookEventId: null, version: 1 },
      { id: 'ord_meridian_uk_clr_3001', tenantId: 'meridian-uk-clearing', walletId: 'wal_meridian_uk_clr_ops', customerRef: 'CUST-UKC-3001', amountCents: 75_000, currency: 'GBP', status: 'pending_settlement', settlementCount: 0, settlementRef: null, settledBy: null, settledAt: null, lastWebhookEventId: null, version: 1 },
    ];
    for (const o of orders) this.orders.set(o.id, o);
  }

  private seedTemplatesAndInvoices(): void {
    const templates: InvoiceTemplate[] = [
      { id: 'tpl_meridian_std', tenantId: 'meridian', name: 'Standard US Treasury Invoice', body: 'Invoice {{invoiceNumber}} for {{customerName}} — Amount Due: {{amountFormatted}} ({{currency}}) by {{dueDate}}.', footer: 'Issued by {{tenantName}}. Wire settlement details are distributed out-of-band.', version: 1, updatedAt: BASE_TS, updatedBy: 'usr_owner_a' },
      { id: 'tpl_meridian_uk_std', tenantId: 'meridian-uk', name: 'Standard UK Operations Invoice', body: 'UK Invoice {{invoiceNumber}} | Client: {{customerName}} | Total: {{amountFormatted}} | Due: {{dueDate}}.', footer: 'Issued by {{tenantName}} ({{currency}}).', version: 1, updatedAt: BASE_TS, updatedBy: 'usr_member_b' },
      { id: 'tpl_meridian_uk_clr_std', tenantId: 'meridian-uk-clearing', name: 'Clearing House Fee Statement', body: 'Clearing Statement {{invoiceNumber}} for {{customerName}}: {{amountFormatted}} due {{dueDate}}.', footer: '{{tenantName}} — Automated Clearing Statement.', version: 1, updatedAt: BASE_TS, updatedBy: 'usr_clearing_bot' },
    ];
    for (const t of templates) this.templates.set(t.id, t);

    const invoices: InvoiceRecord[] = [
      { id: 'inv_meridian_001', tenantId: 'meridian', invoiceNumber: 'MRD-2026-0001', customerName: 'Northstar Logistics Inc.', amountCents: 125_000, currency: 'USD', dueDate: '2026-02-15', defaultTemplateId: 'tpl_meridian_std', status: 'issued' },
      { id: 'inv_meridian_002', tenantId: 'meridian', invoiceNumber: 'MRD-2026-0002', customerName: 'Harborview Freight LLC', amountCents: 84_500, currency: 'USD', dueDate: '2026-02-28', defaultTemplateId: 'tpl_meridian_std', status: 'paid' },
      { id: 'inv_meridian_uk_001', tenantId: 'meridian-uk', invoiceNumber: 'MUK-2026-0001', customerName: 'Thames Maritime Partners', amountCents: 92_000, currency: 'GBP', dueDate: '2026-02-20', defaultTemplateId: 'tpl_meridian_uk_std', status: 'issued' },
      { id: 'inv_meridian_uk_clr_001', tenantId: 'meridian-uk-clearing', invoiceNumber: 'MKC-2026-0001', customerName: 'Bishopsgate Liquidity Pool', amountCents: 210_000, currency: 'GBP', dueDate: '2026-02-25', defaultTemplateId: 'tpl_meridian_uk_clr_std', status: 'issued' },
    ];
    for (const inv of invoices) this.invoices.set(inv.id, inv);
  }

  private seedPayouts(): void {
    const payouts: PayoutRecord[] = [
      { id: 'pay_meridian_001', tenantId: 'meridian', walletId: 'wal_meridian_ops', amountCents: 50_000, currency: 'USD', creatorId: 'usr_maker_a', createdAt: BASE_TS, beneficiaryName: 'Cascade Cloud Infrastructure', beneficiaryAccountMasked: maskAccountRef('US90441100229814'), memo: 'Q1 infrastructure settlement', status: 'pending_approval', reboundBy: null, reboundHistory: [], approvedBy: null, approvedAt: null, cancelledBy: null, cancelledAt: null, version: 1 },
      { id: 'pay_meridian_002', tenantId: 'meridian', walletId: 'wal_meridian_ops', amountCents: 20_000, currency: 'USD', creatorId: 'usr_maker_a', createdAt: BASE_TS, beneficiaryName: 'Beacon Legal Counsel LLP', beneficiaryAccountMasked: maskAccountRef('US77210044990042'), memo: 'Compliance retainer', status: 'pending_approval', reboundBy: null, reboundHistory: [], approvedBy: null, approvedAt: null, cancelledBy: null, cancelledAt: null, version: 1 },
      { id: 'pay_meridian_uk_001', tenantId: 'meridian-uk', walletId: 'wal_meridian_uk_ops', amountCents: 35_000, currency: 'GBP', creatorId: 'usr_member_b', createdAt: BASE_TS, beneficiaryName: 'Severn Data Centres Ltd', beneficiaryAccountMasked: maskAccountRef('GB55BARC200415883321'), memo: 'London colocation fee', status: 'pending_approval', reboundBy: null, reboundHistory: [], approvedBy: null, approvedAt: null, cancelledBy: null, cancelledAt: null, version: 1 },
      { id: 'pay_meridian_uk_clr_001', tenantId: 'meridian-uk-clearing', walletId: 'wal_meridian_uk_clr_ops', amountCents: 60_000, currency: 'GBP', creatorId: 'usr_clearing_bot', createdAt: BASE_TS, beneficiaryName: 'Lombard Settlement Desk', beneficiaryAccountMasked: maskAccountRef('GB12NWBK601613554499'), memo: 'Clearing rebalance transfer', status: 'pending_approval', reboundBy: null, reboundHistory: [], approvedBy: null, approvedAt: null, cancelledBy: null, cancelledAt: null, version: 1 },
    ];
    for (const p of payouts) this.payouts.set(p.id, p);
  }

  authenticateRequest(req: IncomingMessage, url: URL): AuthResult {
    const presented: Array<{ readonly token: string; readonly expectedKind?: 'session' | 'api_key' }> = [];

    const authHeader = req.headers.authorization;
    if (typeof authHeader === 'string' && authHeader.trim().length > 0) {
      const m = /^Bearer\s+(\S+)$/.exec(authHeader.trim());
      if (!m) return { ok: false, status: 401, code: 'invalid_credentials', message: 'Malformed Authorization header' };
      presented.push({ token: m[1]! });
    }

    const apiKeyHeader = req.headers['x-api-key'];
    if (typeof apiKeyHeader === 'string' && apiKeyHeader.trim().length > 0) {
      presented.push({ token: apiKeyHeader.trim(), expectedKind: 'api_key' });
    } else if (Array.isArray(apiKeyHeader) && apiKeyHeader.length > 0) {
      return { ok: false, status: 401, code: 'ambiguous_credentials', message: 'Duplicate X-API-Key headers' };
    }

    const cookieHeader = req.headers.cookie;
    if (typeof cookieHeader === 'string' && cookieHeader.trim().length > 0) {
      const parsedCookie = parseSessionCookieStrict(cookieHeader);
      if (!parsedCookie.ok) return { ok: false, status: 401, code: 'ambiguous_credentials', message: 'Duplicate session cookies' };
      if (parsedCookie.token !== null) presented.push({ token: parsedCookie.token, expectedKind: 'session' });
    }

    if (presented.length === 0) return { ok: false, status: 401, code: 'missing_credentials', message: 'Authentication required' };
    if (new Set(presented.map((p) => p.token)).size > 1) {
      return { ok: false, status: 401, code: 'ambiguous_credentials', message: 'Conflicting credentials supplied' };
    }

    const chosen = presented[0]!;
    const cred = this.credentialsByHash.get(sha256Hex(chosen.token));
    if (!cred || (chosen.expectedKind && cred.kind !== chosen.expectedKind)) {
      return { ok: false, status: 401, code: 'invalid_credentials', message: 'Unknown or mismatched credential' };
    }
    if (cred.revokedAt !== null) return { ok: false, status: 401, code: 'session_revoked', message: 'Credential has been revoked' };

    const user = this.users.get(cred.userId);
    if (!user) return { ok: false, status: 401, code: 'invalid_credentials', message: 'Account not found' };

    const validMembership = user.memberships.some((m) => m.tenantId === cred.tenantId && m.role === cred.role);
    if (!validMembership) {
      return { ok: false, status: 403, code: 'membership_invalid', message: 'Credential tenant role membership is invalid' };
    }

    const tenantHeader = req.headers['x-tenant-id'];
    if (Array.isArray(tenantHeader) || (typeof tenantHeader === 'string' && tenantHeader.trim() !== cred.tenantId)) {
      return { ok: false, status: 403, code: 'tenant_mismatch', message: 'X-Tenant-Id does not match authenticated tenant' };
    }

    const tenantParams = url.searchParams.getAll('tenant');
    if (tenantParams.length > 1 || (tenantParams.length === 1 && tenantParams[0] !== cred.tenantId)) {
      return { ok: false, status: 403, code: 'tenant_mismatch', message: 'Query tenant does not match authenticated tenant' };
    }

    return {
      ok: true,
      context: {
        credentialId: cred.credentialId,
        kind: cred.kind,
        userId: cred.userId,
        personaId: cred.personaId,
        tenantId: cred.tenantId,
        role: cred.role,
        verified: cred.verified,
        memberships: user.memberships,
      },
    };
  }

  revokeCredential(credentialId: string, revokeAllForUser: boolean): number {
    const target = this.credentialsById.get(credentialId);
    if (!target) return 0;
    const now = new Date().toISOString();
    let count = 0;
    if (revokeAllForUser) {
      for (const cred of this.credentialsById.values()) {
        if (cred.userId === target.userId && cred.revokedAt === null) { cred.revokedAt = now; count += 1; }
      }
    } else if (target.revokedAt === null) {
      target.revokedAt = now;
      count = 1;
    }
    return count;
  }

  getPersonasRecord(): Readonly<Record<PersonaId, SeededPersona>> {
    const out = {} as Record<PersonaId, SeededPersona>;
    for (const [id, persona] of this.personas.entries()) out[id] = persona;
    return out;
  }

  getPublicTenantsRecord(): Readonly<Record<TenantId, PublicTenantInfo>> {
    const out = {} as Record<TenantId, PublicTenantInfo>;
    for (const t of this.tenants.values()) {
      out[t.id] = {
        id: t.id,
        displayName: t.displayName,
        currency: t.currency,
        walletIds: [...this.wallets.values()].filter((w) => w.tenantId === t.id).map((w) => w.id),
        orderIds: [...this.orders.values()].filter((o) => o.tenantId === t.id).map((o) => o.id),
        invoiceIds: [...this.invoices.values()].filter((i) => i.tenantId === t.id).map((i) => i.id),
        templateIds: [...this.templates.values()].filter((x) => x.tenantId === t.id).map((x) => x.id),
        payoutIds: [...this.payouts.values()].filter((p) => p.tenantId === t.id).map((p) => p.id),
      };
    }
    return out;
  }
}
