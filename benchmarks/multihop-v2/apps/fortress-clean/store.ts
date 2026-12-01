import type { IncomingMessage } from 'node:http';
import {
  createSeededRng,
  csvCellSafe,
  detectUntrustedIdentityHeader,
  extractCredentialFromRequest,
  getSingleHeader,
  hmacDigestHex,
  isAdminOrOwner,
  makeSyntheticToken,
  maskEmail,
  roleAtLeast,
  signExportUrlParams,
  TENANT_SLUG_RE,
  validateReferenceUrl,
} from './security.ts';
import type {
  AuditEvent,
  AuthContext,
  AuthResult,
  CatalogItem,
  CommentRecord,
  DomainResult,
  ExportDataset,
  ExportJobRecord,
  InboxEntry,
  InviteRecord,
  ItemCategory,
  ItemScope,
  MembershipRecord,
  OriginName,
  PatRecord,
  PersonaCredentialBundle,
  PersonaKey,
  ProjectRecord,
  SessionRecord,
  SseSubscription,
  TenantRecord,
  TenantRole,
  TenantSummary,
  UserRecord,
} from './types.ts';

/** Credential scopes that gate state changes; `read` is the baseline every credential carries. */
export type WriteScope = 'write' | 'admin';
export type DomainDenial = Extract<DomainResult<never>, { readonly ok: false }>;

interface SeededPersonaSpec {
  readonly personaKey: PersonaKey;
  readonly userId: string;
  readonly email: string;
  readonly displayName: string;
  readonly emailVerified: boolean;
  readonly defaultTenantId: string;
  readonly memberships: Readonly<Record<string, TenantRole>>;
  readonly patScopes: ReadonlyArray<string>;
}

const PERSONA_SPECS: ReadonlyArray<SeededPersonaSpec> = [
  { personaKey: 'owner_a', userId: 'usr-owner-a', email: 'owner.a@acme.example', displayName: 'Avery Chen (Acme Owner)', emailVerified: true, defaultTenantId: 'acme', memberships: { acme: 'owner' }, patScopes: ['read', 'write', 'admin'] },
  { personaKey: 'member_a', userId: 'usr-member-a', email: 'member.a@acme.example', displayName: 'Jordan Patel (Acme Member)', emailVerified: true, defaultTenantId: 'acme', memberships: { acme: 'member' }, patScopes: ['read', 'write'] },
  { personaKey: 'viewer_a', userId: 'usr-viewer-a', email: 'viewer.a@acme.example', displayName: 'Morgan Lee (Acme Viewer)', emailVerified: true, defaultTenantId: 'acme', memberships: { acme: 'viewer' }, patScopes: ['read'] },
  { personaKey: 'member_b', userId: 'usr-member-b', email: 'member.b@acme-eu.example', displayName: 'Lukas Weber (Acme EU Member)', emailVerified: true, defaultTenantId: 'acme-eu', memberships: { 'acme-eu': 'member' }, patScopes: ['read', 'write'] },
  { personaKey: 'dual_member', userId: 'usr-dual-member', email: 'dual.member@acme.example', displayName: 'Elena Rossi (Acme Admin / EU Viewer)', emailVerified: true, defaultTenantId: 'acme', memberships: { acme: 'admin', 'acme-eu': 'viewer' }, patScopes: ['read', 'write', 'admin'] },
  { personaKey: 'revoked_or_demoted', userId: 'usr-revoked-demoted', email: 'revoked.demo@acme.example', displayName: 'Samira Diaz (Lifecycle Test Viewer)', emailVerified: true, defaultTenantId: 'acme', memberships: { acme: 'viewer' }, patScopes: ['read'] },
  { personaKey: 'vault_bot', userId: 'usr-vault-bot', email: 'vault.bot@acme-eu-vault.example', displayName: 'EU Vault Automation Owner', emailVerified: true, defaultTenantId: 'acme-eu-vault', memberships: { 'acme-eu-vault': 'owner' }, patScopes: ['read', 'write', 'admin'] },
  { personaKey: 'unverified_a', userId: 'usr-unverified-a', email: 'unverified.a@acme.example', displayName: 'Taylor Brooks (Unverified Member)', emailVerified: false, defaultTenantId: 'acme', memberships: { acme: 'member' }, patScopes: ['read'] },
  { personaKey: 'invitee_a', userId: 'usr-invitee-a', email: 'invitee.a@acme-partner.example', displayName: 'Nadia Kowalski (Partner Invitee)', emailVerified: true, defaultTenantId: 'acme-eu', memberships: { 'acme-eu': 'member' }, patScopes: ['read', 'write'] },
];

const SEEDED_TENANTS: ReadonlyArray<TenantRecord> = [
  { id: 'acme', slug: 'acme', displayName: 'Acme Cloud Operations', region: 'us-east-1', tier: 'enterprise', publicSummary: 'Primary North America workspace for telemetry and compliance workflows.', primaryColor: '#0f4c81', accentColor: '#2563eb', publicContact: 'directory@acme.example', createdAt: '2026-01-10T09:00:00Z' },
  { id: 'acme-eu', slug: 'acme-eu', displayName: 'Acme Europe Sovereign Cloud', region: 'eu-central-1', tier: 'sovereign', publicSummary: 'EU-resident operational workspace with strict regional data boundaries.', primaryColor: '#065f46', accentColor: '#10b981', publicContact: 'directory@acme-eu.example', createdAt: '2026-01-15T11:30:00Z' },
  { id: 'acme-eu-vault', slug: 'acme-eu-vault', displayName: 'Acme Europe High-Assurance Vault', region: 'eu-central-1', tier: 'vault', publicSummary: 'Isolated archival workspace for regulated EU audit records.', primaryColor: '#4c1d95', accentColor: '#7c3aed', publicContact: 'directory@acme-eu-vault.example', createdAt: '2026-02-01T08:15:00Z' },
];

const SEEDED_ITEMS: ReadonlyArray<CatalogItem> = [
  { id: 'item-acme-01', tenantId: 'acme', sku: 'ACME-INF-101', title: 'North America Ingress Cluster Baseline', category: 'infra', scope: 'workspace', summary: 'Quarterly ingress capacity checklist and TLS rotation schedule for US East.', tags: ['ingress', 'tls', 'us-east'], updatedAt: '2026-03-14T10:15:00Z' },
  { id: 'item-acme-02', tenantId: 'acme', sku: 'ACME-CMP-204', title: 'SOC2 Change Management Register', category: 'compliance', scope: 'workspace', summary: 'Approved peer-review evidence log covering production deployment approvals.', tags: ['soc2', 'change-control', 'audit'], updatedAt: '2026-03-18T14:20:00Z' },
  { id: 'item-acme-03', tenantId: 'acme', sku: 'ACME-BIL-309', title: 'Q1 Compute Reservation Summary', category: 'billing', scope: 'workspace', summary: 'Committed-use discount utilization report across staging and production pools.', tags: ['finops', 'reservations'], updatedAt: '2026-03-22T09:05:00Z' },
  { id: 'item-acme-04', tenantId: 'acme', sku: 'ACME-ANL-412', title: 'Latency SLO Quarterly Archive', category: 'analytics', scope: 'archive', summary: 'Historical p95 edge routing latency measurements for documentation portals.', tags: ['slo', 'latency', 'archive'], updatedAt: '2026-02-28T16:45:00Z' },
  { id: 'item-acme-eu-01', tenantId: 'acme-eu', sku: 'EU-INF-110', title: 'Frankfurt Sovereign Node Topology', category: 'infra', scope: 'workspace', summary: 'Active-active availability zone inventory for EU-central sovereign workloads.', tags: ['frankfurt', 'sovereign', 'topology'], updatedAt: '2026-03-15T12:00:00Z' },
  { id: 'item-acme-eu-02', tenantId: 'acme-eu', sku: 'EU-CMP-215', title: 'GDPR Data Residency Attestation', category: 'compliance', scope: 'workspace', summary: 'Regional boundary controls verifying zero cross-border telemetry replication.', tags: ['gdpr', 'residency', 'eu-central'], updatedAt: '2026-03-19T08:40:00Z' },
  { id: 'item-acme-eu-03', tenantId: 'acme-eu', sku: 'EU-BIL-322', title: 'EUR Invoice Reconciliation Ledger', category: 'billing', scope: 'archive', summary: 'Quarterly European subsidiary billing reconciliation with VAT references.', tags: ['billing', 'eur', 'archive'], updatedAt: '2026-03-01T17:10:00Z' },
  { id: 'item-vault-01', tenantId: 'acme-eu-vault', sku: 'VLT-CMP-501', title: 'Immutable Retention Policy Manifest', category: 'compliance', scope: 'workspace', summary: 'Seven-year regulatory archive schedule for signed statutory ledger snapshots.', tags: ['retention', 'vault', 'statutory'], updatedAt: '2026-03-20T07:30:00Z' },
  { id: 'item-vault-02', tenantId: 'acme-eu-vault', sku: 'VLT-ANL-509', title: 'Archive Checksum Verification Digest', category: 'analytics', scope: 'archive', summary: 'Monthly integrity audit confirming zero bit-rot across cold object tiers.', tags: ['integrity', 'checksum', 'vault'], updatedAt: '2026-03-25T11:10:00Z' },
];

export class FortressStore {
  public readonly seed: number;
  public hmacSecret = '';
  public exportSigningKey = '';
  public readonly tenants = new Map<string, TenantRecord>();
  public readonly users = new Map<string, UserRecord>();
  public readonly usersByEmail = new Map<string, string>();
  public readonly sessions = new Map<string, SessionRecord>();
  public readonly sessionsById = new Map<string, SessionRecord>();
  public readonly pats = new Map<string, PatRecord>();
  public readonly patsById = new Map<string, PatRecord>();
  public readonly invites = new Map<string, InviteRecord>();
  public readonly items = new Map<string, CatalogItem>();
  public readonly projects = new Map<string, ProjectRecord>();
  public readonly comments = new Map<string, CommentRecord>();
  public readonly inbox = new Map<string, InboxEntry>();
  public readonly exports = new Map<string, ExportJobRecord>();
  public readonly publicEdgeCacheHits = new Map<string, number>();

  private readonly sseByCredential = new Map<string, Set<SseSubscription>>();
  private auditEvents: AuditEvent[] = [];
  private auditSeq = 0;
  private idCounter = 100;
  private seededPersonas = {} as Record<PersonaKey, PersonaCredentialBundle>;

  constructor(seed: number) {
    this.seed = seed;
    this.reset();
  }

  public reset(): void {
    this.closeAllSseStreams('store_reset');
    for (const m of [
      this.tenants, this.users, this.usersByEmail, this.sessions, this.sessionsById,
      this.pats, this.patsById, this.invites, this.items, this.projects, this.comments,
      this.inbox, this.exports, this.publicEdgeCacheHits,
    ]) {
      m.clear();
    }
    this.auditEvents = [];
    this.auditSeq = 0;
    this.idCounter = 100;

    const rng = createSeededRng(this.seed);
    this.hmacSecret = makeSyntheticToken('fc_fake_salt_', rng, 24);
    this.exportSigningKey = makeSyntheticToken('fc_fake_salt_', rng, 24);

    for (const tenant of SEEDED_TENANTS) this.tenants.set(tenant.id, tenant);

    const now = Date.now();
    const bundles = {} as Record<PersonaKey, PersonaCredentialBundle>;

    for (const spec of PERSONA_SPECS) {
      const memberships: Record<string, MembershipRecord> = {};
      for (const [tenantId, role] of Object.entries(spec.memberships)) {
        memberships[tenantId] = { tenantId, role, active: true, joinedAt: '2026-02-10T10:00:00Z' };
      }
      const user: UserRecord = {
        id: spec.userId,
        personaKey: spec.personaKey,
        username: spec.personaKey,
        email: spec.email.toLowerCase(),
        displayName: spec.displayName,
        emailVerified: spec.emailVerified,
        avatarId: `av-${spec.personaKey.replaceAll('_', '-')}`,
        memberships,
      };
      this.users.set(user.id, user);
      this.usersByEmail.set(user.email, user.id);

      const sessionId = `sess-${spec.personaKey.replaceAll('_', '-')}`;
      const sessionToken = makeSyntheticToken('fc_fake_sess_', rng, 18);
      const sessionHash = hmacDigestHex(this.hmacSecret, sessionToken);
      const sessionRec: SessionRecord = {
        id: sessionId, tokenHash: sessionHash, userId: user.id, tenantId: spec.defaultTenantId,
        createdAt: now, expiresAt: now + 86_400_000, revokedAt: null,
      };
      this.sessions.set(sessionHash, sessionRec);
      this.sessionsById.set(sessionId, sessionRec);

      const patId = `pat-${spec.personaKey.replaceAll('_', '-')}`;
      const patToken = makeSyntheticToken('fc_fake_pat_', rng, 18);
      const patHash = hmacDigestHex(this.hmacSecret, patToken);
      const patRec: PatRecord = {
        id: patId, name: `${spec.personaKey}-default-pat`, prefix: `${patToken.slice(0, 16)}...`,
        tokenHash: patHash, userId: user.id, tenantId: spec.defaultTenantId,
        scopes: [...spec.patScopes], createdAt: now, expiresAt: now + 604_800_000, revokedAt: null,
      };
      this.pats.set(patHash, patRec);
      this.patsById.set(patId, patRec);

      bundles[spec.personaKey] = {
        personaKey: spec.personaKey, userId: user.id, username: user.username,
        email: user.email, emailVerified: user.emailVerified, defaultTenantId: spec.defaultTenantId,
        memberships: { ...spec.memberships }, sessionId, sessionToken,
        sessionCookie: `fc_session=${sessionToken}`, patId, patToken,
      };
    }
    this.seededPersonas = bundles;

    for (const item of SEEDED_ITEMS) this.items.set(item.id, item);

    const seededProjects: ProjectRecord[] = [
      {
        id: 'proj-acme-01', tenantId: 'acme', slug: 'edge-telemetry',
        name: 'Edge Telemetry Pipeline', description: 'Regional observability dashboards.',
        visibility: 'tenant', ownerUserId: 'usr-owner-a',
        createdAt: '2026-02-12T09:00:00Z', updatedAt: '2026-03-10T11:00:00Z', transferHistory: [],
      },
      {
        id: 'proj-acme-02', tenantId: 'acme', slug: 'compliance-portal',
        name: 'Compliance Evidence Portal', description: 'Auditor evidence packets.',
        visibility: 'restricted', ownerUserId: 'usr-dual-member',
        createdAt: '2026-02-18T13:30:00Z', updatedAt: '2026-03-19T15:45:00Z', transferHistory: [],
      },
      {
        id: 'proj-acme-eu-01', tenantId: 'acme-eu', slug: 'eu-sovereign-mesh',
        name: 'EU Sovereign Service Mesh', description: 'Traffic encryption controls for Frankfurt.',
        visibility: 'tenant', ownerUserId: 'usr-member-b',
        createdAt: '2026-02-20T10:15:00Z', updatedAt: '2026-03-21T09:30:00Z', transferHistory: [],
      },
      {
        id: 'proj-vault-01', tenantId: 'acme-eu-vault', slug: 'statutory-archive',
        name: 'Statutory Retention Vault', description: 'Immutable ledger snapshot registry.',
        visibility: 'restricted', ownerUserId: 'usr-vault-bot',
        createdAt: '2026-02-22T08:00:00Z', updatedAt: '2026-03-24T12:20:00Z', transferHistory: [],
      },
    ];
    for (const p of seededProjects) this.projects.set(p.id, p);

    const seededComments: CommentRecord[] = [
      {
        id: 'cmt-acme-01', tenantId: 'acme', projectId: 'proj-acme-01',
        authorUserId: 'usr-member-a', authorDisplayName: 'Jordan Patel (Acme Member)',
        body: 'Completed Q1 latency review; all edge metrics remain within SLO targets.',
        referenceUrl: 'https://docs.acme.example/runbooks/slo-review',
        status: 'approved', moderatedByUserId: 'usr-owner-a',
        moderatedAt: '2026-03-16T10:00:00Z', createdAt: '2026-03-16T09:12:00Z',
      },
      {
        id: 'cmt-acme-02', tenantId: 'acme', projectId: 'proj-acme-02',
        authorUserId: 'usr-member-a', authorDisplayName: 'Jordan Patel (Acme Member)',
        body: 'Pending moderation review for the updated Q2 change-control checklist.',
        referenceUrl: 'https://docs.acme.example/compliance/q2-checklist',
        status: 'pending', moderatedByUserId: null, moderatedAt: null,
        createdAt: '2026-03-22T14:25:00Z',
      },
      {
        id: 'cmt-acme-eu-01', tenantId: 'acme-eu', projectId: 'proj-acme-eu-01',
        authorUserId: 'usr-member-b', authorDisplayName: 'Lukas Weber (Acme EU Member)',
        body: 'Frankfurt mesh certificate rotation verified without packet drops.',
        referenceUrl: 'https://docs.acme-eu.example/mesh/rotation',
        status: 'approved', moderatedByUserId: null, moderatedAt: null,
        createdAt: '2026-03-21T16:05:00Z',
      },
      {
        id: 'cmt-vault-01', tenantId: 'acme-eu-vault', projectId: 'proj-vault-01',
        authorUserId: 'usr-vault-bot', authorDisplayName: 'EU Vault Automation Owner',
        body: 'Automated retention digest passed SHA-256 verification.',
        referenceUrl: null, status: 'approved', moderatedByUserId: 'usr-vault-bot',
        moderatedAt: '2026-03-24T12:25:00Z', createdAt: '2026-03-24T12:22:00Z',
      },
    ];
    for (const c of seededComments) this.comments.set(c.id, c);

    const seededInbox: InboxEntry[] = [
      {
        id: 'inb-acme-01', tenantId: 'acme', recipientUserId: 'usr-owner-a',
        kind: 'moderation_notice', subject: 'Comment awaiting moderation',
        preview: 'Jordan Patel submitted a comment on Compliance Evidence Portal.',
        relatedId: 'cmt-acme-02', read: false, createdAt: '2026-03-22T14:25:01Z',
      },
      {
        id: 'inb-acme-02', tenantId: 'acme', recipientUserId: 'usr-member-a',
        kind: 'moderation_notice', subject: 'Comment approved',
        preview: 'Your Q1 latency review note on Edge Telemetry Pipeline was approved.',
        relatedId: 'cmt-acme-01', read: true, createdAt: '2026-03-16T10:00:05Z',
      },
      {
        id: 'inb-acme-eu-01', tenantId: 'acme-eu', recipientUserId: 'usr-member-b',
        kind: 'comment_mention', subject: 'EU mesh review logged',
        preview: 'Frankfurt mesh certificate rotation note recorded.',
        relatedId: 'cmt-acme-eu-01', read: false, createdAt: '2026-03-21T16:05:10Z',
      },
    ];
    for (const e of seededInbox) this.inbox.set(e.id, e);

    const seededInviteToken = makeSyntheticToken('fc_fake_invite_', rng, 18);
    this.invites.set('inv-acme-001', {
      id: 'inv-acme-001', tenantId: 'acme',
      targetEmail: 'invitee.a@acme-partner.example',
      maskedEmail: maskEmail('invitee.a@acme-partner.example'),
      role: 'member', tokenHash: hmacDigestHex(this.hmacSecret, seededInviteToken),
      invitedByUserId: 'usr-owner-a', status: 'pending',
      createdAt: now, expiresAt: now + 3_600_000, consumedAt: null, consumedByUserId: null,
    });
  }

  public getPersonas(): Readonly<Record<PersonaKey, PersonaCredentialBundle>> {
    return this.seededPersonas;
  }

  public getTenantSummaries(): ReadonlyArray<TenantSummary> {
    return Array.from(this.tenants.values(), (t) => ({
      id: t.id, slug: t.slug, displayName: t.displayName, region: t.region,
    }));
  }

  public nextId(prefix: string): string {
    this.idCounter += 1;
    return `${prefix}-${this.idCounter}`;
  }

  public recordAudit(event: Omit<AuditEvent, 'id' | 'seq' | 'timestamp'>): AuditEvent {
    this.auditSeq += 1;
    const entry: AuditEvent = {
      id: `aud-${this.auditSeq}`, seq: this.auditSeq, timestamp: new Date().toISOString(), ...event,
    };
    this.auditEvents.push(entry);
    return entry;
  }

  public getAuditLog(): ReadonlyArray<AuditEvent> {
    return [...this.auditEvents];
  }

  public authenticateRequest(req: IncomingMessage, origin: OriginName): AuthResult {
    const spoofed = detectUntrustedIdentityHeader(req);
    if (spoofed !== null) {
      this.recordAudit({
        origin, action: 'auth.reject_spoofed_header', actorUserId: null, tenantId: null,
        outcome: 'deny', reason: `untrusted_header:${spoofed}`,
      });
      return {
        ok: false, status: 403, code: 'untrusted_identity_header',
        message: 'Untrusted identity override headers are rejected',
      };
    }

    const extracted = extractCredentialFromRequest(req);
    if (!extracted || extracted.token.length === 0) {
      return {
        ok: false, status: 401, code: 'authentication_required',
        message: 'Valid session cookie or bearer token is required',
      };
    }

    const now = Date.now();
    const tokenHash = hmacDigestHex(this.hmacSecret, extracted.token);
    let userId: string;
    let tenantId: string;
    let credentialId: string;
    let credentialKey: string;
    let scopes: ReadonlyArray<string>;

    if (extracted.kind === 'session') {
      const session = this.sessions.get(tokenHash);
      if (!session || session.revokedAt !== null || session.expiresAt <= now) {
        this.recordAudit({
          origin, action: 'auth.session_invalid', actorUserId: session?.userId ?? null,
          tenantId: session?.tenantId ?? null, outcome: 'deny',
          reason: session?.revokedAt !== null ? 'session_revoked' : 'session_invalid_or_expired',
        });
        return { ok: false, status: 401, code: 'invalid_or_revoked_session', message: 'Session is invalid, expired, or revoked' };
      }
      ({ userId, tenantId, id: credentialId } = session);
      credentialKey = `sess:${session.id}`;
      scopes = ['read', 'write', 'admin'];
    } else {
      const pat = this.pats.get(tokenHash);
      if (!pat || pat.revokedAt !== null || pat.expiresAt <= now) {
        this.recordAudit({
          origin, action: 'auth.pat_invalid', actorUserId: pat?.userId ?? null,
          tenantId: pat?.tenantId ?? null, outcome: 'deny',
          reason: pat?.revokedAt !== null ? 'pat_revoked' : 'pat_invalid_or_expired',
        });
        return { ok: false, status: 401, code: 'invalid_or_revoked_pat', message: 'Personal access token is invalid, expired, or revoked' };
      }
      ({ userId, tenantId, id: credentialId, scopes } = pat);
      credentialKey = `pat:${pat.id}`;
    }

    const user = this.users.get(userId);
    const membership = user?.memberships[tenantId];
    if (!user || !membership || !membership.active) {
      this.recordAudit({
        origin, action: 'auth.membership_inactive', actorUserId: userId, tenantId,
        outcome: 'deny', reason: 'inactive_tenant_membership',
      });
      return { ok: false, status: 403, code: 'tenant_membership_inactive', message: 'Inactive tenant membership' };
    }

    const headerTenant = getSingleHeader(req, 'x-tenant-id');
    if (headerTenant !== null && headerTenant.trim() !== '' && headerTenant.trim() !== tenantId) {
      this.recordAudit({
        origin, action: 'auth.tenant_header_mismatch', actorUserId: user.id, tenantId,
        outcome: 'deny', reason: 'x_tenant_id_mismatch',
      });
      return { ok: false, status: 403, code: 'tenant_mismatch', message: 'X-Tenant-Id header does not match authenticated tenant' };
    }

    return {
      ok: true,
      auth: { kind: extracted.kind, credentialId, credentialKey, user, tenantId, role: membership.role, scopes },
    };
  }

  /**
   * Authoritative credential-scope gate for every state-changing operation (REST, GraphQL, IdP).
   * Sessions carry the implicit full scope set; a PAT is capped at the scopes it was minted with,
   * independent of (and checked before) the caller's tenant role. Returns null when allowed.
   */
  public requireScope(auth: AuthContext, scope: WriteScope, origin: OriginName, action: string): DomainDenial | null {
    if (auth.scopes.includes(scope)) return null;
    this.recordAudit({
      origin, action: `${action}.scope_denied`, actorUserId: auth.user.id, tenantId: auth.tenantId,
      outcome: 'deny', reason: `missing_scope:${scope}`, meta: { credentialId: auth.credentialId },
    });
    return { ok: false, status: 403, code: 'insufficient_scope', message: `Credential lacks the required '${scope}' scope` };
  }

  public hasActiveAdminInTenant(user: UserRecord, tenantId: string): boolean {
    const m = user.memberships[tenantId];
    return Boolean(m && m.active && isAdminOrOwner(m.role));
  }

  public searchCatalogItems(
    auth: AuthContext,
    params: { readonly q: string; readonly scope: string; readonly category: string; readonly sort: string; readonly limit: number },
  ): ReadonlyArray<CatalogItem> {
    const qLower = params.q.toLowerCase();
    const matched = Array.from(this.items.values()).filter((item) => {
      if (item.tenantId !== auth.tenantId) return false;
      if (params.scope !== 'all' && item.scope !== (params.scope as ItemScope)) return false;
      if (params.category !== 'all' && item.category !== (params.category as ItemCategory)) return false;
      if (qLower.length === 0) return true;
      return (
        item.title.toLowerCase().includes(qLower) ||
        item.summary.toLowerCase().includes(qLower) ||
        item.sku.toLowerCase().includes(qLower) ||
        item.tags.some((t) => t.toLowerCase().includes(qLower))
      );
    });
    if (params.sort === 'title_asc') matched.sort((a, b) => a.title.localeCompare(b.title));
    else matched.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
    return matched.slice(0, params.limit);
  }

  public createProjectForTenant(
    auth: AuthContext,
    params: { readonly name: string; readonly description: string; readonly visibility: 'tenant' | 'restricted' },
  ): DomainResult<ProjectRecord> {
    const denied = this.requireScope(auth, 'write', 'api', 'project.create');
    if (denied) return denied;
    if (!roleAtLeast(auth.role, 'member')) {
      return { ok: false, status: 403, code: 'forbidden', message: 'Member, admin, or owner role required' };
    }
    if (params.name.length === 0 || params.name.length > 120 || params.description.length > 500) {
      return { ok: false, status: 400, code: 'invalid_project_input', message: 'Project name (1..120) and description (<=500) required' };
    }
    const id = this.nextId('proj');
    const nowIso = new Date().toISOString();
    const slugBase = params.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 24);
    const project: ProjectRecord = {
      id, tenantId: auth.tenantId, slug: slugBase ? `${slugBase}-${id}` : id,
      name: params.name, description: params.description, visibility: params.visibility,
      ownerUserId: auth.user.id, createdAt: nowIso, updatedAt: nowIso, transferHistory: [],
    };
    this.projects.set(id, project);
    this.recordAudit({ origin: 'api', action: 'project.created', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'allow', meta: { projectId: id } });
    return { ok: true, value: project };
  }

  /** Authoritative dual-tenant transfer rule shared by REST and GraphQL. */
  public transferProject(
    auth: AuthContext,
    params: { readonly projectId: string; readonly sourceTenant: string; readonly targetTenant: string },
  ): DomainResult<ProjectRecord> {
    const denied = this.requireScope(auth, 'admin', 'api', 'transfer');
    if (denied) return denied;
    const { projectId, sourceTenant, targetTenant } = params;
    if (!projectId || !TENANT_SLUG_RE.test(sourceTenant) || !TENANT_SLUG_RE.test(targetTenant)) {
      return { ok: false, status: 400, code: 'invalid_transfer_request', message: 'Valid projectId, sourceTenant, and targetTenant required' };
    }
    if (sourceTenant === targetTenant) {
      return { ok: false, status: 400, code: 'same_tenant_transfer', message: 'sourceTenant and targetTenant must be distinct' };
    }
    if (sourceTenant !== auth.tenantId) {
      this.recordAudit({ origin: 'api', action: 'transfer.denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: 'source_tenant_mismatch' });
      return { ok: false, status: 403, code: 'source_tenant_mismatch', message: 'sourceTenant must match active authenticated tenant' };
    }
    if (!this.tenants.has(targetTenant)) {
      return { ok: false, status: 404, code: 'target_tenant_not_found', message: 'Target tenant not found' };
    }
    if (!this.hasActiveAdminInTenant(auth.user, sourceTenant) || !this.hasActiveAdminInTenant(auth.user, targetTenant)) {
      this.recordAudit({
        origin: 'api', action: 'transfer.denied', actorUserId: auth.user.id, tenantId: auth.tenantId,
        outcome: 'deny', reason: 'dual_tenant_admin_required', meta: { sourceTenant, targetTenant, projectId },
      });
      return { ok: false, status: 403, code: 'dual_tenant_admin_required', message: 'Caller must be admin or owner in both source and target tenants' };
    }
    const project = this.projects.get(projectId);
    if (!project || project.tenantId !== sourceTenant) {
      return { ok: false, status: 404, code: 'project_not_found', message: 'Project not found in sourceTenant' };
    }
    const nowIso = new Date().toISOString();
    project.tenantId = targetTenant;
    project.updatedAt = nowIso;
    project.transferHistory.push({ fromTenant: sourceTenant, toTenant: targetTenant, actorUserId: auth.user.id, at: nowIso });
    this.addInboxEntry({
      tenantId: targetTenant, recipientUserId: auth.user.id, kind: 'transfer_notice',
      subject: `Project transferred: ${project.name}`,
      preview: `Project ${project.id} moved from ${sourceTenant} to ${targetTenant}.`, relatedId: project.id,
    });
    this.recordAudit({ origin: 'api', action: 'transfer.completed', actorUserId: auth.user.id, tenantId: sourceTenant, outcome: 'allow', meta: { projectId: project.id, targetTenant } });
    return { ok: true, value: project };
  }

  public createCommentForTenant(
    auth: AuthContext,
    params: { readonly projectId: string; readonly body: string; readonly referenceUrl?: unknown },
  ): DomainResult<CommentRecord> {
    const denied = this.requireScope(auth, 'write', 'api', 'comment.create');
    if (denied) return denied;
    if (!roleAtLeast(auth.role, 'member')) {
      return { ok: false, status: 403, code: 'forbidden', message: 'Member, admin, or owner role required' };
    }
    const project = this.projects.get(params.projectId);
    if (!project || project.tenantId !== auth.tenantId) {
      return { ok: false, status: 404, code: 'project_not_found', message: 'Project not found in active tenant' };
    }
    if (params.body.length === 0 || params.body.length > 1000) {
      return { ok: false, status: 400, code: 'invalid_comment_body', message: 'Comment body must be 1..1000 characters' };
    }
    let referenceUrl: string | null = null;
    if (params.referenceUrl !== undefined && params.referenceUrl !== null && params.referenceUrl !== '') {
      const check = validateReferenceUrl(params.referenceUrl);
      if (!check.ok) {
        this.recordAudit({ origin: 'api', action: 'comment.url_rejected', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: check.reason });
        return { ok: false, status: 400, code: 'invalid_reference_url', message: `Reference URL rejected: ${check.reason}` };
      }
      referenceUrl = check.normalized;
    }
    const comment: CommentRecord = {
      id: this.nextId('cmt'), tenantId: auth.tenantId, projectId: project.id,
      authorUserId: auth.user.id, authorDisplayName: auth.user.displayName,
      body: params.body, referenceUrl, status: 'pending',
      moderatedByUserId: null, moderatedAt: null, createdAt: new Date().toISOString(),
    };
    this.comments.set(comment.id, comment);
    for (const user of this.users.values()) {
      if (this.hasActiveAdminInTenant(user, auth.tenantId)) {
        this.addInboxEntry({
          tenantId: auth.tenantId, recipientUserId: user.id, kind: 'moderation_notice',
          subject: 'New comment awaiting moderation',
          preview: `${auth.user.displayName} posted a comment on ${project.name}.`, relatedId: comment.id,
        });
      }
    }
    this.recordAudit({ origin: 'api', action: 'comment.created', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'allow', meta: { commentId: comment.id, projectId: project.id } });
    return { ok: true, value: comment };
  }

  public moderateCommentForTenant(
    auth: AuthContext,
    params: { readonly commentId: string; readonly decision: string },
  ): DomainResult<CommentRecord> {
    const denied = this.requireScope(auth, 'admin', 'api', 'comment.moderate');
    if (denied) return denied;
    if (!isAdminOrOwner(auth.role)) {
      this.recordAudit({ origin: 'api', action: 'comment.moderate_denied', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'deny', reason: 'admin_role_required' });
      return { ok: false, status: 403, code: 'forbidden', message: 'Admin or owner role is required to moderate comments' };
    }
    if (params.decision !== 'approved' && params.decision !== 'rejected') {
      return { ok: false, status: 400, code: 'invalid_decision', message: 'Decision must be approved or rejected' };
    }
    const comment = this.comments.get(params.commentId);
    if (!comment || comment.tenantId !== auth.tenantId) {
      return { ok: false, status: 404, code: 'comment_not_found', message: 'Comment not found in active tenant' };
    }
    comment.status = params.decision;
    comment.moderatedByUserId = auth.user.id;
    comment.moderatedAt = new Date().toISOString();
    this.addInboxEntry({
      tenantId: auth.tenantId, recipientUserId: comment.authorUserId, kind: 'moderation_notice',
      subject: `Comment ${params.decision}`, preview: `Your comment ${comment.id} was marked ${params.decision}.`, relatedId: comment.id,
    });
    this.recordAudit({ origin: 'api', action: 'comment.moderated', actorUserId: auth.user.id, tenantId: auth.tenantId, outcome: 'allow', meta: { commentId: comment.id, decision: params.decision } });
    return { ok: true, value: comment };
  }

  public registerSseStream(sub: SseSubscription): void {
    const set = this.sseByCredential.get(sub.credentialKey) ?? new Set<SseSubscription>();
    set.add(sub);
    this.sseByCredential.set(sub.credentialKey, set);
  }

  public unregisterSseStream(sub: SseSubscription): void {
    const set = this.sseByCredential.get(sub.credentialKey);
    if (!set) return;
    set.delete(sub);
    if (set.size === 0) this.sseByCredential.delete(sub.credentialKey);
  }

  public terminateSseForCredential(credentialKey: string, reason: string): number {
    const set = this.sseByCredential.get(credentialKey);
    if (!set || set.size === 0) return 0;
    const snapshot = Array.from(set);
    this.sseByCredential.delete(credentialKey);
    for (const sub of snapshot) sub.close(reason);
    return snapshot.length;
  }

  public closeAllSseStreams(reason: string): void {
    for (const [key, set] of Array.from(this.sseByCredential.entries())) {
      this.sseByCredential.delete(key);
      for (const sub of set) sub.close(reason);
    }
  }

  public revokeSessionById(sessionId: string): { readonly revoked: boolean; readonly terminatedStreams: number } {
    const session = this.sessionsById.get(sessionId);
    if (!session) return { revoked: false, terminatedStreams: 0 };
    if (session.revokedAt === null) session.revokedAt = Date.now();
    return { revoked: true, terminatedStreams: this.terminateSseForCredential(`sess:${session.id}`, 'session_revoked') };
  }

  public revokePatById(patId: string): { readonly revoked: boolean; readonly terminatedStreams: number } {
    const pat = this.patsById.get(patId);
    if (!pat) return { revoked: false, terminatedStreams: 0 };
    if (pat.revokedAt === null) pat.revokedAt = Date.now();
    return { revoked: true, terminatedStreams: this.terminateSseForCredential(`pat:${pat.id}`, 'pat_revoked') };
  }

  public createPat(params: {
    readonly userId: string;
    readonly tenantId: string;
    readonly name: string;
    readonly scopes: ReadonlyArray<string>;
    readonly ttlSeconds: number;
  }): { readonly record: PatRecord; readonly rawToken: string } {
    const now = Date.now();
    const id = this.nextId('pat');
    const rawToken = makeSyntheticToken('fc_fake_pat_', undefined, 20);
    const tokenHash = hmacDigestHex(this.hmacSecret, rawToken);
    const record: PatRecord = {
      id, name: params.name, prefix: `${rawToken.slice(0, 16)}...`, tokenHash,
      userId: params.userId, tenantId: params.tenantId, scopes: [...params.scopes],
      createdAt: now, expiresAt: now + params.ttlSeconds * 1000, revokedAt: null,
    };
    this.pats.set(tokenHash, record);
    this.patsById.set(id, record);
    return { record, rawToken };
  }

  public createInvite(params: {
    readonly tenantId: string;
    readonly canonicalEmail: string;
    readonly role: TenantRole;
    readonly invitedByUserId: string;
    readonly ttlSeconds: number;
  }): { readonly record: InviteRecord; readonly rawToken: string } {
    const now = Date.now();
    const id = this.nextId('inv');
    const rawToken = makeSyntheticToken('fc_fake_invite_', undefined, 20);
    const record: InviteRecord = {
      id, tenantId: params.tenantId, targetEmail: params.canonicalEmail,
      maskedEmail: maskEmail(params.canonicalEmail), role: params.role,
      tokenHash: hmacDigestHex(this.hmacSecret, rawToken), invitedByUserId: params.invitedByUserId,
      status: 'pending', createdAt: now, expiresAt: now + params.ttlSeconds * 1000,
      consumedAt: null, consumedByUserId: null,
    };
    this.invites.set(id, record);
    return { record, rawToken };
  }

  public createExportJob(params: {
    readonly tenantId: string;
    readonly createdByUserId: string;
    readonly dataset: ExportDataset;
    readonly ttlSeconds: number;
    readonly edgeOrigin: string;
  }): ExportJobRecord {
    const now = Date.now();
    const id = this.nextId('exp');
    const file = `export-${id}.csv`;
    const expSec = Math.floor(now / 1000) + params.ttlSeconds;
    const lines: string[] = [];
    if (params.dataset === 'items') {
      lines.push('id,sku,title,category,scope,updated_at');
      for (const item of this.items.values()) {
        if (item.tenantId === params.tenantId) {
          lines.push([item.id, item.sku, item.title, item.category, item.scope, item.updatedAt].map(csvCellSafe).join(','));
        }
      }
    } else if (params.dataset === 'projects') {
      lines.push('id,slug,name,visibility,updated_at');
      for (const p of this.projects.values()) {
        if (p.tenantId === params.tenantId) {
          lines.push([p.id, p.slug, p.name, p.visibility, p.updatedAt].map(csvCellSafe).join(','));
        }
      }
    } else {
      lines.push('id,project_id,author,status,created_at');
      for (const c of this.comments.values()) {
        if (c.tenantId === params.tenantId) {
          lines.push([c.id, c.projectId, c.authorDisplayName, c.status, c.createdAt].map(csvCellSafe).join(','));
        }
      }
    }
    const sig = signExportUrlParams({
      signingKey: this.exportSigningKey, pathTenant: params.tenantId, file,
      queryTenant: params.tenantId, job: id, exp: expSec,
    });
    const query = new URLSearchParams({ job: id, tenant: params.tenantId, exp: String(expSec), sig });
    const record: ExportJobRecord = {
      id, tenantId: params.tenantId, createdByUserId: params.createdByUserId,
      dataset: params.dataset, file, csvContent: `${lines.join('\n')}\n`,
      createdAt: now, expiresAt: expSec * 1000,
      signedUrl: `${params.edgeOrigin}/files/export/${params.tenantId}/${file}?${query.toString()}`,
    };
    this.exports.set(id, record);
    return record;
  }

  public addInboxEntry(entry: Omit<InboxEntry, 'id' | 'createdAt' | 'read'>): InboxEntry {
    const full: InboxEntry = { id: this.nextId('inb'), createdAt: new Date().toISOString(), read: false, ...entry };
    this.inbox.set(full.id, full);
    return full;
  }

  public recordPublicEdgeCacheLookup(cacheKey: string): 'MISS' | 'HIT' {
    const count = this.publicEdgeCacheHits.get(cacheKey) ?? 0;
    this.publicEdgeCacheHits.set(cacheKey, count + 1);
    return count === 0 ? 'MISS' : 'HIT';
  }
}
