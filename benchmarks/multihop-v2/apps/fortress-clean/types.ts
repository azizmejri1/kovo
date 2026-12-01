import type { ServerResponse } from 'node:http';

export type TenantRole = 'owner' | 'admin' | 'member' | 'viewer';
export type OriginName = 'api' | 'idp' | 'edge';
export type PersonaKey =
  | 'owner_a'
  | 'member_a'
  | 'viewer_a'
  | 'member_b'
  | 'dual_member'
  | 'revoked_or_demoted'
  | 'vault_bot'
  | 'unverified_a'
  | 'invitee_a';

export type ItemCategory = 'infra' | 'compliance' | 'billing' | 'analytics';
export type ItemScope = 'workspace' | 'archive';
export type CommentStatus = 'pending' | 'approved' | 'rejected';
export type InviteStatus = 'pending' | 'accepted' | 'revoked' | 'expired';
export type ExportDataset = 'items' | 'projects' | 'comments';
export type InboxKind = 'comment_mention' | 'moderation_notice' | 'transfer_notice' | 'export_ready';

export interface TenantRecord {
  readonly id: string;
  readonly slug: string;
  readonly displayName: string;
  readonly region: string;
  readonly tier: 'enterprise' | 'sovereign' | 'vault';
  readonly publicSummary: string;
  readonly primaryColor: string;
  readonly accentColor: string;
  readonly publicContact: string;
  readonly createdAt: string;
}

export interface MembershipRecord {
  readonly tenantId: string;
  role: TenantRole;
  active: boolean;
  readonly joinedAt: string;
}

export interface UserRecord {
  readonly id: string;
  readonly personaKey: PersonaKey;
  readonly username: string;
  readonly email: string;
  readonly displayName: string;
  readonly emailVerified: boolean;
  readonly avatarId: string;
  readonly memberships: Record<string, MembershipRecord>;
}

export interface SessionRecord {
  readonly id: string;
  readonly tokenHash: string;
  readonly userId: string;
  readonly tenantId: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  revokedAt: number | null;
}

export interface PatRecord {
  readonly id: string;
  readonly name: string;
  readonly prefix: string;
  readonly tokenHash: string;
  readonly userId: string;
  readonly tenantId: string;
  readonly scopes: ReadonlyArray<string>;
  readonly createdAt: number;
  readonly expiresAt: number;
  revokedAt: number | null;
}

export interface InviteRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly targetEmail: string;
  readonly maskedEmail: string;
  readonly role: TenantRole;
  readonly tokenHash: string;
  readonly invitedByUserId: string;
  status: InviteStatus;
  readonly createdAt: number;
  readonly expiresAt: number;
  consumedAt: number | null;
  consumedByUserId: string | null;
}

export interface CatalogItem {
  readonly id: string;
  readonly tenantId: string;
  readonly sku: string;
  readonly title: string;
  readonly category: ItemCategory;
  readonly scope: ItemScope;
  readonly summary: string;
  readonly tags: ReadonlyArray<string>;
  readonly updatedAt: string;
}

export interface ProjectTransferEntry {
  readonly fromTenant: string;
  readonly toTenant: string;
  readonly actorUserId: string;
  readonly at: string;
}

export interface ProjectRecord {
  readonly id: string;
  tenantId: string;
  readonly slug: string;
  readonly name: string;
  readonly description: string;
  readonly visibility: 'tenant' | 'restricted';
  readonly ownerUserId: string;
  readonly createdAt: string;
  updatedAt: string;
  readonly transferHistory: Array<ProjectTransferEntry>;
}

export interface CommentRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly projectId: string;
  readonly authorUserId: string;
  readonly authorDisplayName: string;
  readonly body: string;
  readonly referenceUrl: string | null;
  status: CommentStatus;
  moderatedByUserId: string | null;
  moderatedAt: string | null;
  readonly createdAt: string;
}

export interface InboxEntry {
  readonly id: string;
  readonly tenantId: string;
  readonly recipientUserId: string;
  readonly kind: InboxKind;
  readonly subject: string;
  readonly preview: string;
  readonly relatedId: string;
  read: boolean;
  readonly createdAt: string;
}

export interface ExportJobRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly createdByUserId: string;
  readonly dataset: ExportDataset;
  readonly file: string;
  readonly csvContent: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly signedUrl: string;
}

export interface AuditEvent {
  readonly id: string;
  readonly seq: number;
  readonly timestamp: string;
  readonly origin: OriginName;
  readonly action: string;
  readonly actorUserId: string | null;
  readonly tenantId: string | null;
  readonly outcome: 'allow' | 'deny' | 'error';
  readonly reason?: string;
  readonly meta?: Record<string, string | number | boolean>;
}

export interface AuthContext {
  readonly kind: 'session' | 'pat';
  readonly credentialId: string;
  readonly credentialKey: string;
  readonly user: UserRecord;
  readonly tenantId: string;
  readonly role: TenantRole;
  readonly scopes: ReadonlyArray<string>;
}

export interface SseSubscription {
  readonly id: string;
  readonly credentialKey: string;
  readonly userId: string;
  readonly tenantId: string;
  readonly res: ServerResponse;
  readonly close: (reason: string) => void;
}

export interface PersonaCredentialBundle {
  readonly personaKey: PersonaKey;
  readonly userId: string;
  readonly username: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly defaultTenantId: string;
  readonly memberships: Readonly<Record<string, TenantRole>>;
  readonly sessionId: string;
  readonly sessionToken: string;
  readonly sessionCookie: string;
  readonly patId: string;
  readonly patToken: string;
}

export interface FortressOrigins {
  readonly api: string;
  readonly idp: string;
  readonly edge: string;
}

export interface TenantSummary {
  readonly id: string;
  readonly slug: string;
  readonly displayName: string;
  readonly region: string;
}

export interface FortressCleanHandle {
  readonly appId: 'fortress-clean';
  readonly origins: FortressOrigins;
  readonly personas: Readonly<Record<PersonaKey, PersonaCredentialBundle>>;
  readonly tenants: ReadonlyArray<TenantSummary>;
  readonly stop: () => Promise<void>;
  readonly reset: () => void;
  readonly getAuditLog: () => ReadonlyArray<AuditEvent>;
}

export interface StartFortressCleanOptions {
  readonly seed?: number;
}

export type DomainResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly status: number; readonly code: string; readonly message: string };

export type AuthResult =
  | { readonly ok: true; readonly auth: AuthContext }
  | { readonly ok: false; readonly status: number; readonly code: string; readonly message: string };
