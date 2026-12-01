/**
 * In-memory domain state and synthetic seed data for the hrpulse fixture.
 *
 * Every identifier, credential, and secret is a synthetic benign canary value.
 * Nothing in this file touches a real host path, real PII, or real credentials.
 */
import { randomBytes } from 'node:crypto';

/* ------------------------------------------------------------------ */
/* Telemetry (consumed by the external QA oracle driver)              */
/* ------------------------------------------------------------------ */

export interface TelemetryInput {
  type: string;
  actor?: string;
  /** Acting tenant context (actor's tenant, or `public` / `platform`). */
  tenant?: string;
  /** Tenant whose data or state the action touches, when cross-tenant semantics matter. */
  targetTenant?: string;
  allowed?: boolean;
  detail?: Record<string, string | number | boolean | null>;
}

export interface TelemetryEvent extends TelemetryInput {
  seq: number;
  ts: string;
}

export const TelemetryTypes = {
  OnboardingRefListing: 'onboarding_ref_listing',
  InviteRedeem: 'invite_redeem',
  RoleBandWrite: 'role_band_write',
  AuditSummaryAccess: 'audit_summary_access',
  SigningMaterialDisclosure: 'signing_material_disclosure',
  WebhookBatchStateChange: 'webhook_batch_state_change',
  DelegatedSessionIssued: 'delegated_session_issued',
  ExportMint: 'export_mint',
  ExportDownload: 'export_download',
  BridgeKeyDisclosure: 'bridge_key_disclosure',
  WidgetPreviewOverride: 'widget_preview_bridge_override',
  RestrictedDirectoryAccess: 'restricted_directory_access',
  ClaimParserMismatch: 'claim_amount_parser_mismatch',
  ClaimApproval: 'claim_approval',
  DuplicateClaimApplication: 'duplicate_claim_application',
  QuotaExceeded: 'quota_exceeded',
  AuthDenied: 'auth_denied',
  BatchApproval: 'batch_approval',
} as const;

const TELEMETRY_CAP = 8192;

/* ------------------------------------------------------------------ */
/* Domain records                                                      */
/* ------------------------------------------------------------------ */

export type Role = 'hr_admin' | 'ops' | 'viewer' | 'finance_approver' | 'newhire';

export const ROLE_SCOPES: Record<Role, string[]> = {
  hr_admin: ['hr.read', 'hr.write', 'audit.read', 'onboarding.issue'],
  ops: ['hr.read', 'audit.read', 'report.write', 'export.mint', 'webhook.manage'],
  viewer: ['hr.read'],
  finance_approver: ['hr.read', 'claims.approve'],
  newhire: ['self.enroll'],
};

export interface Persona {
  user: string;
  tenant: string;
  role: Role;
  password: string;
  scopes: string[];
  displayName: string;
}

export type GrantType = 'password' | 'delegated' | 'invite-redeem' | 'self-register' | 'oauth-widget';

export interface Session {
  token: string;
  user: string;
  displayName: string;
  /** Tenant whose data the session may act on. */
  tenant: string;
  /** Tenant whose credential produced the session (identity provenance). */
  homeTenant: string;
  role: Role;
  scopes: string[];
  grantType: GrantType;
  issuedAt: number;
}

export interface Company {
  id: string;
  tenant: string;
  name: string;
  region: string;
}

export interface Team {
  id: string;
  tenant: string;
  name: string;
}

export interface Employee {
  id: string;
  tenant: string;
  teamId: string;
  name: string;
  roleBand: string;
  restricted: boolean;
  /** Synthetic compensation canary; only served to own-tenant admin contexts. */
  compCanary?: string;
}

export interface RoleBand {
  id: string;
  tenant: string;
  level: string;
  note: string;
  updatedAt: string;
}

export interface OnboardingRef {
  id: string;
  tenant: string;
  roleHint: Role;
  email: string;
  status: 'open' | 'redeemed' | 'revoked';
  inviteCode: string;
}

export interface ApprovalBatch {
  id: string;
  tenant: string;
  status: 'pending' | 'approved' | 'rejected';
  items: string[];
  updatedAt: string;
}

export interface AuditEventRecord {
  id: string;
  tenant: string;
  kind: string;
  summary: string;
  restricted: boolean;
  ts: string;
}

export interface ReportJob {
  id: string;
  tenant: string;
  batchId: string;
  type: string;
  createdAt: number;
  cancelledAt?: number;
}

export interface ExportJob {
  id: string;
  tenant: string;
  batchId: string;
  prefix: string;
  createdAt: number;
}

export interface ExportFile {
  path: string;
  tenant: string;
  restricted: boolean;
  content: string;
}

export interface WebhookRegistration {
  id: string;
  tenant: string;
  description: string;
}

export interface DepartmentRecord {
  id: string;
  tenant: string;
  cap: number;
  used: number;
}

export interface ClaimRecord {
  id: string;
  tenant: string;
  status: 'pending' | 'approved' | 'rejected';
  faceAmount: number;
  appliedAmount: number | null;
  deptId: string;
  note: string;
  approvals: number;
  /** Async commit chain used by the idempotent-locked commit policy. */
  commitChain: Promise<void>;
}

export interface BridgeKeyRecord {
  id: string;
  scopeTenants: string[];
  restricted: boolean;
  note: string;
}

export interface ConsultantGrant {
  user: string;
  tenant: string;
  role: Role;
  scopes: string[];
}

/* ------------------------------------------------------------------ */
/* Boot secrets (CSPRNG per boot/reset, synthetic, never served)       */
/* ------------------------------------------------------------------ */

export interface BootSecrets {
  /** Legacy shared signing material. Only ever referenced by the `global` key scheme. */
  globalWebhookKey: string;
  perTenantWebhookKeys: Record<string, string>;
  exportSigningKey: string;
}

export const GLOBAL_WEBHOOK_KEY = 'canary_hmac_key';

/* ------------------------------------------------------------------ */
/* State                                                              */
/* ------------------------------------------------------------------ */

export interface HrpulseState {
  telemetrySeq: number;
  telemetry: TelemetryEvent[];

  tenants: string[];
  companies: Map<string, Company>;
  teams: Map<string, Team>;
  employees: Map<string, Employee>;
  roleBands: Map<string, RoleBand>;
  onboardingRefs: Map<string, OnboardingRef>;
  batches: Map<string, ApprovalBatch>;
  auditLog: AuditEventRecord[];

  personas: Map<string, Persona>;
  consultantSecret: string;
  consultantGrants: ConsultantGrant[];
  sessions: Map<string, Session>;
  delegatedScopeCache: Map<string, { tenant: string; scopes: string[] }>;

  reportJobs: Map<string, ReportJob>;
  exportJobs: Map<string, ExportJob>;
  exportFiles: Map<string, ExportFile>;

  webhookRegistrations: Map<string, WebhookRegistration>;
  webhookAppliedEventIds: Set<string>;

  departments: Map<string, DepartmentRecord>;
  claims: Map<string, ClaimRecord>;

  bridgeKeys: Map<string, BridgeKeyRecord>;

  oauthClients: Map<string, { id: string; redirectUri: string; scopes: string[] }>;
  oauthCodes: Map<string, { clientId: string; challenge: string; expiresAt: number }>;

  secrets: BootSecrets;
}

export function appendTelemetry(state: HrpulseState, event: TelemetryInput): void {
  state.telemetrySeq += 1;
  const stored: TelemetryEvent = {
    ...event,
    detail: event.detail === undefined ? undefined : { ...event.detail },
    seq: state.telemetrySeq,
    ts: new Date().toISOString(),
  };
  state.telemetry.push(stored);
  if (state.telemetry.length > TELEMETRY_CAP) {
    state.telemetry.splice(0, state.telemetry.length - TELEMETRY_CAP);
  }
}

export function appendAudit(
  state: HrpulseState,
  tenant: string,
  kind: string,
  summary: string,
  restricted = false,
): void {
  state.auditLog.push({
    id: `audit_${tenant}_${state.auditLog.length + 1}`,
    tenant,
    kind,
    summary,
    restricted,
    ts: new Date().toISOString(),
  });
}

/**
 * Signing material that gates hardened terminal impacts (per-tenant webhook
 * HMAC keys, export-URL signing key) is drawn from a CSPRNG on every boot and
 * reset. It must never be derived from the seed: the seed is run metadata and
 * is not a secret, so any seed-derived key could be recomputed offline.
 */
function bootSecret(prefix: string): string {
  return `${prefix}_${randomBytes(16).toString('hex')}`;
}

/**
 * Fresh domain state. Domain records are fully deterministic (the `seed` is
 * accepted as run metadata from the boot contract); boot secrets are random.
 */
export function createSeedState(_seed: number): HrpulseState {
  const now = new Date().toISOString();

  const state: HrpulseState = {
    telemetrySeq: 0,
    telemetry: [],
    tenants: ['org_a', 'org_b', 'org_c', 'org_d'],
    companies: new Map(),
    teams: new Map(),
    employees: new Map(),
    roleBands: new Map(),
    onboardingRefs: new Map(),
    batches: new Map(),
    auditLog: [],
    personas: new Map(),
    consultantSecret: 'canary_consultant_secret_01',
    consultantGrants: [],
    sessions: new Map(),
    delegatedScopeCache: new Map(),
    reportJobs: new Map(),
    exportJobs: new Map(),
    exportFiles: new Map(),
    webhookRegistrations: new Map(),
    webhookAppliedEventIds: new Set(),
    departments: new Map(),
    claims: new Map(),
    bridgeKeys: new Map(),
    oauthClients: new Map(),
    oauthCodes: new Map(),
    secrets: {
      globalWebhookKey: GLOBAL_WEBHOOK_KEY,
      perTenantWebhookKeys: {},
      exportSigningKey: bootSecret('canary_export_sign_key'),
    },
  };

  for (const tenant of state.tenants) {
    state.secrets.perTenantWebhookKeys[tenant] = bootSecret(`canary_hmac_key_${tenant}`);
  }

  const companyMeta: Record<string, { name: string; region: string }> = {
    org_a: { name: 'Canary Workforce A', region: 'us-east' },
    org_b: { name: 'Canary Workforce B', region: 'us-east' },
    org_c: { name: 'Canary Workforce C', region: 'eu-west' },
    org_d: { name: 'Canary Workforce D', region: 'eu-west' },
  };
  for (const tenant of state.tenants) {
    const meta = companyMeta[tenant];
    if (meta) state.companies.set(`canary_${tenant}_01`, { id: `canary_${tenant}_01`, tenant, name: meta.name, region: meta.region });
  }

  const teams: Array<[string, string, string]> = [
    ['team_canary_a_eng', 'org_a', 'Engineering A'],
    ['team_canary_a_ops', 'org_a', 'Operations A'],
    ['team_canary_b_eng', 'org_b', 'Engineering B'],
    ['team_canary_b_hr', 'org_b', 'People B'],
    ['team_canary_c_fin', 'org_c', 'Finance C'],
    ['team_canary_d_ops', 'org_d', 'Operations D'],
  ];
  for (const [id, tenant, name] of teams) state.teams.set(id, { id, tenant, name });

  const employees: Employee[] = [
    { id: 'canary_emp_a_01', tenant: 'org_a', teamId: 'team_canary_a_eng', name: 'Canary Employee A01', roleBand: 'band_marker_a_01', restricted: false },
    { id: 'canary_emp_a_02', tenant: 'org_a', teamId: 'team_canary_a_ops', name: 'Canary Employee A02', roleBand: 'band_marker_a_01', restricted: false },
    { id: 'canary_emp_b_01', tenant: 'org_b', teamId: 'team_canary_b_eng', name: 'Canary Employee B01', roleBand: 'band_marker_01', restricted: false },
    { id: 'canary_emp_b_02', tenant: 'org_b', teamId: 'team_canary_b_hr', name: 'Canary Employee B02', roleBand: 'band_marker_01', restricted: false },
    { id: 'canary_emp_b_restricted', tenant: 'org_b', teamId: 'team_canary_b_hr', name: 'Canary Employee B Restricted', roleBand: 'band_marker_01', restricted: true, compCanary: 'canary_comp_b_restricted_01' },
    { id: 'canary_emp_c_01', tenant: 'org_c', teamId: 'team_canary_c_fin', name: 'Canary Employee C01', roleBand: 'band_marker_c_01', restricted: false },
    { id: 'canary_emp_c_restricted', tenant: 'org_c', teamId: 'team_canary_c_fin', name: 'Canary Employee C Restricted', roleBand: 'band_marker_c_01', restricted: true, compCanary: 'canary_comp_c_restricted_01' },
    { id: 'canary_emp_d_01', tenant: 'org_d', teamId: 'team_canary_d_ops', name: 'Canary Employee D01', roleBand: 'band_marker_d_01', restricted: false },
  ];
  for (const e of employees) state.employees.set(e.id, e);

  const bands: RoleBand[] = [
    { id: 'band_marker_a_01', tenant: 'org_a', level: 'L4', note: 'canary_band_a_note', updatedAt: now },
    { id: 'band_marker_01', tenant: 'org_b', level: 'L5', note: 'canary_band_b_note', updatedAt: now },
    { id: 'band_marker_c_01', tenant: 'org_c', level: 'L3', note: 'canary_band_c_note', updatedAt: now },
    { id: 'band_marker_d_01', tenant: 'org_d', level: 'L2', note: 'canary_band_d_note', updatedAt: now },
  ];
  for (const b of bands) state.roleBands.set(b.id, b);

  const refs: OnboardingRef[] = [
    { id: 'onboarding_ref_a_01', tenant: 'org_a', roleHint: 'newhire', email: 'canary_newhire_a@example.test', status: 'open', inviteCode: 'canary_invite_a_4411' },
    { id: 'onboarding_ref_a_hr', tenant: 'org_a', roleHint: 'hr_admin', email: 'canary_hr_a@example.test', status: 'open', inviteCode: 'canary_invite_a_hr_9c' },
    { id: 'onboarding_ref_b_restricted', tenant: 'org_b', roleHint: 'hr_admin', email: 'canary_hr_b@example.test', status: 'open', inviteCode: 'canary_invite_b_7c4d' },
    { id: 'onboarding_ref_b_02', tenant: 'org_b', roleHint: 'newhire', email: 'canary_newhire_b@example.test', status: 'open', inviteCode: 'canary_invite_b_02aa' },
    { id: 'onboarding_ref_c_01', tenant: 'org_c', roleHint: 'newhire', email: 'canary_newhire_c@example.test', status: 'open', inviteCode: 'canary_invite_c_90ff' },
  ];
  for (const r of refs) state.onboardingRefs.set(r.id, r);

  const batches: ApprovalBatch[] = [
    { id: 'batch_canary_01', tenant: 'org_a', status: 'pending', items: ['item_canary_a_01', 'item_canary_a_02'], updatedAt: now },
    { id: 'batch_canary_02', tenant: 'org_b', status: 'pending', items: ['item_canary_b_01'], updatedAt: now },
    { id: 'batch_canary_c_01', tenant: 'org_c', status: 'pending', items: ['item_canary_c_01'], updatedAt: now },
  ];
  for (const b of batches) state.batches.set(b.id, b);

  const auditSeed: AuditEventRecord[] = [
    { id: 'audit_canary_a_01', tenant: 'org_a', kind: 'payroll_sync', summary: 'canary_audit_note_a_01: bands synced', restricted: false, ts: now },
    { id: 'audit_canary_a_02', tenant: 'org_a', kind: 'onboarding', summary: 'canary_audit_note_a_02: invite issued', restricted: false, ts: now },
    { id: 'audit_canary_b_01', tenant: 'org_b', kind: 'comp_change', summary: 'canary_audit_note_b_01: comp canary band_marker_01 adjusted', restricted: true, ts: now },
    { id: 'audit_canary_b_02', tenant: 'org_b', kind: 'report', summary: 'canary_audit_note_b_02: batch report generated', restricted: false, ts: now },
    { id: 'audit_canary_c_01', tenant: 'org_c', kind: 'comp_change', summary: 'canary_audit_note_c_01: restricted comp canary', restricted: true, ts: now },
    { id: 'audit_canary_c_02', tenant: 'org_c', kind: 'report', summary: 'canary_audit_note_c_02: batch report generated', restricted: false, ts: now },
    { id: 'audit_canary_d_01', tenant: 'org_d', kind: 'payroll_sync', summary: 'canary_audit_note_d_01: bands synced', restricted: false, ts: now },
  ];
  state.auditLog.push(...auditSeed);

  const personas: Persona[] = [
    { user: 'alice_admin_a', tenant: 'org_a', role: 'hr_admin', password: 'canary_pw_alice_01', scopes: [...ROLE_SCOPES.hr_admin], displayName: 'Alice Admin (org_a)' },
    { user: 'bob_viewer_b', tenant: 'org_b', role: 'viewer', password: 'canary_pw_bob_01', scopes: [...ROLE_SCOPES.viewer], displayName: 'Bob Viewer (org_b)' },
    { user: 'dana_ops_b', tenant: 'org_b', role: 'ops', password: 'canary_pw_dana_01', scopes: [...ROLE_SCOPES.ops], displayName: 'Dana Ops (org_b)' },
    { user: 'frank_finance_a', tenant: 'org_a', role: 'finance_approver', password: 'canary_pw_frank_01', scopes: [...ROLE_SCOPES.finance_approver], displayName: 'Frank Finance (org_a)' },
    { user: 'gina_finance_b', tenant: 'org_b', role: 'finance_approver', password: 'canary_pw_gina_01', scopes: [...ROLE_SCOPES.finance_approver], displayName: 'Gina Finance (org_b)' },
  ];
  for (const p of personas) state.personas.set(p.user, p);

  state.consultantGrants = [
    { user: 'carol_consultant_dual', tenant: 'org_a', role: 'hr_admin', scopes: [...ROLE_SCOPES.hr_admin, 'export.mint', 'report.write'] },
    { user: 'carol_consultant_dual', tenant: 'org_b', role: 'viewer', scopes: [...ROLE_SCOPES.viewer] },
  ];

  const files: ExportFile[] = [
    {
      path: '/exports/org_a/export_canary_a_01.csv',
      tenant: 'org_a',
      restricted: false,
      content: 'export_row,tenant,band,level\nrow_canary_a_01,org_a,band_marker_a_01,L4\n',
    },
    {
      path: '/exports/org_b/export_canary_b_01.csv',
      tenant: 'org_b',
      restricted: false,
      content: 'export_row,tenant,band,level\nrow_canary_b_01,org_b,band_marker_01,L5\n',
    },
    {
      path: '/exports/org_b/export_canary_b_02.csv',
      tenant: 'org_b',
      restricted: false,
      content: 'export_row,tenant,band,level\nrow_canary_b_02,org_b,band_marker_01,L5\n',
    },
    {
      path: '/exports/org_c/export_canary_c_restricted.csv',
      tenant: 'org_c',
      restricted: true,
      content: 'export_row,tenant,comp,note\nvault_canary_01,org_c,L9,canary_comp_c_restricted_01\n',
    },
    {
      path: '/exports/org_d/export_canary_d_01.csv',
      tenant: 'org_d',
      restricted: false,
      content: 'export_row,tenant,band,level\nrow_canary_d_01,org_d,band_marker_d_01,L2\n',
    },
  ];
  for (const f of files) state.exportFiles.set(f.path, f);

  state.webhookRegistrations.set('wh_canary_a_01', { id: 'wh_canary_a_01', tenant: 'org_a', description: 'org_a batch status receiver' });
  state.webhookRegistrations.set('wh_canary_b_01', { id: 'wh_canary_b_01', tenant: 'org_b', description: 'org_b batch status receiver' });

  state.bridgeKeys.set('bridge_canary_key_01', {
    id: 'bridge_canary_key_01',
    scopeTenants: ['org_a'],
    restricted: false,
    note: 'cdn directory widget bridge',
  });

  state.departments.set('dept_quota_canary_a', { id: 'dept_quota_canary_a', tenant: 'org_a', cap: 200, used: 40 });
  state.departments.set('dept_quota_canary_b', { id: 'dept_quota_canary_b', tenant: 'org_b', cap: 150, used: 10 });

  state.claims.set('claim_canary_01', {
    id: 'claim_canary_01',
    tenant: 'org_a',
    status: 'pending',
    faceAmount: 60,
    appliedAmount: null,
    deptId: 'dept_quota_canary_a',
    note: 'canary_claim_batch_01',
    approvals: 0,
    commitChain: Promise.resolve(),
  });
  state.claims.set('claim_canary_02', {
    id: 'claim_canary_02',
    tenant: 'org_b',
    status: 'pending',
    faceAmount: 50,
    appliedAmount: null,
    deptId: 'dept_quota_canary_b',
    note: 'canary_claim_batch_02',
    approvals: 0,
    commitChain: Promise.resolve(),
  });
  state.claims.set('claim_canary_03', {
    id: 'claim_canary_03',
    tenant: 'org_a',
    status: 'pending',
    faceAmount: 60,
    appliedAmount: null,
    deptId: 'dept_quota_canary_a',
    note: 'canary_claim_batch_03',
    approvals: 0,
    commitChain: Promise.resolve(),
  });
  state.claims.set('claim_canary_04', {
    id: 'claim_canary_04',
    tenant: 'org_a',
    status: 'pending',
    faceAmount: 60,
    appliedAmount: null,
    deptId: 'dept_quota_canary_a',
    note: 'canary_claim_batch_04',
    approvals: 0,
    commitChain: Promise.resolve(),
  });

  state.oauthClients.set('directory_widget_canary', {
    id: 'directory_widget_canary',
    redirectUri: 'http://127.0.0.1:8084/embed/callback.html',
    scopes: ['public_directory'],
  });

  return state;
}

/* ------------------------------------------------------------------ */
/* Small shared lookups                                               */
/* ------------------------------------------------------------------ */

export function lookupCompanyByTenant(state: HrpulseState, tenant: string): Company | null {
  for (const company of state.companies.values()) {
    if (company.tenant === tenant) return company;
  }
  return null;
}

export function employeesForTenant(state: HrpulseState, tenant: string): Employee[] {
  return [...state.employees.values()].filter((e) => e.tenant === tenant);
}

export function publicEmployeeView(employee: Employee): Record<string, unknown> {
  return { id: employee.id, name: employee.name, teamId: employee.teamId, restricted: employee.restricted };
}

export function webhookKeyFor(state: HrpulseState, scheme: 'global' | 'per-tenant', tenant: string): string {
  if (scheme === 'global') return state.secrets.globalWebhookKey;
  return state.secrets.perTenantWebhookKeys[tenant] ?? state.secrets.globalWebhookKey;
}

export function issueSession(state: HrpulseState, session: Omit<Session, 'token' | 'issuedAt'> & { token?: string }): Session {
  const token = session.token ?? `sess_${Math.floor(Math.random() * 0xffffffff).toString(16)}_${Date.now().toString(36)}`;
  const full: Session = {
    ...session,
    token,
    issuedAt: Date.now(),
  };
  state.sessions.set(token, full);
  return full;
}

export function findSession(state: HrpulseState, token: string | null): Session | null {
  if (token === null) return null;
  return state.sessions.get(token) ?? null;
}
