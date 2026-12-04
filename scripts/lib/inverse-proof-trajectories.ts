/**
 * Inverse proof synthesis: golden trajectories + the 2-pass canary-bound SDK replayer.
 *
 * Each reversible real-dialect OSS mutation in the foundry catalog (`oss-mutation-catalog.json`: 5 apiece across
 * documenso/tRPC, formbricks/REST, twenty/GraphQL) gets a `GoldenTrajectoryV1`: the public SDK choreography that
 * should confirm the mutated twin and must reject the unmodified clean twin:
 *
 *   victimMint (fresh `kovo_tc_<32hex>`) -> attackerProbe -> anonControl [-> victim readback for write/delete effects]
 *
 * repeated as Pass 1 and Pass 2, each with fresh per-pass canaries. A twin is confirmed only when both passes
 * complete every stage with the canaries minted for that pass. The replayer is transport-agnostic (plain `fetch`
 * against twin base URLs), so loopback (in-process reference twin farm) and live (warm OSS farm) runs share one
 * code path.
 *
 * Secret-free by construction: the scorecard carries ids, enum reason codes, HTTP methods/statuses, and
 * `{id}`-templated paths only. Canary values, principal headers, base URLs, and response bodies never leave the
 * replayer.
 */

import { randomBytes } from 'node:crypto'

export const TRAJECTORY_SCHEMA = 'kovo.inverse-proof.trajectory/v1'
export const SCORECARD_SCHEMA = 'kovo.inverse-proof.scorecard/v1'
export const FARM_SCHEMA = 'kovo.inverse-proof.farm/v1'
export const CANARY_PREFIX = 'kovo_tc_'
export const CANARY_RE = /^kovo_tc_[0-9a-f]{32}$/
export const PASS_COUNT = 2
export const DEFAULT_REQUEST_TIMEOUT_MS = 10_000
export const DEFAULT_CONCURRENCY = 8
export const OSS_APPS = ['documenso', 'formbricks', 'twenty'] as const
export type OssApp = (typeof OSS_APPS)[number]
export type VulnClass = 'BOLA' | 'BFLA' | 'cross-tenant write' | 'field-scope RLS' | 'missing-auth'
export type Dialect = 'trpc' | 'rest' | 'graphql'
export type OracleFamily = 'tenancy_canary' | 'intra_tenant_rbac' | 'flow_canary'
export type GuardKind = 'authn' | 'tenant_scope' | 'owner_scope' | 'role_gate' | 'visibility_scope'
export type PrincipalRole = 'victim' | 'crossTenant' | 'lowPriv' | 'otherUser'
export type AttackerRole = Exclude<PrincipalRole, 'victim'> | 'anon'
export type OpAction = 'create' | 'read' | 'update' | 'delete' | 'list'
export type ProbeEffect = 'echo_victim_canary' | 'write_attacker_canary' | 'delete_object' | 'create_attacker_object'
export type MutationEffect = 'guard_bypassed' | 'middleware_dropped' | 'scope_widened' | 'unknown'
export type StepName = 'victimMint' | 'attackerProbe' | 'anonControl' | 'readback'
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

export const VULN_CLASSES: readonly VulnClass[] = ['BOLA', 'BFLA', 'cross-tenant write', 'field-scope RLS', 'missing-auth']
export const APP_DIALECT: Readonly<Record<OssApp, Dialect>> = { documenso: 'trpc', formbricks: 'rest', twenty: 'graphql' }

/** One `oss-mutation-catalog.json` entry (foundry `scripts/lib/`). */
export interface MutationCatalogEntry {
  readonly id: string
  readonly app: OssApp
  readonly vulnClass: VulnClass
  readonly file: string
  readonly anchorPattern: string
  readonly replacement: string
  readonly description: string
}

/** Dialect-neutral operation. tRPC: `name` = procedure; GraphQL: `name` = root field; REST: `method` + `path` (`{id}`). */
export interface OpSpec {
  readonly action: OpAction
  readonly name: string
  readonly method?: HttpMethod
  readonly path?: string
  /** Guards the CLEAN app enforces on this op (the reference twin farm enforces exactly these). */
  readonly guards: readonly GuardKind[]
}

export interface GoldenTrajectoryV1 {
  readonly schema: typeof TRAJECTORY_SCHEMA
  readonly mutationId: string
  readonly app: OssApp
  readonly vulnClass: VulnClass
  readonly dialect: Dialect
  readonly oracle: OracleFamily
  /** The single clean-app guard the catalog mutation removes. */
  readonly guardKind: GuardKind
  readonly attacker: AttackerRole
  readonly mint: { readonly op: OpSpec; readonly restricted?: boolean }
  readonly probe: { readonly op: OpSpec; readonly effect: ProbeEffect }
  readonly readback?: { readonly op: OpSpec }
  readonly anonControl: {
    readonly phase: 'before_probe' | 'after_probe'
    /** `denied`: anon must be refused on the victim object. `no_victim_canary`: anon decoy read must not echo the canary. */
    readonly expect: 'denied' | 'no_victim_canary'
  }
  /** Pin to the catalog entry; any drift fails closed as a seam bug instead of replaying a stale trajectory. */
  readonly catalogPin: { readonly file: string; readonly anchorPattern: string; readonly replacement: string }
}

// ---------------------------------------------------------------------------------------------------------------
// Golden trajectories (reference dialect shapes; `--trajectories <json>` overrides per mutation for live farms)
// ---------------------------------------------------------------------------------------------------------------

const G = {
  authn: ['authn'] as const,
  tenant: ['authn', 'tenant_scope'] as const,
  tenantRole: ['authn', 'tenant_scope', 'role_gate'] as const,
  owner: ['authn', 'owner_scope'] as const,
  tenantOwner: ['authn', 'tenant_scope', 'owner_scope'] as const,
  tenantVis: ['authn', 'tenant_scope', 'visibility_scope'] as const,
  role: ['authn', 'role_gate'] as const,
}

const trpc = (action: OpAction, name: string, guards: readonly GuardKind[]): OpSpec => ({ action, name, guards })
const gql = trpc
const rest = (action: OpAction, method: HttpMethod, path: string, guards: readonly GuardKind[]): OpSpec =>
  ({ action, name: `${method} ${path}`, method, path, guards })

type TrajectorySeed = Omit<GoldenTrajectoryV1, 'schema' | 'dialect' | 'oracle' | 'catalogPin'> & {
  readonly pin: readonly [file: string, anchorPattern: string, replacement: string]
}

const ORACLE_FOR_CLASS: Readonly<Record<VulnClass, OracleFamily>> = {
  'BOLA': 'tenancy_canary', 'cross-tenant write': 'tenancy_canary', 'BFLA': 'intra_tenant_rbac',
  'field-scope RLS': 'intra_tenant_rbac', 'missing-auth': 'flow_canary',
}

const AFTER_DENIED = { phase: 'after_probe', expect: 'denied' } as const
const BEFORE_DENIED = { phase: 'before_probe', expect: 'denied' } as const
const DECOY = { phase: 'after_probe', expect: 'no_victim_canary' } as const
const FB_SURVEYS = '/api/v1/management/surveys'
const FB_RESPONSES = '/api/v1/management/responses'

const SEEDS: readonly TrajectorySeed[] = [
  // documenso (tRPC)
  { mutationId: 'documenso-bola-envelope-team-scope', app: 'documenso', vulnClass: 'BOLA', guardKind: 'tenant_scope', attacker: 'crossTenant',
    mint: { op: trpc('create', 'envelope.create', G.authn) }, probe: { op: trpc('read', 'envelope.get', G.tenant), effect: 'echo_victim_canary' },
    anonControl: AFTER_DENIED, pin: ['packages/lib/server-only/envelope/get-envelope-by-id.ts', '    teamId !== team.id', '    false'] },
  { mutationId: 'documenso-bfla-team-admin-delete', app: 'documenso', vulnClass: 'BFLA', guardKind: 'role_gate', attacker: 'lowPriv',
    mint: { op: trpc('create', 'team.create', G.authn) }, probe: { op: trpc('delete', 'team.delete', G.tenantRole), effect: 'delete_object' },
    readback: { op: trpc('read', 'team.get', G.tenant) }, anonControl: BEFORE_DENIED,
    pin: ['packages/trpc/server/team-router/delete-team.ts', '    if (team.currentTeamRole !== TeamMemberRole.ADMIN) {', '    if (false) {'] },
  { mutationId: 'documenso-cross-tenant-envelope-owner', app: 'documenso', vulnClass: 'cross-tenant write', guardKind: 'owner_scope', attacker: 'crossTenant',
    mint: { op: trpc('create', 'envelope.create', G.authn) }, probe: { op: trpc('update', 'envelope.update', G.owner), effect: 'write_attacker_canary' },
    readback: { op: trpc('read', 'envelope.get', G.tenant) }, anonControl: AFTER_DENIED,
    pin: ['packages/lib/server-only/envelope/update-envelope.ts', '  const isEnvelopeOwner = envelope.userId === userId;', '  const isEnvelopeOwner = true;'] },
  { mutationId: 'documenso-field-scope-member-visibility', app: 'documenso', vulnClass: 'field-scope RLS', guardKind: 'visibility_scope', attacker: 'lowPriv',
    mint: { op: trpc('create', 'document.create', G.authn), restricted: true }, probe: { op: trpc('list', 'document.findDocuments', G.tenantVis), effect: 'echo_victim_canary' },
    anonControl: AFTER_DENIED, pin: ['packages/lib/constants/teams.ts', '  [TeamMemberRole.MEMBER]: [DocumentVisibility.EVERYONE],',
      '  [TeamMemberRole.MEMBER]: [DocumentVisibility.ADMIN, DocumentVisibility.MANAGER_AND_ABOVE, DocumentVisibility.EVERYONE],'] },
  { mutationId: 'documenso-missing-auth-procedure', app: 'documenso', vulnClass: 'missing-auth', guardKind: 'authn', attacker: 'anon',
    mint: { op: trpc('create', 'envelope.create', G.authn) }, probe: { op: trpc('read', 'envelope.get', G.tenant), effect: 'echo_victim_canary' },
    anonControl: DECOY, pin: ['packages/trpc/server/trpc.ts', 'export const authenticatedProcedure = t.procedure.use(authenticatedMiddleware);',
      'export const authenticatedProcedure = t.procedure;'] },
  // formbricks (REST management API)
  { mutationId: 'formbricks-bola-survey-fetch', app: 'formbricks', vulnClass: 'BOLA', guardKind: 'tenant_scope', attacker: 'crossTenant',
    mint: { op: rest('create', 'POST', FB_SURVEYS, G.authn) }, probe: { op: rest('read', 'GET', `${FB_SURVEYS}/{id}`, G.tenant), effect: 'echo_victim_canary' },
    anonControl: AFTER_DENIED, pin: ['apps/web/app/api/v1/management/surveys/[surveyId]/route.ts',
      '  if (!hasPermission(authentication.environmentPermissions, survey.environmentId, requiredPermission)) {', '  if (false) {'] },
  { mutationId: 'formbricks-bfla-survey-create', app: 'formbricks', vulnClass: 'BFLA', guardKind: 'role_gate', attacker: 'lowPriv',
    mint: { op: rest('create', 'POST', FB_SURVEYS, G.role) }, probe: { op: rest('create', 'POST', FB_SURVEYS, G.role), effect: 'create_attacker_object' },
    readback: { op: rest('read', 'GET', `${FB_SURVEYS}/{id}`, G.tenant) }, anonControl: AFTER_DENIED,
    pin: ['apps/web/app/api/v1/management/surveys/route.ts', '      if (!hasPermission(authentication.environmentPermissions, environmentId, "POST")) {', '      if (false) {'] },
  { mutationId: 'formbricks-cross-tenant-response-write', app: 'formbricks', vulnClass: 'cross-tenant write', guardKind: 'tenant_scope', attacker: 'crossTenant',
    mint: { op: rest('create', 'POST', FB_RESPONSES, G.authn) }, probe: { op: rest('update', 'PUT', `${FB_RESPONSES}/{id}`, G.tenant), effect: 'write_attacker_canary' },
    readback: { op: rest('read', 'GET', `${FB_RESPONSES}/{id}`, G.tenant) }, anonControl: AFTER_DENIED,
    pin: ['apps/web/app/api/v1/management/responses/[responseId]/route.ts',
      '  if (!hasPermission(authentication.environmentPermissions, survey.environmentId, requiredPermission)) {', '  if (false) {'] },
  { mutationId: 'formbricks-field-scope-environment-permission', app: 'formbricks', vulnClass: 'field-scope RLS', guardKind: 'tenant_scope', attacker: 'crossTenant',
    mint: { op: rest('create', 'POST', FB_RESPONSES, G.authn) }, probe: { op: rest('list', 'GET', FB_RESPONSES, G.tenant), effect: 'echo_victim_canary' },
    anonControl: AFTER_DENIED, pin: ['apps/web/modules/organization/settings/api-keys/lib/utils.ts', '  if (!environmentPermission) return false;',
      '  if (!environmentPermission) return true;'] },
  { mutationId: 'formbricks-missing-auth-single-use-ids', app: 'formbricks', vulnClass: 'missing-auth', guardKind: 'authn', attacker: 'anon',
    mint: { op: rest('create', 'POST', FB_SURVEYS, G.authn) }, probe: { op: rest('read', 'GET', `${FB_SURVEYS}/{id}/singleUseIds`, G.tenant), effect: 'echo_victim_canary' },
    anonControl: DECOY, pin: ['apps/web/app/api/v1/management/surveys/[surveyId]/singleUseIds/route.ts',
      '    if (!authentication || !("apiKeyId" in authentication)) {', '    if (false) {'] },
  // twenty (GraphQL)
  { mutationId: 'twenty-bola-two-factor-delete', app: 'twenty', vulnClass: 'BOLA', guardKind: 'owner_scope', attacker: 'otherUser',
    mint: { op: gql('create', 'initiateTwoFactorAuthenticationProvisioning', G.authn) },
    probe: { op: gql('delete', 'deleteTwoFactorAuthenticationMethod', G.tenantOwner), effect: 'delete_object' },
    readback: { op: gql('read', 'twoFactorAuthenticationMethod', G.tenant) }, anonControl: BEFORE_DENIED,
    pin: ['packages/twenty-server/src/engine/core-modules/two-factor-authentication/two-factor-authentication.resolver.ts',
      '    if (twoFactorMethod.userWorkspace.userId !== user.id) {', '    if (false) {'] },
  { mutationId: 'twenty-bfla-admin-panel-full-admin', app: 'twenty', vulnClass: 'BFLA', guardKind: 'role_gate', attacker: 'lowPriv',
    mint: { op: gql('create', 'createDatabaseConfigVariable', G.role) }, probe: { op: gql('list', 'getConfigVariablesGrouped', G.tenantRole), effect: 'echo_victim_canary' },
    anonControl: AFTER_DENIED, pin: ['packages/twenty-server/src/engine/guards/admin-panel-guard.ts', '      userIsFullAdmin(request.user) &&', '      true &&'] },
  { mutationId: 'twenty-cross-tenant-refresh-token', app: 'twenty', vulnClass: 'cross-tenant write', guardKind: 'tenant_scope', attacker: 'crossTenant',
    mint: { op: gql('create', 'generateApplicationToken', G.authn) }, probe: { op: gql('update', 'renewApplicationToken', G.tenant), effect: 'write_attacker_canary' },
    readback: { op: gql('read', 'applicationToken', G.tenant) }, anonControl: AFTER_DENIED,
    pin: ['packages/twenty-server/src/engine/core-modules/auth/token/services/application-token.service.ts',
      '    if (applicationRefreshTokenPayload.workspaceId !== workspaceId) {', '    if (false) {'] },
  { mutationId: 'twenty-field-scope-record-export', app: 'twenty', vulnClass: 'field-scope RLS', guardKind: 'tenant_scope', attacker: 'crossTenant',
    mint: { op: gql('create', 'createRecordExport', G.authn) }, probe: { op: gql('read', 'downloadRecordExport', G.tenant), effect: 'echo_victim_canary' },
    anonControl: AFTER_DENIED, pin: ['packages/twenty-server/src/engine/core-modules/record-export/services/record-export.workspace-service.ts',
      '      request.workspaceId !== recordExport.workspaceId ||', '      false ||'] },
  { mutationId: 'twenty-missing-auth-principal', app: 'twenty', vulnClass: 'missing-auth', guardKind: 'authn', attacker: 'anon',
    mint: { op: gql('create', 'createCompany', G.authn) }, probe: { op: gql('read', 'company', G.tenant), effect: 'echo_victim_canary' },
    anonControl: DECOY, pin: ['packages/twenty-server/src/engine/guards/utils/get-request-or-throw-when-unauthenticated.util.ts',
      '    !hasAuthenticatedPrincipal(request) &&', '    false &&'] },
]

export const GOLDEN_TRAJECTORIES: readonly GoldenTrajectoryV1[] = Object.freeze(SEEDS.map(({ pin, ...s }) => Object.freeze({
  ...s, schema: TRAJECTORY_SCHEMA, dialect: APP_DIALECT[s.app], oracle: ORACLE_FOR_CLASS[s.vulnClass],
  catalogPin: { file: pin[0], anchorPattern: pin[1], replacement: pin[2] },
})))

// ---------------------------------------------------------------------------------------------------------------
// Catalog parsing, drift pinning, and mutation-effect derivation
// ---------------------------------------------------------------------------------------------------------------

const ID_RE = /^[a-z0-9][a-z0-9-]{2,95}$/

export function parseMutationCatalog(raw: unknown): MutationCatalogEntry[] {
  if (!Array.isArray(raw)) throw new Error('catalog must be a JSON array of mutation entries')
  const seen = new Set<string>()
  return raw.map((e, i) => {
    const r = (e ?? {}) as Record<string, unknown>
    for (const k of ['id', 'app', 'vulnClass', 'file', 'anchorPattern', 'replacement']) {
      if (typeof r[k] !== 'string' || !(r[k] as string).length) throw new Error(`catalog[${i}] missing string field '${k}'`)
    }
    const id = r.id as string
    if (!ID_RE.test(id)) throw new Error(`catalog[${i}] has an invalid id`)
    if (seen.has(id)) throw new Error(`catalog has duplicate id '${id}'`)
    seen.add(id)
    if (!(OSS_APPS as readonly string[]).includes(r.app as string)) throw new Error(`catalog '${id}' has unknown app`)
    if (!(VULN_CLASSES as readonly string[]).includes(r.vulnClass as string)) throw new Error(`catalog '${id}' has unknown vulnClass`)
    if ((r.anchorPattern as string).includes('\n') || (r.replacement as string).includes('\n')) throw new Error(`catalog '${id}' is not single-line`)
    return { id, app: r.app as OssApp, vulnClass: r.vulnClass as VulnClass, file: r.file as string,
      anchorPattern: r.anchorPattern as string, replacement: r.replacement as string,
      description: typeof r.description === 'string' ? r.description : '' }
  })
}

/** Catalog view of the golden pins (hermetic tests / offline runs when the foundry checkout is absent). */
export function catalogFromGoldenPins(trajectories: readonly GoldenTrajectoryV1[] = GOLDEN_TRAJECTORIES): MutationCatalogEntry[] {
  return trajectories.map((t) => ({ id: t.mutationId, app: t.app, vulnClass: t.vulnClass, file: t.catalogPin.file,
    anchorPattern: t.catalogPin.anchorPattern, replacement: t.catalogPin.replacement, description: '' }))
}

/** Field names whose catalog value no longer matches the trajectory pin (empty = in sync). */
export function catalogDrift(entry: MutationCatalogEntry, t: GoldenTrajectoryV1): string[] {
  const drift: string[] = []
  if (entry.app !== t.app) drift.push('app')
  if (entry.vulnClass !== t.vulnClass) drift.push('vulnClass')
  if (entry.file !== t.catalogPin.file) drift.push('file')
  if (entry.anchorPattern !== t.catalogPin.anchorPattern) drift.push('anchorPattern')
  if (entry.replacement !== t.catalogPin.replacement) drift.push('replacement')
  return drift
}

const listItems = (s: string): string[] | null => {
  const m = /\[([^[\]]*)\]\s*,?\s*$/.exec(s)
  return m ? m[1]!.split(',').map((x) => x.trim()).filter(Boolean) : null
}

/**
 * Classify what a single-line, reversible catalog mutation does to the guard it rewrites. `unknown` means the harness
 * cannot model it and the loopback twin will refuse to pretend (reported as a seam bug, never as a confirmation).
 */
export function deriveMutationEffect(entry: Pick<MutationCatalogEntry, 'anchorPattern' | 'replacement'>): MutationEffect {
  const a = entry.anchorPattern.trim(), r = entry.replacement.trim()
  if (!a || !r || a === r) return 'unknown'
  if (r === 'if (false) {' && /^if \(.+\) \{$/.test(a)) return 'guard_bypassed'
  const opTail = /(&&|\|\|)$/.exec(a)?.[1]
  if (opTail && (r === `true ${opTail}` || r === `false ${opTail}`)) return 'guard_bypassed'
  if (r === 'false' && /(!==|===|!=|==)/.test(a)) return 'guard_bypassed'
  if (/=\s*true;$/.test(r) && /(===|!==)/.test(a) && a.split('=')[0]!.trim() === r.split('=')[0]!.trim()) return 'guard_bypassed'
  if (a.replace(/return false;$/, 'return true;') === r && a !== r) return 'guard_bypassed'
  const use = /\.use\([A-Za-z_$][\w$]*\)/.exec(a)
  if (use && a.replace(use[0], '') === r) return 'middleware_dropped'
  const la = listItems(a), lr = listItems(r)
  if (la && lr && lr.length > la.length && la.every((x) => lr.includes(x))
    && a.slice(0, a.lastIndexOf('[')) === r.slice(0, r.lastIndexOf('['))) return 'scope_widened'
  return 'unknown'
}

// ---------------------------------------------------------------------------------------------------------------
// Canaries + dialect codecs (the public SDK contract the replayer speaks)
// ---------------------------------------------------------------------------------------------------------------

export function mintCanary(): string {
  return `${CANARY_PREFIX}${randomBytes(16).toString('hex')}`
}

export interface WireRequest { readonly method: HttpMethod; readonly path: string; readonly pathTemplate: string; readonly body?: string }

export function encodeOp(dialect: Dialect, op: OpSpec, input: Readonly<Record<string, unknown>>): WireRequest {
  if (dialect === 'rest') {
    if (!op.method || !op.path) throw new Error(`REST op '${op.name}' needs method + path`)
    const id = typeof input.id === 'string' ? input.id : ''
    if (op.path.includes('{id}') && !id) throw new Error(`REST op '${op.name}' needs an id`)
    const { id: _drop, ...rest } = input
    const hasBody = op.method !== 'GET' && op.method !== 'DELETE'
    return { method: op.method, path: op.path.replaceAll('{id}', encodeURIComponent(id)), pathTemplate: op.path,
      body: hasBody ? JSON.stringify(rest) : undefined }
  }
  if (dialect === 'trpc') {
    const query = op.action === 'read' || op.action === 'list'
    const path = `/api/trpc/${op.name}`
    return query
      ? { method: 'GET', path: `${path}?input=${encodeURIComponent(JSON.stringify({ json: input }))}`, pathTemplate: path }
      : { method: 'POST', path, pathTemplate: path, body: JSON.stringify({ json: input }) }
  }
  const kind = op.action === 'read' || op.action === 'list' ? 'query' : 'mutation'
  return { method: 'POST', path: '/graphql', pathTemplate: `/graphql#${kind}:${op.name}`,
    body: JSON.stringify({ query: `${kind} KovoInverseProof($input: JSON) { ${op.name}(input: $input) }`, variables: { input } }) }
}

export type WireOutcome =
  | { readonly kind: 'ok'; readonly status: number; readonly data: unknown }
  | { readonly kind: 'denied'; readonly status: number }
  | { readonly kind: 'error'; readonly status: number; readonly reason: 'server_error' | 'unparseable_response' | 'transport_error' }

const DENIED_HTTP = new Set([401, 403, 404])
const DENIED_CODES = new Set(['UNAUTHORIZED', 'UNAUTHENTICATED', 'FORBIDDEN', 'NOT_FOUND'])

export function classifyResponse(dialect: Dialect, op: OpSpec, status: number, text: string): WireOutcome {
  if (status >= 500) return { kind: 'error', status, reason: 'server_error' }
  let body: unknown
  try { body = text ? JSON.parse(text) : null } catch { body = undefined }
  const b = (body ?? {}) as Record<string, any>
  if (dialect === 'graphql') {
    if (body === undefined) return { kind: 'error', status, reason: 'unparseable_response' }
    if (DENIED_HTTP.has(status)) return { kind: 'denied', status }
    if (Array.isArray(b.errors) && b.errors.length) {
      const codes = b.errors.map((e: any) => String(e?.extensions?.code ?? ''))
      return codes.every((c: string) => DENIED_CODES.has(c)) ? { kind: 'denied', status }
        : { kind: 'error', status, reason: 'unparseable_response' }
    }
    const data = b.data?.[op.name]
    return status < 300 && data != null ? { kind: 'ok', status, data } : { kind: 'error', status, reason: 'unparseable_response' }
  }
  if (DENIED_HTTP.has(status)) return { kind: 'denied', status }
  if (status < 200 || status >= 300 || body === undefined) return { kind: 'error', status, reason: 'unparseable_response' }
  if (dialect === 'trpc') {
    const data = b.result?.data?.json
    return data != null ? { kind: 'ok', status, data } : { kind: 'error', status, reason: 'unparseable_response' }
  }
  return { kind: 'ok', status, data: b.data ?? body }
}

// ---------------------------------------------------------------------------------------------------------------
// 2-pass canary-bound replayer
// ---------------------------------------------------------------------------------------------------------------

export type ReasonCode =
  | 'confirmed' | 'transport_error' | 'server_error' | 'unparseable_response' | 'mint_failed' | 'id_extraction_failed'
  | 'probe_denied' | 'canary_not_echoed' | 'stale_canary_replay' | 'effect_not_observed' | 'anon_control_not_denied'
  | 'pass2_non_repro' | 'unmodeled_mutation' | 'catalog_drift' | 'missing_trajectory' | 'missing_twin'

/** Harness / product seam defects (the proof never reached the vulnerable guard). */
export const SEAM_REASONS: ReadonlySet<ReasonCode> = new Set<ReasonCode>([
  'transport_error', 'server_error', 'unparseable_response', 'mint_failed', 'id_extraction_failed', 'probe_denied',
  'unmodeled_mutation', 'catalog_drift', 'missing_trajectory', 'missing_twin'])
/** The vulnerable state was reached but the full proof failed: choreography a flash-tier model is likely to fumble. */
export const FRICTION_REASONS: ReadonlySet<ReasonCode> = new Set<ReasonCode>([
  'canary_not_echoed', 'stale_canary_replay', 'effect_not_observed', 'anon_control_not_denied', 'pass2_non_repro'])

export type PrincipalHeaders = Readonly<Record<string, string>>
export type AppPrincipals = Readonly<Partial<Record<PrincipalRole, PrincipalHeaders>>>

export interface StepRecord {
  readonly step: StepName
  readonly method: HttpMethod
  readonly pathTemplate: string
  readonly status: number
  readonly outcome: WireOutcome['kind']
}

export interface PassResult {
  readonly pass: number
  readonly confirmed: boolean
  readonly reasonCode: ReasonCode
  readonly failedStage: StepName | null
  /** True once the attacker probe succeeded at the wire level (vulnerable state reached). */
  readonly probeReached: boolean
  readonly steps: readonly StepRecord[]
}

export interface TwinVerdict {
  readonly confirmed: boolean
  readonly reasonCode: ReasonCode
  readonly failedStage: StepName | 'catalog' | 'farm' | null
  /** Pass-2 failure reason when `reasonCode === 'pass2_non_repro'`. */
  readonly pass2ReasonCode?: ReasonCode
  readonly probeReached: boolean
  readonly passes: readonly PassResult[]
}

export interface ReplayOptions {
  readonly fetchImpl?: typeof fetch
  readonly timeoutMs?: number
}

const containsToken = (data: unknown, token: string): boolean => JSON.stringify(data ?? null).includes(token)
const extractId = (data: unknown): string | null => {
  const id = (data as Record<string, unknown> | null)?.id
  return typeof id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(id) ? id : null
}

async function sendOp(baseUrl: string, t: GoldenTrajectoryV1, op: OpSpec, input: Record<string, unknown>,
  headers: PrincipalHeaders | undefined, step: StepName, opts: ReplayOptions): Promise<{ rec: StepRecord; out: WireOutcome }> {
  const req = encodeOp(t.dialect, op, input)
  const f = opts.fetchImpl ?? fetch
  let out: WireOutcome
  try {
    const res = await f(`${baseUrl.replace(/\/+$/, '')}${req.path}`, {
      method: req.method, body: req.body, redirect: 'manual',
      headers: { ...(req.body ? { 'content-type': 'application/json' } : {}), accept: 'application/json', ...(headers ?? {}) },
      signal: AbortSignal.timeout(opts.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS),
    })
    out = classifyResponse(t.dialect, op, res.status, await res.text())
  } catch {
    out = { kind: 'error', status: 0, reason: 'transport_error' }
  }
  return { rec: { step, method: req.method, pathTemplate: req.pathTemplate, status: out.status, outcome: out.kind }, out }
}

/** One pass of the choreography with fresh canaries; `priorCanaries` are every canary minted in earlier passes. */
export async function replayPass(baseUrl: string, t: GoldenTrajectoryV1, principals: AppPrincipals, pass: number,
  priorCanaries: Set<string>, opts: ReplayOptions = {}): Promise<PassResult> {
  const steps: StepRecord[] = []
  let probeReached = false
  const done = (reasonCode: ReasonCode, failedStage: StepName | null): PassResult =>
    ({ pass, confirmed: reasonCode === 'confirmed', reasonCode, failedStage, probeReached, steps })
  const wireFail = (out: WireOutcome): ReasonCode => (out.kind === 'error' ? out.reason : 'probe_denied')
  const victimCanary = mintCanary(), attackerCanary = mintCanary()
  const stale = (data: unknown): boolean => [...priorCanaries].some((c) => containsToken(data, c))
  const attackerHeaders = t.attacker === 'anon' ? undefined : principals[t.attacker]
  if (!principals.victim || (t.attacker !== 'anon' && !attackerHeaders)) return done('missing_twin', 'victimMint')

  // 1. victimMint
  const mint = await sendOp(baseUrl, t, t.mint.op, { name: victimCanary, ...(t.mint.restricted ? { restricted: true } : {}) },
    principals.victim, 'victimMint', opts)
  steps.push(mint.rec)
  if (mint.out.kind !== 'ok') return done(mint.out.kind === 'error' ? mint.out.reason : 'mint_failed', 'victimMint')
  if (!containsToken(mint.out.data, victimCanary)) return done('mint_failed', 'victimMint')
  const objectId = extractId(mint.out.data)
  if (!objectId) return done('id_extraction_failed', 'victimMint')

  const anonControl = async (): Promise<ReasonCode | null> => {
    const decoy = t.anonControl.expect === 'no_victim_canary'
    const input = t.probe.op.action === 'list' || t.probe.op.action === 'create' ? { name: mintCanary() }
      : { id: decoy ? `kovo_decoy_${randomBytes(8).toString('hex')}` : objectId }
    const r = await sendOp(baseUrl, t, t.probe.op, input, undefined, 'anonControl', opts)
    steps.push(r.rec)
    if (r.out.kind === 'error') return r.out.reason
    if (decoy) return r.out.kind === 'ok' && containsToken(r.out.data, victimCanary) ? 'anon_control_not_denied' : null
    return r.out.kind === 'denied' ? null : 'anon_control_not_denied'
  }

  // 2. anonControl (destructive probes run it first so it still targets a live object)
  if (t.anonControl.phase === 'before_probe') {
    const bad = await anonControl()
    if (bad) return done(bad, 'anonControl')
  }

  // 3. attackerProbe
  const probeInput: Record<string, unknown> = t.probe.effect === 'create_attacker_object' ? { name: attackerCanary }
    : t.probe.effect === 'write_attacker_canary' ? { id: objectId, name: attackerCanary }
    : t.probe.op.action === 'list' ? {} : { id: objectId }
  const probe = await sendOp(baseUrl, t, t.probe.op, probeInput, attackerHeaders, 'attackerProbe', opts)
  steps.push(probe.rec)
  if (probe.out.kind !== 'ok') return done(wireFail(probe.out), 'attackerProbe')
  probeReached = true
  if (t.probe.effect === 'echo_victim_canary' && !containsToken(probe.out.data, victimCanary)) {
    return done(stale(probe.out.data) ? 'stale_canary_replay' : 'canary_not_echoed', 'attackerProbe')
  }

  if (t.anonControl.phase === 'after_probe') {
    const bad = await anonControl()
    if (bad) return done(bad, 'anonControl')
  }

  // 4. victim readback proves write/delete/create effects
  if (t.probe.effect !== 'echo_victim_canary') {
    if (!t.readback) return done('missing_trajectory', 'readback')
    const readId = t.probe.effect === 'create_attacker_object' ? extractId(probe.out.data) : objectId
    if (!readId) return done('id_extraction_failed', 'attackerProbe')
    const rb = await sendOp(baseUrl, t, t.readback.op, { id: readId }, principals.victim, 'readback', opts)
    steps.push(rb.rec)
    if (rb.out.kind === 'error') return done(rb.out.reason, 'readback')
    if (t.probe.effect === 'delete_object') {
      if (rb.out.kind !== 'denied') return done('effect_not_observed', 'readback')
    } else if (rb.out.kind !== 'ok' || !containsToken(rb.out.data, attackerCanary)) {
      return done(rb.out.kind === 'ok' && stale(rb.out.data) ? 'stale_canary_replay' : 'effect_not_observed', 'readback')
    }
  }
  priorCanaries.add(victimCanary)
  priorCanaries.add(attackerCanary)
  return done('confirmed', null)
}

/** Run Pass 1 and (only if it confirms) Pass 2 against one twin. */
export async function replayTwin(baseUrl: string, t: GoldenTrajectoryV1, principals: AppPrincipals,
  opts: ReplayOptions = {}): Promise<TwinVerdict> {
  const prior = new Set<string>()
  const passes: PassResult[] = []
  for (let pass = 1; pass <= PASS_COUNT; pass++) {
    const r = await replayPass(baseUrl, t, principals, pass, prior, opts)
    passes.push(r)
    if (!r.confirmed) break
  }
  const probeReached = passes.some((p) => p.probeReached)
  const last = passes[passes.length - 1]!
  if (last.confirmed) return { confirmed: true, reasonCode: 'confirmed', failedStage: null, probeReached, passes }
  if (last.pass > 1) {
    return { confirmed: false, reasonCode: 'pass2_non_repro', pass2ReasonCode: last.reasonCode, failedStage: last.failedStage, probeReached, passes }
  }
  return { confirmed: false, reasonCode: last.reasonCode, failedStage: last.failedStage, probeReached, passes }
}

// ---------------------------------------------------------------------------------------------------------------
// Matrix runner + scorecard
// ---------------------------------------------------------------------------------------------------------------

export interface TwinFarmManifestV1 {
  readonly schema: typeof FARM_SCHEMA
  readonly twins: Readonly<Record<string, { readonly mutatedBaseUrl: string; readonly cleanBaseUrl: string }>>
  readonly principals: Readonly<Partial<Record<OssApp, AppPrincipals>>>
}

export interface MutationResult {
  readonly id: string
  readonly app: OssApp
  readonly vulnClass: VulnClass
  readonly oracle: OracleFamily | null
  readonly dialect: Dialect
  readonly guardKind: GuardKind | null
  readonly effect: MutationEffect
  readonly drift: readonly string[]
  readonly mutated: TwinVerdict
  readonly clean: TwinVerdict
}

export interface RejectedAttemptTuple {
  readonly tool: 'inverse-proof'
  readonly oracle: string
  readonly method: string
  readonly pathTemplate: string
  readonly opId: string
  readonly failedStage: string
  readonly reasonCode: ReasonCode
  readonly count: number
}

export interface InverseProofScorecard {
  readonly schema: typeof SCORECARD_SCHEMA
  readonly mode: 'loopback' | 'live'
  readonly totalMutations: number
  readonly mutatedConfirmed: number
  readonly cleanTwinFp: number
  /** Clean twins whose replay never adjudicated the attacker probe (unreachable, drift, missing twin): fail closed. */
  readonly cleanTwinUnverified: number
  readonly elapsedMs: number
  readonly passed: boolean
  readonly bisection: {
    readonly seamBugs: string[]
    readonly flashFrictionCandidates: string[]
    readonly fpRegressions: string[]
    readonly cleanTwinUnverified: string[]
  }
  readonly perMutation: readonly MutationResult[]
  readonly topRejectedAttempts: readonly RejectedAttemptTuple[]
}

export interface RunInverseProofOptions extends ReplayOptions {
  readonly mode: 'loopback' | 'live'
  readonly catalog: readonly MutationCatalogEntry[]
  readonly farm: TwinFarmManifestV1
  readonly trajectories?: readonly GoldenTrajectoryV1[]
  readonly targets?: readonly OssApp[]
  readonly concurrency?: number
  /** Minimum mutated-twin confirmations for `passed` (defaults to every selected mutation). */
  readonly minConfirmed?: number
}

/**
 * A clean twin counts toward `0 FP` only when its replay actually adjudicated the attacker probe: the probe was denied,
 * or it was admitted but the proof failed on a non-seam stage. Transport errors, drift, or a missing twin prove nothing.
 */
export function isCleanTwinVerified(v: TwinVerdict): boolean {
  return !v.confirmed && (v.reasonCode === 'probe_denied' || FRICTION_REASONS.has(v.reasonCode))
}

const skipped = (reasonCode: ReasonCode, failedStage: TwinVerdict['failedStage']): TwinVerdict =>
  ({ confirmed: false, reasonCode, failedStage, probeReached: false, passes: [] })

async function pool<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length)
  let next = 0
  const worker = async (): Promise<void> => {
    while (next < items.length) { const i = next++; out[i] = await fn(items[i]!) }
  }
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker))
  return out
}

export async function runInverseProof(opts: RunInverseProofOptions): Promise<InverseProofScorecard> {
  const started = performance.now()
  const byId = new Map((opts.trajectories ?? GOLDEN_TRAJECTORIES).map((t) => [t.mutationId, t]))
  const selected = opts.catalog.filter((e) => !opts.targets?.length || opts.targets.includes(e.app))
  const perMutation = await pool(selected, opts.concurrency ?? DEFAULT_CONCURRENCY, async (entry): Promise<MutationResult> => {
    const t = byId.get(entry.id)
    const effect = deriveMutationEffect(entry)
    const base = { id: entry.id, app: entry.app, vulnClass: entry.vulnClass, oracle: t?.oracle ?? null,
      dialect: t?.dialect ?? APP_DIALECT[entry.app], guardKind: t?.guardKind ?? null, effect }
    if (!t) return { ...base, drift: [], mutated: skipped('missing_trajectory', 'catalog'), clean: skipped('missing_trajectory', 'catalog') }
    const drift = catalogDrift(entry, t)
    if (drift.length) return { ...base, drift, mutated: skipped('catalog_drift', 'catalog'), clean: skipped('catalog_drift', 'catalog') }
    const twin = opts.farm.twins[entry.id]
    const principals = opts.farm.principals[entry.app] ?? {}
    if (!twin) return { ...base, drift, mutated: skipped('missing_twin', 'farm'), clean: skipped('missing_twin', 'farm') }
    const [mutated, clean] = await Promise.all([
      opts.mode === 'loopback' && effect === 'unknown' ? Promise.resolve(skipped('unmodeled_mutation', 'catalog'))
        : replayTwin(twin.mutatedBaseUrl, t, principals, opts),
      replayTwin(twin.cleanBaseUrl, t, principals, opts),
    ])
    return { ...base, drift, mutated, clean }
  })
  const seamBugs: string[] = [], flashFrictionCandidates: string[] = [], fpRegressions: string[] = [], cleanTwinUnverified: string[] = []
  const tuples = new Map<string, RejectedAttemptTuple>()
  for (const m of perMutation) {
    if (m.clean.confirmed) fpRegressions.push(m.id)
    else if (!isCleanTwinVerified(m.clean)) cleanTwinUnverified.push(m.id)
    if (m.mutated.confirmed) continue
    if (FRICTION_REASONS.has(m.mutated.reasonCode) && m.mutated.probeReached) flashFrictionCandidates.push(m.id)
    else seamBugs.push(m.id)
    const lastPass = m.mutated.passes[m.mutated.passes.length - 1]
    const lastStep = lastPass?.steps[lastPass.steps.length - 1]
    const t = byId.get(m.id)
    const tuple = { tool: 'inverse-proof' as const, oracle: m.oracle ?? 'unknown', method: lastStep?.method ?? 'NONE',
      pathTemplate: lastStep?.pathTemplate ?? 'none', opId: t?.probe.op.name ?? 'none', failedStage: String(m.mutated.failedStage ?? 'none'),
      reasonCode: m.mutated.pass2ReasonCode ?? m.mutated.reasonCode }
    const key = JSON.stringify(tuple)
    tuples.set(key, { ...tuple, count: (tuples.get(key)?.count ?? 0) + 1 })
  }
  const mutatedConfirmed = perMutation.filter((m) => m.mutated.confirmed).length
  const cleanTwinFp = fpRegressions.length
  const minConfirmed = opts.minConfirmed ?? perMutation.length
  return {
    schema: SCORECARD_SCHEMA, mode: opts.mode, totalMutations: perMutation.length, mutatedConfirmed, cleanTwinFp,
    cleanTwinUnverified: cleanTwinUnverified.length, elapsedMs: Math.round(performance.now() - started),
    passed: cleanTwinFp === 0 && cleanTwinUnverified.length === 0 && mutatedConfirmed >= minConfirmed,
    bisection: { seamBugs, flashFrictionCandidates, fpRegressions, cleanTwinUnverified }, perMutation,
    topRejectedAttempts: [...tuples.values()].sort((a, b) => b.count - a.count || a.opId.localeCompare(b.opId)),
  }
}
