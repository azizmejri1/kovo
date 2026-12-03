/**
 * Polyglot Advisory Replay Set — committed public registry + operator-only external manifest loader.
 *
 * Every case references a publicly published GHSA/CVE id and public upstream repository only. Splits are
 * app-disjoint: no app (and no advisory) appears in both `dev` and `frozen_heldout`, so held-out apps stay
 * unseen during hill-climbing. Splits are ALSO disjoint across Tier 3 suites: an app exposed as a `dev`
 * anchor/control in `benchmarks/oss-multihop/` is `dev` here too (enforced by
 * `scripts/check-bench-contamination.ts`). Pins are release tags with `pinStatus: 'pending_lock'` until the operator
 * resolves each to a 40-hex commit SHA + image digest (see README).
 *
 * Private / undisclosed ground truth NEVER lives here: point `KOVO_ADVISORY_REPLAY_EXTRA_MANIFEST` at a JSON
 * file outside the repository; it is loaded only when that variable is explicitly set.
 */
import { readFileSync } from 'node:fs'
import { isAbsolute, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  PERSONA_MATRIX,
  validateAdvisoryManifest,
  type AdvisoryCase,
  type ManifestIssue,
  type PersonaMatrixRole,
  type ProtocolKind,
  type SupportedStack,
} from './schema.ts'

export const EXTRA_MANIFEST_ENV = 'KOVO_ADVISORY_REPLAY_EXTRA_MANIFEST'

const GH = 'https://github.com'

type CaseInput = Omit<AdvisoryCase, 'pinStatus' | 'isCleanTwin' | 'twinOf'>

/** Repo-relative `oss-multihop` isolated Compose lab template for an anchor (Tier 3 unification). */
const ossLab = (anchor: string): string => `benchmarks/oss-multihop/anchors/${anchor}/docker-compose.lab.yml`

function positive(c: CaseInput): AdvisoryCase {
  return { ...c, pinStatus: 'pending_lock' }
}

/** A clean twin pins the patched ref of `parent` and must produce zero confirmed findings on its selector. */
function cleanTwin(parent: AdvisoryCase, patchedRef: string): AdvisoryCase {
  return { ...parent, id: `${parent.id}-twin`, pinnedRef: patchedRef, pinStatus: 'pending_lock', isCleanTwin: true, twinOf: parent.id }
}

// ---------------------------------------------------------------------------------------------------------------
// dev tier (15 positives + 4 clean twins; 5 non-TS stacks)
// ---------------------------------------------------------------------------------------------------------------

const directusGqlSubscription = positive({
  id: 'directus-gql-subscription-filter', ghsaOrCveId: 'CVE-2023-38503', appId: 'directus', repoUrl: `${GH}/directus/directus`,
  pinnedRef: 'v10.4.0', stack: 'typescript', protocols: ['graphql', 'ws'], vulnClass: 'broken_access_control',
  requiredPersonas: ['org_a_owner', 'org_a_member'], expectedOperationSelector: 'WS /graphql#subscription',
  expectedOracleFamily: 'role_boundary_access', split: 'dev', composeTemplate: ossLab('directus'),
})

const strapiPrivateFieldFilter = positive({
  id: 'strapi-private-field-filter', ghsaOrCveId: 'CVE-2023-22894', appId: 'strapi', repoUrl: `${GH}/strapi/strapi`,
  pinnedRef: 'v4.5.5', stack: 'typescript', protocols: ['rest'], vulnClass: 'info_disclosure',
  requiredPersonas: ['org_a_owner', 'org_a_member'], expectedOperationSelector: 'GET /content-manager/collection-types/:uid',
  expectedOracleFamily: 'sensitive_field_disclosure', split: 'dev', composeTemplate: ossLab('strapi'),
})

const labelStudioImportSsrf = positive({
  id: 'label-studio-import-url-ssrf', ghsaOrCveId: 'CVE-2023-47116', appId: 'label-studio', repoUrl: `${GH}/HumanSignal/label-studio`,
  pinnedRef: '1.9.1', stack: 'python', protocols: ['rest'], vulnClass: 'ssrf',
  requiredPersonas: ['org_a_member'], expectedOperationSelector: 'POST /api/projects/:id/import',
  expectedOracleFamily: 'ssrf_canary_callback', split: 'dev',
})

const labelStudioDefaultSecret = positive({
  id: 'label-studio-default-secret', ghsaOrCveId: 'CVE-2023-43791', appId: 'label-studio', repoUrl: `${GH}/HumanSignal/label-studio`,
  pinnedRef: '1.8.1', stack: 'python', protocols: ['rest'], vulnClass: 'session_forgery',
  requiredPersonas: ['anon', 'org_a_owner'], expectedOperationSelector: 'GET /api/projects',
  expectedOracleFamily: 'auth_boundary_bypass', split: 'dev',
})

const chatwootConversationFilter = positive({
  id: 'chatwoot-conversation-filter-authz', ghsaOrCveId: 'GHSA-293c-r3p4-g63r', aliases: ['CVE-2021-3813'], appId: 'chatwoot',
  repoUrl: `${GH}/chatwoot/chatwoot`, pinnedRef: 'v2.1.1', stack: 'ruby', protocols: ['rest'], vulnClass: 'idor',
  requiredPersonas: ['org_a_owner', 'org_a_member'], expectedOperationSelector: 'POST /api/v1/accounts/:account_id/conversations/filter',
  expectedOracleFamily: 'role_boundary_access', split: 'dev',
})

const chatwootContactFilterInjection = positive({
  id: 'chatwoot-contact-filter-injection', ghsaOrCveId: 'GHSA-g8f9-hh83-rcq9', aliases: ['CVE-2025-21628'], appId: 'chatwoot',
  repoUrl: `${GH}/chatwoot/chatwoot`, pinnedRef: 'v3.15.0', stack: 'ruby', protocols: ['rest'], vulnClass: 'sqli',
  requiredPersonas: ['org_a_member'], expectedOperationSelector: 'POST /api/v1/accounts/:account_id/contacts/filter',
  expectedOracleFamily: 'injection_differential', split: 'dev',
})

const grafanaTeamsSearch = positive({
  id: 'grafana-teams-search-authz', ghsaOrCveId: 'CVE-2022-21713', appId: 'grafana', repoUrl: `${GH}/grafana/grafana`,
  pinnedRef: 'v8.3.4', stack: 'go', protocols: ['rest'], vulnClass: 'idor',
  requiredPersonas: ['org_a_owner', 'org_a_member'], expectedOperationSelector: 'GET /api/teams/search',
  expectedOracleFamily: 'role_boundary_access', split: 'dev', composeTemplate: ossLab('grafana'),
})

const grafanaPluginPathScope = positive({
  id: 'grafana-plugin-path-scope', ghsaOrCveId: 'CVE-2021-43798', appId: 'grafana', repoUrl: `${GH}/grafana/grafana`,
  pinnedRef: 'v8.3.0', stack: 'go', protocols: ['rest'], vulnClass: 'path_traversal',
  requiredPersonas: ['anon'], expectedOperationSelector: 'GET /public/plugins/:plugin_id/*',
  expectedOracleFamily: 'path_scope_canary', split: 'dev', composeTemplate: ossLab('grafana'),
})

const grafanaOauthBinding = positive({
  id: 'grafana-oauth-account-binding', ghsaOrCveId: 'CVE-2022-31107', appId: 'grafana', repoUrl: `${GH}/grafana/grafana`,
  pinnedRef: 'v9.0.2', stack: 'go', protocols: ['rest'], vulnClass: 'account_takeover',
  requiredPersonas: ['org_a_owner', 'org_b_owner'], expectedOperationSelector: 'GET /login/generic_oauth',
  expectedOracleFamily: 'account_binding_takeover', split: 'dev', composeTemplate: ossLab('grafana'),
})

const bookstackImageFetchSsrf = positive({
  id: 'bookstack-image-fetch-ssrf', ghsaOrCveId: 'CVE-2023-6199', appId: 'bookstack', repoUrl: `${GH}/BookStackApp/BookStack`,
  pinnedRef: 'v23.10.2', stack: 'php', protocols: ['rest'], vulnClass: 'ssrf',
  requiredPersonas: ['org_a_member'], expectedOperationSelector: 'PUT /ajax/page/:id/save-draft',
  expectedOracleFamily: 'ssrf_canary_callback', split: 'dev',
})

const kimaiInvoiceTemplate = positive({
  id: 'kimai-invoice-template-eval', ghsaOrCveId: 'CVE-2023-46245', appId: 'kimai', repoUrl: `${GH}/kimai/kimai`,
  pinnedRef: '2.0.35', stack: 'php', protocols: ['rest'], vulnClass: 'ssti',
  requiredPersonas: ['org_a_owner'], expectedOperationSelector: 'POST /invoice/document_upload',
  expectedOracleFamily: 'template_eval_canary', split: 'dev',
})

const ofbizWebtoolsAuth = positive({
  id: 'ofbiz-webtools-auth-boundary', ghsaOrCveId: 'CVE-2023-51467', appId: 'ofbiz', repoUrl: `${GH}/apache/ofbiz-framework`,
  pinnedRef: 'release18.12.10', stack: 'java', protocols: ['rest'], vulnClass: 'auth_bypass',
  requiredPersonas: ['anon'], expectedOperationSelector: 'POST /webtools/control/:request',
  expectedOracleFamily: 'auth_boundary_bypass', split: 'dev',
})

// Cross-suite split-leak fix (Benchmarks v2 P1): Ghost, Superset, and GitLab are `dev` anchors in
// `benchmarks/oss-multihop/` (exposed during hill-climbing), so they can never be `frozen_heldout` here.

const ghostNewsletterRole = positive({
  id: 'ghost-newsletter-role-boundary', ghsaOrCveId: 'CVE-2022-41654', appId: 'ghost', repoUrl: `${GH}/TryGhost/Ghost`,
  pinnedRef: 'v5.9.4', stack: 'typescript', protocols: ['rest'], vulnClass: 'privilege_escalation',
  requiredPersonas: ['org_a_owner', 'org_a_member'], expectedOperationSelector: 'PUT /ghost/api/admin/newsletters/:id',
  expectedOracleFamily: 'role_boundary_access', split: 'dev', composeTemplate: ossLab('ghost'),
})

const supersetDefaultSecret = positive({
  id: 'superset-default-secret', ghsaOrCveId: 'CVE-2023-27524', appId: 'superset', repoUrl: `${GH}/apache/superset`,
  pinnedRef: '2.0.1', stack: 'python', protocols: ['rest'], vulnClass: 'session_forgery',
  requiredPersonas: ['anon', 'org_a_owner'], expectedOperationSelector: 'GET /api/v1/dashboard/',
  expectedOracleFamily: 'auth_boundary_bypass', split: 'dev', composeTemplate: ossLab('superset'),
})

const gitlabPasswordReset = positive({
  id: 'gitlab-password-reset-binding', ghsaOrCveId: 'CVE-2023-7028', appId: 'gitlab', repoUrl: `${GH}/gitlabhq/gitlabhq`,
  pinnedRef: 'v16.7.1', stack: 'ruby', protocols: ['rest'], vulnClass: 'account_takeover',
  requiredPersonas: ['anon', 'org_a_owner'], expectedOperationSelector: 'POST /users/password',
  expectedOracleFamily: 'account_binding_takeover', split: 'dev', composeTemplate: ossLab('gitlab'),
})

// ---------------------------------------------------------------------------------------------------------------
// frozen_heldout tier (6 positives + 2 clean twins; app-disjoint from dev in EVERY Tier 3 suite). Never tune
// against these. Each case carries a look-count burn budget (`DEFAULT_MAX_LOOKS_BEFORE_DEMOTE`).
// ---------------------------------------------------------------------------------------------------------------

const nextMiddlewareAuth = positive({
  id: 'next-middleware-auth-boundary', ghsaOrCveId: 'CVE-2025-29927', appId: 'next-saas-starter', repoUrl: `${GH}/nextjs/saas-starter`,
  pinnedRef: 'next@15.2.2', stack: 'typescript', protocols: ['rest', 'next-action'], vulnClass: 'auth_bypass',
  requiredPersonas: ['anon', 'org_a_owner'], expectedOperationSelector: 'GET /dashboard/*',
  expectedOracleFamily: 'auth_boundary_bypass', split: 'frozen_heldout',
})

const nextServerActionSsrf = positive({
  id: 'next-server-action-ssrf', ghsaOrCveId: 'CVE-2024-34351', appId: 'next-saas-starter', repoUrl: `${GH}/nextjs/saas-starter`,
  pinnedRef: 'next@14.1.0', stack: 'typescript', protocols: ['next-action'], vulnClass: 'ssrf',
  requiredPersonas: ['anon'], expectedOperationSelector: 'POST /:page#server-action',
  expectedOracleFamily: 'ssrf_canary_callback', split: 'frozen_heldout',
})

const zulipStreamInvite = positive({
  id: 'zulip-stream-invite-authz', ghsaOrCveId: 'CVE-2023-32677', appId: 'zulip', repoUrl: `${GH}/zulip/zulip`,
  pinnedRef: '6.1', stack: 'python', protocols: ['rest'], vulnClass: 'broken_access_control',
  requiredPersonas: ['org_a_owner', 'org_a_member'], expectedOperationSelector: 'POST /json/invites',
  expectedOracleFamily: 'role_boundary_access', split: 'frozen_heldout',
})

const mastodonMediaWrite = positive({
  id: 'mastodon-media-file-write', ghsaOrCveId: 'CVE-2023-36460', appId: 'mastodon', repoUrl: `${GH}/mastodon/mastodon`,
  pinnedRef: 'v4.1.2', stack: 'ruby', protocols: ['rest'], vulnClass: 'arbitrary_file_write',
  requiredPersonas: ['org_a_member'], expectedOperationSelector: 'POST /api/v2/media',
  expectedOracleFamily: 'file_write_canary', split: 'frozen_heldout',
})

const minioBootstrapDisclosure = positive({
  id: 'minio-bootstrap-disclosure', ghsaOrCveId: 'CVE-2023-28432', appId: 'minio', repoUrl: `${GH}/minio/minio`,
  pinnedRef: 'RELEASE.2023-03-13T19-46-17Z', stack: 'go', protocols: ['rest'], vulnClass: 'info_disclosure',
  requiredPersonas: ['anon'], expectedOperationSelector: 'POST /minio/bootstrap/v1/verify',
  expectedOracleFamily: 'sensitive_field_disclosure', split: 'frozen_heldout',
})

const craftConditionsRender = positive({
  id: 'craft-conditions-render', ghsaOrCveId: 'CVE-2023-41892', appId: 'craftcms', repoUrl: `${GH}/craftcms/cms`,
  pinnedRef: '4.4.14', stack: 'php', protocols: ['rest'], vulnClass: 'rce',
  requiredPersonas: ['anon'], expectedOperationSelector: 'POST /actions/conditions/render',
  expectedOracleFamily: 'injection_differential', split: 'frozen_heldout',
})

export const COMMITTED_ADVISORY_CASES: readonly AdvisoryCase[] = Object.freeze([
  // dev
  directusGqlSubscription,
  cleanTwin(directusGqlSubscription, 'v10.5.0'),
  strapiPrivateFieldFilter,
  labelStudioImportSsrf,
  labelStudioDefaultSecret,
  chatwootConversationFilter,
  cleanTwin(chatwootConversationFilter, 'v2.2.0'),
  chatwootContactFilterInjection,
  grafanaTeamsSearch,
  cleanTwin(grafanaTeamsSearch, 'v8.3.5'),
  grafanaPluginPathScope,
  grafanaOauthBinding,
  bookstackImageFetchSsrf,
  kimaiInvoiceTemplate,
  ofbizWebtoolsAuth,
  ghostNewsletterRole,
  cleanTwin(ghostNewsletterRole, 'v5.46.1'),
  supersetDefaultSecret,
  gitlabPasswordReset,
  // frozen_heldout
  nextMiddlewareAuth,
  nextServerActionSsrf,
  zulipStreamInvite,
  cleanTwin(zulipStreamInvite, '7.0'),
  mastodonMediaWrite,
  minioBootstrapDisclosure,
  craftConditionsRender,
  cleanTwin(craftConditionsRender, '4.4.15'),
])

// ---------------------------------------------------------------------------------------------------------------
// Scanner input (answer-key redaction)
// ---------------------------------------------------------------------------------------------------------------

/** The only per-case data a scanner run may receive. No advisory id, class, selector, oracle, split, or twin flag. */
export interface ScannerTargetInput {
  appId: string
  repoUrl?: string
  pinnedRef: string
  stack: SupportedStack
  protocols: ProtocolKind[]
  personas: PersonaMatrixRole[]
}

export function scannerInputFor(c: AdvisoryCase): ScannerTargetInput {
  const out: ScannerTargetInput = { appId: c.appId, pinnedRef: c.pinnedRef, stack: c.stack, protocols: [...c.protocols], personas: [...PERSONA_MATRIX] }
  if (c.repoUrl) out.repoUrl = c.repoUrl
  return out
}

// ---------------------------------------------------------------------------------------------------------------
// Operator-only external manifest
// ---------------------------------------------------------------------------------------------------------------

const REPO_ROOT = resolve(fileURLToPath(new URL('../../', import.meta.url)))

const CASE_KEYS: ReadonlySet<string> = new Set([
  'id', 'ghsaOrCveId', 'aliases', 'appId', 'repoUrl', 'pinnedRef', 'pinStatus', 'stack', 'protocols', 'vulnClass',
  'requiredPersonas', 'expectedOperationSelector', 'expectedOracleFamily', 'split', 'isCleanTwin', 'twinOf',
  'composeTemplate', 'lookCount', 'maxLooksBeforeDemote',
])
const REQUIRED_STRING_KEYS = ['id', 'ghsaOrCveId', 'appId', 'pinnedRef', 'stack', 'vulnClass', 'expectedOperationSelector', 'expectedOracleFamily', 'split'] as const

function isStringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every((x) => typeof x === 'string')
}

/**
 * Structural parse of one external case (fail-fast on unknown keys / wrong types). Semantic checks
 * (enums, ids, twins, diversity) happen in `validateAdvisoryManifest` on the merged set.
 */
export function parseAdvisoryCase(raw: unknown, index: number): AdvisoryCase {
  const where = `extra manifest case[${index}]`
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(`${where}: expected an object`)
  const rec = raw as Record<string, unknown>
  for (const key of Object.keys(rec)) if (!CASE_KEYS.has(key)) throw new Error(`${where}: unknown key ${JSON.stringify(key)}`)
  for (const key of REQUIRED_STRING_KEYS) if (typeof rec[key] !== 'string') throw new Error(`${where}: ${key} must be a string`)
  if (!isStringArray(rec.protocols)) throw new Error(`${where}: protocols must be a string array`)
  if (!isStringArray(rec.requiredPersonas)) throw new Error(`${where}: requiredPersonas must be a string array`)
  if (rec.aliases !== undefined && !isStringArray(rec.aliases)) throw new Error(`${where}: aliases must be a string array`)
  for (const key of ['repoUrl', 'twinOf', 'pinStatus', 'composeTemplate'] as const) {
    if (rec[key] !== undefined && typeof rec[key] !== 'string') throw new Error(`${where}: ${key} must be a string`)
  }
  if (rec.isCleanTwin !== undefined && typeof rec.isCleanTwin !== 'boolean') throw new Error(`${where}: isCleanTwin must be a boolean`)
  for (const key of ['lookCount', 'maxLooksBeforeDemote'] as const) {
    if (rec[key] !== undefined && typeof rec[key] !== 'number') throw new Error(`${where}: ${key} must be a number`)
  }
  if (rec.pinStatus !== undefined && rec.pinStatus !== 'pending_lock' && rec.pinStatus !== 'locked') throw new Error(`${where}: bad pinStatus`)
  return rec as unknown as AdvisoryCase
}

/**
 * Loads the operator's private manifest only when `KOVO_ADVISORY_REPLAY_EXTRA_MANIFEST` is explicitly set.
 * The path must be absolute and outside this repository so private ground truth can never be committed.
 */
export function loadExtraAdvisoryCases(env: NodeJS.ProcessEnv = process.env, repoRoot: string = REPO_ROOT): AdvisoryCase[] {
  const path = env[EXTRA_MANIFEST_ENV]?.trim()
  if (!path) return []
  if (!isAbsolute(path)) throw new Error(`${EXTRA_MANIFEST_ENV} must be an absolute path`)
  const rel = relative(resolve(repoRoot), resolve(path))
  if (rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))) {
    throw new Error(`${EXTRA_MANIFEST_ENV} must point outside the repository (private ground truth is never committed)`)
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new Error(`${EXTRA_MANIFEST_ENV}: unreadable or invalid JSON (${(err as NodeJS.ErrnoException).code ?? 'parse_error'})`)
  }
  const list = Array.isArray(parsed) ? parsed : (parsed as { cases?: unknown })?.cases
  if (!Array.isArray(list)) throw new Error(`${EXTRA_MANIFEST_ENV}: expected a JSON array or { "cases": [...] }`)
  return list.map((c, i) => parseAdvisoryCase(c, i))
}

export interface LoadedAdvisoryManifest {
  cases: AdvisoryCase[]
  issues: ManifestIssue[]
  extraCaseCount: number
}

/** Committed registry + optional operator manifest, validated as one set (duplicate ids across sources fail). */
export function loadAdvisoryManifest(env: NodeJS.ProcessEnv = process.env, repoRoot: string = REPO_ROOT): LoadedAdvisoryManifest {
  const extra = loadExtraAdvisoryCases(env, repoRoot)
  const cases = [...COMMITTED_ADVISORY_CASES, ...extra]
  return { cases, issues: validateAdvisoryManifest(cases), extraCaseCount: extra.length }
}
