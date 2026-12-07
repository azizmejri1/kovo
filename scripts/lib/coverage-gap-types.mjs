/**
 * Shared schema types + validators for the coverage-loop gap-analysis pipeline:
 *
 *   kovo.gap-diff/v1          one per confirmed ground-truth finding: the first funnel stage where the
 *                             standalone run lost it (`failedStage`) + its secret-free tuple
 *                             `{ reasonCode, oracleId, method, pathTemplate, sinkFamily }`.
 *   kovo.coverage-cluster/v1  cross-app clusters of gap-diff losses keyed by
 *                             `(lossStage, sinkFamily, reasonCode, oracleId)` (see coverage-cluster-compiler.mjs).
 *
 * Funnel snapshot (classifier input; `readCoverageSnapshot(<kovo.sqlite>)` builds one read-only). Rows join
 * by `method`+`pathTemplate`, `opId`, or `operationKey`:
 *   { staticRows: [{ method, pathTemplate, opId, operationKey, sinkFile, truncated }],
 *     schedulerUnits: [{ operationKey, status }], exchanges: [{ method, pathTemplate, status }],
 *     attempts: [{ ...join, oracleId, stage: preflight|choreography|kernel, reasonCode, failedStage? }],
 *     confirmed: [{ ...join, oracleId }] }
 *
 * Secret-free contract: every emitted string is a code (`[A-Za-z0-9_.:-]`, <= 64 chars), an
 * upper-case HTTP method, a parameterised path template (concrete ids / tokens / query strings
 * collapsed to `:param` or dropped), or `redacted`. No raw HTTP bodies, headers, or free text.
 */
import { sanitizeCode, sanitizeLabel } from './sqlite-funnel-reader.mjs'

export { sanitizeCode, sanitizeLabel }

export const GAP_DIFF_SCHEMA = 'kovo.gap-diff/v1'
export const COVERAGE_CLUSTER_SCHEMA = 'kovo.coverage-cluster/v1'

/** Funnel stages in pipeline order; `CONVERTED` = the standalone run confirmed it. */
export const LOSS_STAGES = Object.freeze([
  'S0_STATIC_MISS',
  'S1_SCHEDULER_DROP',
  'S2_NO_DYNAMIC_REACH',
  'S3_PREFLIGHT_REJECT',
  'S4_CHOREOGRAPHY_REJECT',
  'S5_KERNEL_REJECT',
])
export const CONVERTED = 'CONVERTED'
export const ALL_OUTCOMES = Object.freeze([...LOSS_STAGES, CONVERTED])

/** Verification attempt stage buckets (S3/S4/S5) in pipeline order. */
export const ATTEMPT_STAGES = Object.freeze(['preflight', 'choreography', 'kernel'])
export const ATTEMPT_STAGE_TO_LOSS = Object.freeze({
  preflight: 'S3_PREFLIGHT_REJECT',
  choreography: 'S4_CHOREOGRAPHY_REJECT',
  kernel: 'S5_KERNEL_REJECT',
})

/**
 * Host `failedStage` codes -> attempt stage. Unknown codes default by source table
 * (`stageOfRejection`), never by guessing from free text.
 */
const FAILED_STAGE_BUCKETS = Object.freeze({
  verify_backend_unavailable: 'preflight',
  lead_admission: 'preflight',
  premise_gap: 'preflight',
  safety_blocked_destructive: 'preflight',
  unseedable_custody: 'preflight',
  probe_not_live_2xx: 'preflight',
  script_validation_failed: 'choreography',
  script_execution_error: 'choreography',
  trace_compile_failed: 'choreography',
  identical_script_loop: 'choreography',
  exchange_match_missing: 'choreography',
  exchange_capture_missing: 'choreography',
  query_differential_custody_missing: 'choreography',
  kernel_verdict_rejected: 'kernel',
  terminal_impact: 'kernel',
})

/** `source`: `kernel_input_snapshots` -> kernel, `verification_leads` -> preflight, else choreography. */
export function stageOfRejection({ failedStage, source } = {}) {
  const bucket = typeof failedStage === 'string' ? FAILED_STAGE_BUCKETS[failedStage] : undefined
  if (bucket) return bucket
  if (source === 'kernel_input_snapshots') return 'kernel'
  if (source === 'verification_leads') return 'preflight'
  return 'choreography'
}

/** Ordered `vulnClass` -> sink family (authz before authn: `broken_access` vs `missing_auth`). */
const SINK_FAMILY_RULES = Object.freeze([
  ['authz', /idor|bola|bfla|tenan|rbac|access_control|privilege|mass_assign|ownership/],
  ['injection', /sqli|sql_|nosql|inject|cmdi|command|ssti|template|xxe|ldap|xpath|deserial/],
  ['xss', /xss|html_inject|script_inject/],
  ['ssrf', /ssrf|oob|open_redirect|redirect/],
  ['file', /traversal|lfi|rfi|file|upload|path_/],
  ['authn', /auth|session|jwt|csrf|token|password|2fa|mfa|login/],
  ['logic', /race|business|logic|replay|rate_limit/],
])

export function sinkFamilyOf(vulnClass) {
  const v = typeof vulnClass === 'string' ? vulnClass.toLowerCase() : ''
  for (const [family, re] of SINK_FAMILY_RULES) if (re.test(v)) return family
  return 'other'
}

const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])
export function sanitizeMethod(value) {
  const m = typeof value === 'string' ? value.trim().toUpperCase() : ''
  return METHODS.has(m) ? m : null
}

const MAX_TEMPLATE_LEN = 160
const PARAM_SEG_RE =
  /^(?::[A-Za-z_][\w-]*\??|\{[^/{}]{1,48}\}|\[{1,2}\.{0,3}[^/[\]]{1,48}\]{1,2}|\*{1,2})$/
const CONCRETE_SEG_RE =
  /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{24,}|c[a-z0-9]{20,})$/i
const LITERAL_SEG_RE = /^[A-Za-z0-9_.~@$-]{1,64}$/
const SECRETISH_SEG_RE = /bearer|token=|secret|password|passwd|api[_-]?key|eyJ[A-Za-z0-9]|@.+\./i

/**
 * Parameterised, secret-free path template: drops query/fragment, collapses every param spelling
 * (`:x`, `{x}`, `[x]`, `*`) and every concrete-looking segment (ints, uuids, hex, long tokens) to
 * `:param`. Anything else non-literal -> `null` (callers emit `redacted`, never the raw path).
 */
export function normalizePathTemplate(value) {
  if (typeof value !== 'string') return null
  let p = value.trim()
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(p)) p = p.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, '')
  p = p.split(/[?#]/, 1)[0]
  if (!p.startsWith('/')) return null
  const out = []
  for (const raw of p.split('/').slice(1)) {
    if (raw === '') continue
    let seg = raw
    try {
      seg = decodeURIComponent(raw)
    } catch (err) {
      if (!(err instanceof URIError)) throw err
      return null
    }
    if (PARAM_SEG_RE.test(seg) || CONCRETE_SEG_RE.test(seg)) out.push(':param')
    else if (LITERAL_SEG_RE.test(seg) && !SECRETISH_SEG_RE.test(seg) && seg !== '.' && seg !== '..')
      out.push(seg)
    else return null
  }
  const t = `/${out.join('/')}`
  return t.length <= MAX_TEMPLATE_LEN ? t : null
}

/** Join key for one operation: `METHOD /template` (method `*` when unknown). */
export function opKeyOf(method, pathTemplate) {
  const t = normalizePathTemplate(pathTemplate)
  if (!t) return null
  return `${sanitizeMethod(method) ?? '*'} ${t}`
}

const CVSS_BY_SEVERITY = Object.freeze({ critical: 9.5, high: 8, medium: 5.5, low: 3, info: 0.5 })
export const DEFAULT_CVSS = 5

/** Explicit numeric `cvss` (0..10) wins, else severity band midpoint, else `DEFAULT_CVSS`. */
export function cvssOf(rec) {
  const c = rec?.cvss
  if (typeof c === 'number' && Number.isFinite(c) && c >= 0 && c <= 10) return c
  const sev = typeof rec?.severity === 'string' ? rec.severity.toLowerCase() : ''
  return CVSS_BY_SEVERITY[sev] ?? DEFAULT_CVSS
}

const CODE_OR_NONE = v => typeof v === 'string' && /^[A-Za-z0-9_.:-]{1,64}$/.test(v)
const TEMPLATE_OK = v => v === 'redacted' || v === 'none' || normalizePathTemplate(v) === v

/** `{ ok, errors }` with fixed error codes (never echoes record content). */
export function validateGapDiffRecord(rec) {
  const errors = []
  if (!rec || typeof rec !== 'object' || Array.isArray(rec))
    return { ok: false, errors: ['not_an_object'] }
  if (rec.schema !== GAP_DIFF_SCHEMA) errors.push('schema_mismatch')
  if (!CODE_OR_NONE(rec.fingerprint)) errors.push('invalid_fingerprint')
  if (!CODE_OR_NONE(rec.repo)) errors.push('invalid_repo')
  if (!ALL_OUTCOMES.includes(rec.failedStage)) errors.push('invalid_failed_stage')
  for (const k of ['reasonCode', 'oracleId', 'sinkFamily', 'vulnClass'])
    if (!CODE_OR_NONE(rec[k])) errors.push(`invalid_${k}`)
  if (rec.method !== '*' && !sanitizeMethod(rec.method)) errors.push('invalid_method')
  if (!TEMPLATE_OK(rec.pathTemplate)) errors.push('invalid_path_template')
  if (typeof rec.cvss !== 'number' || !(rec.cvss >= 0 && rec.cvss <= 10))
    errors.push('invalid_cvss')
  return { ok: errors.length === 0, errors }
}

const CLUSTER_KEYS = ['lossStage', 'sinkFamily', 'reasonCode', 'oracleId']

function clusterErrors(c, i, actionable) {
  const errors = []
  const at = code => errors.push(`cluster_${i}_${code}`)
  if (!c || typeof c !== 'object') return [`cluster_${i}_not_an_object`]
  if (!LOSS_STAGES.includes(c.lossStage)) at('invalid_loss_stage')
  for (const k of CLUSTER_KEYS.slice(1)) if (!CODE_OR_NONE(c[k])) at(`invalid_${k}`)
  if (!Array.isArray(c.apps) || !c.apps.every(CODE_OR_NONE)) at('invalid_apps')
  else if (c.distinctAppsCount !== c.apps.length) at('app_count_mismatch')
  if (actionable && c.singleAppDiagnostic !== false) at('single_app_in_actionable')
  if (!Array.isArray(c.exemplars) || c.exemplars.some(e => validateGapDiffRecord(e).errors.length))
    at('invalid_exemplars')
  return errors
}

/** Structural validator for a `kovo.coverage-cluster/v1` report (fixed error codes only). */
export function validateCoverageClusterReport(report) {
  const errors = []
  if (!report || typeof report !== 'object') return { ok: false, errors: ['not_an_object'] }
  if (report.schema !== COVERAGE_CLUSTER_SCHEMA) errors.push('schema_mismatch')
  for (const k of ['actionableClusters', 'singleAppDiagnostics', 'skippedClusters'])
    if (!Array.isArray(report[k])) errors.push(`missing_${k}`)
  if (errors.length) return { ok: false, errors }
  const minApps = report.minApps
  report.actionableClusters.forEach((c, i) => {
    errors.push(...clusterErrors(c, i, true))
    if (c && c.distinctAppsCount < minApps) errors.push(`cluster_${i}_below_min_apps`)
  })
  report.singleAppDiagnostics.forEach((c, i) => {
    if (c?.singleAppDiagnostic !== true) errors.push(`diagnostic_${i}_not_flagged`)
  })
  return { ok: errors.length === 0, errors }
}

const MAX_EMITTED_STRING = 256
const LEAK_RE =
  /bearer\s|authorization:|set-cookie|cookie:|secret|password|passwd|api[_-]?key|eyJ[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9]{8,}|<\/?[a-z][^>]*>|\r?\n/i

/** Fail-closed leak scan over every string in an emitted document; returns offending JSON paths. */
export function findLeaks(doc, path = '$') {
  if (typeof doc === 'string')
    return LEAK_RE.test(doc) || doc.length > MAX_EMITTED_STRING ? [path] : []
  if (Array.isArray(doc)) return doc.flatMap((v, i) => findLeaks(v, `${path}[${i}]`))
  if (doc && typeof doc === 'object')
    return Object.entries(doc).flatMap(([k, v]) => [
      ...(LEAK_RE.test(k) ? [`${path}.<key>`] : []),
      ...findLeaks(v, `${path}.${k}`),
    ])
  return []
}

/* ---------------- snapshot row join primitives ---------------- */

/** Most frequent value (ties -> lexicographically smallest) for deterministic reason codes. */
export function dominant(values, fallback) {
  const counts = new Map()
  for (const v of values) if (v !== null && v !== undefined) counts.set(v, (counts.get(v) ?? 0) + 1)
  let best = fallback
  let bestN = 0
  for (const [v, n] of [...counts.entries()].sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0,
  ))
    if (n > bestN) [best, bestN] = [v, n]
  return best
}

/** Pre-normalise one funnel-snapshot row to `{ method, template, opId, operationKey, ...rest }`. */
export function normRow(row) {
  if (!row || typeof row !== 'object' || Array.isArray(row)) return null
  return {
    ...row,
    method: sanitizeMethod(row.method),
    template: normalizePathTemplate(row.pathTemplate),
    opId: typeof row.opId === 'string' ? row.opId : null,
    operationKey: typeof row.operationKey === 'string' ? row.operationKey : null,
  }
}

/** Same operation: equal template and compatible method (`*` / missing method matches any). */
export const sameOp = (row, op) =>
  row.template !== null &&
  row.template === op.template &&
  (op.method === '*' || !row.method || row.method === op.method)

/** `operationKey` in `METHOD /path` form also joins by template (event rows carry only that key). */
export function opFromKey(key) {
  const m = typeof key === 'string' ? /^([A-Za-z]+)\s+(\/\S*)$/.exec(key.trim()) : null
  return m ? { method: sanitizeMethod(m[1]), template: normalizePathTemplate(m[2]) } : null
}

/** Leading machine code of a free-text reason (`missing_x: details` -> `missing_x`); text is never kept. */
export function leadingCode(reason) {
  const m =
    typeof reason === 'string' ? /^([a-z][a-z0-9_.-]{2,63})(?=$|[:\s(])/.exec(reason.trim()) : null
  return m ? m[1] : null
}

/* ---------------- canonical coverage taxonomy ---------------- */

/**
 * Canonical `vulnClass` codes. Auditor models emit free-form synonyms for the same class; every
 * pipeline stage keys on `canonicalizeVulnClass()` so paired triangulation and cross-app clusters
 * never split on spelling. Unknown snake_case codes pass through unchanged (never dropped).
 */
export const CANONICAL_VULN_CLASSES = Object.freeze([
  'idor',
  'bfla',
  'tenant_isolation',
  'privilege_escalation',
  'mass_assignment',
  'missing_authentication',
  'broken_authentication',
  'csrf',
  'sqli',
  'nosql_injection',
  'command_injection',
  'ssti',
  'xxe',
  'ldap_injection',
  'insecure_deserialization',
  'xss',
  'ssrf',
  'open_redirect',
  'path_traversal',
  'unrestricted_file_upload',
  'race_condition',
  'business_logic',
])

/** Canonical `sinkFamily` codes (the concrete sink the weakness reaches). */
export const CANONICAL_SINK_FAMILIES = Object.freeze([
  'object_lookup',
  'authorization_check',
  'authentication_check',
  'session_token',
  'sql_query',
  'nosql_query',
  'os_command',
  'template_render',
  'xml_parse',
  'ldap_query',
  'deserialization',
  'html_render',
  'outbound_http_fetch',
  'redirect',
  'filesystem_read',
  'filesystem_write',
  'file_upload',
  'object_storage_access',
])

/** Exact known synonym -> canonical code (keys are already in `normalizeTaxonomyCode` form). */
const VULN_CLASS_SYNONYMS = Object.freeze({
  insecure_direct_object_reference: 'idor',
  insecure_direct_object_references: 'idor',
  broken_object_level_authorization: 'idor',
  bola: 'idor',
  broken_function_level_authorization: 'bfla',
  cross_tenant_access: 'tenant_isolation',
  tenant_isolation_bypass: 'tenant_isolation',
  mass_assign: 'mass_assignment',
  overposting: 'mass_assignment',
  missing_auth: 'missing_authentication',
  missing_authn: 'missing_authentication',
  unauthenticated_access: 'missing_authentication',
  cross_site_request_forgery: 'csrf',
  sql_injection: 'sqli',
  nosqli: 'nosql_injection',
  os_command_injection: 'command_injection',
  cmdi: 'command_injection',
  shell_injection: 'command_injection',
  server_side_template_injection: 'ssti',
  template_injection: 'ssti',
  xml_external_entity: 'xxe',
  xml_external_entities: 'xxe',
  xml_external_entity_injection: 'xxe',
  unsafe_deserialization: 'insecure_deserialization',
  deserialization: 'insecure_deserialization',
  cross_site_scripting: 'xss',
  server_side_request_forgery: 'ssrf',
  unvalidated_redirect: 'open_redirect',
  url_redirection: 'open_redirect',
  directory_traversal: 'path_traversal',
  file_path_traversal: 'path_traversal',
  arbitrary_file_upload: 'unrestricted_file_upload',
  unrestricted_upload: 'unrestricted_file_upload',
  toctou: 'race_condition',
  business_logic_flaw: 'business_logic',
})

const SINK_FAMILY_SYNONYMS = Object.freeze({
  orm_object_lookup: 'object_lookup',
  db_object_lookup: 'object_lookup',
  record_lookup: 'object_lookup',
  sql_execution: 'sql_query',
  raw_sql_query: 'sql_query',
  sql_exec: 'sql_query',
  nosql_find: 'nosql_query',
  command_execution: 'os_command',
  shell_exec: 'os_command',
  shell_command: 'os_command',
  process_spawn: 'os_command',
  template_rendering: 'template_render',
  server_side_template: 'template_render',
  xml_parser: 'xml_parse',
  xml_parsing: 'xml_parse',
  object_deserialization: 'deserialization',
  unsafe_deserialization: 'deserialization',
  html_output: 'html_render',
  html_response: 'html_render',
  outbound_http_request: 'outbound_http_fetch',
  http_client_fetch: 'outbound_http_fetch',
  http_client_request: 'outbound_http_fetch',
  http_fetch: 'outbound_http_fetch',
  url_fetch: 'outbound_http_fetch',
  server_side_fetch: 'outbound_http_fetch',
  http_redirect: 'redirect',
  url_redirect: 'redirect',
  file_read: 'filesystem_read',
  fs_read: 'filesystem_read',
  file_system_read: 'filesystem_read',
  local_file_read: 'filesystem_read',
  file_write: 'filesystem_write',
  fs_write: 'filesystem_write',
  file_system_write: 'filesystem_write',
  upload_handler: 'file_upload',
  object_storage_key: 'object_storage_access',
  object_storage_read: 'object_storage_access',
  s3_object_key: 'object_storage_access',
})

/** Lower-case, trimmed, whitespace/hyphen runs -> `_` (non-strings -> ''). */
export function normalizeTaxonomyCode(value) {
  return typeof value === 'string'
    ? value
        .trim()
        .toLowerCase()
        .replace(/[\s-]+/g, '_')
    : ''
}

/** Known synonym -> canonical `vulnClass`; any other code is returned normalized, never dropped. */
export function canonicalizeVulnClass(value) {
  const v = normalizeTaxonomyCode(value)
  return Object.hasOwn(VULN_CLASS_SYNONYMS, v) ? VULN_CLASS_SYNONYMS[v] : v
}

/** Known synonym -> canonical `sinkFamily`; any other code is returned normalized, never dropped. */
export function canonicalizeSinkFamily(value) {
  const v = normalizeTaxonomyCode(value)
  return Object.hasOwn(SINK_FAMILY_SYNONYMS, v) ? SINK_FAMILY_SYNONYMS[v] : v
}
