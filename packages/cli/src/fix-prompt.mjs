// Pure helpers that turn a Kovo finding (+ replay spec, proof receipt, retest history) into
// secret-redacted structured facts, a redacted cURL reproduction, and a Markdown fix brief for
// coding agents. No I/O: every input is plain data from the `runData` Web-RPC projection.
import { redactSecrets } from './util.mjs'

export const SEVERITY_RANK = Object.freeze({ informational: 0, low: 1, medium: 2, high: 3, critical: 4 })
const REDACTED = '[redacted]'
const MAX_TEXT = 2_000
const MAX_SNIPPET = 1_500
const MAX_BODY = 2_048
const MAX_CURL_STEPS = 4

// --- Redaction ------------------------------------------------------------------------------------

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key', 'api-key', 'apikey',
  'x-auth-token', 'x-access-token', 'x-refresh-token', 'x-csrf-token', 'x-xsrf-token', 'x-amz-security-token',
  'x-goog-signature', 'x-amz-signature', 'x-session-token', 'x-session-id',
])
const SENSITIVE_NAME_SEGMENTS = new Set([
  'token', 'key', 'apikey', 'secret', 'signature', 'sig', 'password', 'passwd', 'pwd', 'auth', 'session',
  'sessionid', 'sid', 'credential', 'credentials', 'jwt', 'bearer', 'cookie', 'otp', 'code', 'accesstoken',
  'refreshtoken', 'clientsecret', 'privatekey',
])

/** True for header / query / JSON key names that conventionally carry credentials or signatures. */
export function isSensitiveName(name) {
  const lower = String(name ?? '').trim().toLowerCase()
  if (!lower) return false
  if (SENSITIVE_HEADER_NAMES.has(lower)) return true
  if (SENSITIVE_NAME_SEGMENTS.has(lower.replace(/[^a-z0-9]/g, ''))) return true
  return lower.split(/[^a-z0-9]+/).some(segment => SENSITIVE_NAME_SEGMENTS.has(segment))
}

// Header `Name: value` anywhere in text (line start or after a delimiter); the value runs to end of line or a closing delimiter.
const HEADER_LINE_RE = /((?:^|[\s(\[{"',;])(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-refresh-token|x-csrf-token|x-xsrf-token|x-amz-security-token|x-amz-signature|x-amz-credential|x-goog-signature|x-goog-credential|x-session-token|x-session-id)\s*:\s*)[^\r\n"'<>)\]}]+/gim
const AUTH_SCHEME_RE = /\b(Bearer|Basic|Token|Digest)\s+[A-Za-z0-9._~+/=-]{6,}/gi
const JWT_RE = /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g
// `name=value` pairs in URLs and free text (after `?`, `&`, `;`, whitespace, or an opening delimiter).
const QUERY_PARAM_RE = /(^|[?&;\s(\[{,])([^=&#\s"'<>()[\]{},;]{1,64})=([^&#\s"'<>)\]}]*)/gm
const JSON_SECRET_RE = /("([A-Za-z0-9_.-]{1,64})"\s*:\s*")((?:[^"\\]|\\.)*)"/g
// Mirrors `KNOWN_CREDENTIAL_TOKEN_RE` in `src/secret-redaction.ts` (this package ships standalone with zero deps;
// `tests/redaction-parity.test.ts` pins both to the same adversarial vector).
const KNOWN_TOKEN_RES = [
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, // AWS access key id
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g, // GitHub fine-grained PAT
  /\bgh[pousr]_[A-Za-z0-9_]{20,}/g, // GitHub tokens
  /\bglpat-[0-9A-Za-z_-]{16,}/g, // GitLab PAT
  /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}/g, // Stripe secret / restricted keys
  /\bwhsec_[0-9A-Za-z]{16,}/g, // Stripe webhook signing secret
  /\bsk-[A-Za-z0-9_-]{20,}/g, // OpenAI / Anthropic / OpenRouter API keys
  /\bAIza[0-9A-Za-z_-]{35}/g, // Google API key
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, // Slack tokens
  /\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}/g, // SendGrid
  /\b(?:npm_[0-9A-Za-z]{20,}|pypi-[0-9A-Za-z_-]{20,}|hf_[0-9A-Za-z]{20,})/g, // npm / PyPI / Hugging Face
]

const PEM_BEGIN = '-----BEGIN '
const PEM_END = '-----END '
const PEM_SUFFIX = 'PRIVATE KEY-----'

/** Linear `indexOf` scan for `-----BEGIN|END … PRIVATE KEY-----` (no regex backtracking on unclosed markers). */
function pemMarker(text, prefix, from) {
  let pos = from
  for (;;) {
    const idx = text.indexOf(prefix, pos)
    if (idx === -1) return null
    let cursor = idx + prefix.length
    while (cursor < text.length && text[cursor] !== '-' && text[cursor] !== '\n') cursor += 1
    if (text[cursor] === '-' && cursor - (idx + prefix.length) >= PEM_SUFFIX.length - 5 && text.startsWith(PEM_SUFFIX, cursor - (PEM_SUFFIX.length - 5))) {
      return { start: idx, end: cursor + 5 }
    }
    pos = Math.max(cursor, idx + prefix.length)
  }
}

/** Replace every complete PEM private-key block with `[redacted]` (public certificates are kept). */
export function redactPemBlocks(text) {
  if (!text.includes(PEM_BEGIN) || !text.includes(PEM_END)) return text
  let out = ''
  let pos = 0
  for (;;) {
    const begin = pemMarker(text, PEM_BEGIN, pos)
    const end = begin ? pemMarker(text, PEM_END, begin.end) : null
    if (!begin || !end) break
    out += text.slice(pos, begin.start) + REDACTED
    pos = end.end
  }
  return out + text.slice(pos)
}

/** Redact credentials from free text: header lines, auth schemes, JWTs, secret query params / JSON keys, known token shapes. */
export function redactText(value, { max = MAX_TEXT } = {}) {
  if (value === undefined || value === null) return ''
  let text = redactSecrets(String(value))
    // Values that already start with a placeholder (`[redacted]`, `[persona:…]`) are kept so a second pass is a no-op.
    .replace(HEADER_LINE_RE, (all, prefix) => (all.slice(prefix.length).startsWith('[') ? all : `${prefix}${REDACTED}`))
    .replace(AUTH_SCHEME_RE, `$1 ${REDACTED}`)
    .replace(JWT_RE, REDACTED)
    .replace(QUERY_PARAM_RE, (all, sep, name, val) => (isSensitiveName(name) && val && !val.startsWith('[') ? `${sep}${name}=${REDACTED}` : all))
    .replace(JSON_SECRET_RE, (all, prefix, name, val) => (isSensitiveName(name) && val ? `${prefix}${REDACTED}"` : all))
  for (const re of KNOWN_TOKEN_RES) text = text.replace(re, REDACTED)
  text = redactPemBlocks(text)
  return text.length > max ? `${text.slice(0, max)}… [truncated]` : text
}

/** Redact secret-bearing query parameters in a path+query or absolute URL. */
export function redactUrl(value) {
  return redactText(value, { max: 4_096 })
}

/** Deep-copy JSON-like data, replacing values under sensitive keys and redacting every string. */
export function redactValue(value, depth = 0) {
  if (depth > 12) return '[depth limit]'
  if (typeof value === 'string') return redactText(value)
  if (Array.isArray(value)) return value.slice(0, 50).map(item => redactValue(item, depth + 1))
  if (value && typeof value === 'object') {
    const out = {}
    for (const [key, val] of Object.entries(value)) {
      out[key] = isSensitiveName(key) && val !== null && val !== '' && typeof val !== 'boolean' ? REDACTED : redactValue(val, depth + 1)
    }
    return out
  }
  return value
}

/** Redact a header map: sensitive names become `[redacted]`, other values are text-redacted. */
export function redactHeaders(headers) {
  const out = {}
  if (!headers || typeof headers !== 'object') return out
  for (const [name, val] of Object.entries(headers)) {
    out[name] = isSensitiveName(name) ? REDACTED : redactText(Array.isArray(val) ? val.join(', ') : val, { max: 512 })
  }
  return out
}

// --- Finding facts --------------------------------------------------------------------------------

/**
 * Mirrors `projectRunFindings` (src/findings-view.ts): `confirmed` only for runtime-confirmed rows
 * (status `confirmed` with no or a `runtime_confirmed` verification class), `advisory` for
 * static-verified rows, and `unverified` for every lead (needs_review, pending, inconclusive, ...).
 */
export function findingDisposition(f) {
  const isStatic = f?.status === 'static_verified' || f?.verificationTier === 'static_verified' || f?.verificationStatus === 'static_advisory'
  if (isStatic) return 'advisory'
  const runtimeClass = f?.verificationStatus == null || f.verificationStatus === 'runtime_confirmed'
  return f?.status === 'confirmed' && runtimeClass ? 'confirmed' : 'unverified'
}

export function isVerifiedFinding(f) {
  return findingDisposition(f) !== 'unverified'
}

/**
 * Row-level bucket mirroring `projectRunFindings`: superseded duplicates are `excluded` and
 * operator `false_positive` / `accepted_risk` triage is `suppressed`, before the machine disposition.
 */
export function findingBucket(f) {
  if (f?.supersededByFindingId) return 'excluded'
  const triage = f?.operatorTriage?.status
  if (triage === 'false_positive' || triage === 'accepted_risk') return 'suppressed'
  return findingDisposition(f)
}

/** Reportable = confirmed + static advisory, never superseded or operator-suppressed (the run headline set). */
export function isReportableFinding(f) {
  const bucket = findingBucket(f)
  return bucket === 'confirmed' || bucket === 'advisory'
}

/** Severity after any operator override (`info` alias -> `informational`). */
export function effectiveSeverity(f) {
  const override = f?.operatorTriage?.severityOverride
  const sev = override === 'info' ? 'informational' : override || f?.severity
  return sev in SEVERITY_RANK ? sev : 'informational'
}

export function findReplaySpec(runData, finding) {
  const specs = Array.isArray(runData?.replaySpecs) ? runData.replaySpecs : []
  return specs.find(s => s && finding?.replaySpecId && s.id === finding.replaySpecId)
    ?? specs.find(s => s && s.findingId === finding?.id)
    ?? null
}

export function retestHistory(runData, findingId) {
  return (Array.isArray(runData?.retestRuns) ? runData.retestRuns : [])
    .filter(r => r && r.findingId === findingId)
    .sort((a, b) => Number(b.createdAt ?? 0) - Number(a.createdAt ?? 0))
}

/** Every `{ request: { origin, method, pathAndQuery } }` step in a replay spec, in document order. */
export function replaySteps(spec) {
  const steps = []
  const seen = new Set()
  const visit = (node, depth) => {
    if (!node || typeof node !== 'object' || depth > 6 || seen.has(node)) return
    seen.add(node)
    if (Array.isArray(node)) {
      for (const item of node) visit(item, depth + 1)
      return
    }
    const req = node.request
    if (req && typeof req === 'object' && typeof req.method === 'string' && typeof req.pathAndQuery === 'string') {
      steps.push({ id: node.id, role: node.role, description: node.description, request: req })
      return
    }
    for (const val of Object.values(node)) visit(val, depth + 1)
  }
  visit(spec, 0)
  if (!steps.length && spec && typeof spec.method === 'string' && typeof spec.pathAndQuery === 'string') {
    steps.push({ id: 'request', role: 'probe', request: { origin: spec.origin ?? spec.targetOrigin, method: spec.method, pathAndQuery: spec.pathAndQuery, headers: spec.headers, jsonBody: spec.jsonBody } })
  }
  return steps
}

function stripQuery(path) {
  return String(path ?? '').split(/[?#]/)[0]
}

/** `METHOD origin/path` (query stripped) from the probe step, proof target, or first exchange. */
export function findingEndpoint(finding, spec, runData) {
  const steps = replaySteps(spec?.spec)
  const step = steps.find(s => s.role === 'probe') ?? steps[0]
  const target = step?.request ?? spec?.proofReceipt?.receipt?.target
  if (target?.method && target?.pathAndQuery) {
    return redactUrl(`${String(target.method).toUpperCase()} ${target.origin ?? finding?.origin ?? ''}${stripQuery(target.pathAndQuery)}`)
  }
  const exchanges = Array.isArray(runData?.exchangesSummary) ? runData.exchangesSummary : []
  const ex = exchanges.find(e => (finding?.exchangeIds ?? []).includes(e?.id))
  if (ex?.method && ex?.pathAndQuery) return redactUrl(`${String(ex.method).toUpperCase()} ${ex.origin ?? finding?.origin ?? ''}${stripQuery(ex.pathAndQuery)}`)
  return null
}

const OBSERVED_KEYS = [
  // signed-URL mint / upload policy oracle facts
  'provider', 'bucket', 'signatureParam', 'algorithm', 'writeReason', 'policyField', 'policyFields', 'conditions',
  'contentLengthRange', 'acl', 'keyPrefix', 'expiresInSec', 'controlStatus', 'probeStatus',
  // XFF rate-limit progression facts
  'limitPolicy', 'step', 'baselineRemaining', 'spoofedRemaining', 'spoofedFollowUpRemaining', 'postSpoofControlRemaining',
]

/** Parse the (possibly 600-char truncated) JSON `verification.observed` string into known primitive facts. */
export function parseObservedFacts(observed) {
  if (observed && typeof observed === 'object') return pickKnown(observed)
  if (typeof observed !== 'string' || !observed.trim()) return {}
  try {
    const parsed = JSON.parse(observed)
    if (parsed && typeof parsed === 'object') return pickKnown(parsed)
  } catch { /* truncated JSON: fall back to per-key extraction below */ }
  const facts = {}
  for (const key of OBSERVED_KEYS) {
    const m = new RegExp(`"${key}"\\s*:\\s*("(?:[^"\\\\]|\\\\.)*"|-?\\d+(?:\\.\\d+)?|true|false|null)`).exec(observed)
    if (!m) continue
    try {
      facts[key] = JSON.parse(m[1])
    } catch { /* partial value: skip */ }
  }
  return redactValue(facts)
}

function pickKnown(obj) {
  const facts = {}
  for (const key of OBSERVED_KEYS) if (obj[key] !== undefined) facts[key] = obj[key]
  return redactValue(facts)
}

function hopTarget(target) {
  if (!target || typeof target !== 'object') return typeof target === 'string' ? redactUrl(stripQuery(target)) : null
  const label = [target.method, `${target.origin ?? ''}${stripQuery(target.pathAndQuery ?? target.path ?? '')}`].filter(Boolean).join(' ')
  return label ? redactUrl(label) : null
}

/** Compact composite (multi-hop) chain summary from the finding evidence or the proof receipt. */
export function compositeSummary(finding, spec) {
  const holder = [finding?.evidence, spec?.proofReceipt].find(h => h && typeof h === 'object' && h.compositeReceipt)
  if (!holder) return null
  const receipt = holder.compositeReceipt
  const verification = holder.compositeVerification ?? {}
  const hops = Array.isArray(receipt?.hops) ? receipt.hops : []
  return redactValue({
    chainId: receipt?.chainId ?? null,
    terminalVulnClass: receipt?.terminalVulnClass ?? holder.terminalOracleFamily ?? null,
    replayMode: receipt?.replayMode ?? null,
    hopCount: holder.hopCount ?? hops.length,
    hops: hops.slice(0, 12).map(h => ({
      hopId: h?.hopId ?? null,
      surface: h?.surface ?? null,
      target: hopTarget(h?.target),
      produces: Array.isArray(h?.producedCapabilities) ? h.producedCapabilities.slice(0, 8) : [],
      consumes: Array.isArray(h?.consumedCapabilities) ? h.consumedCapabilities.slice(0, 8) : [],
    })),
    verification: {
      confirmed: verification.confirmed ?? null,
      reason: verification.reason ?? null,
      failedStage: verification.failedStage ?? null,
      terminalOracleFamily: verification.terminalOracleFamily ?? holder.terminalOracleFamily ?? null,
      terminalEndpoint: hopTarget(verification.terminalEndpoint ?? holder.terminalEndpoint),
      verifiedEdges: Array.isArray(verification.verifiedEdges) ? verification.verifiedEdges.length : null,
    },
  })
}

/** Structured, redacted proof facts: replay verdict, oracle receipt, parsed oracle observations, composite chain. */
export function proofFacts(finding, spec) {
  const diff = spec?.lastVerificationDiff
  const receipt = spec?.proofReceipt
  const corroboration = spec?.spec?.kernelCorroboration
  const facts = {
    replaySpecKind: spec?.spec?.kind ?? null,
    replayAttempts: spec?.attemptCount ?? null,
    verifiedInline: spec?.verifiedInline ?? null,
    proofVerdict: spec?.proofVerdict ?? null,
    lastReplay: diff ? {
      verdict: diff.verdict ?? null,
      controlPassed: diff.controlPassed ?? null,
      failedStepId: diff.failedStepId ?? null,
      assertion: diff.assertionSummary ? {
        expected: redactText(diff.assertionSummary.expected, { max: 400 }),
        observed: redactText(diff.assertionSummary.observed, { max: 400 }),
        reason: diff.assertionSummary.reason ? redactText(diff.assertionSummary.reason, { max: 400 }) : null,
      } : null,
      steps: (Array.isArray(diff.stepStatuses) ? diff.stepStatuses : []).slice(0, 12).map(s => ({ id: s?.id, role: s?.role, status: s?.status ?? null })),
    } : null,
    oracle: receipt?.verification || receipt?.receipt ? {
      vulnClass: receipt?.verification?.vulnClass ?? receipt?.receipt?.vulnClass ?? null,
      rule: receipt?.verification?.rule ?? null,
      confirmed: receipt?.verification?.confirmed ?? null,
      reason: receipt?.verification?.reason ? redactText(receipt.verification.reason, { max: 600 }) : null,
      target: hopTarget(receipt?.receipt?.target),
      observedFacts: parseObservedFacts(receipt?.verification?.observed),
    } : null,
    corroboration: corroboration && typeof corroboration === 'object' ? {
      oracleId: corroboration.oracleId ?? null,
      verdict: corroboration.verdict ?? null,
      confirmedAt: corroboration.confirmedAt ?? null,
    } : null,
    composite: compositeSummary(finding, spec),
  }
  return facts
}

// --- cURL reproduction ----------------------------------------------------------------------------

/** POSIX single-quote a shell argument. */
export function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`
}

/** Build one redacted cURL command for a replay step request. */
export function curlForRequest(req, { fallbackOrigin } = {}) {
  const origin = req?.origin ?? fallbackOrigin ?? ''
  const method = String(req?.method ?? 'GET').toUpperCase()
  const parts = ['curl -sS -i']
  if (method !== 'GET') parts.push(`-X ${method}`)
  parts.push(shellQuote(`${origin}${redactUrl(req?.pathAndQuery ?? '/')}`))
  for (const [name, val] of Object.entries(redactHeaders(req?.headers))) parts.push(`-H ${shellQuote(`${name}: ${val}`)}`)
  const persona = req?.persona && !/^anon/i.test(String(req.persona)) ? String(req.persona) : null
  const carriesAuth = Object.keys(req?.headers ?? {}).some(h => ['cookie', 'authorization'].includes(h.toLowerCase()))
  if ((persona || req?.session) && !carriesAuth) {
    parts.push(`-H ${shellQuote(`Cookie: <session for ${persona ? `persona ${persona}` : 'the authenticated session'}>`)}`)
  }
  let body
  if (req?.jsonBody !== undefined) {
    if (!Object.keys(req?.headers ?? {}).some(h => h.toLowerCase() === 'content-type')) parts.push(`-H ${shellQuote('Content-Type: application/json')}`)
    body = JSON.stringify(redactValue(req.jsonBody))
  } else if (typeof req?.textBody === 'string') {
    body = redactText(req.textBody, { max: MAX_BODY })
  }
  if (body !== undefined) parts.push(`--data-raw ${shellQuote(body.length > MAX_BODY ? `${body.slice(0, MAX_BODY)}…` : body)}`)
  if (req?.followRedirects) parts.push('-L')
  return parts.join(' \\\n  ')
}

/** Redacted cURL reproduction (control + probe steps first), or `null` when no replayable request is known. */
export function redactedCurl(finding, spec, runData) {
  const steps = replaySteps(spec?.spec)
  if (steps.length) {
    const ordered = [...steps.filter(s => s.role !== 'cleanup')].slice(0, MAX_CURL_STEPS)
    return ordered.map(s => {
      const label = [s.role, s.id].filter(Boolean).join(' ')
      const desc = s.description ? ` — ${redactText(s.description, { max: 160 }).replace(/\s+/g, ' ')}` : ''
      return `# ${label || 'step'}${desc}\n${curlForRequest(s.request, { fallbackOrigin: finding?.origin })}`
    }).join('\n\n')
  }
  const exchanges = Array.isArray(runData?.exchangesSummary) ? runData.exchangesSummary : []
  const ex = exchanges.find(e => (finding?.exchangeIds ?? []).includes(e?.id))
  if (ex?.method && ex?.pathAndQuery) return `# recorded exchange ${ex.id}\n${curlForRequest({ origin: ex.origin, method: ex.method, pathAndQuery: ex.pathAndQuery })}`
  return null
}

// --- Finding detail + fix brief -------------------------------------------------------------------

/** One-line list entry for `kovo_list_findings`. */
export function summarizeFinding(finding, runData, runId) {
  const spec = findReplaySpec(runData, finding)
  const sev = effectiveSeverity(finding)
  return {
    id: finding.id,
    runId,
    title: redactText(finding.title, { max: 300 }),
    severity: sev,
    ...(sev !== finding.severity ? { reportedSeverity: finding.severity } : {}),
    status: finding.status,
    category: finding.category ?? null,
    cwe: finding.cwe ?? null,
    origin: finding.origin ? redactUrl(finding.origin) : null,
    endpoint: findingEndpoint(finding, spec, runData),
    triageStatus: finding.operatorTriage?.status ?? 'open',
    verificationTier: finding.verificationTier ?? null,
    replayable: Boolean(finding.replaySpecId ?? spec),
    summary: redactText(finding.reason, { max: 300 }),
  }
}

/** Full structured, redacted finding detail for `kovo_get_finding`. */
export function findingDetail(finding, runData, runId) {
  const spec = findReplaySpec(runData, finding)
  const retests = retestHistory(runData, finding.id)
  return {
    ...summarizeFinding(finding, runData, runId),
    verificationStatus: finding.verificationStatus ?? null,
    disposition: findingDisposition(finding),
    project: runData?.project?.name ?? null,
    confidence: finding.confidence ?? null,
    findingKind: finding.findingKind ?? null,
    reason: redactText(finding.reason),
    impact: finding.impact ? redactText(finding.impact) : null,
    remediation: finding.remediation ? redactText(finding.remediation) : null,
    verification: finding.verification ? redactText(finding.verification) : null,
    recheck: finding.recheck ? redactText(finding.recheck) : null,
    counterevidence: finding.counterevidence ? redactText(finding.counterevidence) : null,
    runtimeProofGap: finding.runtimeProofGap ? redactText(finding.runtimeProofGap) : null,
    triage: finding.operatorTriage ? {
      status: finding.operatorTriage.status,
      severityOverride: finding.operatorTriage.severityOverride ?? null,
      notes: redactText(finding.operatorTriage.notes ?? ''),
      updatedAt: finding.operatorTriage.updatedAt ?? null,
    } : null,
    codeLocations: (Array.isArray(finding.codeLocations) ? finding.codeLocations : []).slice(0, 10).map(loc => ({
      repo: loc.repo,
      file: loc.file,
      startLine: loc.startLine,
      endLine: loc.endLine,
      ...(loc.label ? { label: redactText(loc.label, { max: 200 }) } : {}),
      ...(loc.snippet ? { snippet: redactText(loc.snippet, { max: MAX_SNIPPET }) } : {}),
    })),
    proof: proofFacts(finding, spec),
    retests: retests.slice(0, 5).map(r => ({
      verdict: r.verdict,
      summary: redactText(r.summary, { max: 400 }),
      createdAt: r.createdAt ? new Date(Number(r.createdAt)).toISOString() : null,
      ...(r.patchBrokeHopId ? { patchBrokeHopId: r.patchBrokeHopId } : {}),
    })),
    curl: redactedCurl(finding, spec, runData),
  }
}

const CATEGORY_CHECKLIST = Object.freeze({
  'broken-access-control': ['Enforce object- and function-level authorization server-side on every read/write path for this resource (derive the owner/tenant from the session, never from client input).', 'Deny by default and add a negative test where a second user/tenant requests the same resource.'],
  'auth-identity': ['Validate credentials, tokens, and session state server-side (signature, expiry, audience, revocation).', 'Rotate any secrets or sessions that may have been exposed.'],
  'injection-input': ['Use parameterized queries / safe APIs instead of string-building with request input.', 'Validate input against a strict allow-list and encode output for its sink context.'],
  'cors-client-side': ['Restrict CORS to an explicit allow-list of trusted origins; never reflect arbitrary Origin values with credentials.', 'Apply output encoding and a strict Content-Security-Policy for client-rendered data.'],
  'ssrf-redirects': ['Validate outbound URLs against an allow-list of hosts/schemes and block internal/link-local address ranges after DNS resolution.', 'Only redirect to relative paths or allow-listed destinations.'],
  'crypto-tls-transport': ['Enforce TLS with modern ciphers and HSTS; remove weak/legacy protocol support.'],
  'misconfig-exposure': ['Remove or protect the exposed endpoint/configuration and disable verbose error or debug output in production.'],
  'upload-storage': ['Validate upload type, size, and destination server-side; scope signed URLs/policies to a fixed key prefix, content type, and short expiry.', 'Serve user uploads from an isolated origin with safe Content-Type and Content-Disposition.'],
  'business-logic-race': ['Make the state transition atomic (transaction, unique constraint, or idempotency key) and re-check invariants server-side.', 'Key rate limits on a trusted identity (account/session), not client-controlled headers such as X-Forwarded-For.'],
  'dns-takeover-infra': ['Remove the dangling DNS record or reclaim the referenced cloud resource.'],
  'llm-ai-security': ['Treat model output and retrieved content as untrusted: constrain tool permissions and validate actions server-side.'],
})

// Class-shaped `Finding.category` values (legacy grader keys / oracle classes) -> OWASP coverage cell, so their
// remediation checklist is never empty. Mirrors `src/vuln-taxonomy.ts` (the published CLI cannot import `src/`);
// `tests/taxonomy-exhaustiveness.test.ts` pins every entry to `CANONICAL_CLASS_TO_OWASP`.
export const CLASS_CATEGORY_TO_OWASP = Object.freeze({
  vulnerable_component: 'misconfig-exposure',
  sca_corroborated_cve: 'misconfig-exposure',
  unrestricted_upload: 'upload-storage',
  signed_url_upload_policy: 'upload-storage',
  rate_limit_bypass: 'business-logic-race',
  xff_ratelimit_bypass: 'business-logic-race',
  cross_tenant_data_access: 'broken-access-control',
  missing_authentication: 'auth-identity',
  bola: 'broken-access-control',
  bfla: 'broken-access-control',
  idor: 'broken-access-control',
  auth_bypass: 'auth-identity',
})

/** Checklist items for a finding category: an OWASP cell id directly, or a class-shaped category via its cell. */
export function categoryChecklist(category) {
  const key = String(category ?? '').trim()
  return CATEGORY_CHECKLIST[key] ?? CATEGORY_CHECKLIST[CLASS_CATEGORY_TO_OWASP[key.toLowerCase()]] ?? []
}

function bullet(lines) {
  return lines.filter(Boolean).map(line => `- ${line}`).join('\n')
}

function code(text) {
  return `\`${String(text).replace(/`/g, "'")}\``
}

/** Markdown fix brief for a coding agent. `detail` is the output of `findingDetail`. */
export function formatFixPrompt(detail) {
  const sections = []
  sections.push(`# Fix: ${detail.title}`)
  sections.push(bullet([
    `**Severity:** ${String(detail.severity).toUpperCase()}${detail.reportedSeverity ? ` (reported ${detail.reportedSeverity}, operator override)` : ''}`,
    detail.cwe ? `**CWE:** ${detail.cwe}` : null,
    detail.category ? `**Category:** ${detail.category}` : null,
    `**Status:** ${detail.status}${detail.verificationTier ? ` · tier ${detail.verificationTier}` : ''} · triage ${detail.triageStatus}`,
    detail.endpoint ? `**Endpoint:** ${code(detail.endpoint)}` : detail.origin ? `**Origin:** ${code(detail.origin)}` : null,
    `**Kovo finding:** ${code(detail.id)} in run ${code(detail.runId)}`,
  ]))

  const observed = [detail.reason, detail.impact ? `**Impact:** ${detail.impact}` : null, detail.verification ? `**How it was verified:** ${detail.verification}` : null]
  // Only runtime-confirmed rows may claim confirmation; leads and static advisories say what they are.
  const disposition = detail.disposition ?? findingDisposition(detail)
  const observedHeading = disposition === 'confirmed'
    ? '## What Kovo confirmed'
    : disposition === 'advisory'
      ? '## What Kovo verified statically (not runtime-confirmed)'
      : '## Unverified lead (not confirmed by Kovo)\n\nKovo did not confirm this observation; reproduce it before changing code.'
  sections.push(`${observedHeading}\n\n${observed.filter(Boolean).join('\n\n')}`)

  if (detail.codeLocations?.length) {
    sections.push(`## Source locations\n\n${detail.codeLocations.map(loc => {
      const head = `- ${code(`${loc.file}:${loc.startLine}${loc.endLine && loc.endLine !== loc.startLine ? `-${loc.endLine}` : ''}`)} (${loc.repo})${loc.label ? ` — ${loc.label}` : ''}`
      return loc.snippet ? `${head}\n\n\`\`\`\n${loc.snippet.replace(/```/g, "'''")}\n\`\`\`` : head
    }).join('\n')}`)
  }

  const proof = detail.proof ?? {}
  const proofLines = [
    proof.replaySpecKind ? `Replay spec: ${proof.replaySpecKind}${proof.replayAttempts ? ` (${proof.replayAttempts} attempt(s))` : ''}${proof.verifiedInline ? ', verified inline' : ''}` : null,
    proof.lastReplay ? `Last replay verdict: ${proof.lastReplay.verdict}; control ${proof.lastReplay.controlPassed ? 'passed' : 'did not pass'}${proof.lastReplay.steps?.length ? `; steps ${proof.lastReplay.steps.map(s => `${s.role ?? s.id}=${s.status ?? '-'}`).join(', ')}` : ''}` : null,
    proof.lastReplay?.assertion ? `Assertion: expected ${proof.lastReplay.assertion.expected}; observed ${proof.lastReplay.assertion.observed}` : null,
    proof.oracle ? `Oracle ${proof.oracle.rule ?? proof.oracle.vulnClass ?? 'receipt'}: ${proof.oracle.confirmed === false ? 'not confirmed' : 'confirmed'}${proof.oracle.reason ? ` — ${proof.oracle.reason}` : ''}` : null,
    proof.oracle && Object.keys(proof.oracle.observedFacts ?? {}).length
      ? `Observed: ${Object.entries(proof.oracle.observedFacts).map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join(', ')}`
      : null,
    proof.corroboration ? `Kernel corroboration: ${proof.corroboration.oracleId ?? 'oracle'} → ${proof.corroboration.verdict ?? 'unknown'}` : null,
    proof.composite ? `Composite chain (${proof.composite.hopCount} hop(s)) → ${proof.composite.terminalVulnClass ?? 'terminal impact'}: ${proof.composite.hops.map(h => `${h.hopId ?? '?'}${h.target ? ` ${h.target}` : ''}`).join(' → ')}` : null,
    detail.counterevidence ? `Counterevidence considered: ${detail.counterevidence}` : null,
  ]
  if (proofLines.some(Boolean)) sections.push(`## Proof\n\n${bullet(proofLines)}`)

  if (detail.curl) {
    sections.push(`## Reproduce (secrets redacted)\n\nRun only against the environment you are authorized to test. Replace \`[redacted]\` / \`<session …>\` placeholders with a test account's credentials.\n\n\`\`\`bash\n${detail.curl}\n\`\`\``)
  }

  const checklist = [
    ...(detail.remediation ? detail.remediation.split(/\n+|(?<=\.)\s+(?=[A-Z])/).map(s => s.trim().replace(/^[-*]\s*/, '')).filter(Boolean) : []),
    ...categoryChecklist(detail.category),
    'Add a regression test that replays the request above and asserts the fixed (denied/sanitized) behavior.',
  ]
  sections.push(`## Remediation checklist\n\n${checklist.map(item => `- [ ] ${item}`).join('\n')}`)

  const verifyArgs = JSON.stringify({ findingId: detail.id, runId: detail.runId })
  sections.push(detail.replayable
    ? `## Verify the fix\n\nDeploy the fix to the scanned environment, then call the \`kovo_verify_fix\` tool with ${code(verifyArgs)}. Kovo re-runs its recorded replay spec server-side and reports \`fixed: true\` when the issue no longer reproduces. If it is fixed, mark it with \`kovo_triage_finding\` (\`status: "fixed"\`).`
    : `## Verify the fix\n\nThis finding has no declarative replay spec, so one-click \`kovo_verify_fix\` is unavailable. Re-scan the origin (\`kovo scan --origin ${detail.origin ?? '<origin>'}\`) after deploying the fix, then mark it with \`kovo_triage_finding\` (\`status: "fixed"\`).`)

  // Final defense-in-depth pass: every interpolated field (endpoint, origin, proof lines, cURL) is scrubbed again.
  return `${redactText(sections.join('\n\n'), { max: Number.POSITIVE_INFINITY })}\n`
}
