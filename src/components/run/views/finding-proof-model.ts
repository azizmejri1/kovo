// Pure model for the Finding inspector's oracle-aware proof cards and "Copy fix prompt" CTA
// (owned by stream 5B, findings UX). Zero JSX / zero React: plain `node --test` imports this file
// directly (tests/finding-proof-cards.test.ts), and `finding-proof-cards.tsx` re-exports it.
//
// Display-only: nothing here decides a verdict. It
//   1. classifies a finding's proof family from the structured receipt (`verification.rule`) and,
//      for legacy rows, from the category / reason copy the corroborator persisted;
//   2. parses oracle evidence from `verification.observed` (object, JSON string, double-encoded
//      JSON string, or the 600-char truncated JSON the corroborator stores) and the reason text;
//   3. rewrites machine boilerplate on historical rows into readable copy;
//   4. owns the shared credential redaction primitives (re-exported by `proof-viewers.tsx`);
//   5. builds a self-contained, secret-redacted Markdown fix prompt for coding agents.
import { DISPLAY_ACRONYMS, humanizeCategoryLabel, lookupVulnTaxonomy, resolveVulnTaxonomy } from '../../../vuln-taxonomy.ts'
import { fmtN, host } from '../format.ts'
import type { Detail } from '../model.ts'
import { isSensitiveHttpHeaderName, redactCredentialText, REDACTED } from '../../../secret-redaction.ts'

// ---------------------------------------------------------------- tiny shape guards

type Rec = Record<string, unknown>
const rec = (v: unknown): Rec | null => (v && typeof v === 'object' && !Array.isArray(v) ? v as Rec : null)
const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : typeof v === 'string' && /^-?\d+(?:\.\d+)?$/.test(v.trim()) ? Number(v) : null)
const numList = (v: unknown): number[] => (Array.isArray(v) ? v.map(num).filter((n): n is number => n !== null) : [])

// ---------------------------------------------------------------- display copy helpers (pure)

/** Sentence-case a title whose first letter is lowercase (`broken object-level…` → `Broken object-level…`). */
export function displayTitle(title: string | null | undefined): string {
  const t = (title ?? '').trim()
  if (!t) return ''
  const first = t.charAt(0)
  return first >= 'a' && first <= 'z' ? first.toUpperCase() + t.slice(1) : t
}

/** Coverage category label (`broken-access-control` → `Access control`) or a humanized snake/kebab-case class (shared taxonomy vocabulary). */
export const humanizeCategory = humanizeCategoryLabel

/** `tenant_b_member` → `Tenant B member`; anonymous personas → `Unauthenticated`. */
export function humanActor(actor: string | null | undefined): string | null {
  const a = (actor ?? '').trim()
  if (!a) return null
  if (/^(anon|anonymous|unauth(enticated)?|public|guest|none|no[_-]?auth)$/i.test(a)) return 'Unauthenticated'
  const words = a.split(/[_\-\s]+/).filter(Boolean).map(w => (w.length === 1 ? w.toUpperCase() : DISPLAY_ACRONYMS.has(w.toLowerCase()) ? w.toUpperCase() : w.toLowerCase()))
  if (!words.length) return null
  words[0] = words[0]!.charAt(0).toUpperCase() + words[0]!.slice(1)
  return words.join(' ')
}

const HTTP_REASON: Record<number, string> = {
  200: 'OK', 201: 'Created', 202: 'Accepted', 204: 'No Content', 301: 'Moved', 302: 'Found', 304: 'Not Modified',
  400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 409: 'Conflict', 422: 'Unprocessable', 429: 'Too Many Requests',
  500: 'Server Error', 502: 'Bad Gateway', 503: 'Unavailable',
}
/** `200` → `200 OK` (status alone for uncommon codes). */
export const statusText = (s: number) => [String(s), HTTP_REASON[s] ?? ''].filter(Boolean).join(' ')

/** Human TTL: `45 s`, `15 min`, `2 h 30 min`, `3 days`. */
export function fmtTtl(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return ''
  const s = Math.round(ms / 1000)
  if (s < 90) return `${s} s`
  const m = Math.round(s / 60)
  if (m < 120) return `${m} min`
  const h = Math.floor(m / 60), rm = m % 60
  if (h < 48) return rm ? `${h} h ${rm} min` : `${h} h`
  return `${Math.round(h / 24)} days`
}

/** `2026-11-30 14:15 UTC` (stable across locales; empty for invalid input). */
export function fmtUtc(ms: number): string {
  if (!Number.isFinite(ms)) return ''
  const d = new Date(ms)
  if (Number.isNaN(d.getTime())) return ''
  return d.toISOString().slice(0, 16).replace('T', ' ') + ' UTC'
}

// ---------------------------------------------------------------- loose JSON (pure)

export interface LooseJson { value: Rec; truncated: boolean }

/**
 * Parse oracle evidence that may be an object, a JSON string, a double-encoded JSON string, or a
 * JSON string the corroborator cut at 600 chars. Truncated JSON falls back to recovering every
 * complete `"key": primitive` / `"key": [numbers]` pair (marked `truncated`). Never throws.
 */
export function parseLooseJson(input: unknown): LooseJson | null {
  let v: unknown = input
  for (let i = 0; i < 3 && typeof v === 'string'; i += 1) {
    const s = v.trim()
    if (!s || !/^["{[]/.test(s)) return null
    try { v = JSON.parse(s) } catch { return recoverTruncatedJson(s) }
  }
  const r = rec(v)
  return r ? { value: r, truncated: false } : null
}

const LOOSE_PAIR_RE = /"([A-Za-z_$][\w$]{0,63})"\s*:\s*("(?:[^"\\]|\\.){0,2000}"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|\[(?:\s*(?:-?\d+(?:\.\d+)?|"(?:[^"\\]|\\.){0,200}")\s*,?)*\s*\])/g

function recoverTruncatedJson(s: string): LooseJson | null {
  if (!s.startsWith('{')) return null
  const out: Rec = {}
  for (const m of s.matchAll(LOOSE_PAIR_RE)) {
    const key = m[1]!
    if (key in out) continue
    try { out[key] = JSON.parse(m[2]!) } catch { /* partial value: skip */ }
  }
  return Object.keys(out).length ? { value: out, truncated: true } : null
}

// ---------------------------------------------------------------- proof family classification (pure)

export type ProofFamily = 'upload_policy' | 'xff_ratelimit' | 'access_chain' | 'differential'

/** Oracles whose proof is a policy inspection or multi-phase burst — never a control vs. variant pair. */
export const NON_DIFFERENTIAL_ORACLES: ReadonlySet<string> = new Set(['signed_url_upload_policy', 'xff_ratelimit_bypass'])

export interface FindingLike {
  title?: string | null
  category?: string | null
  cwe?: string | null
  reason?: string | null
  impact?: string | null
  remediation?: string | null
  recheck?: string | null
  exchangeIds?: readonly string[] | null
}

/** `verification.rule` / `oracleId` recorded in a proof receipt envelope, if any. */
export function receiptOracleId(proofReceipt: unknown): string | null {
  const p = rec(proofReceipt)
  return str(rec(p?.verification)?.rule) ?? str(p?.oracleId) ?? str(rec(p?.kernelCorroboration)?.oracleId) ?? null
}

const UPLOAD_REASON_RE = /\bunbounded\s+\S+\s+upload URL\b/i
const XFF_REASON_RE = /X-Forwarded-For rate-limit bypass/i
const COMPOSITE_REASON_RE = /^CompositeProofReceipt confirmed\b/

export function classifyProofFamily(f: FindingLike, proofReceipt: unknown, hasCompositeChain: boolean): ProofFamily {
  const oracle = receiptOracleId(proofReceipt)
  const cat = (f.category ?? '').trim()
  if (oracle === 'signed_url_upload_policy' || cat === 'unrestricted_upload' || UPLOAD_REASON_RE.test(f.reason ?? '')) return 'upload_policy'
  if (oracle === 'xff_ratelimit_bypass' || cat === 'rate_limit_bypass' || XFF_REASON_RE.test(f.reason ?? '')) return 'xff_ratelimit'
  if (hasCompositeChain || COMPOSITE_REASON_RE.test((f.reason ?? '').trim())) return 'access_chain'
  return 'differential'
}

/** Oracle evidence object from a receipt's `verification.observed` (or `evidence`), parsed loosely. */
export function oracleEvidence(proofReceipt: unknown): LooseJson | null {
  const ver = rec(rec(proofReceipt)?.verification)
  return parseLooseJson(ver?.observed) ?? parseLooseJson(ver?.evidence) ?? parseLooseJson(rec(proofReceipt)?.evidence)
}

function receiptTarget(proofReceipt: unknown): { origin: string | null; method: string | null; path: string | null } {
  const t = rec(rec(rec(proofReceipt)?.receipt)?.target)
  return { origin: str(t?.origin), method: str(t?.method)?.toUpperCase() ?? null, path: str(t?.pathAndQuery) }
}

// ---------------------------------------------------------------- A. signed-URL upload policy (pure)

export interface UploadPolicyProof {
  method: string | null
  endpointHost: string | null
  endpointPath: string | null
  persona: string | null
  unauthenticated: boolean | null
  scheme: string | null
  storageHost: string | null
  bucket: string | null
  expiresAtMs: number | null
  policiesChecked: number | null
  handlerFile: string | null
  handlerSymbol: string | null
  signedExchangeId: string | null
}

const UPLOAD_SCHEME_LABEL: Record<string, string> = {
  gcs_v4: 'GCS v4 signed URL', gcs_v2: 'GCS v2 signed URL', gcs_post_policy: 'GCS POST policy',
  aws_s3_v4: 'S3 SigV4 URL', aws_s3_post_policy: 'S3 POST policy', azure_blob_sas: 'Azure Blob SAS',
}
export const uploadSchemeLabel = (s: string | null) => (s ? UPLOAD_SCHEME_LABEL[s] ?? humanizeCategory(s) : null)

const UPLOAD_FULL_RE = /unbounded\s+(\S+)\s+upload URL on\s+([^\s/]+)\/(\S+?)\s+minted for\s+"([^"]*)"\s+\(([^)]*)\)\s+matching\s+(.+?)\.?\s*$/i
const UPLOAD_HANDLER_RE = /matching\s+(\S+?\.(?:[cm]?[jt]sx?|py|go|rb|java|kt|php|rs|cs))(?::([\w$.#-]+))?/i

export function extractUploadPolicyProof(f: FindingLike, proofReceipt: unknown): UploadPolicyProof {
  const ev = oracleEvidence(proofReceipt)?.value ?? {}
  const reason = (f.reason ?? '').trim()
  const m = UPLOAD_FULL_RE.exec(reason)
  let handlerFile = str(ev.handlerFile)
  let handlerSymbol = str(ev.handlerSymbol)
  if (!handlerFile) {
    const fromFull = m?.[6] ? /^(.*?):([\w$.#-]+)$/.exec(m[6]) : null
    const h = fromFull ? [fromFull[0], fromFull[1], fromFull[2]] : UPLOAD_HANDLER_RE.exec(reason)
    handlerFile = str(h?.[1]) ?? (m?.[6] ? m[6] : null)
    handlerSymbol = handlerSymbol ?? str(h?.[2])
  }
  const persona = str(ev.persona) ?? str(m?.[4])
  const unauth = typeof ev.unauthenticatedMint === 'boolean' ? ev.unauthenticatedMint : null
  const target = receiptTarget(proofReceipt)
  return {
    method: target.method,
    endpointHost: target.origin ? host(target.origin) : null,
    endpointPath: target.path ? target.path.split('?')[0]! : null,
    persona,
    unauthenticated: unauth === true || humanActor(persona) === 'Unauthenticated' ? true : unauth,
    scheme: str(ev.authScheme) ?? str(m?.[1]),
    storageHost: str(ev.host) ?? str(m?.[2]),
    bucket: str(ev.bucket) ?? str(m?.[3]),
    expiresAtMs: num(ev.expiresAtMs),
    policiesChecked: num(ev.policyInspectedCount),
    handlerFile,
    handlerSymbol: handlerSymbol && handlerSymbol !== '<anonymous>' ? handlerSymbol : null,
    signedExchangeId: str(ev.signedExchangeId) ?? str(m?.[5]),
  }
}

// ---------------------------------------------------------------- B. XFF rate-limit bypass (pure)

export interface RateLimitProof {
  method: string | null
  endpointHost: string | null
  endpointPath: string | null
  baseline: number[]
  step: number | null
  spoofedIp: string | null
  baselineIp: string | null
  spoofed: number[]
  control: number | null
  limitPolicy: string | null
  spoofedExchangeId: string | null
}

const XFF_TARGET_RE = /bypass on\s+([A-Z]+)\s+(https?:\/\/[^/\s:]+(?::\d+)?)(\/[^\s:]*)?:/
const XFF_BASELINE_RE = /baseline\s+(-?\d+(?:\s*(?:->|→)\s*-?\d+)*)(?:\s*\(step\s+(-?\d+)\))?/i
const XFF_SPOOFED_RE = /spoofed\s+(\S+?)\s+(-?\d+)\s*(?:->|→)\s*(-?\d+)/i
const XFF_CONTROL_RE = /control\s+(-?\d+)/i

export function extractRateLimitProof(f: FindingLike, proofReceipt: unknown): RateLimitProof {
  const ev = oracleEvidence(proofReceipt)?.value ?? {}
  const reason = (f.reason ?? '').trim()
  const target = receiptTarget(proofReceipt)
  const tm = XFF_TARGET_RE.exec(reason)
  const bm = XFF_BASELINE_RE.exec(reason)
  const sm = XFF_SPOOFED_RE.exec(reason)
  const cm = XFF_CONTROL_RE.exec(reason.slice(sm ? sm.index : 0))
  const evBaseline = numList(ev.baselineRemaining)
  const spoofA = num(ev.spoofedRemaining) ?? num(sm?.[2])
  const spoofB = num(ev.spoofedFollowUpRemaining) ?? num(sm?.[3])
  const origin = str(ev.origin) ?? target.origin ?? str(tm?.[2])
  return {
    method: str(ev.method)?.toUpperCase() ?? target.method ?? str(tm?.[1]),
    endpointHost: origin ? host(origin) : null,
    endpointPath: str(ev.normalizedPath) ?? (target.path ? target.path.split('?')[0]! : null) ?? str(tm?.[3]),
    baseline: evBaseline.length ? evBaseline : (bm?.[1] ?? '').split(/->|→/).map(s => num(s.trim())).filter((n): n is number => n !== null),
    step: num(ev.step) ?? num(bm?.[2]),
    spoofedIp: str(ev.spoofedClientIp) ?? str(sm?.[1]?.replace(/[,;]$/, '')),
    baselineIp: str(ev.baselineClientIp),
    spoofed: [spoofA, spoofB].filter((n): n is number => n !== null),
    control: num(ev.postSpoofControlRemaining) ?? num(cm?.[1]),
    limitPolicy: str(ev.limitPolicy),
    spoofedExchangeId: str(ev.spoofedExchangeId),
  }
}

// ---------------------------------------------------------------- unauthenticated access proofs (pure)

/** `anon` / `unauthenticated` / missing actor → the hop carried no (valid) credentials. */
const isAnonActor = (actor: unknown): boolean => actor == null || (typeof actor === 'string' && (!actor.trim() || humanActor(actor) === 'Unauthenticated'))

/**
 * True when a composite access proof involved no authenticated actor at all: every hop's host-recorded
 * actor is null / anonymous and no causal edge ties it to another account's setup. Such a finding is
 * missing authentication (CWE-306), not broken object-level authorization (CWE-639). Falls
 * back to the access-step actors when the receipt carries no hops.
 */
export function isUnauthenticatedAccessProof(proofReceipt: unknown, steps?: readonly FixPromptStep[] | null): boolean {
  const env = rec(proofReceipt)
  const comp = rec(env?.compositeReceipt) ?? (Array.isArray(env?.hops) ? env : null)
  const hops = Array.isArray(comp?.hops) ? (comp!.hops as unknown[]).map(rec).filter((h): h is Rec => Boolean(h && str(h.hopId))) : []
  if (hops.length) {
    const actors = rec(env?.hopActors) ?? {}
    const edges = Array.isArray(comp?.causalEdges) ? comp!.causalEdges as unknown[] : []
    return edges.length === 0 && hops.every(h => isAnonActor(actors[str(h.hopId)!]))
  }
  return Boolean(steps?.length) && steps!.every(st => isAnonActor(st.actor))
}

const BOLA_TITLE_RE = /^(?:broken object[- ]level authori[sz]ation|broken access control|insecure direct object reference|idor|bola)\b(?:\s+on\s+(.+))?$/i
const BOLA_CATEGORY_RE = /^(?:broken[-_]access[-_]control|bola|idor|broken_object_level_authorization|auth[-_]identity|auth_bypass)$/i
/** Canonical attribution for an all-anonymous access proof (`missing_authentication`: CWE-306, auth-identity). */
const UNAUTH_TAXONOMY = resolveVulnTaxonomy('missing_authentication')!
/** Authz / authn CWEs a legacy access-chain row may carry (taxonomy-derived; no hand-maintained CWE alternation). */
const LEGACY_ACCESS_CWES: ReadonlySet<string> = new Set([
  ...(lookupVulnTaxonomy('bola')?.cweFamily ?? []), ...(lookupVulnTaxonomy('auth_bypass')?.canonicalCwe ?? []), ...UNAUTH_TAXONOMY.cweFamily,
].map(cwe => cwe.toUpperCase()))
/** Legacy BOLA / access-chain boilerplate that presupposes an authenticated actor. */
const BOLA_IMPACT_RE = /^(?:An authenticated actor read or changed a resource owned by another tenant or user|A caller without the right ownership or role can reach data or actions that belong to another user or tenant)\.?$/i
const BOLA_REMEDIATION_RE = /^(?:Enforce an object-level authorization check on every request that names a resource id|Enforce object-level authorization on the server for every request\b.*)\.?$/i
const UNAUTH_REMEDIATION = 'Require valid authentication on this endpoint and reject missing or forged credentials with 401.'
const UNAUTH_CWE = UNAUTH_TAXONOMY.cwe

/** Authz-shaped finding (title / category / CWE) whose proof shows no authenticated actor: present it as missing authentication. */
function isLegacyUnauthenticatedAuthz(f: FindingLike, unauthenticated: boolean | undefined): boolean {
  if (!unauthenticated) return false
  const title = (f.title ?? '').trim()
  return BOLA_TITLE_RE.test(title) || /^Missing authentication\b/i.test(title) || BOLA_CATEGORY_RE.test((f.category ?? '').trim()) || LEGACY_ACCESS_CWES.has((f.cwe ?? '').trim().toUpperCase())
}

/** `broken object-level authorization on POST /x` → `Missing authentication on POST /x`; other titles keep their wording. */
function unauthenticatedTitle(title: string, endpoint: string | null): string {
  const m = BOLA_TITLE_RE.exec(title)
  if (!m) return displayTitle(title) || `Missing authentication${endpoint ? ` on ${endpoint}` : ''}`
  const target = m[1]?.trim() || endpoint
  return `Missing authentication${target ? ` on ${target}` : ''}`
}

const unauthenticatedImpact = (endpoint: string | null) =>
  `Anyone who can reach ${endpoint ? endpoint : 'this endpoint'} can use it without logging in: Kovo sent the request with no session or with a missing / invalid credential, and the server still returned a successful response instead of rejecting it with 401. An attacker can read or change whatever data the endpoint exposes, or abuse its functionality anonymously.`

// ---------------------------------------------------------------- legacy presentation formatter (pure)

const GENERIC_CORROBORATED_REMEDIATION_RE = /^Enforce server-side version\/config hardening, strict size bounds, or trusted-proxy client-IP resolution\.?$/i
const GENERIC_RECHECK_RE = /corroborated confirmation-kernel oracle/i

const FAMILY_COPY: Record<Exclude<ProofFamily, 'differential'>, { impact: string; remediation: string }> = {
  upload_policy: {
    impact: 'Anyone who can reach this endpoint can mint a signed upload URL with no file-size limit, so they can push arbitrarily large or unwanted files into your storage bucket — driving storage and egress costs and enabling abuse hosting under your domain.',
    remediation: 'Add a maximum size condition (`content-length-range` / `x-goog-content-length-range`) to every signed upload policy, require an authenticated caller before minting upload URLs, and keep the URL lifetime short.',
  },
  xff_ratelimit: {
    impact: 'A client can reset its rate-limit quota at will by sending a different `X-Forwarded-For` value, which defeats brute-force, scraping and abuse protections on this endpoint.',
    remediation: 'Resolve the client IP only from trusted proxies: ignore a client-supplied `X-Forwarded-For` unless the request arrived through your own load balancer, and key the limiter on the verified address or the authenticated account.',
  },
  access_chain: {
    impact: 'A caller without the right ownership or role can reach data or actions that belong to another user or tenant.',
    remediation: 'Enforce object-level authorization on the server for every request: load the record scoped to the authenticated user or tenant and return 403/404 when it does not belong to them.',
  },
}
const FAMILY_RECHECK = 'After you ship the fix, run Verify Fix: Kovo replays the same requests and confirms the issue no longer reproduces.'

export interface FindingPresentation {
  title: string
  /** One plain-English sentence for the verdict card (never truncated). */
  summary: string
  /** True when `f.reason` is machine copy that belongs under Technical details, not at the top of Proof. */
  reasonIsMachine: boolean
  impact: string | null
  remediation: string | null
  recheck: string | null
}

function firstSentence(s: string): string {
  const t = s.trim()
  const m = /^(.{12,}?[.!?])(\s|$)/.exec(t)
  return m ? m[1]! : t
}

/** `[903, 902]` → `903 → 902`. */
export const arrow = (xs: readonly number[]) => xs.map(n => fmtN(n)).join(' → ')

/** Endpoint label `POST /path` (or `POST host/path` with `withHost`). */
export function endpointLabel(method: string | null, h: string | null, path: string | null, withHost = false): string {
  return [method, [withHost ? h : null, path].filter(Boolean).join('') || h].filter(Boolean).join(' ')
}

export function presentFinding(
  f: FindingLike,
  family: ProofFamily,
  ctx: {
    upload?: UploadPolicyProof | null; rateLimit?: RateLimitProof | null; steps?: number; claimedImpact?: string | null
    /** Structured proof receipt: an all-anonymous composite access proof is presented as missing authentication. */
    proofReceipt?: unknown
    /** Override the receipt-derived anonymous-actor check (e.g. from the access-step actors). */
    unauthenticated?: boolean
  } = {},
): FindingPresentation {
  const unauth = isLegacyUnauthenticatedAuthz(f, ctx.unauthenticated ?? (ctx.proofReceipt !== undefined ? isUnauthenticatedAccessProof(ctx.proofReceipt) : false))
  if (family === 'access_chain' && unauth) return presentUnauthenticated(f, ctx.proofReceipt, ctx.steps ?? 0)
  const title = displayTitle(f.title)
  const reason = (f.reason ?? '').trim()
  const impactRaw = (f.impact ?? '').trim()
  const impactIsTitle = Boolean(impactRaw) && impactRaw.toLowerCase() === (f.title ?? '').trim().toLowerCase()
  const genericRemediation = GENERIC_CORROBORATED_REMEDIATION_RE.test((f.remediation ?? '').trim())
  const genericRecheck = GENERIC_RECHECK_RE.test(f.recheck ?? '')
  let summary = firstSentence(reason)
  let reasonIsMachine = false

  if (family === 'upload_policy') {
    const u = ctx.upload
    const who = u?.unauthenticated ? 'An unauthenticated caller' : u?.persona ? `The “${humanActor(u.persona) ?? u.persona}” caller` : 'A caller'
    const where = [u?.storageHost, u?.bucket].filter(Boolean).join('/')
    const scheme = uploadSchemeLabel(u?.scheme ?? null)
    const endpoint = u ? endpointLabel(u.method, u.endpointHost, u.endpointPath) : ''
    summary = `${who} can mint ${scheme ? `a ${scheme}` : 'a signed upload URL'}${where ? ` for ${where}` : ''} with no file-size limit${endpoint ? ` via ${endpoint}` : ''}.`
    reasonIsMachine = true
  } else if (family === 'xff_ratelimit') {
    const r = ctx.rateLimit
    const endpoint = r ? endpointLabel(r.method, r.endpointHost, r.endpointPath) : ''
    const fresh = r?.spoofed[0]
    summary = `Changing the X-Forwarded-For header gives the caller a fresh rate-limit bucket${fresh != null && r?.control != null ? ` (quota ${fmtN(fresh)} instead of ${fmtN(r.control)})` : ''}, so the limit${endpoint ? ` on ${endpoint}` : ''} can be bypassed.`
    reasonIsMachine = true
  } else if (family === 'access_chain' && COMPOSITE_REASON_RE.test(reason)) {
    const n = ctx.steps ?? 0
    const impact = (ctx.claimedImpact ?? '').trim()
    summary = impact
      ? `Confirmed by replaying ${n > 1 ? `a ${n}-step request sequence` : 'the request'} from a clean session: ${impact.charAt(0).toLowerCase() + impact.slice(1).replace(/\.?$/, '.')}`
      : `Confirmed by replaying ${n > 1 ? `a ${n}-step request sequence` : 'the request'} from a clean session — the server allowed access it should have refused.`
    reasonIsMachine = true
  }

  const familyCopy = family === 'differential' ? null : FAMILY_COPY[family]
  return {
    title,
    summary,
    reasonIsMachine,
    impact: impactIsTitle || (!impactRaw && familyCopy) ? (familyCopy?.impact ?? null) : (impactRaw || null),
    remediation: genericRemediation && familyCopy ? familyCopy.remediation : (f.remediation ?? '').trim() || null,
    recheck: genericRecheck ? FAMILY_RECHECK : (f.recheck ?? '').trim() || null,
  }
}

/** Missing-authentication copy for an all-anonymous access proof (rewrites legacy BOLA title / impact / remediation). */
function presentUnauthenticated(f: FindingLike, proofReceipt: unknown, steps: number): FindingPresentation {
  const t = receiptTarget(proofReceipt)
  const endpoint = [t.method, t.path?.split('?')[0]].filter(Boolean).join(' ') || null
  const title = unauthenticatedTitle((f.title ?? '').trim(), endpoint)
  const impactRaw = (f.impact ?? '').trim()
  const staleImpact = !impactRaw || BOLA_IMPACT_RE.test(impactRaw) || impactRaw.toLowerCase() === (f.title ?? '').trim().toLowerCase() || /\bauthenticated actor|another (?:tenant|user)|other users'/i.test(impactRaw)
  const remRaw = (f.remediation ?? '').trim()
  const staleRemediation = !remRaw || BOLA_REMEDIATION_RE.test(remRaw) || GENERIC_CORROBORATED_REMEDIATION_RE.test(remRaw) || /object-level authori[sz]ation/i.test(remRaw)
  const reason = (f.reason ?? '').trim()
  const machine = COMPOSITE_REASON_RE.test(reason) || !reason
  return {
    title,
    summary: machine
      ? `Confirmed by replaying ${steps > 1 ? `a ${steps}-step request sequence` : 'the request'} from a clean session with no valid credentials — the server returned a successful response instead of rejecting it with 401.`
      : firstSentence(reason),
    reasonIsMachine: machine,
    impact: staleImpact ? unauthenticatedImpact(endpoint) : impactRaw,
    remediation: staleRemediation ? UNAUTH_REMEDIATION : remRaw,
    recheck: GENERIC_RECHECK_RE.test(f.recheck ?? '') || !(f.recheck ?? '').trim() ? FAMILY_RECHECK : (f.recheck ?? '').trim(),
  }
}

// ---------------------------------------------------------------- control vs. variant gate (pure)

const CONTROL_ROLE_RE = /control|baseline|benign|negative|clean/i
const VARIANT_ROLE_RE = /variant|attack|trigger|exploit|probe|positive|mutat|test/i

/** True when `lastVerificationDiff.stepStatuses` carries a control-role step and a distinct second step with a status. */
export function hasStepPair(diff: unknown): boolean {
  const steps = Array.isArray(rec(diff)?.stepStatuses) ? (rec(diff)!.stepStatuses as unknown[]).map(rec).filter((s): s is Rec => Boolean(s)) : []
  const role = (s: Rec) => (typeof s.role === 'string' ? s.role : '')
  const control = steps.find(s => CONTROL_ROLE_RE.test(role(s)))
  const variant = steps.find(s => s !== control && VARIANT_ROLE_RE.test(role(s))) ?? steps.find(s => s !== control)
  return Boolean(control && variant && (num(control.status) !== null || num(variant.status) !== null))
}

/**
 * The genuine control/variant exchange pair for a differential proof, or null. Policy-inspection and
 * multi-phase oracles never pair; otherwise exactly two receipt (or finding) exchanges are required —
 * a longer list is a burst or a chain, and pairing its first two entries is meaningless.
 */
export function differentialExchangePair(proofReceipt: unknown, exchangeIds: readonly string[]): readonly [string, string] | null {
  if (NON_DIFFERENTIAL_ORACLES.has(receiptOracleId(proofReceipt) ?? '')) return null
  const fromReceipt = Array.isArray(rec(rec(proofReceipt)?.receipt)?.exchangeIds)
    ? (rec(rec(proofReceipt)?.receipt)!.exchangeIds as unknown[]).filter((x): x is string => typeof x === 'string' && x.length > 0)
    : []
  const ids = fromReceipt.length ? fromReceipt : exchangeIds
  return ids.length === 2 && ids[0] !== ids[1] ? [ids[0]!, ids[1]!] : null
}

export interface ProofPairDecision { show: boolean; pair: readonly [string, string] | null }

/** Whether the inspector may render Control | Variant cells, and which exchanges back them. */
export function decideControlVariant(input: {
  family: ProofFamily
  diff: unknown
  proofReceipt: unknown
  exchangeIds: readonly string[]
  statusOf: (id: string) => number | null | undefined
}): ProofPairDecision {
  if (input.family === 'upload_policy' || input.family === 'xff_ratelimit') return { show: false, pair: null }
  const pair = input.family === 'differential' ? differentialExchangePair(input.proofReceipt, input.exchangeIds) : null
  if (hasStepPair(input.diff)) return { show: true, pair }
  if (pair && pair.some(id => typeof input.statusOf(id) === 'number')) return { show: true, pair }
  return { show: false, pair: null }
}

/** Exchange that best reproduces the proof: the spoofed / minted request for kernel oracles, else the first cited one. */
export function reproExchangeIdFor(
  family: ProofFamily,
  proof: { upload?: UploadPolicyProof | null; rateLimit?: RateLimitProof | null },
  exchangeIds: readonly string[],
  known: (id: string) => boolean,
): string | undefined {
  const preferred = family === 'xff_ratelimit' ? proof.rateLimit?.spoofedExchangeId : family === 'upload_policy' ? proof.upload?.signedExchangeId : null
  if (preferred && known(preferred)) return preferred
  return exchangeIds.find(known) ?? exchangeIds[0]
}


// ---------------------------------------------------------------- reproduction target (pure)

export interface ReproTarget { method: string | null; origin: string | null; path: string | null }

/** Receipt target (`receipt.target`) as a minimal cURL fallback when no exchange can be loaded. */
export function reproTargetOf(proofReceipt: unknown): ReproTarget {
  return receiptTarget(proofReceipt)
}

// ---------------------------------------------------------------- step status helper (pure)

/** Final HTTP status recorded for a hop (last resolvable exchange), for the plain-English step rows. */
export function hopStatus(exchangeIds: readonly string[], statusOf: (id: string) => number | null | undefined): number | null {
  for (let i = exchangeIds.length - 1; i >= 0; i -= 1) {
    const s = statusOf(exchangeIds[i]!)
    if (typeof s === 'number') return s
  }
  return null
}

// ---------------------------------------------------------------- redaction (pure, shared with proof-viewers.tsx)

export { REDACTED }

/** Headers whose values are credentials, session material or request signatures; redacted unless explicitly revealed. */
export const SENSITIVE_HEADER_NAMES: ReadonlySet<string> = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key', 'api-key', 'apikey', 'x-auth-token',
  'x-access-token', 'x-csrf-token', 'x-xsrf-token', 'x-amz-security-token', 'x-session-token', 'x-session-id', 'x-refresh-token',
  'x-amz-signature', 'x-amz-credential', 'x-goog-signature', 'x-goog-credential',
])
const SENSITIVE_KEY_RE = /(?:^|[_-])(?:authorization|cookie|password|passwd|secret|token|api[_-]?key|session[_-]?id|credential|private[_-]?key)(?:$|[_-])/i

export function isSensitiveHeader(name: string): boolean {
  const k = name.trim().toLowerCase()
  return SENSITIVE_HEADER_NAMES.has(k) || SENSITIVE_KEY_RE.test(k) || isSensitiveHttpHeaderName(k)
}

/**
 * Mask credential-shaped substrings inside free text with the canonical shared redactor (`src/secret-redaction.ts`):
 * known token prefixes (`sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, …), JWTs, PEM private keys, bearer / basic
 * tokens, sensitive header lines, signed-URL query parameters and credential-named JSON fields.
 */
export function redactSecretText(text: string): string {
  return redactCredentialText(String(text ?? ''))
}

/** Header map with sensitive values replaced (or kept verbatim when `reveal`); never throws on junk. */
export function redactHeaders(headers: unknown, reveal = false): Record<string, string> {
  const out: Record<string, string> = {}
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) return out
  for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
    const val = v == null ? '' : typeof v === 'string' ? v : JSON.stringify(v) ?? ''
    out[k] = reveal ? val : isSensitiveHeader(k) ? REDACTED : redactSecretText(val)
  }
  return out
}

// ---------------------------------------------------------------- "Copy fix prompt" (pure)

/** MCP client config that exposes Kovo to coding agents (Claude Code, Cursor, Antigravity, Codex). */
export const KOVO_MCP_CONFIG_SNIPPET = `{
  "mcpServers": {
    "kovo": {
      "command": "npx",
      "args": ["-y", "@kovo-sh/cli", "mcp"]
    }
  }
}`

/** Query parameters that carry signatures, credentials or bearer material (signed URLs, OAuth, API keys). */
const SECRET_QUERY_RE = /([?&;](?:x-goog-signature|x-goog-credential|x-amz-signature|x-amz-credential|x-amz-security-token|sig|signature|token|access_token|id_token|refresh_token|auth|key|api_key|apikey|password|passwd|secret|client_secret|code|session|sessionid|sid|sas|sv|se)=)[^&\s'"#<>`)\]]+/gi
/** `Header-Name: value` at a line start or inside a quoted shell argument (`-H 'Cookie: …'`). */
const HEADER_LINE_RE = /(^|['"])([ \t]*)([A-Za-z][A-Za-z0-9_-]{0,63})([ \t]*:[ \t]*)([^'"\n]*)/gm
/** JSON / form fields named like credentials (`"password": "…"`, `"api_key":"…"`). */
const SECRET_JSON_FIELD_RE = /("(?:[\w-]*?(?:password|passwd|secret|token|api[_-]?key|session[_-]?id|credential|private[_-]?key|authorization|cookie)[\w-]*)"\s*:\s*)"(?:[^"\\]|\\.)*"/gi
const PLACEHOLDER_RE = /^\[[^\]\n]{1,80}\]$/

/**
 * Redact credential material from text that will leave Kovo (clipboard, prompts, tickets):
 * sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, …), bearer /
 * basic tokens and JWTs, credential-named JSON fields, and signature / token query parameters.
 * Already-redacted placeholders such as `[persona:user_a:secret]` are kept so the command stays runnable.
 */
export function redactPromptText(text: string): string {
  return redactSecretText(String(text ?? ''))
    .replace(HEADER_LINE_RE, (m, lead: string, sp: string, name: string, sep: string, value: string) => {
      if (!isSensitiveHeader(name)) return m
      const v = value.trim()
      return v && !PLACEHOLDER_RE.test(v) ? `${lead}${sp}${name}${sep}${REDACTED}` : m
    })
    .replace(SECRET_JSON_FIELD_RE, (_m, key: string) => `${key}"${REDACTED}"`)
    .replace(SECRET_QUERY_RE, (m, key: string) => (m.slice(key.length).startsWith('[') ? m : `${key}${REDACTED}`))
}

export interface FixPromptCodeLocation { repo?: string | null; file: string; startLine?: number | null; endLine?: number | null; label?: string | null }

export interface FixPromptFinding extends FindingLike {
  id?: string | null
  origin?: string | null
  severity?: string | null
  cwe?: string | null
  status?: string | null
  codeLocations?: readonly FixPromptCodeLocation[] | null
}

/** One step of a plain-English access-control sequence (composite chain hop). */
export interface FixPromptStep { actor?: string | null; method?: string | null; origin?: string | null; path?: string | null; status?: number | null; claim?: string | null }

export interface FixPromptOptions {
  /** Structured proof receipt (`replay.proofReceipt`); family / evidence are derived from it when not passed. */
  proofReceipt?: unknown
  family?: ProofFamily
  presentation?: FindingPresentation
  upload?: UploadPolicyProof | null
  rateLimit?: RateLimitProof | null
  /** Access-control step sequence (composite chain hops in order). */
  steps?: readonly FixPromptStep[] | null
  claimedImpact?: string | null
  /** Reproduction cURL (redacted again here; never trusted to be clean). */
  curl?: string | null
  severityLabel?: string | null
  statusLabel?: string | null
  /** Deep link back to the finding in Kovo. */
  link?: string | null
}

const SEVERITY_WORD: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', informational: 'Informational', info: 'Informational' }
const mdCell = (s: string) => s.replace(/\|/g, '\\|').replace(/\s*\n\s*/g, ' ')
const code = (s: string) => (s.includes('`') ? `\`\` ${s} \`\`` : `\`${s}\``)
const withPeriod = (s: string) => (/[.!?:]$/.test(s.trim()) ? s.trim() : `${s.trim()}.`)

function codeLocationLine(l: FixPromptCodeLocation): string {
  const lines = l.startLine ? (l.endLine && l.endLine !== l.startLine ? `:${l.startLine}-${l.endLine}` : `:${l.startLine}`) : ''
  const path = [l.repo, l.file].filter(Boolean).join('/')
  return [`- ${code(path + lines)}`, l.label?.trim() ? `— ${l.label.trim()}` : ''].filter(Boolean).join(' ')
}

/** Primary affected endpoint (`METHOD /path`) and origin for the prompt header. */
function promptEndpoint(f: FixPromptFinding, o: { upload?: UploadPolicyProof | null; rateLimit?: RateLimitProof | null; steps?: readonly FixPromptStep[] | null; proofReceipt?: unknown }): { endpoint: string | null; origin: string | null } {
  const t = receiptTarget(o.proofReceipt)
  const terminal = o.steps?.length ? o.steps[o.steps.length - 1] : null
  const method = o.upload?.method ?? o.rateLimit?.method ?? terminal?.method ?? t.method
  const path = o.upload?.endpointPath ?? o.rateLimit?.endpointPath ?? terminal?.path?.split('?')[0] ?? t.path?.split('?')[0] ?? null
  const endpointHost = o.upload?.endpointHost ?? o.rateLimit?.endpointHost ?? null
  const origin = terminal?.origin ?? t.origin ?? (endpointHost ? `https://${endpointHost}` : null) ?? str(f.origin)
  const endpoint = [method?.toUpperCase(), path].filter(Boolean).join(' ')
  return { endpoint: endpoint || null, origin }
}

/** Family-specific, plain-English proof facts ("what Kovo observed"). */
function proofFacts(family: ProofFamily, o: { upload?: UploadPolicyProof | null; rateLimit?: RateLimitProof | null; steps?: readonly FixPromptStep[] | null; unauthenticated?: boolean }): string[] {
  const out: string[] = []
  if (family === 'upload_policy' && o.upload) {
    const u = o.upload
    const caller = u.unauthenticated ? 'Unauthenticated (no session required)' : u.persona ? humanActor(u.persona) ?? u.persona : null
    if (caller) out.push(`Caller: ${caller}.`)
    const target = [u.storageHost, u.bucket].filter(Boolean).join('/')
    if (target) out.push(`Upload target: ${code(target)}${uploadSchemeLabel(u.scheme) ? ` (${uploadSchemeLabel(u.scheme)})` : ''}.`)
    out.push('Size bound: missing — the signed policy carries no `content-length-range` / `x-goog-content-length-range` condition.')
    if (u.policiesChecked != null) out.push(`Upload policies inspected: ${fmtN(u.policiesChecked)}.`)
    if (u.handlerFile) out.push(`Minting handler: ${code(u.handlerFile + (u.handlerSymbol ? `:${u.handlerSymbol}` : ''))}.`)
  } else if (family === 'xff_ratelimit' && o.rateLimit) {
    const r = o.rateLimit
    if (r.baseline.length) out.push(`Baseline requests: remaining quota ${arrow(r.baseline)}${r.step ? ` (−${fmtN(r.step)} per request)` : ''} — the limiter is counting normally.`)
    if (r.spoofed.length) out.push(`With a spoofed \`X-Forwarded-For\`${r.spoofedIp ? ` (${code(r.spoofedIp)})` : ''}: remaining quota jumps to ${arrow(r.spoofed)} — a brand-new rate-limit bucket.`)
    if (r.control != null) out.push(`Follow-up control without the header: ${fmtN(r.control)} — the original bucket is unaffected, so every new header value buys a fresh quota.`)
    if (r.limitPolicy) out.push(`Advertised limit policy: ${code(r.limitPolicy)}.`)
  } else if (family === 'access_chain' && o.steps?.length) {
    o.steps.forEach((s, i) => {
      const req = [s.method?.toUpperCase(), s.path?.split('?')[0]].filter(Boolean).join(' ')
      const status = s.status != null ? ` → ${statusText(s.status)}` : ''
      const claim = s.claim?.trim() ? ` — ${withPeriod(s.claim)}` : ''
      const actor = s.actor ? humanActor(s.actor) ?? s.actor : o.unauthenticated ? 'Unauthenticated' : null
      out.push(`Step ${i + 1}${actor ? ` · ${actor}` : ''}: ${req ? code(req) : 'request'}${status}${claim}`)
    })
  }
  return out
}

const FAMILY_ACCEPTANCE: Record<ProofFamily, string[]> = {
  upload_policy: [
    'Every signed upload URL / POST policy the endpoint mints carries an explicit maximum size condition (`content-length-range` / `x-goog-content-length-range`).',
    'Unauthenticated callers can no longer mint upload URLs (expect 401/403), and URL lifetimes stay short.',
  ],
  xff_ratelimit: [
    'A client-supplied `X-Forwarded-For` header no longer changes which rate-limit bucket a request lands in (the remaining quota keeps decrementing).',
    'Client IPs are resolved only from trusted proxy hops, or the limiter is keyed on the authenticated account.',
  ],
  access_chain: [
    'Replaying the step sequence above as the unauthorized actor is refused (403/404) and returns none of the other user’s or tenant’s data.',
    'The rightful owner can still perform the same requests successfully.',
  ],
  differential: [
    'The variant request above no longer produces the vulnerable behavior, while the control request still behaves normally.',
  ],
}
const UNAUTH_ACCEPTANCE = [
  'Replaying the request above with no credentials, or with a missing, expired or forged credential, is rejected with 401 and returns no data.',
  'Callers with a valid session or token can still use the endpoint as before.',
]

/**
 * Self-contained, secret-redacted Markdown prompt for a coding agent (Claude Code, Cursor,
 * Antigravity, Codex): header facts, source location, what Kovo confirmed and why it matters, a
 * redacted reproduction, the required fix and acceptance criteria. The whole document goes through
 * `redactPromptText` before it is returned, so no caller can leak a credential through it.
 */
export function buildFindingFixPrompt(f: FixPromptFinding, opts: FixPromptOptions = {}): string {
  const steps = opts.steps?.length ? opts.steps : null
  const family = opts.family ?? classifyProofFamily(f, opts.proofReceipt, Boolean(steps))
  const upload = opts.upload ?? (family === 'upload_policy' ? extractUploadPolicyProof(f, opts.proofReceipt) : null)
  const rateLimit = opts.rateLimit ?? (family === 'xff_ratelimit' ? extractRateLimitProof(f, opts.proofReceipt) : null)
  // Legacy rows persisted an all-anonymous access proof as BOLA (CWE-639): describe it as missing authentication.
  const unauth = family === 'access_chain' && isLegacyUnauthenticatedAuthz(f, isUnauthenticatedAccessProof(opts.proofReceipt, steps))
  const view = unauth
    ? presentUnauthenticated(f, opts.proofReceipt, steps?.length ?? 0)
    : opts.presentation ?? presentFinding(f, family, { upload, rateLimit, steps: steps?.length, claimedImpact: opts.claimedImpact ?? null })
  const { endpoint, origin } = promptEndpoint(f, { upload, rateLimit, steps, proofReceipt: opts.proofReceipt })
  const title = view.title || displayTitle(f.title) || 'Untitled finding'
  const severity = opts.severityLabel?.trim() || SEVERITY_WORD[(f.severity ?? '').toLowerCase()] || (f.severity ?? '').trim() || 'Unrated'
  const category = humanizeCategory(unauth ? UNAUTH_TAXONOMY.owaspCategory : f.category)

  const rows: [string, string | null][] = [
    ['Severity', severity],
    ['Weakness', unauth ? UNAUTH_CWE : str(f.cwe)],
    ['Category', category !== '—' ? category : null],
    ['Status', str(opts.statusLabel)],
    ['Affected endpoint', endpoint ? code(endpoint) : null],
    ['Origin', origin],
    ['Kovo finding', [str(f.id) ? code(f.id!) : null, str(opts.link)].filter(Boolean).join(' · ') || null],
  ]
  const out: string[] = [
    `# Fix: ${title}`,
    '',
    'Kovo, a defensive web-application security scanner, confirmed the vulnerability below on an authorized target. Make the smallest safe code change that removes it, add a regression test, and keep behavior unchanged for legitimate callers. All credentials in this prompt are redacted.',
    '',
    '| Field | Value |',
    '| --- | --- |',
    ...rows.filter((r): r is [string, string] => Boolean(r[1])).map(([k, v]) => `| ${k} | ${mdCell(v)} |`),
    '',
    '## Source location',
  ]
  const locs = (f.codeLocations ?? []).filter(l => l && str(l.file))
  if (locs.length) out.push(...locs.slice(0, 8).map(codeLocationLine))
  else if (upload?.handlerFile) out.push(`- ${code(upload.handlerFile + (upload.handlerSymbol ? `:${upload.handlerSymbol}` : ''))} — handler named in the confirmation receipt; confirm it against your checkout.`)
  else out.push(`- Not recorded. Locate the server handler for ${endpoint ? code(endpoint) : 'the affected endpoint'}${origin ? ` (served from ${origin})` : ''} in your codebase.`)

  out.push('', '## What Kovo confirmed', withPeriod(view.summary || title))
  const facts = proofFacts(family, { upload, rateLimit, steps, unauthenticated: unauth })
  if (facts.length) out.push('', ...facts.map(x => `- ${x}`))

  if (view.impact) out.push('', '## Why it matters', withPeriod(view.impact))

  const curl = str(opts.curl)
  out.push('', '## Reproduction (redacted cURL)')
  if (curl) out.push('```bash', curl, '```', 'Credentials, session cookies and URL signatures are redacted — substitute your own test account before running it.')
  else out.push(endpoint ? `Send ${code(endpoint)}${origin ? ` to ${origin}` : ''} as described above (the raw request was not recorded).` : 'The raw request was not recorded for this finding.')

  out.push('', '## Required fix', view.remediation ? withPeriod(view.remediation) : 'Remove the root cause described above on the server side; do not rely on client-side checks.')
  out.push('', '## Acceptance criteria')
  const criteria = [
    ...(unauth ? UNAUTH_ACCEPTANCE : FAMILY_ACCEPTANCE[family]),
    `A regression test reproduces the request${steps && steps.length > 1 ? ' sequence' : ''} above and asserts the fixed behavior; it fails before the change and passes after it.`,
    'Existing tests still pass and legitimate callers keep working.',
    `Re-verify with Kovo: click **Verify Fix** on this finding${str(f.id) ? `, or call the \`kovo_verify_fix\` MCP tool with finding id ${code(f.id!)}` : ''}. The fix is done when Kovo reports **Verified fixed**.`,
  ]
  if (view.recheck && !/Verify Fix/i.test(view.recheck)) criteria.push(withPeriod(view.recheck))
  out.push(...criteria.map(c => `- [ ] ${c}`))
  return redactPromptText(out.join('\n')) + '\n'
}

// ---------------------------------------------------------------- patch approval risk

type PatchRiskInput = Pick<Detail['patchProposals'][number], 'callerCompatibility' | 'dynamicRetestVerdict'>
/** Why approving this patch needs an explicit second click (`null` = safe to approve directly). */
export function patchApprovalRisk(p: PatchRiskInput & Partial<Pick<Detail['patchProposals'][number], 'status'>>): string | null {
  const risks = [
    p.status === 'withheld' ? 'Gate 6 withheld it as unverified' : '',
    p.callerCompatibility === 'breaks_callers' ? 'it breaks legitimate callers' : '',
    p.dynamicRetestVerdict === 'reproduced' ? 'the dynamic retest still reproduces the finding' : '',
  ].filter(Boolean)
  return risks.length ? `Kovo flagged this patch: ${risks.join(' and ')}.` : null
}
