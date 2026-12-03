// Oracle-aware proof cards for the Finding inspector (owned by stream 5B, findings UX).
//
// Display-only: nothing here decides a verdict. Kernel oracles record their proof in very
// different shapes — a signed-URL policy inspection, a three-phase rate-limit bucket probe, a
// multi-hop access-control replay — and forcing all of them through one "Control | Variant" grid
// produced empty `— · — · —` cells and baseline-vs-baseline diffs. This module:
//
//   1. classifies a finding's proof family from the structured receipt (`verification.rule`) and,
//      for legacy rows, from the category / reason copy the corroborator persisted;
//   2. parses the oracle evidence from `verification.observed` (object, JSON string, double-encoded
//      JSON string, or the 600-char truncated JSON the corroborator stores) and the reason text;
//   3. renders a compact, plain-English card per family plus an inline "Reproduce (cURL)" block;
//   4. rewrites machine boilerplate on historical rows (impact === title, generic remediation,
//      `CompositeProofReceipt confirmed (…)` reasons) into readable copy.
import { useState } from 'react'
import type { ReactNode } from 'react'

import { formatExchangeAsCurl } from '../../curl-parser.ts'
import { useRun, useRunModel } from '../data.tsx'
import { Tag } from '../display.tsx'
import { fmtN, host } from '../format.ts'
import { CopyMorphIcon, useCopyFlash } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import { prettyCat } from '../meta.ts'
import type { Exchange } from '../model.ts'
import { cn, httpCodeClass, runBtn, RW } from '../tw.ts'
import { redactedCurlFor } from './queue-read.tsx'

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

const CATEGORY_LABEL: Record<string, string> = {
  rate_limit_bypass: 'Rate-limit bypass',
  unrestricted_upload: 'Unrestricted upload',
  vulnerable_component: 'Vulnerable component',
  cross_tenant_data_access: 'Cross-tenant data access',
  broken_object_level_authorization: 'Broken object-level authorization',
  signed_url_upload_policy: 'Signed-URL upload policy',
  xff_ratelimit_bypass: 'X-Forwarded-For rate-limit bypass',
  idor: 'IDOR',
  bola: 'Broken object-level authorization',
  xss: 'XSS',
  sqli: 'SQL injection',
  ssrf: 'SSRF',
  csrf: 'CSRF',
  xxe: 'XXE',
  ssti: 'Template injection',
  cors: 'CORS',
  jwt: 'JWT',
  oauth: 'OAuth',
}
const ACRONYMS = new Set(['api', 'jwt', 'xss', 'sql', 'ssrf', 'csrf', 'cors', 'idor', 'bola', 'xxe', 'ssti', 'url', 'ip', 'xff', 'dns', 'tls', 'llm', 'ai', 'saml', 'oidc', 'gcs', 's3', 'cve', 'rce'])

/** Coverage category label (`broken-access-control` → `Access control`) or a humanized snake/kebab-case class. */
export function humanizeCategory(category: string | null | undefined): string {
  const c = (category ?? '').trim()
  if (!c) return '—'
  const known = prettyCat(c)
  if (known !== c) return known
  if (CATEGORY_LABEL[c.toLowerCase()]) return CATEGORY_LABEL[c.toLowerCase()]!
  if (!/[_-]/.test(c) || /\s/.test(c)) return c
  const words = c.split(/[_-]+/).filter(Boolean).map(w => (ACRONYMS.has(w.toLowerCase()) ? w.toUpperCase() : w.toLowerCase()))
  if (!words.length) return c
  words[0] = words[0]!.charAt(0).toUpperCase() + words[0]!.slice(1)
  return words.join(' ')
}

/** `tenant_b_member` → `Tenant B member`; anonymous personas → `Unauthenticated`. */
export function humanActor(actor: string | null | undefined): string | null {
  const a = (actor ?? '').trim()
  if (!a) return null
  if (/^(anon|anonymous|unauth(enticated)?|public|guest|none|no[_-]?auth)$/i.test(a)) return 'Unauthenticated'
  const words = a.split(/[_\-\s]+/).filter(Boolean).map(w => (w.length === 1 ? w.toUpperCase() : ACRONYMS.has(w.toLowerCase()) ? w.toUpperCase() : w.toLowerCase()))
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

const arrow = (xs: readonly number[]) => xs.map(n => fmtN(n)).join(' → ')

/** Endpoint label `POST /path` (or `POST host/path` with `withHost`). */
function endpointLabel(method: string | null, h: string | null, path: string | null, withHost = false): string {
  return [method, [withHost ? h : null, path].filter(Boolean).join('') || h].filter(Boolean).join(' ')
}

export function presentFinding(
  f: FindingLike,
  family: ProofFamily,
  ctx: { upload?: UploadPolicyProof | null; rateLimit?: RateLimitProof | null; steps?: number; claimedImpact?: string | null } = {},
): FindingPresentation {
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

// ---------------------------------------------------------------- shared card chrome

function CardShell({ slot, icon, title, badge, children }: { slot: string; icon: 'lock' | 'shield' | 'chain' | 'replay'; title: string; badge?: ReactNode; children: ReactNode }) {
  return <section data-slot={slot} aria-label={title} className="mb-3 min-w-0 overflow-hidden rounded-[8px] border border-line bg-sunk/40">
    <header className="flex min-w-0 flex-wrap items-center gap-1.5 border-b border-line bg-sunk/70 px-2.5 py-1.5">
      <Icon name={icon} className="flex-none text-fg-muted" />
      <span className="min-w-0 text-[12px] font-medium text-fg">{title}</span>
      {badge && <span className="ml-auto flex min-w-0 flex-wrap items-center gap-1">{badge}</span>}
    </header>
    {children}
  </section>
}

const KV_ROW = 'grid min-w-0 grid-cols-[112px_minmax(0,1fr)] gap-2 border-b border-line px-2.5 py-[7px] text-[12px] leading-[18px] last:border-b-0'

function KvRow({ label, children, slot }: { label: string; children: ReactNode; slot?: string }) {
  return <div className={KV_ROW} data-slot={slot} role="row">
    <span className="min-w-0 text-fg-subtle" role="rowheader">{label}</span>
    <span className="flex min-w-0 flex-wrap items-center gap-1.5 text-fg [overflow-wrap:anywhere]" role="cell">{children}</span>
  </div>
}

const Mono = ({ children, title }: { children: ReactNode; title?: string }) =>
  <code className="min-w-0 rounded-[4px] bg-sunk px-1.5 py-px font-mono text-[11.5px] text-fg shadow-[inset_0_0_0_1px_var(--line)] [overflow-wrap:anywhere]" title={title}>{children}</code>

const RiskPill = ({ children, tone = 'danger' }: { children: ReactNode; tone?: 'danger' | 'warn' | 'ok' }) =>
  <span className={cn('inline-flex h-5 min-w-0 items-center gap-1 rounded-[10px] px-[7px] text-[11.5px] font-medium',
    tone === 'danger' ? 'bg-danger-soft text-danger' : tone === 'warn' ? 'bg-warn-soft text-warn shadow-[inset_0_0_0_1px_var(--warn-line)]' : 'bg-ok-soft text-ok')}>{children}</span>

// ---------------------------------------------------------------- A. Upload Policy Proof card

export function UploadPolicyCard({ proof, mintedAtMs }: { proof: UploadPolicyProof; mintedAtMs?: number | null }) {
  const endpoint = endpointLabel(proof.method, null, proof.endpointPath)
  const storage = [proof.storageHost, proof.bucket].filter(Boolean).join('/')
  const scheme = uploadSchemeLabel(proof.scheme)
  const ttl = proof.expiresAtMs != null && mintedAtMs != null && proof.expiresAtMs > mintedAtMs ? fmtTtl(proof.expiresAtMs - mintedAtMs) : ''
  const caller = proof.unauthenticated
    ? <RiskPill><Icon name="alert" size={12} />Unauthenticated{proof.persona ? ` (${proof.persona})` : ''}</RiskPill>
    : proof.persona ? <span>{humanActor(proof.persona) ?? proof.persona}</span> : <span className="text-fg-subtle">Not recorded</span>
  return <CardShell slot="upload-policy-card" icon="lock" title="Upload policy proof" badge={<RiskPill tone="warn">No size limit</RiskPill>}>
    <div role="table" aria-label="Upload policy proof" className="min-w-0">
      <KvRow label="Endpoint" slot="upload-endpoint">
        {endpoint ? <Mono>{endpoint}</Mono> : <span className="text-fg-subtle">Not recorded</span>}
        {proof.endpointHost && <span className="text-fg-muted">on <span className="font-mono text-[11.5px]">{proof.endpointHost}</span></span>}
      </KvRow>
      <KvRow label="Caller" slot="upload-caller">{caller}</KvRow>
      <KvRow label="Storage target" slot="upload-storage">
        {scheme && <Tag>{scheme}</Tag>}
        {storage ? <Mono>{storage}</Mono> : !scheme && <span className="text-fg-subtle">Not recorded</span>}
      </KvRow>
      <KvRow label="Missing controls" slot="upload-missing">
        <span className="flex min-w-0 flex-col gap-0.5">
          <span className="flex min-w-0 items-start gap-1.5">
            <Icon name="x" size={12} className="mt-[3px] flex-none text-danger" />
            <span className="min-w-0">No max file-size bound <span className="whitespace-nowrap font-mono text-[11.5px] text-fg-muted">(content-length-range)</span></span>
          </span>
          {proof.policiesChecked != null && <span className="text-fg-muted">Policies checked: <span className="tabular-nums">{fmtN(proof.policiesChecked)}</span></span>}
        </span>
      </KvRow>
      {proof.expiresAtMs != null && fmtUtc(proof.expiresAtMs) && <KvRow label="Expiration" slot="upload-expiry">
        {ttl && <span className="font-medium">{ttl}</span>}
        <span className={cn('tabular-nums', ttl ? 'text-fg-muted' : 'text-fg')}>{ttl ? `· until ${fmtUtc(proof.expiresAtMs)}` : `Until ${fmtUtc(proof.expiresAtMs)}`}</span>
      </KvRow>}
      {proof.handlerFile && <KvRow label="Handler" slot="upload-handler">
        <Mono title={proof.handlerSymbol ? `${proof.handlerFile} · ${proof.handlerSymbol}` : proof.handlerFile}>{proof.handlerFile}</Mono>
        {proof.handlerSymbol && <span className="font-mono text-[11.5px] text-fg-muted">{proof.handlerSymbol}</span>}
      </KvRow>}
    </div>
  </CardShell>
}

// ---------------------------------------------------------------- B. XFF Rate-Limit Bucket card

export function RateLimitBucketCard({ proof }: { proof: RateLimitProof }) {
  const endpoint = endpointLabel(proof.method, null, proof.endpointPath)
  const freshBucket = proof.spoofed.length > 0 && proof.control != null && proof.spoofed[0]! > proof.control
  const rows: { key: string; phase: ReactNode; quota: string; note: ReactNode }[] = []
  if (proof.baseline.length) rows.push({
    key: 'baseline',
    phase: <><b className="font-medium text-fg">Baseline</b> <span className="text-fg-muted">(real IP{proof.baselineIp ? ` ${proof.baselineIp}` : ''})</span></>,
    quota: arrow(proof.baseline),
    note: <span className="text-fg-muted">Decrementing normally{proof.step ? ` (−${fmtN(proof.step)} per request)` : ''}</span>,
  })
  if (proof.spoofed.length) rows.push({
    key: 'spoofed',
    phase: <><b className="font-medium text-fg">Spoofed</b> <Mono>X-Forwarded-For: {proof.spoofedIp ?? '(other IP)'}</Mono></>,
    quota: arrow(proof.spoofed),
    note: freshBucket ? <RiskPill>New bucket allocated</RiskPill> : <span className="text-fg-muted">Separate quota</span>,
  })
  if (proof.control != null) rows.push({
    key: 'control',
    phase: <><b className="font-medium text-fg">Follow-up control</b> <span className="text-fg-muted">(real IP)</span></>,
    quota: fmtN(proof.control),
    note: <span className="text-fg-muted">Original bucket unaffected</span>,
  })
  return <CardShell slot="ratelimit-card" icon="shield" title="Rate-limit bucket proof" badge={endpoint ? <Mono>{endpoint}</Mono> : undefined}>
    {rows.length > 0
      ? <div role="table" aria-label="Rate-limit bucket phases" className="min-w-0">
        <div role="row" className="grid min-w-0 grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)] gap-2 border-b border-line px-2.5 py-[5px] text-[11.5px] font-medium text-fg-subtle">
          <span role="columnheader">Phase</span><span role="columnheader">Remaining quota</span>
        </div>
        {rows.map(r => <div key={r.key} role="row" data-phase={r.key} className={cn('grid min-w-0 grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)] gap-2 border-b border-line px-2.5 py-[7px] text-[12px] leading-[18px] last:border-b-0', r.key === 'spoofed' && freshBucket && 'bg-danger-soft')}>
          <span role="cell" className="flex min-w-0 flex-wrap items-center gap-1 [overflow-wrap:anywhere]">{r.phase}</span>
          <span role="cell" className="flex min-w-0 flex-col items-start gap-0.5">
            <span data-slot="quota" className="font-mono text-[12px] font-medium tabular-nums text-fg">{r.quota}</span>
            <span className="text-[11.5px]">{r.note}</span>
          </span>
        </div>)}
      </div>
      : <p className="m-0! px-2.5 py-2 text-[12px]! text-fg-subtle!">The bucket counters were not recorded for this finding.</p>}
    {(proof.endpointHost || proof.limitPolicy) && <div className="border-t border-line px-2.5 py-1.5 text-[11.5px] text-fg-muted">
      {[proof.endpointHost ? `Host ${proof.endpointHost}` : '', proof.limitPolicy ? `Limit policy ${proof.limitPolicy}` : ''].filter(Boolean).join(' · ')}
    </div>}
  </CardShell>
}

// ---------------------------------------------------------------- C. Access-control attack sequence card

/** Plain-English header for multi-hop / 1-hop access-control proofs; the hop rail is passed as `children`. */
export function AccessSequenceCard({ steps, confirmed, claimedImpact, children }: { steps: number; confirmed: boolean | null; claimedImpact: string | null; children: ReactNode }) {
  return <CardShell slot="access-sequence-card" icon="chain" title="Attack sequence"
    badge={confirmed === true ? <RiskPill tone="ok"><Icon name="check" size={12} />Reproduced on clean replay</RiskPill>
      : confirmed === false ? <RiskPill tone="warn">Replay did not confirm</RiskPill> : undefined}>
    <div className="min-w-0 px-2.5 py-2.5">
      <p className="m-0! mb-2! text-[12px]! leading-[18px]! text-fg-muted!">
        {steps > 1 ? `Kovo replayed these ${steps} requests in order from a fresh session.` : 'Kovo replayed this request from a fresh session.'}
      </p>
      {children}
      {claimedImpact && <div className="mt-2.5 border-t border-line pt-2 text-[12px] leading-[18px] text-fg-muted [overflow-wrap:anywhere]">
        <b className="font-medium text-fg">Result:</b> {claimedImpact}
      </div>}
    </div>
  </CardShell>
}

// ---------------------------------------------------------------- Reproduce (cURL)

export interface ReproTarget { method: string | null; origin: string | null; path: string | null }

/** Receipt target (`receipt.target`) as a minimal cURL fallback when no exchange can be loaded. */
export function reproTargetOf(proofReceipt: unknown): ReproTarget {
  return receiptTarget(proofReceipt)
}

/** Collapsible inline "Reproduce (cURL)" block: redacted command from the primary proof exchange, 1-click copy. */
export function ReproduceBlock({ exchangeId, fallback }: { exchangeId?: string; fallback?: ReproTarget | null }) {
  const { detail } = useRun()
  const model = useRunModel()
  const [open, setOpen] = useState(false)
  const [cmd, setCmd] = useState<string | null>(null)
  const [state, setState] = useState<'idle' | 'loading' | 'ready' | 'none'>('idle')
  const [copied, flash] = useCopyFlash()
  const summary: Exchange | undefined = exchangeId ? model.exchangeById.get(exchangeId) : undefined
  const canFallback = Boolean(fallback?.origin && fallback.method)
  if (!exchangeId && !canFallback) return null

  const build = async (): Promise<string | null> => {
    if (exchangeId) {
      try {
        const out = await redactedCurlFor(detail.run.id, exchangeId, summary)
        if (out) return out
      } catch { /* fall back to the receipt target below */ }
    }
    if (fallback?.origin && fallback.method) return formatExchangeAsCurl({ method: fallback.method, origin: fallback.origin, pathAndQuery: fallback.path ?? '/' })
    return null
  }
  const ensure = async () => {
    if (state === 'ready' || state === 'loading') return cmd
    setState('loading')
    const out = await build()
    setCmd(out)
    setState(out ? 'ready' : 'none')
    return out
  }
  const toggle = () => { setOpen(o => !o); if (!open) void ensure() }
  const copy = async () => {
    const out = cmd ?? await ensure()
    if (!out) return
    try { await navigator.clipboard?.writeText(out); flash() } catch { /* clipboard denied: the command stays visible */ }
  }
  const label = summary ? `${summary.method} ${summary.pathAndQuery.split('?')[0]}` : fallback?.method ? `${fallback.method} ${(fallback.path ?? '/').split('?')[0]}` : ''
  return <div data-slot="repro-block" className="mb-3 min-w-0 rounded-[8px] border border-line">
    <div className="flex min-w-0 items-center gap-1.5 pr-1.5">
      <button type="button" data-testid="repro-toggle" aria-expanded={open} onClick={toggle}
        className="flex h-auto min-h-8 min-w-0 flex-1 cursor-pointer items-center gap-1.5 whitespace-normal rounded-[8px] border-0 bg-transparent px-2.5 py-1.5 text-left text-[12px] font-medium text-fg-muted shadow-none hover:bg-transparent hover:text-fg">
        <Icon name="chev" className={cn('flex-none text-fg-subtle transition-transform duration-[var(--d2)] ease-kovo', !open && '-rotate-90')} />
        <span className="flex-none">Reproduce (cURL)</span>
        {label && <span className="min-w-0 truncate font-mono text-[11.5px] font-normal text-fg-subtle" title={label}>{label}</span>}
      </button>
      <button type="button" data-testid="repro-copy" className={cn(runBtn({ variant: 'ghost', size: 'sm' }), 'flex-none')} onClick={() => void copy()} title="Copy the redacted cURL command">
        <CopyMorphIcon copied={copied} />
        <span className="grid"><span aria-hidden="true" className="invisible col-start-1 row-start-1">Copied</span><span className="col-start-1 row-start-1">{copied ? 'Copied' : 'Copy'}</span></span>
      </button>
    </div>
    {open && <div className="min-w-0 border-t border-line px-2.5 pb-2.5 pt-2">
      {state === 'ready' && cmd
        ? <pre data-slot="repro-curl" className={cn(RW.pre, 'mb-1.5 max-h-[200px] text-[11.5px]')}>{cmd}</pre>
        : <p className="m-0! text-[12px]! text-fg-subtle!">{state === 'none' ? 'Request details were not recorded for this finding.' : 'Building the command…'}</p>}
      <p className="m-0! text-[11.5px]! leading-[16px]! text-fg-subtle!">Credentials and session cookies are redacted — supply your own test account before running it.</p>
    </div>}
  </div>
}

// ---------------------------------------------------------------- step status helper

/** Final HTTP status recorded for a hop (last resolvable exchange), for the plain-English step rows. */
export function hopStatus(exchangeIds: readonly string[], statusOf: (id: string) => number | null | undefined): number | null {
  for (let i = exchangeIds.length - 1; i >= 0; i -= 1) {
    const s = statusOf(exchangeIds[i]!)
    if (typeof s === 'number') return s
  }
  return null
}

export const statusClass = (s: number) => cn('font-mono text-[11.5px] font-medium', s >= 200 && s < 300 ? 'text-ok' : httpCodeClass(s))
