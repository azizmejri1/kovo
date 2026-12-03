/**
 * Trusted Host Corroborator for CC-BC Modern-SaaS Confirmation-Kernel Oracles (layer `verify`).
 *
 * W1 Precondition: this module is the ONLY production site that constructs branded
 * `HostVerifiedExchangeWitness` values (`createHostVerifiedExchangeWitness`), strictly from
 * real host-persisted broker exchanges (never from LLM-supplied statuses, headers, URLs, or
 * booleans). Every evaluation records the host exchanges into a `HostFactLog` and dispatches
 * synchronously through `createKernel().evaluateTerminalOracle(factLog, { kind: 'modern_saas', ... })`
 * — one authoritative confirmation-kernel path, zero dual paths.
 */
import { createHash } from 'node:crypto'
import { personaHandle, type Finding, type HttpMethod } from '../../../domain.ts'
import { httpChainReplaySpecSchema, type DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { REDACTION_SENTINEL_RE } from '../../boundary/custody/derived.ts'
import type { WireCredentialProvenance } from '../../boundary/transport/broker.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
  createKernel,
  getHeaderCI,
  type HostVerifiedExchangeWitness,
  type ModernSaasOracleId,
  type ModernSaasOracleVerdict,
  type ScaConfigMatchStatus,
  type ScaCorroboratedCveInput,
  type ScaVulnerableRangeBound,
  type SignedUrlPersonaPrivilege,
  type SignedUrlUploadPolicyInput,
  type XffRateLimitBypassInput,
  type XffRateLimitExchange,
} from '../../kernel/index.ts'
import { buildEvidenceFactGraph, evaluateFactGraphPredicate } from '../../kernel/fact-graph/index.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { AgentScriptProofRecord, Assignment, Run, Store } from '../../store.ts'
import { resolveVulnTaxonomy } from '../../../vuln-taxonomy.ts'

export interface HostRecordedExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly mediaType?: string | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly requestBody?: string | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly responseBody?: string | null
  readonly responseJson?: unknown
  readonly bodySha256?: string | null
  readonly timestampMs: number
  readonly actor?: string | null
  readonly personaHandle?: string | null
  readonly personaPrivilege: SignedUrlPersonaPrivilege
  readonly credentialFingerprint?: string | null
  readonly wireCredentialProvenance?: WireCredentialProvenance | null
  readonly egressIp?: string | null
}

/** Persisted corroborated receipt row: the standard row plus structured, JSON-safe oracle evidence for proof cards. */
export type CorroboratedReceiptRow = ReplayProofReceiptRow & { readonly oracleEvidence?: Readonly<Record<string, unknown>> }

/**
 * Host-composed, oracle-specific user-facing copy (built by the v9 layer's `corroborated-finding-copy.ts`; this verify-layer
 * module cannot import v9). Absent fields fall back to the neutral plain-English defaults below.
 */
export interface CorroboratedFindingCopyOverride {
  readonly impact?: string
  readonly remediation?: string
  readonly recheck?: string
  readonly verification?: string
  /** Plain-English observed-proof sentence stored as `proofReceipt.verification.observed`. */
  readonly observed?: string
  /** Allowlisted structured proof fields stored as `proofReceipt.oracleEvidence`. */
  readonly proofFields?: Readonly<Record<string, unknown>>
  readonly codeLocations?: Finding['codeLocations']
}

export interface HostScaLeadRecord {
  readonly advisoryId: string
  readonly packageName: string
  readonly installedVersion: string
  readonly fixedVersion?: string | null
  readonly vulnerableRange?: string | ScaVulnerableRangeBound | null
  readonly lockfilePath: string
  readonly isDevOnly: boolean
  readonly configStatus: ScaConfigMatchStatus | string
  readonly configFile: string
  readonly matchedSymbolOrDirective: string
  readonly expectedRoutePattern: string
  readonly basePath?: string | null
  readonly expectedMethod?: string | null
  readonly expectApiResponse?: boolean
  /** Advisory CVSS-derived severity (`critical` / `high` / `medium` / `moderate` / `low`); absent -> conservative `medium`. */
  readonly severity?: string | null
}

export interface HostSignedUrlHandlerRecord {
  readonly handlerFile: string
  readonly handlerSymbol: string
  readonly missingSizeBoundInSource: boolean
  readonly allowedBuckets: readonly string[]
  readonly unauthenticatedMint?: boolean
}

export type CorroboratedVerifyRequest =
  | {
      readonly kind: 'sca_corroborated_cve'
      readonly advisoryId: string
      readonly packageName: string
      readonly liveExchangeId: string
      readonly negativeControlExchangeId: string
      readonly expectedRoutePattern?: string
    }
  | {
      readonly kind: 'signed_url_upload_policy'
      readonly handlerFile: string
      readonly handlerSymbol: string
      readonly liveExchangeId: string
    }
  | {
      readonly kind: 'xff_ratelimit_bypass'
      readonly baselineExchangeIds: readonly string[]
      readonly spoofedExchangeId: string
      readonly spoofedFollowUpExchangeId: string
      readonly postSpoofControlExchangeId: string
    }

export interface ModernSaasCorroboratorHost {
  readonly inScopeOrigins: readonly string[]
  readonly now?: () => number
  loadExchange(exchangeId: string): HostRecordedExchange | null
  resolveScaLead(advisoryId: string, packageName: string, expectedRoutePattern?: string): HostScaLeadRecord | null
  resolveSignedUrlHandler(handlerFile: string, handlerSymbol: string, liveMethod?: string, livePath?: string): HostSignedUrlHandlerRecord | null
}

/** Corroborated finding severity: the oracle's fixed class severity, or the advisory's own rating for SCA leads. */
export type CorroboratedSeverity = 'critical' | 'high' | 'medium' | 'low'
/** Separation metadata: dependency-advisory corroboration (`sca_inventory`) vs. a behavioral control-vs-variant finding. */
export type CorroboratedFindingOrigin = 'sca_inventory' | 'behavioral'

/**
 * Normalize an advisory severity label to the finding scale. Never inflates: unknown / absent labels default to `medium`
 * (conservative), `moderate` maps to `medium`, and a `low` advisory stays `low`.
 */
export function normalizeScaAdvisorySeverity(raw: string | null | undefined): CorroboratedSeverity {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase() : ''
  return v === 'critical' || v === 'high' || v === 'low' ? v : 'medium'
}

export interface ModernSaasCorroborationOutcome {
  readonly confirmed: boolean
  readonly oracleId: ModernSaasOracleId
  readonly verdict: ModernSaasOracleVerdict
  readonly exchangeIds: readonly string[]
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly vulnClass: string
  readonly cwe: string
  readonly category: string
  readonly severity: CorroboratedSeverity
  readonly findingOrigin: CorroboratedFindingOrigin
  readonly title: string
  readonly receiptRow?: CorroboratedReceiptRow
  /** Confirmed only: the host-recorded differential pair (control vs. probe) persisted as the replay spec's steps. */
  readonly replayPair?: { readonly control: HostRecordedExchange; readonly probe: HostRecordedExchange }
}

const URL_KEY_PRIORITY: readonly string[] = ['uploadurl', 'upload_url', 'signedurl', 'signed_url', 'presignedurl', 'presigned_url', 'puturl', 'put_url', 'url']
const METHOD_KEYS: ReadonlySet<string> = new Set(['method', 'httpmethod', 'http_method', 'uploadmethod', 'upload_method'])
const HEADER_MAP_KEYS: ReadonlySet<string> = new Set(['headers', 'requiredheaders', 'required_headers', 'signedheaders', 'signed_headers'])
const HEX_64_RE = /^[0-9a-f]{64}$/i

const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')

function computeExchangeContentDigest(ex: HostRecordedExchange): string {
  return computeHostExchangeContentDigest({
    exchangeId: ex.exchangeId,
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    requestHeaders: ex.requestHeaders ?? null,
    responseHeaders: ex.responseHeaders ?? null,
    rawRequestBody: ex.requestBody ?? null,
    rawResponseBody: ex.responseBody ?? null,
  })
}

function computeBodyHash(body: string | null | undefined, precomputed?: string | null): string {
  if (typeof precomputed === 'string' && HEX_64_RE.test(precomputed.trim())) return precomputed.trim().toLowerCase()
  return sha256Hex(body ?? '')
}

function mintHostWitness(ex: HostRecordedExchange): HostVerifiedExchangeWitness {
  return createHostVerifiedExchangeWitness(ex.exchangeId, 'broker_transcript', computeExchangeContentDigest(ex))
}

function recordExchangesIntoFactLog(exchanges: readonly HostRecordedExchange[]): HostFactLog {
  const log = new HostFactLog()
  for (let i = 0; i < exchanges.length; i += 1) {
    const ex = exchanges[i]!
    log.recordExchange({
      seq: i + 1,
      exchangeId: ex.exchangeId,
      method: ex.method,
      origin: ex.origin,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: ex.requestHeaders ?? null,
      rawRequestBody: ex.requestBody ?? null,
      responseHeaders: ex.responseHeaders ?? null,
      rawResponseBody: ex.responseBody ?? null,
      actor: ex.actor ?? ex.personaHandle ?? null,
      actorPrivilege: ex.personaPrivilege,
      ...(ex.wireCredentialProvenance ? { wireCredentialProvenance: ex.wireCredentialProvenance } : {}),
    })
  }
  return log
}

function parseResponseJsonObject(ex: HostRecordedExchange): Record<string, unknown> | null {
  if (ex.responseJson && typeof ex.responseJson === 'object' && !Array.isArray(ex.responseJson)) {
    return ex.responseJson as Record<string, unknown>
  }
  if (typeof ex.responseBody === 'string' && ex.responseBody.trim().startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(ex.responseBody)
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed as Record<string, unknown>
    } catch { return null }
  }
  return null
}

function extractMintedUrlBundle(respJson: Record<string, unknown>, responseHeaders: Readonly<Record<string, string>> | null | undefined): {
  readonly mintedUrl: string
  readonly mintedMethod: string | null
  readonly mintedHeaders: Record<string, string> | null
  readonly fields: Record<string, unknown> | null
  readonly policy: string | Record<string, unknown> | null
} {
  const candidates: Array<{ readonly rank: number; readonly url: string }> = []
  let mintedMethod: string | null = null
  let mintedHeaders: Record<string, string> | null = null
  let fields: Record<string, unknown> | null = null
  let policy: string | Record<string, unknown> | null = null

  const walk = (node: unknown, depth: number, seen: WeakSet<object>): void => {
    if (depth > 6 || !node || typeof node !== 'object' || seen.has(node)) return
    seen.add(node)
    if (Array.isArray(node)) { for (const item of node) walk(item, depth + 1, seen); seen.delete(node); return }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      const nk = k.trim().toLowerCase()
      if (typeof v === 'string') {
        const t = v.trim()
        if (t.toLowerCase().startsWith('https://')) {
          const idx = URL_KEY_PRIORITY.indexOf(nk)
          candidates.push({ rank: idx >= 0 ? idx : URL_KEY_PRIORITY.length, url: t })
        }
        if (METHOD_KEYS.has(nk) && mintedMethod === null) mintedMethod = t.toUpperCase()
        if (nk === 'policy' && policy === null) policy = t
      } else if (v && typeof v === 'object' && !Array.isArray(v)) {
        const rec = v as Record<string, unknown>
        if (HEADER_MAP_KEYS.has(nk) && mintedHeaders === null) {
          mintedHeaders = Object.fromEntries(Object.entries(rec).filter(([, hv]) => typeof hv === 'string').map(([hk, hv]) => [hk, String(hv)]))
        }
        if (nk === 'fields' && fields === null) fields = rec
        if (nk === 'policy' && policy === null) policy = rec
        walk(rec, depth + 1, seen)
      }
    }
    seen.delete(node)
  }
  walk(respJson, 0, new WeakSet())
  const loc = getHeaderCI(responseHeaders, 'location')?.trim()
  if (loc && loc.toLowerCase().startsWith('https://')) candidates.push({ rank: URL_KEY_PRIORITY.length + 1, url: loc })
  candidates.sort((a, b) => a.rank - b.rank)
  return { mintedUrl: candidates[0]?.url ?? '', mintedMethod, mintedHeaders, fields, policy }
}

/**
 * Modern-SaaS oracle -> legacy grader-key category persisted on `Finding.category` (benchmark `classKey`). The finding's
 * CWE and OWASP coverage cell resolve through the canonical taxonomy (`src/vuln-taxonomy.ts`), never a local table.
 */
export const CORROBORATED_GRADER_CATEGORY = Object.freeze({
  sca_corroborated_cve: 'vulnerable_component',
  signed_url_upload_policy: 'unrestricted_upload',
  xff_ratelimit_bypass: 'rate_limit_bypass',
} as const)
type CorroboratedOracleClass = keyof typeof CORROBORATED_GRADER_CATEGORY
const CORROBORATED_CWE: Readonly<Record<CorroboratedOracleClass, string>> = Object.freeze(Object.fromEntries(
  (Object.keys(CORROBORATED_GRADER_CATEGORY) as CorroboratedOracleClass[]).map(cls => {
    const cwe = resolveVulnTaxonomy(cls)?.cwe
    if (!cwe) throw new Error(`modern-saas-corroborator: oracle class "${cls}" is not in src/vuln-taxonomy.ts`)
    return [cls, cwe]
  }),
) as Record<CorroboratedOracleClass, string>)
const corroboratedMeta = (vulnClass: CorroboratedOracleClass, severity: CorroboratedSeverity) => ({
  vulnClass, cwe: CORROBORATED_CWE[vulnClass], category: CORROBORATED_GRADER_CATEGORY[vulnClass], severity,
  findingOrigin: (vulnClass === 'sca_corroborated_cve' ? 'sca_inventory' : 'behavioral') as CorroboratedFindingOrigin,
})

function rejectedOutcome(
  oracleId: ModernSaasOracleId, rejectedBy: string, missing: readonly string[], reason: string,
  meta: { origin: string; method: string; path: string; exchangeIds: readonly string[]; vulnClass: string; cwe: string; category: string; severity: CorroboratedSeverity; findingOrigin: CorroboratedFindingOrigin; title: string },
): ModernSaasCorroborationOutcome {
  const verdict: ModernSaasOracleVerdict = Object.freeze({
    confirmed: false, oracleId, reason, rejectedBy, missingEvidence: Object.freeze([...missing]), evidence: Object.freeze({}),
  })
  return { confirmed: false, oracleId, verdict, ...meta }
}

function buildReceiptRow(
  meta: { vulnClass: string; origin: string; method: string; path: string; exchangeIds: readonly string[]; title: string },
  verdict: ModernSaasOracleVerdict,
): CorroboratedReceiptRow {
  return {
    receipt: {
      vulnClass: meta.vulnClass,
      target: { origin: meta.origin, method: meta.method.toUpperCase(), pathAndQuery: meta.path },
      exchangeIds: [...meta.exchangeIds],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: meta.title,
    },
    verification: {
      confirmed: verdict.confirmed,
      vulnClass: meta.vulnClass,
      rule: verdict.oracleId,
      reason: verdict.reason,
      // Never a truncated JSON string: the plain reason here, the structured evidence in `oracleEvidence`.
      observed: verdict.reason,
      expected: `Kernel ${verdict.oracleId} confirmation invariant satisfied`,
    },
    oracleEvidence: jsonSafeEvidence(verdict.evidence),
  }
}

/** JSON-safe structured copy of kernel verdict evidence (scalars + scalar arrays only) for the UI proof card. */
function jsonSafeEvidence(evidence: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(evidence ?? {}).slice(0, 48)) {
    if (v === null || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) out[k] = v
    else if (typeof v === 'string') out[k] = v.slice(0, 512)
    else if (Array.isArray(v) && v.length <= 64 && v.every(x => typeof x === 'string' || (typeof x === 'number' && Number.isFinite(x)))) out[k] = [...v]
  }
  return out
}

/** Single authoritative host corroboration dispatcher routing all 3 modern-SaaS oracles through `TerminalOracleRegistry`. */
export function evaluateModernSaasCorroboration(
  host: ModernSaasCorroboratorHost,
  req: CorroboratedVerifyRequest,
): ModernSaasCorroborationOutcome {
  const nowMs = (host.now ?? Date.now)()
  const kernel = createKernel({ env: { epochMs: nowMs } })

  switch (req.kind) {
    case 'sca_corroborated_cve': {
      const lead = host.resolveScaLead(req.advisoryId, req.packageName, req.expectedRoutePattern)
      // V10: the advisory's own CVSS-derived severity (never a hardcoded `high`); conservative `medium` only when absent.
      const baseMeta = corroboratedMeta('sca_corroborated_cve', normalizeScaAdvisorySeverity(lead?.severity))
      const live = host.loadExchange(req.liveExchangeId)
      const neg = host.loadExchange(req.negativeControlExchangeId)
      const exchangeIds = [req.liveExchangeId, req.negativeControlExchangeId].filter(Boolean)
      const origin = live?.origin ?? host.inScopeOrigins[0] ?? ''
      const method = live?.method ?? 'POST'
      const path = live?.pathAndQuery ?? lead?.expectedRoutePattern ?? '/'
      const title = `Corroborated ${req.advisoryId} in ${req.packageName} on ${method} ${path.split('?')[0]}`
      if (!lead) return rejectedOutcome('sca_corroborated_cve', 'host_sca_lead_not_found', ['verified_host_sca_lead'], `No host-verified SCA × config lead matched (${req.advisoryId}, ${req.packageName}).`, { ...baseMeta, origin, method, path, exchangeIds, title })
      // Low-severity advisories stay inventory-only: no kernel evaluation, never an actionable corroborated finding.
      if (baseMeta.severity === 'low') return rejectedOutcome('sca_corroborated_cve', 'sca_low_severity_inventory_only', ['actionable_advisory_severity'], `Advisory ${req.advisoryId} is rated low severity; low-severity dependency advisories are tracked as inventory only and are not live-verified.`, { ...baseMeta, origin, method, path, exchangeIds, title })
      if (!live || !neg) return rejectedOutcome('sca_corroborated_cve', 'host_exchange_not_found', ['live_and_negative_control_exchanges'], 'One or both cited broker exchanges were not found in host storage.', { ...baseMeta, origin, method, path, exchangeIds, title })

      const factLog = recordExchangesIntoFactLog([live, neg])
      const input: ScaCorroboratedCveInput = {
        lockfile: {
          advisoryId: lead.advisoryId, packageName: lead.packageName, installedVersion: lead.installedVersion,
          fixedVersion: lead.fixedVersion ?? null, vulnerableRange: lead.vulnerableRange ?? null,
          lockfilePath: lead.lockfilePath, isDevOnly: lead.isDevOnly,
        },
        config: {
          configStatus: lead.configStatus, configFile: lead.configFile, matchedSymbolOrDirective: lead.matchedSymbolOrDirective,
          expectedRoutePattern: lead.expectedRoutePattern, basePath: lead.basePath ?? null, expectedMethod: lead.expectedMethod ?? null,
        },
        exchange: {
          hostWitness: mintHostWitness(live), signedExchangeId: live.exchangeId, origin: live.origin, method: live.method,
          livePath: live.pathAndQuery, status: live.status, bodyHash: computeBodyHash(live.responseBody, live.bodySha256),
          contentType: live.mediaType ?? null, responseHeaders: live.responseHeaders ?? null, responseBody: live.responseBody ?? null,
        },
        negativeControl: {
          hostWitness: mintHostWitness(neg), signedExchangeId: neg.exchangeId, origin: neg.origin, method: neg.method,
          livePath: neg.pathAndQuery, status: neg.status, bodyHash: computeBodyHash(neg.responseBody, neg.bodySha256),
          contentType: neg.mediaType ?? null, responseHeaders: neg.responseHeaders ?? null, responseBody: neg.responseBody ?? null,
        },
        inScopeOrigins: host.inScopeOrigins,
        ...(lead.expectApiResponse !== undefined ? { expectApiResponse: lead.expectApiResponse } : {}),
      }
      const res = kernel.evaluateTerminalOracle(factLog, { kind: 'modern_saas', oracle: 'sca_corroborated_cve', input })
      const verdict = res.modernSaasVerdict!
      const meta = { ...baseMeta, origin: live.origin, method: live.method, path: live.pathAndQuery, exchangeIds, title }
      return { confirmed: verdict.confirmed, oracleId: 'sca_corroborated_cve', verdict, ...meta, ...(verdict.confirmed ? { receiptRow: buildReceiptRow(meta, verdict), replayPair: { control: neg, probe: live } } : {}) }
    }

    case 'signed_url_upload_policy': {
      const baseMeta = corroboratedMeta('signed_url_upload_policy', 'high')
      const live = host.loadExchange(req.liveExchangeId)
      const exchangeIds = [req.liveExchangeId].filter(Boolean)
      const origin = live?.origin ?? host.inScopeOrigins[0] ?? ''
      const method = live?.method ?? 'POST'
      const path = live?.pathAndQuery ?? '/'
      const title = `Unbounded presigned upload policy on ${method} ${path.split('?')[0]}`
      if (!live) return rejectedOutcome('signed_url_upload_policy', 'host_exchange_not_found', ['host_broker_exchange'], `Cited broker exchange "${req.liveExchangeId}" not found in host storage.`, { ...baseMeta, origin, method, path, exchangeIds, title })
      const handler = host.resolveSignedUrlHandler(req.handlerFile, req.handlerSymbol, live.method, live.pathAndQuery)
      if (!handler) return rejectedOutcome('signed_url_upload_policy', 'host_handler_not_found', ['verified_host_handler_witness'], `Host repo inspection could not verify handler ${req.handlerFile}:${req.handlerSymbol} for ${live.method} ${live.pathAndQuery.split('?')[0]}.`, { ...baseMeta, origin, method, path, exchangeIds, title })
      const respJson = parseResponseJsonObject(live)
      if (!respJson) return rejectedOutcome('signed_url_upload_policy', 'signed_url_missing_response_json', ['json_mint_response'], 'Host exchange response body is not a JSON object.', { ...baseMeta, origin, method, path, exchangeIds, title })

      const bundle = extractMintedUrlBundle(respJson, live.responseHeaders)
      const factLog = recordExchangesIntoFactLog([live])
      const input: SignedUrlUploadPolicyInput = {
        handler: {
          handlerFile: handler.handlerFile, handlerSymbol: handler.handlerSymbol,
          missingSizeBoundInSource: handler.missingSizeBoundInSource, allowedBuckets: handler.allowedBuckets,
          ...(handler.unauthenticatedMint !== undefined ? { unauthenticatedMint: handler.unauthenticatedMint } : {}),
        },
        exchange: {
          hostWitness: mintHostWitness(live), signedExchangeId: live.exchangeId, status: live.status,
          persona: live.personaHandle?.trim() || (live.personaPrivilege === 'anon' ? 'anon' : 'user'),
          personaPrivilege: live.personaPrivilege,
          wireCredentialProvenance: live.wireCredentialProvenance ?? null,
          requestBody: live.requestBody ?? null, requestHeaders: live.requestHeaders ?? null, pathAndQuery: live.pathAndQuery,
          contentType: live.mediaType ?? null, responseHeaders: live.responseHeaders ?? null, responseJson: respJson,
          mintedUrl: bundle.mintedUrl, mintedMethod: bundle.mintedMethod, mintedHeaders: bundle.mintedHeaders,
          policy: bundle.policy, fields: bundle.fields,
        },
        nowMs,
      }
      const res = kernel.evaluateTerminalOracle(factLog, { kind: 'modern_saas', oracle: 'signed_url_upload_policy', input })
      const verdict = res.modernSaasVerdict!
      const meta = { ...baseMeta, origin: live.origin, method: live.method, path: live.pathAndQuery, exchangeIds, title }
      // The mint exchange is both the precondition control (the policy is issued) and the probe (it lacks a size bound).
      return { confirmed: verdict.confirmed, oracleId: 'signed_url_upload_policy', verdict, ...meta, ...(verdict.confirmed ? { receiptRow: buildReceiptRow(meta, verdict), replayPair: { control: live, probe: live } } : {}) }
    }

    case 'xff_ratelimit_bypass': {
      const baseMeta = corroboratedMeta('xff_ratelimit_bypass', 'medium')
      const baselineIds = Array.isArray(req.baselineExchangeIds) ? req.baselineExchangeIds : []
      const allIds = [...baselineIds, req.spoofedExchangeId, req.spoofedFollowUpExchangeId, req.postSpoofControlExchangeId].filter(Boolean)
      const baselineHosts = baselineIds.map(id => host.loadExchange(id))
      const spoofedHost = host.loadExchange(req.spoofedExchangeId)
      const followHost = host.loadExchange(req.spoofedFollowUpExchangeId)
      const controlHost = host.loadExchange(req.postSpoofControlExchangeId)
      const first = baselineHosts.find((x): x is HostRecordedExchange => x !== null) ?? spoofedHost
      const origin = first?.origin ?? host.inScopeOrigins[0] ?? ''
      const method = first?.method ?? 'GET'
      const path = first?.pathAndQuery ?? '/'
      const title = `X-Forwarded-For rate-limit bypass on ${method} ${path.split('?')[0]}`
      if (baselineHosts.some(x => x === null) || !spoofedHost || !followHost || !controlHost) {
        return rejectedOutcome('xff_ratelimit_bypass', 'host_exchange_not_found', ['all_cited_broker_exchanges'], 'One or more cited XFF rate-limit exchanges were not found in host storage.', { ...baseMeta, origin, method, path, exchangeIds: allIds, title })
      }
      const resolvedBaseline = baselineHosts as HostRecordedExchange[]
      const toXffExchange = (ex: HostRecordedExchange): XffRateLimitExchange => ({
        hostWitness: mintHostWitness(ex), signedExchangeId: ex.exchangeId, origin: ex.origin, method: ex.method,
        path: ex.pathAndQuery, status: ex.status, ts: ex.timestampMs,
        actor: ex.actor ?? ex.personaHandle ?? '',
        credentialFingerprint: ex.credentialFingerprint ?? '',
        requestBodyHash: sha256Hex(ex.requestBody ?? ''), egressIp: ex.egressIp ?? '',
        requestHeaders: ex.requestHeaders ?? null, responseHeaders: ex.responseHeaders ?? null,
      })
      const factLog = recordExchangesIntoFactLog([...resolvedBaseline, spoofedHost, followHost, controlHost])
      const input: XffRateLimitBypassInput = {
        baseline: resolvedBaseline.map(toXffExchange),
        spoofed: toXffExchange(spoofedHost),
        spoofedFollowUp: toXffExchange(followHost),
        postSpoofControl: toXffExchange(controlHost),
      }
      const res = kernel.evaluateTerminalOracle(factLog, { kind: 'modern_saas', oracle: 'xff_ratelimit_bypass', input })
      const verdict = res.modernSaasVerdict!
      const meta = { ...baseMeta, origin, method, path, exchangeIds: allIds, title }
      return { confirmed: verdict.confirmed, oracleId: 'xff_ratelimit_bypass', verdict, ...meta, ...(verdict.confirmed ? { receiptRow: buildReceiptRow(meta, verdict), replayPair: { control: controlHost, probe: spoofedHost } } : {}) }
    }
  }
}

/** Request headers never copied into a persisted corroborated replay step (credentials, hop-by-hop, broker-internal). */
const REPLAY_DROP_HEADER_RE = /^(?:authorization|proxy-authorization|cookie|host|content-length|connection|transfer-encoding|keep-alive|upgrade|te|trailer|x-kovo-.*)$/i
const REPLAY_HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/
const MAX_REPLAY_HEADERS = 16

function scrubNamedSecrets(text: string, secrets: readonly NamedSecret[]): string {
  let out = text
  for (const s of secrets) if (s.value.length >= 6 && out.includes(s.value)) out = out.split(s.value).join(s.placeholder)
  return out
}

/** One schema-valid `http_chain` step from a host-recorded exchange (exact named secrets scrubbed; placeholders dropped). */
function corroboratedStepOf(
  id: string, role: 'control' | 'probe', description: string, ex: HostRecordedExchange, secrets: readonly NamedSecret[],
): Record<string, unknown> {
  const rawPath = scrubNamedSecrets(ex.pathAndQuery.startsWith('/') ? ex.pathAndQuery : `/${ex.pathAndQuery}`, secrets).replace(/^\/{2,}/, '/')
  const headers = Object.fromEntries(Object.entries(ex.requestHeaders ?? {})
    .filter(([name, value]) => REPLAY_HEADER_NAME_RE.test(name) && !REPLAY_DROP_HEADER_RE.test(name) && typeof value === 'string' && !REDACTION_SENTINEL_RE.test(value))
    .map(([name, value]) => [name.toLowerCase(), scrubNamedSecrets(value, secrets).slice(0, 1024)] as const)
    .filter(([, value]) => !REDACTION_SENTINEL_RE.test(value))
    .slice(0, MAX_REPLAY_HEADERS))
  const persona = ex.personaPrivilege !== 'anon' && ex.personaHandle && personaHandle.safeParse(ex.personaHandle).success ? ex.personaHandle : undefined
  const scrubbedBody = typeof ex.requestBody === 'string' && ex.requestBody.length > 0 ? scrubNamedSecrets(ex.requestBody, secrets) : undefined
  // A body carrying a redaction placeholder is never replayed literally (the replay would send the placeholder).
  const body = scrubbedBody !== undefined && !REDACTION_SENTINEL_RE.test(scrubbedBody) ? scrubbedBody : undefined
  const jsonBody = body !== undefined ? (() => { try { const v: unknown = JSON.parse(body); return v !== null && typeof v === 'object' ? v : undefined } catch { return undefined } })() : undefined
  return {
    id, role, description: description.slice(0, 400),
    ...(typeof ex.status === 'number' && ex.status >= 100 && ex.status <= 599 ? { expectedStatus: ex.status } : {}),
    request: {
      origin: ex.origin, method: ex.method.toUpperCase(), pathAndQuery: rawPath.slice(0, 4096),
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      ...(persona ? { persona } : {}),
      ...(jsonBody !== undefined ? { jsonBody } : body !== undefined ? { textBody: body.slice(0, 32_768) } : {}),
      followRedirects: false,
    },
  }
}

/** Neutral plain-English fallbacks (oracle-specific copy is supplied by the v9 layer via `CorroboratedFindingCopyOverride`). */
const routeLabel = (o: Pick<ModernSaasCorroborationOutcome, 'method' | 'path'>): string => `${o.method.toUpperCase()} ${o.path.split('?')[0] || '/'}`
const fallbackImpact = (o: ModernSaasCorroborationOutcome): string =>
  `The live application at ${routeLabel(o)} accepted a request its security controls should have rejected; Kovo confirmed this by comparing a control request with a test request against the running service.`
const fallbackRemediation = (o: ModernSaasCorroborationOutcome): string =>
  `Add the missing server-side control on ${routeLabel(o)} so the tested request is rejected, then redeploy.`
const fallbackRecheck = (o: ModernSaasCorroborationOutcome): string =>
  `After deploying the fix, repeat the control and test requests to ${routeLabel(o)} and confirm the test request is now rejected like the control.`

/**
 * Build the schema-valid `http_chain` replay spec (control + probe from the host-recorded differential pair) plus the
 * host-bound `kernelCorroboration` envelope for a confirmed corroborated outcome. Fails fast if the spec is invalid.
 */
export function buildCorroboratedReplaySpec(
  outcome: ModernSaasCorroborationOutcome,
  binding: { readonly receiptSha256: string; readonly receiptArtifactId?: string; readonly confirmedAt: number; readonly secrets: readonly NamedSecret[]; readonly copy?: CorroboratedFindingCopyOverride },
): DeclarativeReplaySpec {
  if (!outcome.confirmed || !outcome.replayPair) throw new Error('buildCorroboratedReplaySpec: confirmed outcome with a host replay pair required.')
  const { control, probe } = outcome.replayPair
  const spec = {
    version: 1,
    kind: 'http_chain',
    spaCatchallControl: false,
    kernelCorroboration: {
      kind: 'modern_saas_corroborated', oracleId: outcome.oracleId, verdict: 'confirmed',
      exchangeIds: [...new Set(outcome.exchangeIds)].slice(0, 64), receiptSha256: binding.receiptSha256,
      ...(binding.receiptArtifactId ? { receiptArtifactId: binding.receiptArtifactId } : {}), confirmedAt: binding.confirmedAt,
    },
    origin: outcome.origin,
    title: outcome.title.slice(0, 200),
    category: outcome.category,
    cwe: outcome.cwe,
    severity: outcome.severity,
    severityRationale: `Confirmed by confirmation-kernel oracle ${outcome.oracleId}.${outcome.findingOrigin === 'sca_inventory' ? ` Severity follows the dependency advisory's own rating (${outcome.severity}).` : ''}`,
    impact: (binding.copy?.impact ?? fallbackImpact(outcome)).slice(0, 1200),
    remediation: binding.copy?.remediation ?? fallbackRemediation(outcome),
    recheckInstructions: binding.copy?.recheck ?? fallbackRecheck(outcome),
    steps: [
      corroboratedStepOf('corroborated_control', 'control', `Host-recorded ${outcome.oracleId} control: ${control.method.toUpperCase()} ${control.pathAndQuery.split('?')[0]}`, control, binding.secrets),
      corroboratedStepOf('corroborated_terminal', 'probe', outcome.title, probe, binding.secrets),
    ],
  }
  const parsed = httpChainReplaySpecSchema.safeParse(spec)
  if (!parsed.success) {
    throw new Error(`buildCorroboratedReplaySpec: corroborated replay spec failed schema validation (${parsed.error.issues.map(i => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 400)}).`)
  }
  return parsed.data
}

/** Deterministic corroborated finding id: one finding per (run, oracle, origin, method, path-without-query). */
export function corroboratedFindingId(runId: string, outcome: Pick<ModernSaasCorroborationOutcome, 'oracleId' | 'origin' | 'method' | 'path'>): string {
  const normalizedPath = outcome.path.split('?')[0] ?? outcome.path
  return `corr-${sha256Hex(`${runId}|${outcome.oracleId}|${outcome.origin.toLowerCase()}|${outcome.method.toUpperCase()}|${normalizedPath}`).slice(0, 24)}`
}

function buildCorroboratedFactGraphShadow(pair: ModernSaasCorroborationOutcome['replayPair']) {
  if (!pair) return undefined
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: pair.control.exchangeId, seq: 0, timestampMs: pair.control.timestampMs, origin: pair.control.origin,
        method: pair.control.method, pathAndQuery: pair.control.pathAndQuery, arm: 'control',
        actorPersona: pair.control.personaHandle ?? pair.control.actor ?? null, status: pair.control.status,
        requestHeaders: pair.control.requestHeaders, requestBody: pair.control.requestBody,
        responseHeaders: pair.control.responseHeaders, responseBody: pair.control.responseBody, responseJson: pair.control.responseJson,
      },
      {
        exchangeId: pair.probe.exchangeId, seq: 1, timestampMs: pair.probe.timestampMs, origin: pair.probe.origin,
        method: pair.probe.method, pathAndQuery: pair.probe.pathAndQuery, arm: 'probe',
        actorPersona: pair.probe.personaHandle ?? pair.probe.actor ?? null, status: pair.probe.status,
        requestHeaders: pair.probe.requestHeaders, requestBody: pair.probe.requestBody,
        responseHeaders: pair.probe.responseHeaders, responseBody: pair.probe.responseBody, responseJson: pair.probe.responseJson,
      },
    ],
  })
  const veto = evaluateFactGraphPredicate(graph, { kind: 'public_access_veto', query: { probeExchangeId: pair.probe.exchangeId } })
  return { exchanges: graph.exchanges.length, controls: graph.controls.length, publicVetoOk: veto.ok, integrityOk: graph.integrity.ok }
}

/**
 * Persist a kernel-confirmed modern-SaaS corroborated finding + durable receipt artifact into `Store`.
 * D5: `created === false` when the finding already exists (a repeat confirmed call), so callers never re-count it.
 */
export function persistCorroboratedModernSaasFinding(input: {
  readonly storage: Store
  readonly run: Run
  readonly assignment: Assignment
  readonly outcome: ModernSaasCorroborationOutcome
  readonly secrets: readonly NamedSecret[]
  /** Host-composed oracle-specific copy, structured proof fields, and white-box code locations (v9 layer). */
  readonly copy?: CorroboratedFindingCopyOverride
}): { readonly findingId: string; readonly created: boolean } {
  const { storage, run, assignment, outcome, secrets, copy } = input
  if (!outcome.confirmed || !outcome.receiptRow) throw new Error('persistCorroboratedModernSaasFinding: cannot persist unconfirmed outcome.')
  const asset = run.candidates.find(c => c.origin.toLowerCase() === outcome.origin.toLowerCase())
    ?? run.candidates.find(c => run.approved.includes(c.id))
    ?? run.candidates[0]
  const assetId = asset?.id ?? outcome.origin
  const findingId = corroboratedFindingId(run.id, outcome)
  const existing = storage.queryFindings(run.id).find(f => f.id === findingId)
  if (existing) return { findingId: existing.id, created: false }
  const factGraphShadow = buildCorroboratedFactGraphShadow(outcome.replayPair)
  const artifact = storage.addArtifact(
    run, assignment, 'replay', `v9 corroborated kernel · ${outcome.oracleId} · ${outcome.method} ${outcome.path.split('?')[0]}`,
    JSON.stringify({ oracleId: outcome.oracleId, findingOrigin: outcome.findingOrigin, verdict: outcome.verdict, receipt: outcome.receiptRow, exchangeIds: outcome.exchangeIds, ...(factGraphShadow ? { factGraphShadow } : {}) }, null, 2),
    `v9-corroborated:${findingId}`, secrets,
  )
  const confirmedAt = Date.now()
  const receiptRow: CorroboratedReceiptRow = {
    ...outcome.receiptRow,
    verification: { ...outcome.receiptRow.verification, ...(copy?.observed ? { observed: redact(copy.observed, secrets) } : {}) },
    ...(copy?.proofFields ? { oracleEvidence: copy.proofFields } : {}),
  }
  const receiptSha256 = sha256Hex(JSON.stringify(receiptRow))
  const proofRecord: AgentScriptProofRecord = {
    replaySpecId: '', findingId, verdict: 'confirmed', runtime: 'ts',
    scriptSha256: receiptSha256, artifactId: artifact.id, receipt: receiptRow, createdAt: confirmedAt,
  }
  const spec = buildCorroboratedReplaySpec(outcome, { receiptSha256, receiptArtifactId: artifact.id, confirmedAt, secrets, ...(copy ? { copy } : {}) })
  const specRow = storage.createReplaySpec(
    run, assignment, findingId, spec, [outcome.origin],
    { initialAttemptCount: 1, verifiedInline: true, proof: proofRecord },
  )
  const finding: Finding = {
    id: findingId, origin: outcome.origin, title: outcome.title.slice(0, 200), status: 'confirmed',
    severity: outcome.severity, reason: redact(outcome.verdict.reason, secrets),
    remediation: redact(copy?.remediation ?? fallbackRemediation(outcome), secrets),
    impact: redact(copy?.impact ?? fallbackImpact(outcome), secrets), recheck: redact(copy?.recheck ?? fallbackRecheck(outcome), secrets),
    category: outcome.category, cwe: outcome.cwe, confidence: 'high',
    verification: redact(copy?.verification ?? `Confirmed against host-recorded requests: ${outcome.verdict.reason}`, secrets),
    ...(copy?.codeLocations?.length ? { codeLocations: [...copy.codeLocations] } : {}),
    verificationTier: 'runtime_confirmed', replaySpecId: specRow.id,
    exchangeIds: [...new Set(outcome.exchangeIds)].slice(0, 16), evidenceIds: [artifact.id], scopeRevision: run.scopeRevision,
  }
  storage.upsertChainFinding(run, assetId, finding, specRow.id, [outcome.origin])
  return { findingId, created: true }
}
