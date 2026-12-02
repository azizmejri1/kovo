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
import type { Finding, HttpMethod } from '../../../domain.ts'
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
import { redact, type NamedSecret } from '../../redact.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { AgentScriptProofRecord, Assignment, Run, Store } from '../../store.ts'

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
  readonly severity: 'high' | 'medium'
  readonly title: string
  readonly receiptRow?: ReplayProofReceiptRow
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

function rejectedOutcome(
  oracleId: ModernSaasOracleId, rejectedBy: string, missing: readonly string[], reason: string,
  meta: { origin: string; method: string; path: string; exchangeIds: readonly string[]; vulnClass: string; cwe: string; category: string; severity: 'high' | 'medium'; title: string },
): ModernSaasCorroborationOutcome {
  const verdict: ModernSaasOracleVerdict = Object.freeze({
    confirmed: false, oracleId, reason, rejectedBy, missingEvidence: Object.freeze([...missing]), evidence: Object.freeze({}),
  })
  return { confirmed: false, oracleId, verdict, ...meta }
}

function buildReceiptRow(
  meta: { vulnClass: string; origin: string; method: string; path: string; exchangeIds: readonly string[]; title: string },
  verdict: ModernSaasOracleVerdict,
): ReplayProofReceiptRow {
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
      observed: JSON.stringify(verdict.evidence).slice(0, 600),
      expected: `Kernel ${verdict.oracleId} confirmation invariant satisfied`,
    },
  }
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
      const baseMeta = { vulnClass: 'sca_corroborated_cve', cwe: 'CWE-1395', category: 'vulnerable_component', severity: 'high' as const }
      const lead = host.resolveScaLead(req.advisoryId, req.packageName, req.expectedRoutePattern)
      const live = host.loadExchange(req.liveExchangeId)
      const neg = host.loadExchange(req.negativeControlExchangeId)
      const exchangeIds = [req.liveExchangeId, req.negativeControlExchangeId].filter(Boolean)
      const origin = live?.origin ?? host.inScopeOrigins[0] ?? ''
      const method = live?.method ?? 'POST'
      const path = live?.pathAndQuery ?? lead?.expectedRoutePattern ?? '/'
      const title = `Corroborated ${req.advisoryId} in ${req.packageName} on ${method} ${path.split('?')[0]}`
      if (!lead) return rejectedOutcome('sca_corroborated_cve', 'host_sca_lead_not_found', ['verified_host_sca_lead'], `No host-verified SCA × config lead matched (${req.advisoryId}, ${req.packageName}).`, { ...baseMeta, origin, method, path, exchangeIds, title })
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
      return { confirmed: verdict.confirmed, oracleId: 'sca_corroborated_cve', verdict, ...meta, ...(verdict.confirmed ? { receiptRow: buildReceiptRow(meta, verdict) } : {}) }
    }

    case 'signed_url_upload_policy': {
      const baseMeta = { vulnClass: 'signed_url_upload_policy', cwe: 'CWE-400', category: 'unrestricted_upload', severity: 'high' as const }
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
      return { confirmed: verdict.confirmed, oracleId: 'signed_url_upload_policy', verdict, ...meta, ...(verdict.confirmed ? { receiptRow: buildReceiptRow(meta, verdict) } : {}) }
    }

    case 'xff_ratelimit_bypass': {
      const baseMeta = { vulnClass: 'xff_ratelimit_bypass', cwe: 'CWE-307', category: 'rate_limit_bypass', severity: 'medium' as const }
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
      return { confirmed: verdict.confirmed, oracleId: 'xff_ratelimit_bypass', verdict, ...meta, ...(verdict.confirmed ? { receiptRow: buildReceiptRow(meta, verdict) } : {}) }
    }
  }
}

/** Persist a kernel-confirmed modern-SaaS corroborated finding + durable receipt artifact into `Store`. */
export function persistCorroboratedModernSaasFinding(input: {
  readonly storage: Store
  readonly run: Run
  readonly assignment: Assignment
  readonly outcome: ModernSaasCorroborationOutcome
  readonly secrets: readonly NamedSecret[]
}): string {
  const { storage, run, assignment, outcome, secrets } = input
  if (!outcome.confirmed || !outcome.receiptRow) throw new Error('persistCorroboratedModernSaasFinding: cannot persist unconfirmed outcome.')
  const asset = run.candidates.find(c => c.origin.toLowerCase() === outcome.origin.toLowerCase())
    ?? run.candidates.find(c => run.approved.includes(c.id))
    ?? run.candidates[0]
  const assetId = asset?.id ?? outcome.origin
  const normalizedPath = outcome.path.split('?')[0] ?? outcome.path
  const findingId = `corr-${sha256Hex(`${run.id}|${outcome.oracleId}|${outcome.origin.toLowerCase()}|${outcome.method.toUpperCase()}|${normalizedPath}`).slice(0, 24)}`
  const existing = storage.queryFindings(run.id).find(f => f.id === findingId)
  if (existing) return existing.id
  const artifact = storage.addArtifact(
    run, assignment, 'replay', `v9 corroborated kernel · ${outcome.oracleId} · ${outcome.method} ${outcome.path.split('?')[0]}`,
    JSON.stringify({ oracleId: outcome.oracleId, verdict: outcome.verdict, receipt: outcome.receiptRow, exchangeIds: outcome.exchangeIds }, null, 2),
    `v9-corroborated:${findingId}`, secrets,
  )
  const proofRecord: AgentScriptProofRecord = {
    replaySpecId: '', findingId, verdict: 'confirmed', runtime: 'ts',
    scriptSha256: sha256Hex(JSON.stringify(outcome.receiptRow)), artifactId: artifact.id, receipt: outcome.receiptRow, createdAt: Date.now(),
  }
  const cleanMethod = outcome.method.toUpperCase() as HttpMethod
  const cleanPath = outcome.path.startsWith('/') ? outcome.path : `/${outcome.path}`
  const specRow = storage.createReplaySpec(
    run, assignment, findingId,
    {
      version: 1,
      kind: 'http_chain',
      spaCatchallControl: false,
      origin: outcome.origin,
      title: outcome.title.slice(0, 200),
      category: outcome.category,
      cwe: outcome.cwe,
      severity: outcome.severity,
      severityRationale: `Confirmed by confirmation-kernel oracle ${outcome.oracleId}.`,
      impact: outcome.title,
      remediation: 'Enforce server-side version/config hardening, strict size bounds, or trusted-proxy client-IP resolution.',
      recheckInstructions: 'Re-run the corroborated confirmation-kernel oracle against the patched deployment.',
      steps: [{
        id: 'corroborated_terminal',
        role: 'probe',
        description: outcome.title.slice(0, 380),
        request: { origin: outcome.origin, method: cleanMethod, pathAndQuery: cleanPath, followRedirects: false },
      }],
    },
    [outcome.origin],
    { initialAttemptCount: 1, verifiedInline: true, proof: proofRecord },
  )
  const finding: Finding = {
    id: findingId, origin: outcome.origin, title: outcome.title.slice(0, 200), status: 'confirmed',
    severity: outcome.severity, reason: redact(outcome.verdict.reason, secrets),
    remediation: 'Enforce server-side version/config hardening, strict size bounds, or trusted-proxy client-IP resolution.',
    impact: outcome.title, recheck: 'Re-run the corroborated confirmation-kernel oracle against the patched deployment.',
    category: outcome.category, cwe: outcome.cwe, confidence: 'high',
    verification: `ProofReceipt verified by confirmation kernel (${outcome.oracleId}) · ${outcome.verdict.reason.slice(0, 160)}`,
    verificationTier: 'runtime_confirmed', replaySpecId: specRow.id,
    exchangeIds: [...new Set(outcome.exchangeIds)].slice(0, 16), evidenceIds: [artifact.id], scopeRevision: run.scopeRevision,
  }
  storage.upsertChainFinding(run, assetId, finding, specRow.id, [outcome.origin])
  return findingId
}
