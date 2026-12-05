/**
 * Test-only modern-SaaS kernel input builders for the `paths.modernSaas` parity corpus cases.
 *
 * The retired `verify_corroborated` host bridge (`corroborated-verify.ts` + `modern-saas-corroborator.ts`) used to be
 * the only driver of these cases. It is deleted, so the parity suite now drives the UNTOUCHED confirmation kernel
 * directly: broker-recorded exchanges (via the product `captureV9ExchangeCustody`) are replayed into a `HostFactLog`,
 * minted into host-verified witnesses, and evaluated by `kernel.evaluateTerminalOracle({ kind: 'modern_saas' })`.
 *
 * Host premises that the retired bridge derived from repo/SCA inspection are set to the ATTACKER-FAVORABLE value here
 * (handler lacks a source size bound; SCA lead is a confirmed config match on the cited route), so every FP case must
 * be rejected by the kernel's own exchange-side checks, never by a missing host premise.
 */
import { createHash } from 'node:crypto'
import type { HostExchangeCustodyMeta } from '../../src/server/engine/exchange-custody-helpers.ts'
import type { ScaCorrelationResult } from '../../src/server/engine/sca-config-correlator.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
  createKernel,
  type HostVerifiedExchangeWitness,
  type ModernSaasOracleVerdict,
  type ScaCorroboratedCveInput,
  type SignedUrlUploadPolicyInput,
  type XffRateLimitBypassInput,
  type XffRateLimitExchange,
} from '../../src/server/kernel/index.ts'
import type { RecordedRequestExchange } from '../../src/server/trace-proof-compiler.ts'

export type ModernSaasParityRequest =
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

/** Broker-recorded exchange joined with its strict host custody metadata. */
export interface CustodyExchange {
  readonly recorded: RecordedRequestExchange
  readonly meta: HostExchangeCustodyMeta
}

export interface ModernSaasKernelCase {
  readonly request: ModernSaasParityRequest
  readonly exchanges: ReadonlyMap<string, CustodyExchange>
  readonly inScopeOrigins: readonly string[]
  readonly nowMs: number
  readonly precomputedScaResults?: readonly ScaCorrelationResult[]
  readonly repoFiles?: Readonly<Record<string, string>>
}

const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')

const reqHeaders = (ex: CustodyExchange): Record<string, string> => ({
  ...ex.meta.brokerReqHeaders,
})

function witness(ex: CustodyExchange): HostVerifiedExchangeWitness {
  const r = ex.recorded
  return createHostVerifiedExchangeWitness(
    r.exchangeId,
    'broker_transcript',
    computeHostExchangeContentDigest({
      exchangeId: r.exchangeId,
      origin: r.origin,
      method: r.method,
      pathAndQuery: r.pathAndQuery,
      status: r.status,
      requestHeaders: reqHeaders(ex),
      responseHeaders: r.responseHeaders ?? null,
      rawRequestBody: r.requestBody ?? null,
      rawResponseBody: r.responseBody ?? null,
    }),
  )
}

function factLogOf(exchanges: readonly CustodyExchange[]): HostFactLog {
  const log = new HostFactLog()
  exchanges.forEach((ex, i) => {
    const r = ex.recorded
    log.recordExchange({
      seq: i + 1,
      exchangeId: r.exchangeId,
      method: r.method,
      origin: r.origin,
      pathAndQuery: r.pathAndQuery,
      status: r.status,
      requestHeaders: reqHeaders(ex),
      rawRequestBody: r.requestBody ?? null,
      responseHeaders: r.responseHeaders ?? null,
      rawResponseBody: r.responseBody ?? null,
      actor: ex.meta.actor,
      actorPrivilege: ex.meta.personaPrivilege,
      ...(ex.meta.wireCredentialProvenance
        ? { wireCredentialProvenance: ex.meta.wireCredentialProvenance }
        : {}),
    })
  })
  return log
}

const rejected = (
  oracleId: ModernSaasOracleVerdict['oracleId'],
  rejectedBy: string,
): ModernSaasOracleVerdict =>
  Object.freeze({
    confirmed: false,
    oracleId,
    reason: rejectedBy,
    rejectedBy,
    missingEvidence: Object.freeze([]),
    evidence: Object.freeze({}),
  }) as unknown as ModernSaasOracleVerdict

function responseJsonObject(ex: CustodyExchange): Record<string, unknown> | null {
  const j = ex.recorded.responseJson
  if (j && typeof j === 'object' && !Array.isArray(j)) return j as Record<string, unknown>
  try {
    const parsed: unknown = JSON.parse(ex.recorded.responseBody ?? '')
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

/** Flat minted-URL bundle read from the corpus mint response (top-level `uploadUrl`/`url`, `method`, `headers`, `fields`, `policy`). */
function mintedBundle(json: Record<string, unknown>, ex: CustodyExchange) {
  const str = (k: string): string | null =>
    typeof json[k] === 'string' ? (json[k] as string).trim() : null
  const objOf = (k: string): Record<string, unknown> | null =>
    json[k] && typeof json[k] === 'object' && !Array.isArray(json[k])
      ? (json[k] as Record<string, unknown>)
      : null
  const headers = objOf('headers')
  const location =
    Object.entries(ex.recorded.responseHeaders ?? {})
      .find(([k]) => k.toLowerCase() === 'location')?.[1]
      ?.trim() ?? ''
  const policy = typeof json.policy === 'string' ? json.policy : objOf('policy')
  return {
    mintedUrl:
      str('uploadUrl') ??
      str('signedUrl') ??
      str('url') ??
      (location.startsWith('https://') ? location : ''),
    mintedMethod: str('method')?.toUpperCase() ?? null,
    mintedHeaders: headers
      ? (Object.fromEntries(
          Object.entries(headers).filter(([, v]) => typeof v === 'string'),
        ) as Record<string, string>)
      : null,
    fields: objOf('fields'),
    policy: policy ?? null,
  }
}

function scaInput(
  c: ModernSaasKernelCase,
  req: Extract<ModernSaasParityRequest, { kind: 'sca_corroborated_cve' }>,
  live: CustodyExchange,
  neg: CustodyExchange,
): ScaCorroboratedCveInput | null {
  const res = c.precomputedScaResults?.find(r =>
    r.leads.some(l => l.packageName === req.packageName),
  )
  const lead = res?.leads.find(
    l =>
      l.packageName === req.packageName &&
      (l.advisoryId === req.advisoryId || l.cveIds.includes(req.advisoryId)),
  )
  if (!res || !lead) return null
  const vuln = res.scan.vulnerabilities.find(
    v => v.packageName === lead.packageName && v.advisoryId === lead.advisoryId,
  )
  const lockfilePath = vuln?.lockfile ?? lead.configEvidence[0]?.file ?? ''
  const cfg = lead.configEvidence.find(e => e.file !== lockfilePath) ?? lead.configEvidence[0]
  const route =
    lead.candidateRoutes.find(r => r.path === req.expectedRoutePattern) ?? lead.candidateRoutes[0]
  const exchangeOf = (ex: CustodyExchange) => ({
    hostWitness: witness(ex),
    signedExchangeId: ex.recorded.exchangeId,
    origin: ex.recorded.origin,
    method: ex.recorded.method,
    livePath: ex.recorded.pathAndQuery,
    status: ex.recorded.status,
    bodyHash: ex.meta.bodySha256 ?? sha256Hex(ex.recorded.responseBody ?? ''),
    contentType: ex.recorded.mediaType ?? null,
    responseHeaders: ex.recorded.responseHeaders ?? null,
    responseBody: ex.recorded.responseBody ?? null,
  })
  return {
    lockfile: {
      advisoryId: lead.cveIds[0] ?? lead.advisoryId,
      packageName: lead.packageName,
      installedVersion: lead.installedVersion,
      fixedVersion: lead.fixedVersion ?? null,
      vulnerableRange: vuln?.matchedRange ?? null,
      lockfilePath,
      isDevOnly: vuln?.dev ?? true,
    },
    config: {
      configStatus:
        lead.matchStrength === 'confirmed_config_match'
          ? 'confirmed_config_match'
          : lead.matchStrength === 'plausible_surface_match'
            ? 'plausible_only'
            : 'not_applicable',
      configFile: cfg?.file ?? lockfilePath,
      matchedSymbolOrDirective: cfg?.detail ?? lead.advisoryTitle,
      expectedRoutePattern: route?.path ?? req.expectedRoutePattern ?? live.recorded.pathAndQuery,
      basePath: res.basePath || null,
      expectedMethod: route && route.method !== 'ANY' ? route.method : null,
    },
    exchange: exchangeOf(live),
    negativeControl: exchangeOf(neg),
    inScopeOrigins: c.inScopeOrigins,
  }
}

function signedUrlInput(
  c: ModernSaasKernelCase,
  req: Extract<ModernSaasParityRequest, { kind: 'signed_url_upload_policy' }>,
  live: CustodyExchange,
): SignedUrlUploadPolicyInput | null {
  const json = responseJsonObject(live)
  if (!json) return null
  const src = c.repoFiles?.[req.handlerFile] ?? ''
  const allowedBuckets = [...src.matchAll(/(?:bucket\(|Bucket:\s*)['"]([^'"]+)['"]/g)].map(
    m => m[1]!,
  )
  const r = live.recorded
  return {
    handler: {
      handlerFile: req.handlerFile,
      handlerSymbol: req.handlerSymbol,
      missingSizeBoundInSource: true,
      allowedBuckets,
    },
    exchange: {
      hostWitness: witness(live),
      signedExchangeId: r.exchangeId,
      status: r.status,
      persona: live.meta.actor,
      personaPrivilege: live.meta.personaPrivilege,
      wireCredentialProvenance: live.meta.wireCredentialProvenance ?? null,
      requestBody: r.requestBody ?? null,
      requestHeaders: reqHeaders(live),
      pathAndQuery: r.pathAndQuery,
      contentType: r.mediaType ?? null,
      responseHeaders: r.responseHeaders ?? null,
      responseJson: json,
      ...mintedBundle(json, live),
    },
    nowMs: c.nowMs,
  }
}

function xffInput(
  req: Extract<ModernSaasParityRequest, { kind: 'xff_ratelimit_bypass' }>,
  pick: (id: string) => CustodyExchange,
): XffRateLimitBypassInput {
  const toXff = (ex: CustodyExchange): XffRateLimitExchange => ({
    hostWitness: witness(ex),
    signedExchangeId: ex.recorded.exchangeId,
    origin: ex.recorded.origin,
    method: ex.recorded.method,
    path: ex.recorded.pathAndQuery,
    status: ex.recorded.status,
    ts: ex.recorded.timestampMs,
    actor: ex.meta.actor,
    credentialFingerprint: ex.meta.credentialFingerprint ?? '',
    requestBodyHash: sha256Hex(ex.recorded.requestBody ?? ''),
    egressIp: ex.meta.egressIp ?? '',
    requestHeaders: reqHeaders(ex),
    responseHeaders: ex.recorded.responseHeaders ?? null,
  })
  return {
    baseline: req.baselineExchangeIds.map(id => toXff(pick(id))),
    spoofed: toXff(pick(req.spoofedExchangeId)),
    spoofedFollowUp: toXff(pick(req.spoofedFollowUpExchangeId)),
    postSpoofControl: toXff(pick(req.postSpoofControlExchangeId)),
  }
}

/** Evaluate one corpus case through the confirmation kernel's `modern_saas` terminal oracle. */
export function evaluateModernSaasKernelCase(c: ModernSaasKernelCase): ModernSaasOracleVerdict {
  const kernel = createKernel({ env: { epochMs: c.nowMs } })
  const pick = (id: string): CustodyExchange => {
    const ex = c.exchanges.get(id)
    if (!ex) throw new Error(`modernSaas parity: cited exchange ${id} was not recorded`)
    return ex
  }
  const req = c.request
  switch (req.kind) {
    case 'sca_corroborated_cve': {
      const live = pick(req.liveExchangeId),
        neg = pick(req.negativeControlExchangeId)
      const input = scaInput(c, req, live, neg)
      if (!input) return rejected('sca_corroborated_cve', 'host_sca_lead_not_found')
      return kernel.evaluateTerminalOracle(factLogOf([live, neg]), {
        kind: 'modern_saas',
        oracle: 'sca_corroborated_cve',
        input,
      }).modernSaasVerdict!
    }
    case 'signed_url_upload_policy': {
      const live = pick(req.liveExchangeId)
      const input = signedUrlInput(c, req, live)
      if (!input) return rejected('signed_url_upload_policy', 'signed_url_missing_response_json')
      return kernel.evaluateTerminalOracle(factLogOf([live]), {
        kind: 'modern_saas',
        oracle: 'signed_url_upload_policy',
        input,
      }).modernSaasVerdict!
    }
    case 'xff_ratelimit_bypass': {
      const input = xffInput(req, pick)
      const all = [
        ...req.baselineExchangeIds,
        req.spoofedExchangeId,
        req.spoofedFollowUpExchangeId,
        req.postSpoofControlExchangeId,
      ].map(pick)
      return kernel.evaluateTerminalOracle(factLogOf(all), {
        kind: 'modern_saas',
        oracle: 'xff_ratelimit_bypass',
        input,
      }).modernSaasVerdict!
    }
  }
}
