/**
 * Finding-identity helpers for inline verification (split from `exec-verify.ts`, which re-exports the
 * public surface): replay outcome status, verified-receipt CWE/severity binding, and agent-proof /
 * async-OOB attribution templates.
 */
import type { Finding, VerificationTier } from '../../../domain.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import {
  attributionFromTaxonomy,
  cweFamilyFromTaxonomy,
  type TaxonomyCategory,
} from '../../../vuln-taxonomy.ts'
import { computeFindingFingerprint, normalizeCwe } from '../../core/dedup/finding-fingerprint.ts'
import { CWE_TO_RECEIPT_CLASS, SEVERITY_BY_CLASS } from '../floor/floor-recipe-engine.ts'
import { alignClaimClass } from '../../oracle-invariants.ts'
import { evaluateProofPromotion } from '../../oracle-spec.ts'
import type { ProofReceipt, ReceiptVerification } from '../../proof-receipt.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import type { verifyReplaySpec } from '../replay/replay-verifier.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { Run } from '../../store.ts'
import { calibratedConfirmedSeverity, confirmedCvssOf } from '../confirmed-finding-copy.ts'

function alignFindingForEvidence(
  finding: Finding,
  replay: { evidencePayload?: Record<string, unknown> | null },
): Finding {
  const payload = replay.evidencePayload
  const evidenceClass =
    payload && typeof payload.evidenceClass === 'string' ? payload.evidenceClass : null
  const label = alignClaimClass(
    { cwe: finding.cwe ?? null, category: finding.category ?? null },
    evidenceClass,
  )
  if (!label) return finding
  return { ...finding, cwe: label.cwe, category: label.category }
}

export function buildTier3VerifyGateReq(
  spec: Extract<DeclarativeReplaySpec, { kind: 'rce_proof' }>,
  label: string,
) {
  return {
    origin: spec.probeStep.request.origin,
    method: spec.probeStep.request.method,
    pathAndQuery: spec.probeStep.request.pathAndQuery,
    personaHandle: spec.probeStep.request.persona ?? null,
    rationale: `[rce_proof:${spec.proofMode}] ${label} for "${spec.title}"`,
    requestPreview: JSON.stringify(
      { proofMode: spec.proofMode, controlStep: spec.controlStep, probeStep: spec.probeStep },
      null,
      2,
    ),
    bodyPreview:
      spec.probeStep.request.textBody ??
      (spec.probeStep.request.jsonBody !== undefined
        ? JSON.stringify(spec.probeStep.request.jsonBody)
        : null),
    hasMultipart: false,
    isRceProof: true,
  }
}

export type ReplayVerificationResult = Awaited<ReturnType<typeof verifyReplaySpec>>

/**
 * Returns true when this run has live runtime verification available (`kovo_verify` supported by
 * the active worker backend AND the run is NOT an offline / static-repo-only Tier 0 or `prepared`
 * audit). On live-target runtime runs, static AST pattern matches cannot distinguish hardened/decoy
 * controls from runtime-exploitable vulnerabilities and must be recorded as `code_audit_suspect`
 * facts + proved with `kovo_verify` rather than persisted as findings.
 */
export function isLiveRuntimeVerificationRun(
  run: Pick<Run, 'capabilityTier' | 'sourceMode'>,
  supportsVerifyScript: boolean,
): boolean {
  return supportsVerifyScript && run.capabilityTier > 0 && run.sourceMode !== 'prepared'
}

export interface InlineDeferredFindingCandidate {
  assetId: string
  finding: Finding
  sourceOrigins: string[]
  validFactIds: string[]
}

/** D2: needs_review note when a replay's confirmed ProofReceipt class has no canonical taxonomy entry. */
export function replayUnclassifiedConfirmationNote(
  replay: Pick<ReplayVerificationResult, 'receipt'>,
): string | null {
  const decision = replay.receipt?.verification.confirmed
    ? evaluateProofPromotion({ receiptClass: replay.receipt.receipt.vulnClass })
    : null
  return decision?.status === 'needs_review' ? decision.note : null
}

export function deriveReplayOutcomeStatus(
  spec: DeclarativeReplaySpec,
  replay: ReplayVerificationResult,
) {
  const staticSpec = spec.kind === 'static_ast_proof' ? spec : null
  const isStaticAst = staticSpec !== null
  const rawVerdict = replay.verdict as Finding['status']
  const finalStatus: Finding['status'] = isStaticAst
    ? rawVerdict === 'confirmed' || rawVerdict === 'static_verified'
      ? 'static_verified'
      : rawVerdict
    : rawVerdict === 'confirmed' && replayUnclassifiedConfirmationNote(replay)
      ? 'needs_review'
      : rawVerdict
  const verificationTier: VerificationTier | undefined =
    finalStatus === 'static_verified'
      ? 'static_verified'
      : finalStatus === 'confirmed'
        ? 'runtime_confirmed'
        : undefined
  return { staticSpec, isStaticAst, finalStatus, verificationTier }
}

export function extractSpecEndpointAndMethod(
  spec: DeclarativeReplaySpec,
  replay: Pick<ReplayVerificationResult, 'receipt' | 'exchanges'>,
): { endpoint: string | null; method: string | null } {
  const receiptTarget = replay.receipt?.receipt.target
  if (receiptTarget?.pathAndQuery) {
    return {
      endpoint: receiptTarget.pathAndQuery,
      method: receiptTarget.method ? receiptTarget.method.toUpperCase() : null,
    }
  }
  if (spec.kind === 'http_chain') {
    const probe = spec.steps.find(s => s.role === 'probe') ?? spec.steps[spec.steps.length - 1]
    if (probe) {
      return {
        endpoint: probe.request.pathAndQuery,
        method: probe.request.method.toUpperCase(),
      }
    }
  } else if (spec.kind === 'rce_proof') {
    return {
      endpoint: spec.probeStep.request.pathAndQuery,
      method: spec.probeStep.request.method.toUpperCase(),
    }
  } else if (spec.kind === 'cache_differential') {
    const probeReq = spec as {
      probeRequest?: { pathAndQuery?: string; method?: string }
      pathAndQuery?: string
      method?: string
    }
    const path = probeReq.probeRequest?.pathAndQuery ?? probeReq.pathAndQuery ?? null
    const method = probeReq.probeRequest?.method ?? probeReq.method ?? null
    if (path) return { endpoint: path, method: method ? method.toUpperCase() : null }
  } else if (spec.kind === 'auth_protocol_proof') {
    const authSpec = spec as {
      steps?: Array<{ role?: string; request?: { pathAndQuery?: string; method?: string } }>
      targetPath?: string
      pathAndQuery?: string
    }
    const probeStep =
      authSpec.steps?.find(s => s.role === 'probe') ?? authSpec.steps?.[authSpec.steps.length - 1]
    const path =
      probeStep?.request?.pathAndQuery ?? authSpec.targetPath ?? authSpec.pathAndQuery ?? null
    const method = probeStep?.request?.method ?? null
    if (path) return { endpoint: path, method: method ? method.toUpperCase() : null }
  } else if (spec.kind === 'static_ast_proof') {
    return {
      endpoint: `${spec.repo}/${spec.file}:${spec.startLine}`,
      method: null,
    }
  }
  const ex = replay.exchanges[replay.exchanges.length - 1]
  if (ex) {
    return {
      endpoint: ex.pathAndQuery,
      method: ex.method.toUpperCase(),
    }
  }
  return { endpoint: null, method: null }
}

/**
 * R2-H-14 / H-18 / R3-11: Canonical CWE + accepted CWE family for a verified ProofReceipt
 * `vulnClass`, derived directly from `src/vuln-taxonomy.ts`. Confirmed finding CWE/category must
 * bind to the verified receipt class rather than arbitrary model-declared `spec.cwe`; unknown
 * receipt classes map visibly to `'unclassified'` instead of silently falling through to `CWE-200`.
 */
export function cweFamilyForReceiptClass(vulnClass: string): {
  cwe: string
  family: readonly string[]
  category: TaxonomyCategory
  unclassified: boolean
} {
  return cweFamilyFromTaxonomy(vulnClass)
}

const SEVERITY_BY_EXTRA_CLASS: Readonly<Record<string, Finding['severity']>> = {
  command_injection: 'critical',
  cmdi: 'critical',
  rce: 'critical',
  race: 'critical',
  race_condition: 'critical',
  double_spend: 'critical',
  auth_bypass: 'high',
  jwt: 'high',
  jwt_forgery: 'high',
  token_forgery: 'high',
  path_traversal: 'high',
  directory_traversal: 'high',
  lfi: 'high',
  ssti: 'high',
  template_injection: 'high',
  nosqli: 'high',
  nosql_injection: 'high',
  redirect: 'medium',
}

const SEVERITY_BY_EXTRA_CWE: Readonly<Record<number, Finding['severity']>> = {
  77: 'critical',
  78: 'critical',
  362: 'critical',
  367: 'critical',
  22: 'high',
  23: 'high',
  73: 'high',
  94: 'high',
  1336: 'high',
}

function lookupSeverityBand(rawKey: string | null | undefined): Finding['severity'] | null {
  if (!rawKey) return null
  const norm = rawKey
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
  if (!norm) return null
  if (Object.prototype.hasOwnProperty.call(SEVERITY_BY_CLASS, norm)) {
    return SEVERITY_BY_CLASS[norm]!
  }
  if (Object.prototype.hasOwnProperty.call(SEVERITY_BY_EXTRA_CLASS, norm)) {
    return SEVERITY_BY_EXTRA_CLASS[norm]!
  }
  return null
}

/**
 * Deterministic PRE-confirmation ranking band from a receipt class, evidence class, normalized CWE,
 * or category (swarm impact ranking). Never a confirmed-finding severity writer: confirmed severity
 * is the CVSS v3.1 calibration of `FindingSink.confirm` / `confirmedCvssOf`.
 */
export function deriveSeverityBandForClass(input: {
  receiptVulnClass?: string | null
  evidenceClass?: string | null
  cwe?: string | null
  category?: string | null
  fallback?: Finding['severity']
}): Finding['severity'] {
  const fromReceipt = lookupSeverityBand(input.receiptVulnClass)
  if (fromReceipt) return fromReceipt
  const fromEvidence = lookupSeverityBand(input.evidenceClass)
  if (fromEvidence) return fromEvidence
  const cweMatch = /^CWE-([1-9]\d*)$/i.exec((input.cwe ?? '').trim())
  if (cweMatch) {
    const cweNum = Number(cweMatch[1])
    if (Object.prototype.hasOwnProperty.call(SEVERITY_BY_EXTRA_CWE, cweNum)) {
      return SEVERITY_BY_EXTRA_CWE[cweNum]!
    }
    const receiptClass = Object.prototype.hasOwnProperty.call(CWE_TO_RECEIPT_CLASS, cweNum)
      ? CWE_TO_RECEIPT_CLASS[cweNum]!
      : null
    const fromCweClass = lookupSeverityBand(receiptClass)
    if (fromCweClass) return fromCweClass
  }
  const fromCategory = lookupSeverityBand(input.category)
  if (fromCategory) return fromCategory
  return input.fallback ?? 'high'
}

/**
 * H-18 / R2-H-14: Bind a confirmed/static_verified finding's identity (`cwe`, `category`, `origin`,
 * `title`, `severity`, and `fingerprintHash` derived from endpoint/method) strictly to the
 * confirming receipt class and spec so a stale or mislabelled spec can never persist a mismatched
 * CWE/origin/endpoint or path-dependent severity.
 */
export function bindConfirmedFindingIdentity(
  existingFinding: Finding,
  spec: DeclarativeReplaySpec,
  replay: ReplayVerificationResult,
  secretsList: readonly NamedSecret[] = [],
): Finding {
  const aligned = alignFindingForEvidence(existingFinding, replay)
  const payload = replay.evidencePayload
  const evidenceClass =
    payload && typeof payload.evidenceClass === 'string' ? payload.evidenceClass : null
  const evidenceAligned = alignClaimClass({ cwe: spec.cwe, category: spec.category }, evidenceClass)
  const confirmedReceipt = replay.receipt?.verification.confirmed ? replay.receipt.receipt : null
  const receiptFamily = confirmedReceipt?.vulnClass
    ? cweFamilyForReceiptClass(confirmedReceipt.vulnClass)
    : null
  const specCwe = spec.cwe ? normalizeCwe(spec.cwe) : null
  const boundOrigin = confirmedReceipt?.target.origin ?? spec.origin
  // R2-H-14 / H-18: When a confirmed ProofReceipt exists, strictly enforce its CWE family.
  // Keep spec.cwe only when it falls within the proven receipt class family; otherwise override
  // with the receipt's canonical CWE and category so model labels cannot relabel the proven class.
  let boundCwe: string | undefined
  let boundCategory: Finding['category']
  if (receiptFamily) {
    if (receiptFamily.unclassified) {
      // R3-11: Unknown receipt classes stay visible as 'unclassified' rather than silently
      // falling through to CWE-200 / misconfig-exposure or dropping the confirmed finding.
      boundCwe = receiptFamily.cwe
      boundCategory = receiptFamily.category
    } else {
      const specMatchesReceiptFamily = Boolean(specCwe && receiptFamily.family.includes(specCwe))
      const evidenceMatchesReceiptFamily = Boolean(
        evidenceAligned?.cwe && receiptFamily.family.includes(normalizeCwe(evidenceAligned.cwe)),
      )
      if (evidenceMatchesReceiptFamily && evidenceAligned) {
        boundCwe = normalizeCwe(evidenceAligned.cwe)
        boundCategory = evidenceAligned.category
      } else if (specMatchesReceiptFamily && specCwe) {
        boundCwe = specCwe
        boundCategory = spec.category ?? receiptFamily.category
      } else {
        boundCwe = receiptFamily.cwe
        boundCategory = receiptFamily.category
      }
    }
  } else {
    boundCwe = evidenceAligned?.cwe ?? specCwe ?? aligned.cwe
    boundCategory = evidenceAligned?.category ?? spec.category ?? aligned.category
  }
  const boundTitle = redact(spec.title, secretsList).slice(0, 200) || aligned.title
  const { endpoint, method } = extractSpecEndpointAndMethod(spec, replay)
  // C27: replay confirmations persist outside `FindingSink`, so they bind the SAME deterministic CVSS v3.1 calibration
  // (verified receipt class, else the evidence / bound class); an unmapped class keeps the existing band uncalibrated.
  const cvss = confirmedCvssOf({
    vulnClass: confirmedReceipt?.vulnClass ?? evidenceClass ?? boundCategory ?? '',
    ...(method ? { method } : {}),
    ...(confirmedReceipt && replay.receipt
      ? { receipt: serializeProofReceiptRow(replay.receipt) }
      : {}),
    hostCustody: false,
  })
  const computedFp = endpoint
    ? computeFindingFingerprint({
        origin: boundOrigin,
        ...(boundCwe !== undefined ? { cwe: boundCwe } : {}),
        category: boundCategory,
        endpoint,
        method,
      })
    : null
  return {
    ...aligned,
    origin: boundOrigin,
    ...(boundCwe !== undefined ? { cwe: boundCwe } : {}),
    category: boundCategory,
    severity: cvss?.severity ?? aligned.severity,
    ...(cvss
      ? { cvssScore: cvss.score, cvssVector: cvss.vector, cvssComponents: cvss.components }
      : {}),
    title: boundTitle,
    ...(computedFp ? { fingerprintHash: computedFp.hash } : {}),
  }
}

/**
 * Confirmation attribution for an agent script proof: reporting vocabulary derived directly from
 * `src/vuln-taxonomy.ts` (`R3-11`). Only labels/CWE/copy — never a verification input. Unknown
 * classes map visibly to `'unclassified'` instead of silently reporting `CWE-200`.
 */
export function agentProofAttribution(vulnClass: string): {
  label: string
  cwe: string
  category: TaxonomyCategory
  unclassified: boolean
  impact: string
  remediation: string
} {
  return attributionFromTaxonomy(vulnClass)
}

/** v6 Phase 1: map a deterministic probe class to the specialist category it best belongs to. */
/**
 * Classify a probe-minted canary purpose (`engine:ssrf:<param> (origin)`, `ssrf:<param>:http
 * (origin)`, `xxe:general_entity (origin)`). Anything else (JWT/JKU, template, auth canaries) is
 * not an async-injection proof and must not be converted into a finding.
 */
export function probeCanaryClass(
  purpose: string,
): { vulnClass: 'ssrf' | 'xxe'; origin: string; param: string | null } | null {
  const origin = /\(([^()]+)\)\s*$/.exec(purpose)?.[1]?.trim()
  if (!origin) return null
  const match = /^(?:engine:)?(ssrf|xxe)(?::([^()\s]+))?/.exec(purpose)
  if (!match) return null
  const vulnClass = match[1] as 'ssrf' | 'xxe'
  const segment = match[2] ?? ''
  const variant = new Set([
    'http',
    'dns',
    'header',
    'custom',
    'general_entity',
    'param_entity',
    'svg_dtd',
    'prove_oob',
  ])
  const param =
    vulnClass === 'ssrf' && segment && !variant.has(segment)
      ? (segment.split(':')[0] ?? null)
      : null
  return { vulnClass, origin, param: param || null }
}

export function receiptFindingTemplate(
  vulnClass: 'ssrf' | 'xxe',
  origin: string,
  param: string | null,
) {
  const host = (() => {
    try {
      return new URL(origin).hostname
    } catch {
      return origin
    }
  })()
  if (vulnClass === 'ssrf') {
    return {
      title: `Asynchronous server-side request forgery on ${host}${param ? ` (${param})` : ''}`,
      severity: calibratedConfirmedSeverity({ vulnClass, hostCustody: false }),
      cwe: 'CWE-918',
      // `Finding.category` is the grader's vulnClass key. A generic OWASP bucket
      // (`ssrf-redirects`) would be scored as an unmatched FP despite the confirmed receipt.
      category: 'ssrf' as const,
      /** Coverage closure keeps the report's OWASP taxonomy. */
      coverageCategory: 'ssrf-redirects' as const,
      impact:
        'A server-side fetch of an attacker-controlled URL completes after the HTTP response, so synchronous SSRF filtering and response-time evidence miss it.',
      remediation:
        'Resolve and allowlist outbound destinations against a strict scheme/host policy, block metadata and loopback ranges, and perform the fetch inside the request scope so failures are observable.',
      recheck:
        'Re-inject the same canary URL and confirm no callback is delivered to the Kovo relay after the response.',
    }
  }
  return {
    title: `Asynchronous XML external entity fetch on ${host}`,
    severity: calibratedConfirmedSeverity({ vulnClass, hostCustody: false }),
    cwe: 'CWE-611',
    // Canonical vulnClass key (not the generic `injection-input` bucket).
    category: 'xxe' as const,
    coverageCategory: 'injection-input' as const,
    impact:
      'An external entity is resolved by a background worker after the upload/preview response, enabling internal file or HTTP exfiltration.',
    remediation:
      'Disable DTD and external entity resolution in the XML parser and process imports synchronously with a non-network resolver.',
    recheck:
      'Re-submit the same DOCTYPE entity document and confirm the collector receives no request after the response.',
  }
}

export function serializeProofReceiptRow(pair: {
  receipt: ProofReceipt
  verification: ReceiptVerification
}): ReplayProofReceiptRow {
  const { receipt, verification } = pair
  return {
    receipt: {
      vulnClass: receipt.vulnClass,
      target: {
        origin: receipt.target.origin,
        ...(receipt.target.method !== undefined ? { method: receipt.target.method } : {}),
        ...(receipt.target.pathAndQuery !== undefined
          ? { pathAndQuery: receipt.target.pathAndQuery }
          : {}),
        ...(receipt.target.param !== undefined ? { param: receipt.target.param } : {}),
      },
      exchangeIds: receipt.exchangeIds,
      oobEventIds: receipt.oobEventIds,
      browserTraceIds: receipt.browserTraceIds,
      claimedDelta: receipt.claimedDelta,
      ...(receipt.oracleEvents ? { oracleEvents: receipt.oracleEvents } : {}),
      ...(receipt.requiredRole ? { requiredRole: receipt.requiredRole } : {}),
      ...(receipt.resourceTenant ? { resourceTenant: receipt.resourceTenant } : {}),
      ...(receipt.expectControlDenied !== undefined
        ? { expectControlDenied: receipt.expectControlDenied }
        : {}),
      ...(receipt.proofPatterns ? { proofPatterns: receipt.proofPatterns } : {}),
    } satisfies ReplayProofReceiptRow['receipt'],
    verification: {
      confirmed: verification.confirmed,
      vulnClass: verification.vulnClass,
      rule: verification.rule,
      reason: verification.reason,
      observed: verification.observed,
      expected: verification.expected,
    },
  }
}
