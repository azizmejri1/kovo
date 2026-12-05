/**
 * `prove.signed_url_mint` host executor and its transcript / in-prefix ablation helpers (split from
 * `verify-prove-handlers.ts`, which re-exports it unchanged).
 */
import { randomBytes } from 'node:crypto'
import { verifySignedUrlMintPair } from '../../proof-receipt.ts'
import { asRecord, TranscriptStore, type VerifyClaim } from '../../verify-claims.ts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
  type SignedUrlMintVariant,
} from '../../kernel/support/signed-url-mint.ts'
import { computeWorkerVisibleBodyDigest } from '../../kernel/support/structural-diff.ts'
import {
  type ProveHttpExchangeResult,
  type ProveHandlerHost,
  hostAssignedStamp,
  parseJsonSafe,
  normalizeArmTarget,
  proofEntry,
  renderTemplateStrings,
  hasAnyPlaceholder,
  paramMapFromArmArgs,
  checkArmIdentityParity,
} from './verify-prove-handlers-shared.ts'

function transcriptRecordToSignedUrlExchange(
  transcript: TranscriptStore,
  exchangeId: string,
  fallbackOrigin: string,
): SignedUrlMintExchange | null {
  const rec = transcript.get(exchangeId)
  if (!rec?.request) return null
  const rawBody = transcript.body(exchangeId) ?? ''
  const rawReqBody = transcript.requestBody(exchangeId) ?? null
  const parsedResp = parseJsonSafe(rawBody)
  const parsedReq = rawReqBody ? parseJsonSafe(rawReqBody) : undefined
  const reqExt = rec.request as typeof rec.request & {
    wireCredentialProvenance?: SignedUrlMintExchange['wireCredentialProvenance']
  }
  return {
    exchangeId: rec.exchangeId,
    origin: rec.request.origin || fallbackOrigin,
    method: rec.request.method.toUpperCase(),
    pathAndQuery: rec.request.pathAndQuery,
    status: rec.response?.status ?? null,
    actorHandle: rec.request.personaHandle ?? null,
    requestHeaders: rec.request.headers ?? null,
    requestBody: rawReqBody,
    requestJson: parsedReq,
    responseHeaders: rec.response?.headers ?? null,
    responseBody: rawBody,
    responseJson: parsedResp,
    wireCredentialProvenance: reqExt.wireCredentialProvenance ?? null,
    consumedCapabilityId: rec.request.consumedCapabilityId ?? null,
  }
}

function exchangeSummaryFromTranscript(
  host: ProveHandlerHost,
  exchangeId: string,
): ProveHttpExchangeResult | null {
  if (host.exchangeViewFromTranscript) {
    return host.exchangeViewFromTranscript(exchangeId)
  }
  const rec = host.transcript.get(exchangeId)
  if (!rec?.request) return null
  const rawBody = host.transcript.body(exchangeId) ?? ''
  // R4-H-4: Compute response digests strictly from the worker-visible scrubbed body (NEVER raw response digests).
  const { scrubbedBody, bodyBytes, bodySha256 } = computeWorkerVisibleBodyDigest(rawBody, text =>
    host.scrubRecord(text),
  )
  return {
    exchangeId: rec.exchangeId,
    status: rec.response?.status ?? 0,
    method: rec.request.method,
    pathAndQuery: host.scrubRecord(rec.request.pathAndQuery),
    headers: host.scrubRecord(rec.response?.headers ?? {}),
    body: scrubbedBody.slice(0, 512 * 1024),
    bodyPreview: scrubbedBody.slice(0, 512),
    bodyBytes,
    bodySha256,
    durationMs: rec.durationMs,
    personaHandle: rec.request.personaHandle ?? null,
  }
}

function makeInPrefixAblationValue(controlValue: string, nonce: string): string {
  const tag = nonce.replace(/[^A-Za-z0-9]/g, '').slice(0, 6) || 'abl'
  const dotIdx = controlValue.lastIndexOf('.')
  if (
    dotIdx > 0 &&
    dotIdx < controlValue.length - 1 &&
    !controlValue.slice(dotIdx + 1).includes('/')
  ) {
    return `${controlValue.slice(0, dotIdx)}_kovo_${tag}${controlValue.slice(dotIdx)}`
  }
  return `${controlValue || 'item'}_kovo_${tag}`
}

function buildSignedUrlAblationArgs(
  controlArgs: Record<string, unknown>,
  differingParam: string,
  nonce: string,
): Record<string, unknown> | null {
  const ctlParams = paramMapFromArmArgs(controlArgs)
  const ctlVal = ctlParams[differingParam]
  if (ctlVal === undefined) return null
  const ablVal = makeInPrefixAblationValue(ctlVal, nonce)
  if (differingParam.startsWith('body:')) {
    const fieldPath = differingParam.slice(5)
    const rawBody = typeof controlArgs.body === 'string' ? controlArgs.body : ''
    const parsed = parseJsonSafe(rawBody)
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const cloned = JSON.parse(JSON.stringify(parsed)) as Record<string, unknown>
      const parts = fieldPath.split('.')
      let cur: Record<string, unknown> = cloned
      for (let i = 0; i < parts.length - 1; i += 1) {
        const next = cur[parts[i]!]
        if (!next || typeof next !== 'object' || Array.isArray(next)) return null
        cur = next as Record<string, unknown>
      }
      const leaf = parts[parts.length - 1]!
      if (!(leaf in cur)) return null
      cur[leaf] = ablVal
      return { ...controlArgs, body: JSON.stringify(cloned), sessionGroupRole: 'control' }
    }
    if (rawBody.includes('=')) {
      const params = new URLSearchParams(rawBody)
      if (!params.has(fieldPath)) return null
      params.set(fieldPath, ablVal)
      return { ...controlArgs, body: params.toString(), sessionGroupRole: 'control' }
    }
    return { ...controlArgs, body: ablVal, sessionGroupRole: 'control' }
  }
  const pathStr = String(controlArgs.path ?? '/')
  const qIdx = pathStr.indexOf('?')
  if (qIdx < 0) return null
  const params = new URLSearchParams(pathStr.slice(qIdx + 1))
  if (!params.has(differingParam)) return null
  params.set(differingParam, ablVal)
  return {
    ...controlArgs,
    path: `${pathStr.slice(0, qIdx)}?${params.toString()}`,
    sessionGroupRole: 'control',
  }
}

export async function handleProveSignedUrlMint(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  nonce: string,
): Promise<unknown> {
  const session =
    typeof args.session === 'string' && args.session ? args.session : 'signed-url-mint'
  const rawVariant = String(args.variant ?? 'auto')
    .trim()
    .toLowerCase()
  const variant: SignedUrlMintVariant | 'auto' =
    rawVariant === 'key_traversal' || rawVariant === 'unauth_write_mint' ? rawVariant : 'auto'
  const baseRoute = args.route ?? args.url ?? args.path ?? args.pathAndQuery ?? args.endpoint
  const baseOpts: Record<string, unknown> = {
    ...(typeof args.method === 'string' ? { method: args.method } : { method: 'POST' }),
    ...(asRecord(args.headers) ? { headers: args.headers } : {}),
    ...(typeof (args.as ?? args.as_persona ?? args.persona) === 'string'
      ? { persona: args.as ?? args.as_persona ?? args.persona }
      : {}),
  }

  const existingControlId =
    typeof (args.controlExchangeId ?? args.control_exchange_id) === 'string'
      ? String(args.controlExchangeId ?? args.control_exchange_id).trim()
      : ''
  const existingProbeId =
    typeof (args.probeExchangeId ?? args.probe_exchange_id) === 'string'
      ? String(args.probeExchangeId ?? args.probe_exchange_id).trim()
      : ''
  const existingAblationId =
    typeof (args.ablationExchangeId ?? args.ablation_exchange_id) === 'string'
      ? String(args.ablationExchangeId ?? args.ablation_exchange_id).trim()
      : ''

  let control: ProveHttpExchangeResult | null = null
  let probe: ProveHttpExchangeResult | null = null
  let ablation: ProveHttpExchangeResult | null = null

  if (existingControlId && existingProbeId) {
    control = exchangeSummaryFromTranscript(host, existingControlId)
    probe = exchangeSummaryFromTranscript(host, existingProbeId)
    if (existingAblationId) {
      ablation = exchangeSummaryFromTranscript(host, existingAblationId)
    }
    if (!control || !probe) {
      throw new Error(
        'prove.signedUrlMint references an unknown controlExchangeId or probeExchangeId.',
      )
    }
  } else {
    const controlBodyArg = args.controlBody ?? args.control_body
    const probeBodyArg = args.probeBody ?? args.probe_body
    const ablationBodyArg = args.ablationBody ?? args.ablation_body
    const rawControl: unknown =
      args.control ??
      (baseRoute && controlBodyArg !== undefined
        ? { target: baseRoute, options: { ...baseOpts, body: controlBodyArg } }
        : undefined)
    let rawProbe: unknown =
      args.probe ??
      args.variantRequest ??
      (baseRoute && probeBodyArg !== undefined
        ? { target: baseRoute, options: { ...baseOpts, body: probeBodyArg } }
        : undefined)
    const rawAblation: unknown =
      args.ablation ??
      (baseRoute && ablationBodyArg !== undefined
        ? { target: baseRoute, options: { ...baseOpts, body: ablationBodyArg } }
        : undefined)
    if (!rawControl || !rawProbe) {
      throw new Error(
        'prove_signed_url_mint requires `control` and `probe` (or `route` with `controlBody` and `probeBody`, or `controlExchangeId` and `probeExchangeId`).',
      )
    }
    const traversalPlaceholders = ['{{signedUrlTraversal}}', '{{traversalKey}}']
    if (hasAnyPlaceholder(rawProbe, traversalPlaceholders)) {
      const mintedTrav = `../kovo-trav-${randomBytes(4).toString('hex')}.json`
      rawProbe = renderTemplateStrings(rawProbe, {
        '{{signedUrlTraversal}}': mintedTrav,
        '{{traversalKey}}': mintedTrav,
      })
    }
    const controlArgs = normalizeArmTarget(host.defaultOrigin, rawControl, {
      ...(typeof baseOpts.method === 'string' &&
      !(asRecord(rawControl)?.method || asRecord(asRecord(rawControl)?.options)?.method)
        ? { method: baseOpts.method }
        : {}),
      sessionGroupRole: 'control',
      session,
    })
    const probeArgs = normalizeArmTarget(host.defaultOrigin, rawProbe, {
      ...(typeof baseOpts.method === 'string' &&
      !(asRecord(rawProbe)?.method || asRecord(asRecord(rawProbe)?.options)?.method)
        ? { method: baseOpts.method }
        : {}),
      sessionGroupRole: 'probe',
      session,
    })
    control = await host.runHttpExchange(controlArgs, nonce, hostAssignedStamp('control'))
    probe = await host.runHttpExchange(probeArgs, nonce, hostAssignedStamp('probe'))
    if (rawAblation) {
      const ablationArgs = normalizeArmTarget(host.defaultOrigin, rawAblation, {
        ...(typeof baseOpts.method === 'string' &&
        !(asRecord(rawAblation)?.method || asRecord(asRecord(rawAblation)?.options)?.method)
          ? { method: baseOpts.method }
          : {}),
        sessionGroupRole: 'control',
        session,
      })
      ablation = await host.runHttpExchange(ablationArgs, nonce, hostAssignedStamp('control'))
    } else if (control.status >= 200 && control.status < 300 && variant !== 'unauth_write_mint') {
      const armParity = checkArmIdentityParity(host.defaultOrigin, controlArgs, probeArgs)
      if (armParity.ok) {
        const autoAblArgs = buildSignedUrlAblationArgs(controlArgs, armParity.differingParam, nonce)
        if (autoAblArgs) {
          try {
            ablation = await host.runHttpExchange(autoAblArgs, nonce, hostAssignedStamp('control'))
          } catch {
            ablation = null
          }
        }
      }
    }
  }

  const hostControl = transcriptRecordToSignedUrlExchange(
    host.transcript,
    control.exchangeId,
    host.defaultOrigin ?? '',
  )
  const hostProbe = transcriptRecordToSignedUrlExchange(
    host.transcript,
    probe.exchangeId,
    host.defaultOrigin ?? '',
  )
  const hostAblation = ablation
    ? transcriptRecordToSignedUrlExchange(
        host.transcript,
        ablation.exchangeId,
        host.defaultOrigin ?? '',
      )
    : null
  if (!hostControl || !hostProbe) {
    throw new Error(
      'prove.signedUrlMint could not read host-signed control/probe records from the transcript.',
    )
  }

  // R4-C-6: Delegate to the shared hardened kernel primitive (`verifySignedUrlMintPair`) and
  // enforce variant + in-prefix ablation arm checks via `assessSignedUrlMintDifferential`.
  const kernelCheck = verifySignedUrlMintPair({
    control: hostControl,
    probe: hostProbe,
  })
  const detailed = assessSignedUrlMintDifferential({
    control: hostControl,
    probe: hostProbe,
    ...(hostAblation ? { ablation: hostAblation } : {}),
    variant,
  })
  const confirmed = kernelCheck.confirmed && detailed.confirmed
  const rejectedBy = confirmed
    ? null
    : !kernelCheck.confirmed
      ? (kernelCheck.rejectedBy ?? 'signed_url_mint')
      : (detailed.rejectedBy ?? 'signed_url_mint')
  const missingEvidence = confirmed
    ? []
    : !kernelCheck.confirmed
      ? kernelCheck.missingEvidence
      : detailed.missingEvidence
  const reason = confirmed
    ? detailed.reason
    : !kernelCheck.confirmed
      ? kernelCheck.reason
      : detailed.reason
  const evidence: Record<string, unknown> = {
    ...(confirmed
      ? detailed.evidence
      : !kernelCheck.confirmed
        ? kernelCheck.evidence
        : detailed.evidence),
    ...(ablation ? { ablationExchangeId: ablation.exchangeId } : {}),
  }

  const chainId = `signed_url_mint:${detailed.variant ?? (variant === 'auto' ? 'unverified' : variant)}`
  const cwe = detailed.variant === 'unauth_write_mint' ? 'CWE-306' : 'CWE-22'
  const exchangeIds = [control.exchangeId, probe.exchangeId]
  // R4-C-6 / R3-05 review: stamp `fresh_clean_replay` ONLY when host attests cleanSession=true on both arms; else fail closed to `one_shot_transcript`.
  const hostClean = (id: string) => host.exchangeCleanSession?.(id) === true
  const replayMode: 'fresh_clean_replay' | 'one_shot_transcript' =
    hostClean(control.exchangeId) && hostClean(probe.exchangeId)
      ? 'fresh_clean_replay'
      : 'one_shot_transcript'
  const recorded = host.transcript.recordCompositeVerification({
    chainId,
    terminalVulnClass: 'signed_url_mint',
    replayMode,
    hopCount: 1,
    confirmed,
    verifiedEdgeCount: confirmed ? 1 : 0,
    reason,
    rejectedBy,
    missingEvidence,
    exchangeIds,
    terminalExchangeId: probe.exchangeId,
    route: probe.pathAndQuery,
  })
  const claim: Extract<VerifyClaim, { kind: 'composite_receipt' }> = {
    kind: 'composite_receipt',
    verificationId: recorded.verificationId,
    chainId,
    terminalVulnClass: 'signed_url_mint',
    cwe,
    route: probe.pathAndQuery,
    exchangeIds,
    terminalExchangeId: probe.exchangeId,
    replayMode,
    hopCount: 1,
    ...(typeof args.message === 'string' && args.message ? { message: args.message } : {}),
    ...(!confirmed
      ? {
          rejectedBy: rejectedBy ?? 'signed_url_mint',
          missingEvidence,
          reason,
        }
      : {}),
  }

  return host.scrubRecord({
    ok: confirmed,
    confirmed,
    variant: confirmed ? detailed.variant : null,
    provider: confirmed ? detailed.provider : null,
    endpoint: probe.pathAndQuery,
    control,
    probe,
    ...(ablation ? { ablation } : {}),
    claim,
    claims: [claim],
    evidence,
    reason,
    rejectedBy,
    missingEvidence,
    transcriptSummary: [
      proofEntry('control', control),
      proofEntry('probe', probe),
      ...(ablation ? [proofEntry('control', ablation, 'in_prefix_ablation')] : []),
    ],
  })
}
