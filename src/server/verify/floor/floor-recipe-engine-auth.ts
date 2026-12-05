/**
 * Floor recipe engine — the Cut 3e `auth_protocol_proof` Tier-1 wire-differential decision, split out
 * of `floor-recipe-engine.ts` (which re-exports it as `authProtocolTier1Decision`). The path-pinned
 * privilege-escalation detector stays in the facade and is injected; this module never imports the facade.
 */
import { authDeniedStatus, evaluateUniversalPrimitive } from '../../v8-oracle-families.ts'
import type { HostSignedRecord, UniversalPrimitiveDecision } from '../../v8-oracle-families.ts'
import type { AuthMutation } from '../../../replay-spec.ts'
import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import {
  digestText,
  exchangeRecord,
  tier1HostSigner,
  type Tier1Signer,
} from './floor-recipe-engine-tier1.ts'

/** Input of the auth_protocol_proof Tier-1 decision (control/probe exchanges, token mints, OOB witness). */
export interface AuthProtocolTier1Input {
  control?: {
    exchange: BrokerExchangeResult
    exchangeId: string
    requestText?: string
    requestBody?: string
  }
  probe?: {
    exchange: BrokerExchangeResult
    exchangeId: string
    authMutation?: AuthMutation
    requestText?: string
    requestBody?: string
  }
  origin?: string
  hasTokenMints?: boolean
  mintedTokenValues?: readonly string[]
  oob?: { triggered: boolean; controlTriggered: boolean; token: string }
}

const AUTH_WIRE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-access-token|x-csrf-token|x-(?:hub-|webhook-)?signature(?:-256)?)$/i

const JWT_LITERAL_RE = /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g
function hasBodyMintedTokenDiff(
  cBody: string | undefined,
  pBody: string | undefined,
  minted: readonly string[] | undefined,
): boolean {
  if (!cBody || !pBody || !minted?.length) return false
  if (!minted.some(t => t.length >= 12 && pBody.includes(t) && !cBody.includes(t))) return false
  const strip = (s: string) =>
    minted
      .reduce((acc, t) => (t.length >= 12 ? acc.replaceAll(t, '<TOKEN>') : acc), s)
      .replace(JWT_LITERAL_RE, '<TOKEN>')
  return strip(cBody) === strip(pBody)
}

function authWireFingerprint(
  ex: BrokerExchangeResult,
  authMutation?: AuthMutation,
  bodyTokenDigest?: string,
): string {
  const hdrs = Object.entries(ex.reqHeaders ?? {})
    .filter(([k]) => AUTH_WIRE_HEADER_RE.test(k))
    .sort(([a], [b]) => (a.toLowerCase() < b.toLowerCase() ? -1 : 1))
    .map(([k, v]) => `${k.toLowerCase()}=${v}`)
  const prov = ex.wireCredentialProvenance
  return digestText(
    [
      ...hdrs,
      `mut=${prov?.authMutated === true ? (authMutation?.kind ?? 'mutated') : 'none'}`,
      `caller=${(prov?.callerAuthHeaderNames ?? []).join(',')}`,
      `vault=${(prov?.vaultHeaderNames ?? []).join(',')}`,
      `jar=${(prov?.jarCookieNames ?? []).join(',')}`,
      ...(bodyTokenDigest ? [`bodyTok=${bodyTokenDigest}`] : []),
    ].join('|'),
  )
}

const authRequestText = (ex: BrokerExchangeResult, extra?: string): string =>
  [
    ex.pathAndQuery,
    ...Object.entries(ex.reqHeaders ?? {}).map(([k, v]) => `${k}:${v}`),
    extra ?? '',
  ]
    .join('\n')
    .toLowerCase()
const TOKEN_MINT_KEY_RE =
  /^(?:access_?token|id_?token|session_?token|jwt|bearer_?token|auth_?token)$/i
const TOKEN_MINT_DISQ_RE =
  /^(?:job_?id|export_?id|task_?id|upload_?id|delivery_?id|webhook_?id|signed_?url|presigned_?url|download_?url|url|href|link|location|error|err|errorCode|error_description)$/i
function isTokenMintGrant(
  json: unknown,
  status: number,
  method: string,
  secretMatches?: readonly unknown[],
  minted?: readonly string[],
  reqBody?: string,
): boolean {
  if (
    status !== 200 ||
    !/^(?:POST|PUT)$/i.test(method) ||
    !json ||
    typeof json !== 'object' ||
    Array.isArray(json)
  )
    return false
  const entries = Object.entries(json as Record<string, unknown>)
  if (
    entries.some(
      ([k, v]) =>
        TOKEN_MINT_DISQ_RE.test(k) ||
        ((k === 'ok' ||
          k === 'success' ||
          k === 'valid' ||
          k === 'authenticated' ||
          k === 'active' ||
          k === 'verified') &&
          v === false),
    )
  )
    return false
  return entries.some(([k, v]) => {
    if (!TOKEN_MINT_KEY_RE.test(k) || typeof v !== 'string') return false
    const tv = v.trim()
    if (minted?.includes(tv) || (reqBody && tv.length >= 8 && reqBody.includes(tv))) return false
    return (
      tv.length >= 12 ||
      (/^\[redacted(?::[^\]]+)?\]$/i.test(tv) && (secretMatches?.length ?? 0) > 0)
    )
  })
}

/** Re-sign a host record with its request body (BH4-07: typed GraphQL/RPC denials bind the decoded operation on both arms). */
function withRequestBody(
  signer: Tier1Signer,
  rec: HostSignedRecord,
  requestBody: string | undefined,
): HostSignedRecord {
  if (requestBody === undefined) return rec
  const unsigned: Omit<HostSignedRecord, 'hostSignature'> & { hostSignature?: string } = { ...rec }
  delete unsigned.hostSignature
  return signer.sign({ ...unsigned, requestBody })
}

/**
 * auth_protocol_proof Tier-1 verdict (zero-jq): OOB witness, signature_validity wire diff, access_differential, or request-injected redirect canary.
 * The facade's `authProtocolTier1Decision` injects its path-pinned privilege-escalation detector.
 */
export function authProtocolTier1DecisionWith(
  input: AuthProtocolTier1Input,
  hasAuthPrivilegeEscalation: (cJson: unknown, pJson: unknown) => boolean,
): UniversalPrimitiveDecision {
  const signer = tier1HostSigner(),
    verifySignature = signer.verify
  if (!input.control || !input.probe)
    return {
      primitive: 'access_differential',
      required: true,
      satisfied: false,
      reason: 'missing_control_or_probe_exchange',
    }
  const cEx = input.control.exchange,
    pEx = input.probe.exchange
  const cRec = withRequestBody(
      signer,
      exchangeRecord(signer, input.control.exchangeId, 1, cEx),
      input.control.requestBody,
    ),
    pRec = withRequestBody(
      signer,
      exchangeRecord(signer, input.probe.exchangeId, 2, pEx),
      input.probe.requestBody,
    )
  if (input.oob) {
    const witness = input.oob.triggered
      ? signer.sign({
          id: `${input.probe.exchangeId}:oob`,
          timestampMs: 3,
          status: 200,
          surface: 'webhook',
        })
      : undefined
    return evaluateUniversalPrimitive('oob_and_execution_witness', {
      kind: 'oob_callback',
      trigger: pRec,
      witness: witness as HostSignedRecord,
      hostCanary: input.oob.token,
      observedCanary: input.oob.triggered ? input.oob.token : null,
      control: cRec,
      controlObservedCanary: input.oob.controlTriggered ? input.oob.token : null,
      verifySignature,
    })
  }
  const bodyTokenForged = hasBodyMintedTokenDiff(
    input.control.requestBody,
    input.probe.requestBody,
    input.mintedTokenValues,
  )
  const hasMutation = Boolean(input.probe.authMutation?.kind || input.hasTokenMints)
  const cWire = authWireFingerprint(
    cEx,
    undefined,
    bodyTokenForged ? digestText(input.control.requestBody!) : undefined,
  )
  const pWire = authWireFingerprint(
    pEx,
    input.probe.authMutation,
    bodyTokenForged ? digestText(input.probe.requestBody!) : undefined,
  )
  // BH4-07: typed denial (HTTP 401/403, GraphQL/RPC 200 + UNAUTHENTICATED/FORBIDDEN, REST 3xx login redirect), never a
  // raw status pair; 0-FP holds because the variant must still be a substantive 2xx on the same route and actor.
  if (authDeniedStatus(cRec) !== null) {
    if (!hasMutation)
      return evaluateUniversalPrimitive('access_differential', {
        control: cRec,
        variant: pRec,
        bindRoute: true,
        requireChronology: true,
        verifySignature,
      })
    const res = evaluateUniversalPrimitive('wire_framing_and_cache_differential', {
      property: 'signature_validity',
      control: cRec,
      variant: pRec,
      controlWireValue: cWire,
      variantWireValue: pWire,
      bindActor: true,
      verifySignature,
    })
    return !res.satisfied &&
      res.reason === 'terminal_impact_unproven_intermediate_stub' &&
      (bodyTokenForged || pEx.wireCredentialProvenance?.authMutated === true) &&
      isTokenMintGrant(
        pRec.json,
        pEx.status,
        pEx.method,
        pEx.secretMatches,
        input.mintedTokenValues,
        input.probe.requestBody,
      )
      ? {
          ...res,
          satisfied: true,
          reason: 'wire_differential_token_mint_confirmed',
          evidence: { controlId: cRec.id, variantId: pRec.id },
        }
      : res
  }
  if (pEx.status >= 300 && pEx.status < 400) {
    const loc =
      Object.entries(pEx.respHeaders ?? {})
        .find(([k]) => k.toLowerCase() === 'location')?.[1]
        ?.trim() ?? ''
    let locHost = '',
      targetHost = ''
    try {
      if (/^https?:\/\//i.test(loc) || loc.startsWith('//'))
        locHost = new URL(loc.startsWith('//') ? `https:${loc}` : loc).hostname.toLowerCase()
    } catch {
      /* ignore */
    }
    try {
      if (input.origin || pEx.origin)
        targetHost = new URL(input.origin ?? pEx.origin).hostname.toLowerCase()
    } catch {
      /* ignore */
    }
    if (
      locHost.length >= 8 &&
      locHost !== targetHost &&
      authRequestText(pEx, input.probe.requestText).includes(locHost) &&
      !authRequestText(cEx, input.control.requestText).includes(locHost)
    ) {
      return evaluateUniversalPrimitive('oob_and_execution_witness', {
        kind: 'redirect_canary',
        trigger: pRec,
        witness: pRec,
        hostCanary: locHost,
        observedCanary: null,
        control: cRec,
        verifySignature,
      })
    }
  }
  if (
    cEx.status >= 200 &&
    cEx.status < 300 &&
    pEx.status >= 200 &&
    pEx.status < 300 &&
    hasMutation
  ) {
    if (!signer.verify(cRec) || !signer.verify(pRec))
      return {
        primitive: 'wire_framing_and_cache_differential',
        required: true,
        satisfied: false,
        reason: 'invalid_host_signature',
      }
    if (cRec.route !== pRec.route)
      return {
        primitive: 'wire_framing_and_cache_differential',
        required: true,
        satisfied: false,
        reason: 'control_and_variant_route_mismatch',
      }
    if (!cRec.actorId || cRec.actorId !== pRec.actorId)
      return {
        primitive: 'wire_framing_and_cache_differential',
        required: true,
        satisfied: false,
        reason: 'control_and_variant_actor_mismatch',
      }
    if (cWire === pWire)
      return {
        primitive: 'wire_framing_and_cache_differential',
        required: true,
        satisfied: false,
        reason: 'no_wire_differential_between_control_and_variant',
      }
    if (!hasAuthPrivilegeEscalation(cRec.json, pRec.json))
      return {
        primitive: 'wire_framing_and_cache_differential',
        required: true,
        satisfied: false,
        reason: 'no_privilege_escalation_in_200_response',
      }
    return {
      primitive: 'wire_framing_and_cache_differential',
      subRule: 'signature_validity',
      required: true,
      satisfied: true,
      reason: 'wire_differential_privilege_escalation_confirmed',
      evidence: { controlId: cRec.id, variantId: pRec.id },
    }
  }
  return {
    primitive: hasMutation ? 'wire_framing_and_cache_differential' : 'access_differential',
    required: true,
    satisfied: false,
    reason: pEx.status >= 200 && pEx.status < 300 ? 'control_not_denied' : 'variant_rejected',
  }
}
