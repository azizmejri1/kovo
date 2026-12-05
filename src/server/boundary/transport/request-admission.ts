/**
 * Single Canonical RequestAdmissionEngine (Option 2 — Move 3).
 *
 * Pure, stateless (except optional pluggable grant/budget/rate-limit/kill-switch lookup interfaces)
 * admission authority shared by BOTH `RequestBroker` (`broker.ts`) and `VerifyRpcServer`
 * (`verify-rpc.ts`). Consolidates:
 *   a. Target origin/scope + explicit denylist + destructive payload / header checks;
 *   b. Method + GraphQL + JSON-RPC mutation/destructive classification (strict parser from H-3,
 *      never regex-only);
 *   c. Tier (`offline` / `passive` / `supervised` / `autonomous`) + approval policy + `Grant` /
 *      `sandboxWriteAllowlist` / durable lease matching (including H-4 per-target batch validation);
 *   d. Request budget & rate-limit admission hooks.
 */
import type { ApprovalPolicy, ApprovedEndpointPattern, CapabilityTier } from '../../../domain.ts'
import { containsDestructivePayload } from '../../../replay-spec.ts'
import type { LeaseMatchContext } from '../../approval-pattern.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { RequestAdmissionAdmitBase } from './request-admission-admit.ts'
import type { RequestAdmitHost } from './request-admission-admit-stages.ts'
import {
  classifyRequestMutationWith,
  inspectJsonRpcPayloadWith,
} from './request-admission-mutation.ts'
import type {
  AdmissionDecision,
  AdmissionRequest,
  AdmissionTier,
  JsonRpcInspection,
  RequestMutationClassification,
  RequestMutationHost,
} from './request-admission-types.ts'
import type { StateChangeApprovalContext } from './approval-judge.ts'

export type {
  AdmissionBudgetContext,
  AdmissionDecision,
  AdmissionExplicitDenylist,
  AdmissionHookResult,
  AdmissionOutcome,
  AdmissionRateLimitContext,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
  AdmissionScopeHopValidator,
  AdmissionTier,
  BatchAdmissionDecision,
  BrokerAuthMutation,
  GrantApprovalContext,
  GrantApprovalDegradation,
  JsonRpcInspection,
  RequestAdmissionEngineOptions,
  RequestMutationClassification,
  RequestMutationKind,
  SyntheticAuthMutation,
  ValidateCallerHeadersOptions,
} from './request-admission-types.ts'
export {
  FORBIDDEN_CALLER_HEADERS,
  SYNTHETIC_INVALID_API_KEY_PREFIX,
  SYNTHETIC_INVALID_BEARER_PREFIX,
  SYNTHETIC_INVALID_BEARER_SENTINEL,
  extractBearerTokenDigest,
  isSelfMintedBearer,
  isSyntheticAuthMutation,
  isSyntheticInvalidBearerHeader,
  isValidHttpToken,
  isValidWebsocketSubprotocol,
  resolveSyntheticApiKeyHeaderName,
  validateCallerHeaders,
} from './request-admission-headers.ts'
export {
  admissionTierToCapabilityTier,
  capabilityTierToAdmissionTier,
  isDurableRouteLeaseEligible,
  isLocalLabEnabled,
  isOriginInGrantScope,
  isPortAllowed,
  isSafeAdmissionUrl,
  matchesSandboxWriteAllowlist,
  operatorApprovedPorts,
  resolveGrantApprovalContext,
} from './request-admission-scope.ts'

// Facade-resident by design (path-keyed ratchets): `admit` (size baseline; a thin method over the staged
// `RequestAdmissionAdmitBase.admitWith` pipeline), `AdmissionGrant` (security-optional baseline),
// `hasDestructiveContent` / `validateStrictJsonValue` (clone baseline) and their DoS bounds. Sub-modules reach them
// only via `RequestMutationHost`, `RequestAdmitHost`, and the abstract `RequestAdmissionEngineBase.hasDestructiveContent`.
export const MAX_ADMISSION_PATH_LENGTH = 8192
const MAX_JSONRPC_CLASSIFICATION_CHARS = 64 * 1024
const MAX_JSON_NESTING_DEPTH = 32

/** Structural subset of `Grant` required for pure admission evaluation (no circular imports). */
export interface AdmissionGrant {
  origin?: string
  tier?: CapabilityTier | AdmissionTier
  maxRpsPerOrigin?: number
  getMaxRpsPerOrigin?: () => number
  allowLocalLab?: boolean
  sandboxWriteAllowlist?: readonly ApprovedEndpointPattern[]
  allowedPorts?: readonly number[]
  /** H-3: Host-confirmed GraphQL endpoints for read-only GraphQL exceptions. */
  confirmedGraphqlEndpoints?: readonly string[]
  canRead: (origin: string) => boolean
  scopePolicy?: ScopePolicy
  approvalPolicy?: ApprovalPolicy
  tenantId?: string
  storage?: unknown
  approvalLeases?: (
    origin: string,
    method: string,
    pathAndQuery: string,
    personaHandle?: string | null,
    context?: LeaseMatchContext,
  ) => boolean
  isStateChangeApproved?: (
    origin: string,
    method: string,
    pathAndQuery: string,
    context?: StateChangeApprovalContext,
  ) => boolean
}

export function hasDestructiveContent(text: string): boolean {
  if (containsDestructivePayload(text)) return true
  try {
    const decoded = decodeURIComponent(text.replaceAll('+', ' '))
    if (decoded !== text && containsDestructivePayload(decoded)) return true
  } catch {
    const plusDecoded = text.replaceAll('+', ' ')
    if (plusDecoded !== text && containsDestructivePayload(plusDecoded)) return true
  }
  return false
}

// ---------------------------------------------------------------------------
// Strict RFC 8259 JSON-RPC & Mutation Classifier (H-3 parity, never regex-only)
// ---------------------------------------------------------------------------

/**
 * Strict RFC 8259 JSON validator for object or array payloads:
 *  - rejects duplicate keys at every object depth,
 *  - rejects case-insensitive duplicate keys and backslash-escaped keys at envelope depth,
 *  - enforces bounded nesting depth and rejects trailing bytes.
 */
function validateStrictJsonValue(raw: string): boolean {
  const text = raw.trim()
  if (!text || text.length > MAX_JSONRPC_CLASSIFICATION_CHARS) return false
  let i = 0
  const n = text.length

  const skipWs = () => {
    while (i < n) {
      const c = text.charCodeAt(i)
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i += 1
      else break
    }
  }

  const parseString = (): { value: string; hasEscape: boolean } | undefined => {
    if (text[i] !== '"') return undefined
    const start = i
    i += 1
    let hasEscape = false
    while (i < n) {
      const ch = text[i]!
      const code = text.charCodeAt(i)
      if (code < 0x20) return undefined
      if (ch === '\\') {
        hasEscape = true
        i += 1
        if (i >= n) return undefined
        const esc = text[i]!
        if (esc === 'u') {
          if (i + 4 >= n) return undefined
          for (let k = 1; k <= 4; k += 1) {
            if (!/[0-9a-fA-F]/.test(text[i + k]!)) return undefined
          }
          i += 5
        } else if ('"\\/bfnrt'.includes(esc)) {
          i += 1
        } else {
          return undefined
        }
        continue
      }
      if (ch === '"') {
        i += 1
        try {
          const decoded = JSON.parse(text.slice(start, i)) as unknown
          if (typeof decoded !== 'string') return undefined
          return { value: decoded, hasEscape }
        } catch {
          return undefined
        }
      }
      i += 1
    }
    return undefined
  }

  const parseValue = (depth: number, envelopeDepth: boolean): boolean => {
    if (depth > MAX_JSON_NESTING_DEPTH) return false
    skipWs()
    if (i >= n) return false
    const ch = text[i]!
    if (ch === '{') return parseObject(depth, envelopeDepth)
    if (ch === '[') {
      i += 1
      skipWs()
      if (i < n && text[i] === ']') {
        i += 1
        return true
      }
      while (i < n) {
        if (!parseValue(depth + 1, depth === 0)) return false
        skipWs()
        if (i < n && text[i] === ',') {
          i += 1
          continue
        }
        if (i < n && text[i] === ']') {
          i += 1
          return true
        }
        return false
      }
      return false
    }
    if (ch === '"') return parseString() !== undefined
    if (text.startsWith('true', i)) { i += 4; return true }
    if (text.startsWith('false', i)) { i += 5; return true }
    if (text.startsWith('null', i)) { i += 4; return true }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(i))
    if (!numMatch) return false
    i += numMatch[0].length
    return true
  }

  const parseObject = (depth: number, envelopeDepth: boolean): boolean => {
    if (text[i] !== '{') return false
    i += 1
    skipWs()
    if (i < n && text[i] === '}') {
      i += 1
      return true
    }
    const seenExact = new Set<string>()
    const seenLower = envelopeDepth ? new Set<string>() : undefined
    while (i < n) {
      skipWs()
      const key = parseString()
      if (!key) return false
      if (envelopeDepth && key.hasEscape) return false
      if (seenExact.has(key.value)) return false
      seenExact.add(key.value)
      if (seenLower) {
        const lower = key.value.toLowerCase()
        if (seenLower.has(lower)) return false
        seenLower.add(lower)
      }
      skipWs()
      if (i >= n || text[i] !== ':') return false
      i += 1
      if (!parseValue(depth + 1, false)) return false
      skipWs()
      if (i < n && text[i] === ',') {
        i += 1
        continue
      }
      if (i < n && text[i] === '}') {
        i += 1
        return true
      }
      return false
    }
    return false
  }

  skipWs()
  if (i >= n || (text[i] !== '{' && text[i] !== '[')) return false
  if (!parseValue(0, text[i] === '{')) return false
  skipWs()
  return i === n
}

const REQUEST_MUTATION_HOST: RequestMutationHost = Object.freeze({ validateStrictJsonValue, inspectJsonRpcPayload })

/**
 * Strictly parses a JSON-RPC 2.0 single or batch payload without regex-only body sniffing.
 * Duplicate keys, escaped envelope keys, mixed batches, or malformed frames fail closed.
 */
export function inspectJsonRpcPayload(
  body: string | null | undefined,
  headers?: Record<string, string>,
): JsonRpcInspection {
  return inspectJsonRpcPayloadWith(REQUEST_MUTATION_HOST, body, headers)
}

export function classifyRequestMutation(
  input: Parameters<typeof classifyRequestMutationWith>[1],
): RequestMutationClassification {
  return classifyRequestMutationWith(REQUEST_MUTATION_HOST, input)
}

// ---------------------------------------------------------------------------
// RequestAdmissionEngine — sole outbound admission authority
// ---------------------------------------------------------------------------

/** Facade-pinned primitives the `admit` stages (`request-admission-admit*.ts`) screen and classify through. */
const REQUEST_ADMIT_HOST: RequestAdmitHost = Object.freeze({
  hasDestructiveContent,
  classifyRequestMutation,
  MAX_ADMISSION_PATH_LENGTH,
})

export class RequestAdmissionEngine extends RequestAdmissionAdmitBase {
  protected hasDestructiveContent(text: string): boolean {
    return hasDestructiveContent(text)
  }

  /**
   * Canonical single-request admission decision.
   *
   * Set `evaluateConsumingHooks: false` internally (during batch pre-flight) to run all static
   * checks without consuming single-use approval grants or incrementing lease counters.
   */
  admit(
    request: AdmissionRequest,
    grantArg?: AdmissionGrant,
    internalOptions: { evaluateConsumingHooks?: boolean; budgetWeight?: number } = {},
  ): AdmissionDecision {
    return this.admitWith(REQUEST_ADMIT_HOST, request, grantArg, internalOptions)
  }
}

export const defaultRequestAdmissionEngine = new RequestAdmissionEngine()
