import { createHash } from 'node:crypto'
import type { ApprovedEndpointPattern } from '../../../domain.ts'
import { computeApprovalHeadersDigest, normalizeOriginKey } from '../../approval-pattern.ts'
import { detectMethodOverride } from '../../core/scope/policy.ts'
import type { EnvironmentMode } from '../../core/scope/policy.ts'
import type { ApprovalRiskLevel } from './approval-judge-types.ts'
import {
  detectMultipartRequest,
  hasCompressedContentEncoding,
} from './approval-judge-request-shape.ts'
import type { MultipartRequestKind } from './approval-judge-request-shape.ts'

// ---------------------------------------------------------------------------
// Exact-fingerprint, single-use Tier-3 approvals
//
// Tier-3 state changes are only auto-authorized for the exact request the operator/judge saw:
// origin, method, exact path + query, persona, body hash, multipart/race/rce flags, and scope
// revision. Automatic decisions are never reused for a different path or a later identical probe:
// the ledger consumes a grant on first use. Segment-prefix matching remains available only for
// explicit operator-approved endpoint patterns (matchesApprovedEndpointPattern).
// ---------------------------------------------------------------------------

export interface StateChangeApprovalContext {
  /** Approved persona handle (null/undefined for unauthenticated requests). */
  personaHandle?: string | null | undefined
  /** Raw request body when the caller has it; used to derive the body hash if bodyHash is absent. */
  body?: string | null | undefined
  /** SHA-256 body/parts digest as computed by computeStateChangeBodyHash. */
  bodyHash?: string | null | undefined
  /** H-4: Caller headers included in canonical digest & structural checks. */
  headers?: Record<string, string> | undefined
  /** H-4: Pre-computed canonical headers digest (`computeApprovalHeadersDigest`). */
  headersDigest?: string | null | undefined
  hasMultipart?: boolean | undefined
  /** H-4: Explicit multipart classification (`none` | `multipart` | `malformed_multipart`). */
  multipartKind?: MultipartRequestKind | undefined
  isRaceBurst?: boolean | undefined
  isRceProof?: boolean | undefined
  /** True when the caller declared a non-identity Content-Encoding (gzip/br/deflate/...). */
  hasCompressedBody?: boolean | undefined
  /** R2-H-1: True when a method-override header or `_method` carrier was detected. */
  hasMethodOverride?: boolean | undefined
  /** R2-H-1: Effective HTTP verb after accounting for override carriers. */
  effectiveMethod?: string | undefined
  /** R2-01: Host-derived minimum risk floor computed from mutation classification + domain HIGH_RISK tokens. */
  hostFloor?: ApprovalRiskLevel | undefined
  /** Optional mutation-classification hints passed from RequestAdmissionEngine (`R3-03`). */
  isStructuralMutation?: boolean | undefined
  mutationKind?: string | undefined
  environmentMode?: EnvironmentMode | null | undefined
  confirmedGraphqlEndpoints?: readonly string[] | undefined
  /** Optional assignment ID binding a grant to a specific worker assignment (`H-4`). */
  assignmentId?: string | undefined
}

export interface StateChangeFingerprintInput extends StateChangeApprovalContext {
  runId?: string | undefined
  origin: string
  method: string
  pathAndQuery: string
  scopeRevision?: number | undefined
}

export interface MultipartBodyPart {
  name: string
  filename?: string
  contentType?: string
  /** UTF-8 text payload (absent for a binary part). */
  content?: string
  /** Standard base64 of raw binary bytes (hashed verbatim, so distinct binaries never share a fingerprint). */
  contentBase64?: string
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/**
 * Stable digest of the bytes a Tier-3 state change will send. Multipart requests are hashed from
 * their parts (the wire boundary is random and must not change the fingerprint). Returns null when
 * the request carries no body.
 */
export function computeStateChangeBodyHash(
  body?: string | null,
  multipartParts?: readonly MultipartBodyPart[] | null,
): string | null {
  if (Array.isArray(multipartParts) && multipartParts.length > 0) {
    const canonical = multipartParts.map(part => [
      part.name,
      part.filename ?? '',
      part.contentType ?? '',
      part.content ?? '',
      part.contentBase64 ?? '',
    ])
    return `multipart:${sha256Hex(JSON.stringify(canonical))}`
  }
  if (body === undefined || body === null) return null
  return `body:${sha256Hex(String(body))}`
}

export function buildStateChangeFingerprint(input: StateChangeFingerprintInput): string {
  const bodyHash = input.bodyHash ?? computeStateChangeBodyHash(input.body ?? null)
  const headersDigest =
    input.headersDigest !== undefined
      ? (input.headersDigest ?? '')
      : (computeApprovalHeadersDigest(input.headers) ?? '')
  const multipartKind: MultipartRequestKind =
    input.multipartKind ??
    detectMultipartRequest({
      headers: input.headers,
      hasMultipart: input.hasMultipart,
      bodyPreview: input.body ?? null,
    })
  const hasCompressed =
    Boolean(input.hasCompressedBody) || hasCompressedContentEncoding(input.headers)
  const override = detectMethodOverride({
    method: input.method,
    ...(input.pathAndQuery !== undefined ? { pathAndQuery: input.pathAndQuery } : {}),
    ...(input.headers !== undefined ? { headers: input.headers } : {}),
    body: input.body ?? null,
  })
  const hasOverride = Boolean(input.hasMethodOverride) || override.hasOverride
  return JSON.stringify([
    'state-change-v2',
    input.runId ?? '',
    normalizeOriginKey(input.origin),
    input.method.toUpperCase(),
    input.pathAndQuery,
    input.personaHandle ?? '',
    bodyHash ?? '',
    input.scopeRevision ?? null,
    Boolean(input.hasMultipart || multipartKind !== 'none'),
    Boolean(input.isRaceBurst),
    Boolean(input.isRceProof),
    headersDigest,
    multipartKind,
    hasCompressed,
    hasOverride,
    input.assignmentId ?? '',
  ])
}

export interface StateChangeApprovalGrant {
  expiresAt: number
  approvalId?: string
  /** Internal flag: true when the grant explicitly bound headers/headersDigest. */
  hasHeadersBinding?: boolean
  /** Internal flag: true when the grant explicitly bound assignmentId. */
  hasAssignmentBinding?: boolean
}

/** Grants are valid only long enough for the broker retry that immediately follows the decision. */
export const STATE_CHANGE_APPROVAL_TTL_MS = 60_000

/**
 * In-memory, per-Execution ledger of exact Tier-3 grants. A grant is consumed by the first matching
 * state change and never authorizes a second request. Grants are deliberately not persisted: after
 * a restart an unspent approval fails closed and re-escalates.
 */
export class StateChangeApprovalLedger {
  private readonly grants = new Map<string, StateChangeApprovalGrant>()

  grant(input: StateChangeFingerprintInput, options: StateChangeApprovalGrant): string {
    const key = buildStateChangeFingerprint(input)
    const hasHeadersBinding =
      options.hasHeadersBinding ??
      (input.headers !== undefined || input.headersDigest !== undefined)
    const hasAssignmentBinding = options.hasAssignmentBinding ?? Boolean(input.assignmentId)
    this.grants.set(key, { ...options, hasHeadersBinding, hasAssignmentBinding })
    this.prune(Date.now())
    return key
  }

  consume(input: StateChangeFingerprintInput, now = Date.now()): boolean {
    const key = buildStateChangeFingerprint(input)
    const exact = this.grants.get(key)
    if (exact) {
      this.grants.delete(key)
      return exact.expiresAt > now
    }
    // Compatibility bridge for legacy callers that granted without forwarding `headers` or
    // `assignmentId`: ONLY matches a grant that explicitly lacked those bindings, and NEVER when
    // the consuming request carries compressed bodies, method overrides, or malformed multipart.
    const hasInputHeaders = input.headers !== undefined || input.headersDigest !== undefined
    const hasInputAssignment = Boolean(input.assignmentId)
    if (hasInputHeaders || hasInputAssignment) {
      const multipartKind =
        input.multipartKind ??
        detectMultipartRequest({
          headers: input.headers,
          hasMultipart: input.hasMultipart,
          bodyPreview: input.body ?? null,
        })
      const hasCompressed =
        Boolean(input.hasCompressedBody) || hasCompressedContentEncoding(input.headers)
      const override = detectMethodOverride({
        method: input.method,
        ...(input.pathAndQuery !== undefined ? { pathAndQuery: input.pathAndQuery } : {}),
        ...(input.headers !== undefined ? { headers: input.headers } : {}),
        body: input.body ?? null,
      })
      if (
        !hasCompressed &&
        !override.hasOverride &&
        !input.hasMethodOverride &&
        multipartKind !== 'malformed_multipart'
      ) {
        const candidates: Array<{ key: string; dropHeaders: boolean; dropAssignment: boolean }> = []
        if (hasInputAssignment) {
          candidates.push({
            key: buildStateChangeFingerprint({ ...input, assignmentId: undefined }),
            dropHeaders: false,
            dropAssignment: true,
          })
        }
        if (hasInputHeaders) {
          candidates.push({
            key: buildStateChangeFingerprint({ ...input, headers: undefined, headersDigest: null }),
            dropHeaders: true,
            dropAssignment: false,
          })
        }
        if (hasInputHeaders && hasInputAssignment) {
          candidates.push({
            key: buildStateChangeFingerprint({
              ...input,
              headers: undefined,
              headersDigest: null,
              assignmentId: undefined,
            }),
            dropHeaders: true,
            dropAssignment: true,
          })
        }
        for (const cand of candidates) {
          const legacy = this.grants.get(cand.key)
          if (!legacy) continue
          if (cand.dropHeaders && legacy.hasHeadersBinding !== false) continue
          if (cand.dropAssignment && legacy.hasAssignmentBinding !== false) continue
          this.grants.delete(cand.key)
          return legacy.expiresAt > now
        }
      }
    }
    return false
  }

  get size(): number {
    return this.grants.size
  }

  clear(): void {
    this.grants.clear()
  }

  private prune(now: number): void {
    if (this.grants.size <= 2048) return
    for (const [key, grant] of this.grants) {
      if (grant.expiresAt <= now) this.grants.delete(key)
    }
    while (this.grants.size > 2048) {
      const oldest = this.grants.keys().next().value
      if (oldest === undefined) break
      this.grants.delete(oldest)
    }
  }
}

export type StateChangeAuthorizationVia = 'local_lab' | 'operator_pattern' | 'one_shot' | 'none'

/**
 * Filter approved patterns strictly to `scopeRevision`: a pattern whose `scopeRevision` is
 * `undefined` is treated as STALE (fail-closed) whenever a run `scopeRevision` is known (`R3-03`).
 */
export function filterPatternsForScopeRevision(
  patterns: readonly ApprovedEndpointPattern[] | undefined,
  scopeRevision: number | undefined,
): readonly ApprovedEndpointPattern[] | undefined {
  if (!patterns) return undefined
  if (scopeRevision === undefined) return patterns
  return patterns.filter(p => p.scopeRevision !== undefined && p.scopeRevision === scopeRevision)
}
