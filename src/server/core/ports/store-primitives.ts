/**
 * Pure persistence primitives shared by `core/dedup/finding-codec.ts` and the storage layer:
 * the confirmed-finding verification-class invariant, pagination normalization, and tolerant
 * JSON decoding. Living in `core` keeps `core -> storage` imports at zero (C15-1D); the storage
 * layer (`storage/store-session.ts`) re-exports these for its existing importers.
 */
import type { Finding } from '../../../domain.ts'
import type { FindingVerificationClass } from '../../../report-summary.ts'

const PENDING_OOB_RE = /pending[_\s-]?oob|awaiting[_\s-]?(?:oob|callback)/i

/**
 * Hard verification invariant: a persisted finding may only be `confirmed` when its
 * verification class is `runtime_confirmed`. Static-only proof belongs in the advisory bucket.
 */
export function assertConfirmedVerificationClass(
  status: Finding['status'],
  verificationClass: FindingVerificationClass,
): void {
  if (status === 'confirmed' && verificationClass !== 'runtime_confirmed') {
    throw new Error(
      `Invariant: confirmed findings require verification_class='runtime_confirmed' (got '${verificationClass}').`,
    )
  }
}

/** Derive the persisted verification class from a finding status + optional pending-OOB signal. */
export function verificationClassForFinding(
  finding: Pick<Finding, 'status'> & Pick<Partial<Finding>, 'runtimeProofGap' | 'verification' | 'reason' | 'verificationTier'>,
  requested?: FindingVerificationClass,
): FindingVerificationClass {
  if (finding.status === 'confirmed') {
    if (requested !== undefined && requested !== 'runtime_confirmed') {
      assertConfirmedVerificationClass(finding.status, requested)
    }
    if (finding.verificationTier === 'static_verified') {
      throw new Error(
        "Invariant: a static_verified finding must persist with status='static_verified' and verification_class='static_advisory', never as confirmed.",
      )
    }
    return 'runtime_confirmed'
  }
  if (finding.status === 'static_verified') return 'static_advisory'
  if (finding.status === 'dismissed') return 'dismissed'
  if (requested === 'pending_oob') return 'pending_oob'
  const signal = `${finding.runtimeProofGap ?? ''} ${finding.verification ?? ''} ${finding.reason ?? ''}`
  if (PENDING_OOB_RE.test(signal)) return 'pending_oob'
  return requested === 'open_proof_gap' || requested === undefined ? 'open_proof_gap' : requested
}

/** Explicit limits are honored (never silently capped); non-finite input falls back. */
export function resolvePageLimit(value: number | undefined, fallback: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback
  return Math.max(1, Math.round(value))
}

export function resolvePageOffset(value: number | undefined): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) return 0
  return Math.round(value)
}

/** Safe JSON parse helper that returns `fallback` on malformed payloads. */
export function safeJsonParse<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T
  } catch {
    return fallback
  }
}
