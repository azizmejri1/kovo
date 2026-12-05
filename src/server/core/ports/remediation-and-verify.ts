/**
 * Remediation / verify port contracts (verify -> orchestration inversion).
 *
 * The inline verifier (`verify/inline/exec-verify.ts`) posts every deterministic replay-spec verdict to the
 * run's coordination board, which lives in the orchestration layer (`orchestration/frontier/exec-board.ts`).
 * Verify may not import orchestration (not even type-only), so the verifier declares the verdict payload it
 * emits here and the composition root (`execution.ts`) injects the board's `postVerificationVerdict` through
 * `ExecVerifyHost`. The board method accepts a structural superset of this payload, so the injected callback
 * type-checks without either side importing the other.
 *
 * Types only: no runtime state, no registration, no kernel verdict logic.
 */
import type { Finding, InlineVerifyFeedback, VerificationTier } from '../../../domain.ts'

/** Deterministic `@verifier` replay-spec verdict that inline verification posts to the run board. */
export interface InlineVerificationVerdictPost {
  replaySpecId: string
  findingId?: string | null
  title: string
  status: Finding['status']
  verificationTier?: VerificationTier | null
  feedback?: InlineVerifyFeedback | null
  assignmentId?: string | null
  attempt?: number
}
