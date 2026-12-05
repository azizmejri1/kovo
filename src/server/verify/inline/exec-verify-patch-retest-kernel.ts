/**
 * Confirmation-kernel bindings for the remediation patch-retest workflow (remediation -> kernel inversion).
 *
 * The Gate-6 patch retest (`remediation/patch-workflow*.ts`) re-verifies host-signed CompositeProofReceipts,
 * classifies retest health, and resolves persona identities with the R3-05 confirmation kernel's own
 * primitives. The remediation layer may only type-import the kernel; verify is the layer that value-binds
 * kernel primitives for I/O-side callers, so this module is the single verify-side handoff that
 * `patch-workflow.ts` binds into its `PatchWorkflowHostPort`.
 *
 * Every member is the kernel's own function object (no wrappers, no copies), so kernel verdict semantics stay
 * authoritative and this file never needs the kernel review lane.
 */
import {
  compositeProofReceiptSchema,
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  verifyHostRecordSignature,
} from '../../composite-receipt.ts'
import { hasVaultScrubbedToken } from '../../host-fact-log.ts'
import { resolvePersonaIdentity } from '../../oracle-invariants.ts'
import { assessRetestHealth } from '../../retest-health.ts'

/** Kernel primitives the patch-retest workflow consumes, bound once by `remediation/patch-workflow.ts`. */
export const patchRetestKernel = Object.freeze({
  sha256Hex,
  signHostRecord,
  verifyHostRecordSignature,
  hasVaultScrubbedToken,
  compositeProofReceiptSchema,
  verifyCompositeReceipt,
  assessRetestHealth,
  resolvePersonaIdentity,
})
