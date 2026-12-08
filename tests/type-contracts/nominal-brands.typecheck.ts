/**
 * Council #31 self-falsifying compile-time negative suite (type-only; never executed, never a `node --test` file).
 *
 * Every `@ts-expect-error` below pins a type hole the nominal brands / discriminated unions closed. If a hole ever
 * reopens (a brand widens back to `string`, a union arm loses its payload discriminant, the sink accepts a
 * non-confirmed copy), the directive goes unused and `tsc` fails with TS2578. Each negative sits beside a positive
 * control proving the sanctioned minter / arm still type-checks, so the suite cannot pass vacuously.
 *
 * Checked by `tsconfig.json` (`tests/**`) and `tsconfig.strict.json` (`tests/type-contracts/**`). The
 * `@ts-expect-error` directive is allowed here only: `scripts/check-brand-casts.ts` never scans `tests/type-contracts`.
 */
import type {
  BlobRef,
  ExchangeId,
  KernelConfirmedVerdict,
  RedactedWireBody,
  RunId,
  ScopedRepoPath,
  ScopedScratchPath,
  SessionId,
} from '../../src/shared/brands.ts'
import type { EgressSanitizer } from '../../src/server/boundary/egress/sanitizer.ts'
import type {
  mintScopedRepoPath,
  mintScopedScratchPath,
} from '../../src/server/core/fs/scoped-path.ts'
import type {
  mintExchangeId,
  parseBlobRef,
  parseRunId,
  parseSessionId,
} from '../../src/server/core/ids/custody-ids.ts'
import type { redactWithMatcher } from '../../src/server/core/redact/redact-heuristic.ts'
import type { Verdict } from '../../src/server/kernel/spi.ts'
import type {
  CanonicalOperationKey,
  mintOperationKey,
} from '../../src/server/protocol/operation-key.ts'
import type { SiblingDispatchOutcome } from '../../src/server/verify/compiler/trace-witness-priv-twin.ts'
import type {
  TracePlan,
  TracePlanArm,
  TraceStep,
} from '../../src/server/verify/compiler/trace-witness-plan-types.ts'
import type { BaselineReadPlan } from '../../src/server/verify/compiler/trace-witness-modes.ts'
import type { ConfirmedOutcome, FindingSink } from '../../src/server/verify/finding-sink.ts'

type Minted<F extends (...args: never[]) => unknown> = NonNullable<ReturnType<F>>

declare const rawString: string
declare const runId: Minted<typeof parseRunId>
declare const sessionId: Minted<typeof parseSessionId>
declare const blobRef: Minted<typeof parseBlobRef>
declare const exchangeId: ReturnType<typeof mintExchangeId>

// --- CanonicalOperationKey: only `mintOperationKey` produces one (never a raw key or a custody exchange id) ---
declare function requiresOperationKey(key: CanonicalOperationKey): void
declare const mintedKey: ReturnType<typeof mintOperationKey>
requiresOperationKey(mintedKey)
// @ts-expect-error raw `METHOD path#opId` string is not a minted CanonicalOperationKey
requiresOperationKey(rawString)
// @ts-expect-error ExchangeId is a custody id, never an operation identity
requiresOperationKey(exchangeId)
const exchangeAsId: ExchangeId = exchangeId
// @ts-expect-error a minted operation key is not an ExchangeId either
const opKeyAsExchange: ExchangeId = mintedKey

// --- Custody ids: pairwise non-assignable (argument swaps and set-kind mixups fail) ---
declare function deleteBlobIfUnreferenced(runId: RunId, blobId: BlobRef): void
declare function requiresRunSet(ids: ReadonlySet<RunId>): void
deleteBlobIfUnreferenced(runId, blobRef)
// @ts-expect-error swapped (BlobRef, RunId) arguments
deleteBlobIfUnreferenced(blobRef, runId)
// @ts-expect-error raw string is not a parsed RunId
deleteBlobIfUnreferenced(rawString, blobRef)
requiresRunSet(new Set([runId]))
// @ts-expect-error SessionId set passed where run liveness is required
requiresRunSet(new Set([sessionId]))
// @ts-expect-error raw string set passed where run liveness is required
requiresRunSet(new Set([rawString]))

// --- RedactedWireBody: Plane-2 text comes only from heuristic redaction (never raw or exact-only tool args) ---
declare function requiresRedactedWireBody(body: RedactedWireBody): void
declare const sanitizer: EgressSanitizer
declare const redacted: ReturnType<typeof redactWithMatcher>
requiresRedactedWireBody(redacted)
requiresRedactedWireBody(sanitizer.redactText(rawString, 'worker_rpc'))
// @ts-expect-error raw Plane-1 text never crosses a Plane-2 wire sink
requiresRedactedWireBody(rawString)
// @ts-expect-error `llm_tool_args` is exact-value redaction only, so it is not Plane-2 text
requiresRedactedWireBody(sanitizer.redactText(rawString, 'llm_tool_args'))

// --- ScopedRepoPath: only the filesystem jail mints it (never a raw or a scratch-jail path) ---
declare function requiresScopedRepoPath(path: ScopedRepoPath): void
declare const repoPath: Minted<typeof mintScopedRepoPath>
declare const scratchPath: Minted<typeof mintScopedScratchPath>
requiresScopedRepoPath(repoPath)
const repoAsScratch: ScopedScratchPath | ScopedRepoPath = scratchPath
// @ts-expect-error raw string path never reaches a repo-jailed reader
requiresScopedRepoPath(rawString)
// @ts-expect-error a scratch-jail path is not a repo-jail path
requiresScopedRepoPath(scratchPath)

// --- KernelConfirmedVerdict: a structurally forged `{ confirmed: true }` is never a kernel witness ---
declare function requiresKernelWitness(verdict: KernelConfirmedVerdict<Verdict>): void
declare const witness: KernelConfirmedVerdict<Verdict>
declare const plainVerdict: Verdict
requiresKernelWitness(witness)
const witnessConfirmed: true = witness.confirmed
// @ts-expect-error forged plain `{ confirmed: true }` object literal
requiresKernelWitness({ confirmed: true, reason: 'forged' })
// @ts-expect-error an unwitnessed kernel verdict (even if it happens to be confirmed)
requiresKernelWitness(plainVerdict)

// --- FindingSink.confirm: confirmed-only copies; idempotent kinds carry their deterministic finding id ---
declare const sink: FindingSink
type ProducerOutcome = Extract<ConfirmedOutcome, { kind: 'kernel' | 'script_proof' }>
declare const kernelOutcome: Omit<ProducerOutcome, 'findingId'> & { readonly kind: 'kernel' }
sink.confirm(kernelOutcome)
sink.confirm({ ...kernelOutcome, kind: 'matrix_tenancy', findingId: 'matrix-id' })
// @ts-expect-error a non-confirmed finding copy belongs in verification_leads, never the sink
sink.confirm({ ...kernelOutcome, finding: { ...kernelOutcome.finding, status: 'candidate' } })
// @ts-expect-error matrix_tenancy / corroborated outcomes require their deterministic finding id
sink.confirm({ ...kernelOutcome, kind: 'matrix_tenancy' })
// @ts-expect-error unknown outcome kinds are not persistable
sink.confirm({ ...kernelOutcome, kind: 'llm_claim' })

// --- TracePlan: impossible witness-mode / replay-mode / payload combinations ---
type PlanArm<M extends TracePlan['witnessMode']> = Extract<TracePlan, { witnessMode: M }>
declare const step: TraceStep
declare const baselineRead: BaselineReadPlan
const baselineMode: PlanArm<'baseline_read'>['mode'] = 'read'
const fkMode: PlanArm<'secondary_fk_write'>['mode'] = 'write'
// @ts-expect-error Mode 2 baseline-read terminals always replay in `read` mode
const baselineWrite: PlanArm<'baseline_read'>['mode'] = 'write'
// @ts-expect-error Mode 3 secondary-FK terminals always replay in `write` mode
const fkRead: PlanArm<'secondary_fk_write'>['mode'] = 'read'
// @ts-expect-error a victim-seed plan never carries a baseline-read payload
const seedWithBaseline: PlanArm<'victim_seed'>['baselineRead'] = baselineRead
// @ts-expect-error a setup-free RBAC plan never carries a seed anchor
const setupFreeAnchor: PlanArm<'rbac_setup_free'>['anchor'] = step
const anchoredArm: TracePlanArm = { witnessMode: 'victim_seed', anchor: step }
// @ts-expect-error a baseline-read arm without its non-nullable payload
const bareBaselineArm: TracePlanArm = { witnessMode: 'baseline_read' }
// @ts-expect-error a setup-free arm cannot smuggle an anchor
const anchoredSetupFree: TracePlanArm = { witnessMode: 'rbac_setup_free', anchor: step }

// --- SiblingDispatchOutcome: each status arm carries exactly its own payload ---
const noRecipe: SiblingDispatchOutcome = { status: 'no_recipe' }
const mintFailed: SiblingDispatchOutcome = { status: 'mint_failed', reasonCode: 'seed_missing' }
// @ts-expect-error `no_recipe` carries no reason code
const noRecipeWithReason: SiblingDispatchOutcome = { status: 'no_recipe', reasonCode: 'x' }
// @ts-expect-error `mint_failed` requires its reason code
const mintFailedBare: SiblingDispatchOutcome = { status: 'mint_failed' }
// @ts-expect-error `sent` requires the recorded host fact and compiled control
const sentBare: SiblingDispatchOutcome = { status: 'sent' }

export type NominalBrandControls = [
  typeof exchangeAsId,
  typeof opKeyAsExchange,
  typeof repoAsScratch,
  typeof witnessConfirmed,
  typeof baselineMode,
  typeof fkMode,
  typeof baselineWrite,
  typeof fkRead,
  typeof seedWithBaseline,
  typeof setupFreeAnchor,
  typeof anchoredArm,
  typeof bareBaselineArm,
  typeof anchoredSetupFree,
  typeof noRecipe,
  typeof mintFailed,
  typeof noRecipeWithReason,
  typeof mintFailedBare,
  typeof sentBare,
]
