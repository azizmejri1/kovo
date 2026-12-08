/**
 * Confirmation-kernel facade (Wave 4 W4-B1; locked decisions D1=A, D6=B).
 *
 * `createKernel()` returns a FROZEN facade binding the pure synchronous verdict core. Each instance owns
 * its terminal oracle registry: with no `extraTerminalOracles` it reuses the sealed process default
 * (verdict-identical to the legacy free functions); with extras it builds a NEW sealed registry so the
 * extension is isolated to that instance and never mutates `defaultTerminalOracleRegistry` or any other
 * kernel. Hydrators, receipt builders and host-fact-log signing stay inside R3-05 (D1=A).
 */
import { verifyCompositeReceipt, type CompositeVerifyOptions, type HostSignedTranscript } from '../composite-receipt.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import { PublicnessReplayBudgetLedger } from '../proof-kernel/publicness.ts'
import { verifyReceipt } from '../proof-receipt.ts'
import {
  TerminalOracleRegistry,
  defaultTerminalOracleRegistry,
  type TerminalOracleExtensions,
  type TerminalOraclePointerRef,
  type TerminalOraclePolicyContext,
  type TerminalOracleResult,
} from '../terminal-oracle-registry.ts'
import { hasAuthorityInTenant } from '../v8-oracle-hydrate.ts'
import { evaluateClaims } from '../verify-claims.ts'
import { evaluateDualPrincipalBindingOracle } from './oracles/dual-principal-binding.ts'
import { classifyTerminalEffect } from './oracles/effect-typing.ts'
import { evaluateFieldScopeRls } from './oracles/field-scope-rls.ts'
import { evaluateFlowCanary } from './oracles/flow-canary.ts'
import { evaluateIdentityBindingOracle } from './oracles/identity-binding.ts'
import { evaluateIntraTenantRbac } from './oracles/intra-tenant-rbac.ts'
import { evaluateRotatedArtifactReplayOracle } from './oracles/rotated-artifact-replay.ts'
import { evaluateScaCorroboratedCve } from './oracles/sca-corroborated-cve.ts'
import { evaluateSignedUrlUploadPolicy } from './oracles/signed-url-upload-policy.ts'
import { evaluateTenancyCanary } from './oracles/tenancy-canary.ts'
import { evaluateUniversalImpact } from './oracles/universal-impact.ts'
import { evaluateXffRateLimitBypass } from './oracles/xff-ratelimit-bypass.ts'
import {
  KERNEL_SPI_VERSION,
  assertSynchronousVerdict,
  createKernelEnv,
  mintKernelConfirmedVerdict,
  type Kernel,
  type KernelEnv,
  type KernelEnvInput,
  type KernelVerdictCore,
  type TerminalOracleDescriptor,
} from './spi.ts'

export * from './spi.ts'
export * from './fact-graph/index.ts'
export * from './oracles/dual-principal-binding.ts'
export * from './oracles/effect-typing.ts'
export * from './oracles/field-scope-rls.ts'
export * from './oracles/flow-canary.ts'
export * from './oracles/identity-binding.ts'
export * from './oracles/intra-tenant-rbac.ts'
export {
  evaluateStepUpFactorBypass, type ProtocolReadArm, type StepUpArm, type StepUpFactorBypassInput, type StepUpFactorState,
} from './oracles/protocol-state.ts'
export * from './oracles/rotated-artifact-replay.ts'
export * from './oracles/sca-corroborated-cve.ts'
export * from './oracles/signed-url-upload-policy.ts'
export * from './oracles/tenancy-canary.ts'
export * from './oracles/universal-impact.ts'
export { evaluateHeaderContract, type BrowserCrossOriginReadWitness, type HeaderContractInput, type HeaderContractVerdict } from './oracles/header-contract.ts'
export { evaluateTemporalRevocation, type RevocationKind, type TemporalRevocationInput, type TemporalRevocationVerdict } from './oracles/temporal-revocation.ts'
export {
  evaluateEconomicConservation, type ConcurrentBurstTwin, type ConservationTwin, type EconomicConservationInput, type EconomicConservationVerdict,
} from './oracles/conservation.ts'
export {
  extractWireLeafSet, extractWireLeaves, walkJsonLeaves, type WireLeaf, type WireLeafExtraction, type WireLeafInput, type WitnessedWireExchange,
} from './wire-leaves.ts'
export * from './oracles/xff-ratelimit-bypass.ts'

export interface CreateKernelOptions {
  /** Instance-scoped terminal oracle handlers (isolated to the returned kernel). */
  readonly extraTerminalOracles?: TerminalOracleExtensions
  /** Deterministic environment (an already-built `KernelEnv` or the inputs to build one). */
  readonly env?: KernelEnv | KernelEnvInput
}

/** Concrete verdict-core bindings of the default kernel facade. */
export interface KernelVerdictBindings extends KernelVerdictCore {
  readonly verifyReceipt: typeof verifyReceipt
  readonly verifyCompositeReceipt: typeof verifyCompositeReceipt
  readonly evaluateClaims: typeof evaluateClaims
  readonly evaluateTerminalOracle: (factLog: HostFactLog, pointerRef: TerminalOraclePointerRef, policyContext?: TerminalOraclePolicyContext) => TerminalOracleResult
  readonly classifyTerminalEffect: typeof classifyTerminalEffect
  readonly evaluateScaCorroboratedCve: typeof evaluateScaCorroboratedCve
  readonly evaluateSignedUrlUploadPolicy: typeof evaluateSignedUrlUploadPolicy
  readonly evaluateXffRateLimitBypass: typeof evaluateXffRateLimitBypass
  readonly evaluateTenancyCanary: typeof evaluateTenancyCanary
  readonly evaluateIntraTenantRbac: typeof evaluateIntraTenantRbac
  readonly evaluateFieldScopeRls: typeof evaluateFieldScopeRls
  readonly evaluateFlowCanary: typeof evaluateFlowCanary
  readonly evaluateDualPrincipalBindingOracle: typeof evaluateDualPrincipalBindingOracle
  readonly evaluateIdentityBindingOracle: typeof evaluateIdentityBindingOracle
  readonly evaluateRotatedArtifactReplayOracle: typeof evaluateRotatedArtifactReplayOracle
  readonly evaluateUniversalImpact: typeof evaluateUniversalImpact
  readonly hasAuthorityInTenant: typeof hasAuthorityInTenant
}

/** The frozen kernel facade returned by `createKernel()`. */
export type BoundKernel = Kernel<KernelVerdictBindings, TerminalOracleRegistry>

const ALLOWED_EXTRA_ORACLE_KEYS: ReadonlySet<string> = new Set(['singleHopRules', 'v8Families'])

function validateExtraTerminalOracles(extra: TerminalOracleExtensions | undefined): extra is TerminalOracleExtensions {
  if (extra === undefined) return false
  if (extra === null || typeof extra !== 'object' || Array.isArray(extra)) {
    throw new TypeError('createKernel: extraTerminalOracles must be a plain object (fail-closed).')
  }
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_ORACLE_KEYS.has(key)) {
      throw new TypeError(`createKernel: unknown extraTerminalOracles key "${key}" (fail-closed).`)
    }
  }
  if (extra.singleHopRules !== undefined && (extra.singleHopRules === null || typeof extra.singleHopRules !== 'object' || Array.isArray(extra.singleHopRules))) {
    throw new TypeError('createKernel: extraTerminalOracles.singleHopRules must be a plain object (fail-closed).')
  }
  if (extra.v8Families !== undefined && (extra.v8Families === null || typeof extra.v8Families !== 'object' || Array.isArray(extra.v8Families))) {
    throw new TypeError('createKernel: extraTerminalOracles.v8Families must be a plain object (fail-closed).')
  }
  return Object.keys(extra.singleHopRules ?? {}).length > 0 || Object.keys(extra.v8Families ?? {}).length > 0
}

function buildTerminalOracleCatalog(registry: TerminalOracleRegistry, extra: TerminalOracleExtensions | undefined): {
  readonly descriptors: ReadonlyMap<string, TerminalOracleDescriptor>
  readonly classes: readonly string[]
} {
  const extraRules = new Set(Object.keys(extra?.singleHopRules ?? {}))
  const extraFamilies = new Set(Object.keys(extra?.v8Families ?? {}))
  const descriptors = new Map<string, TerminalOracleDescriptor>()
  for (const id of registry.listRegisteredRules()) {
    descriptors.set(id, Object.freeze({ id, kind: 'single_hop' as const, builtIn: !extraRules.has(id) }))
  }
  for (const id of registry.listRegisteredV8Families()) {
    descriptors.set(id, Object.freeze({ id, kind: 'v8_family' as const, builtIn: !extraFamilies.has(id) }))
  }
  return { descriptors, classes: Object.freeze([...descriptors.keys()]) }
}

/**
 * Build a frozen kernel facade. Every verdict method is a pure synchronous function guarded against
 * thenable results (D6=B); none perform I/O or mutate shared registries.
 */
export function createKernel(opts: CreateKernelOptions = {}): BoundKernel {
  if (opts === null || typeof opts !== 'object' || Array.isArray(opts)) {
    throw new TypeError('createKernel: options must be an object (fail-closed).')
  }
  const env = createKernelEnv(opts.env ?? {})
  const hasExtras = validateExtraTerminalOracles(opts.extraTerminalOracles)
  const registry = hasExtras
    ? new TerminalOracleRegistry({ extraOracles: opts.extraTerminalOracles, sealed: true })
    : defaultTerminalOracleRegistry
  const catalog = buildTerminalOracleCatalog(registry, hasExtras ? opts.extraTerminalOracles : undefined)
  // Per-kernel-instance lazy budget ledger so independent `createKernel()` instances sharing
  // `defaultTerminalOracleRegistry` never leak publicness replay counts across runs or tests.
  let instancePublicnessBudget: PublicnessReplayBudgetLedger | undefined
  return Object.freeze({
    spiVersion: KERNEL_SPI_VERSION,
    env,
    terminalOracles: registry,
    verifyReceipt: (...args: Parameters<typeof verifyReceipt>) => assertSynchronousVerdict(verifyReceipt(...args), 'kernel.verifyReceipt'),
    // R3-05: always pin this kernel's bound sealed registry; overriding `oracleEvaluator` fails closed.
    verifyCompositeReceipt: (rawReceipt: unknown, hostTranscript: HostSignedTranscript, options: CompositeVerifyOptions = {}) => {
      if (options === null || typeof options !== 'object' || Array.isArray(options)) {
        throw new TypeError('kernel.verifyCompositeReceipt: options must be an object (fail-closed).')
      }
      if (options.oracleEvaluator !== undefined && options.oracleEvaluator !== registry) {
        throw new TypeError('kernel.verifyCompositeReceipt: cannot override the kernel-bound terminal oracle registry (fail-closed; build a dedicated kernel via createKernel({ extraTerminalOracles }) instead).')
      }
      return assertSynchronousVerdict(
        verifyCompositeReceipt(rawReceipt, hostTranscript, { ...options, oracleEvaluator: registry }),
        'kernel.verifyCompositeReceipt',
      )
    },
    evaluateClaims: (...args: Parameters<typeof evaluateClaims>) => assertSynchronousVerdict(evaluateClaims(...args), 'kernel.evaluateClaims'),
    evaluateTerminalOracle: (factLog: HostFactLog, pointerRef: TerminalOraclePointerRef, policyContext: TerminalOraclePolicyContext = {}) => {
      const isolatedPolicy = policyContext.publicnessReplayBudget || (!policyContext.runId && !policyContext.publicnessReplayProbe)
        ? policyContext
        : { ...policyContext, publicnessReplayBudget: (instancePublicnessBudget ??= new PublicnessReplayBudgetLedger()) }
      const res = assertSynchronousVerdict(registry.evaluate(factLog, pointerRef, isolatedPolicy), 'kernel.evaluateTerminalOracle')
      return res.confirmed ? mintKernelConfirmedVerdict(res) : res
    },
    classifyTerminalEffect: (...args: Parameters<typeof classifyTerminalEffect>) => assertSynchronousVerdict(classifyTerminalEffect(...args), 'kernel.classifyTerminalEffect'),
    evaluateScaCorroboratedCve: (...args: Parameters<typeof evaluateScaCorroboratedCve>) => assertSynchronousVerdict(evaluateScaCorroboratedCve(...args), 'kernel.evaluateScaCorroboratedCve'),
    evaluateSignedUrlUploadPolicy: (...args: Parameters<typeof evaluateSignedUrlUploadPolicy>) => assertSynchronousVerdict(evaluateSignedUrlUploadPolicy(...args), 'kernel.evaluateSignedUrlUploadPolicy'),
    evaluateXffRateLimitBypass: (...args: Parameters<typeof evaluateXffRateLimitBypass>) => assertSynchronousVerdict(evaluateXffRateLimitBypass(...args), 'kernel.evaluateXffRateLimitBypass'),
    evaluateTenancyCanary: (...args: Parameters<typeof evaluateTenancyCanary>) =>
      assertSynchronousVerdict(evaluateTenancyCanary(...args), 'kernel.evaluateTenancyCanary'),
    evaluateIntraTenantRbac: (...args: Parameters<typeof evaluateIntraTenantRbac>) =>
      assertSynchronousVerdict(evaluateIntraTenantRbac(...args), 'kernel.evaluateIntraTenantRbac'),
    evaluateFieldScopeRls: (...args: Parameters<typeof evaluateFieldScopeRls>) =>
      assertSynchronousVerdict(evaluateFieldScopeRls(...args), 'kernel.evaluateFieldScopeRls'),
    evaluateFlowCanary: (...args: Parameters<typeof evaluateFlowCanary>) =>
      assertSynchronousVerdict(evaluateFlowCanary(...args), 'kernel.evaluateFlowCanary'),
    evaluateDualPrincipalBindingOracle: (...args: Parameters<typeof evaluateDualPrincipalBindingOracle>) =>
      assertSynchronousVerdict(evaluateDualPrincipalBindingOracle(...args), 'kernel.evaluateDualPrincipalBindingOracle'),
    evaluateIdentityBindingOracle: (...args: Parameters<typeof evaluateIdentityBindingOracle>) =>
      assertSynchronousVerdict(evaluateIdentityBindingOracle(...args), 'kernel.evaluateIdentityBindingOracle'),
    evaluateRotatedArtifactReplayOracle: (...args: Parameters<typeof evaluateRotatedArtifactReplayOracle>) =>
      assertSynchronousVerdict(evaluateRotatedArtifactReplayOracle(...args), 'kernel.evaluateRotatedArtifactReplayOracle'),
    evaluateUniversalImpact: (...args: Parameters<typeof evaluateUniversalImpact>) =>
      assertSynchronousVerdict(evaluateUniversalImpact(...args), 'kernel.evaluateUniversalImpact'),
    hasAuthorityInTenant: (...args: Parameters<typeof hasAuthorityInTenant>) => assertSynchronousVerdict(hasAuthorityInTenant(...args), 'kernel.hasAuthorityInTenant'),
    resolveTerminalOracle: (id: string): TerminalOracleDescriptor | null => catalog.descriptors.get(id) ?? null,
    listTerminalOracleClasses: (): readonly string[] => catalog.classes,
  })
}
