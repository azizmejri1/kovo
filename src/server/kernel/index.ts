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
import { classifyTerminalEffect } from './oracles/effect-typing.ts'
import {
  KERNEL_SPI_VERSION,
  assertSynchronousVerdict,
  createKernelEnv,
  type Kernel,
  type KernelEnv,
  type KernelEnvInput,
  type KernelVerdictCore,
  type TerminalOracleDescriptor,
} from './spi.ts'

export * from './spi.ts'
export * from './oracles/effect-typing.ts'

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
  readonly hasAuthorityInTenant: typeof hasAuthorityInTenant
}

/** The frozen kernel facade returned by `createKernel()`. */
export type BoundKernel = Kernel<KernelVerdictBindings, TerminalOracleRegistry>

function hasExtraTerminalOracles(extra: TerminalOracleExtensions | undefined): extra is TerminalOracleExtensions {
  return Boolean(extra) && (Object.keys(extra?.singleHopRules ?? {}).length > 0 || Object.keys(extra?.v8Families ?? {}).length > 0)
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
  const env = createKernelEnv(opts.env ?? {})
  const registry = hasExtraTerminalOracles(opts.extraTerminalOracles)
    ? new TerminalOracleRegistry({ extraOracles: opts.extraTerminalOracles, sealed: true })
    : defaultTerminalOracleRegistry
  const catalog = buildTerminalOracleCatalog(registry, opts.extraTerminalOracles)
  return Object.freeze({
    spiVersion: KERNEL_SPI_VERSION,
    env,
    terminalOracles: registry,
    verifyReceipt: (...args: Parameters<typeof verifyReceipt>) => assertSynchronousVerdict(verifyReceipt(...args), 'kernel.verifyReceipt'),
    // The instance registry is the default composite oracle evaluator unless the caller pins one explicitly.
    verifyCompositeReceipt: (rawReceipt: unknown, hostTranscript: HostSignedTranscript, options: CompositeVerifyOptions = {}) =>
      assertSynchronousVerdict(verifyCompositeReceipt(rawReceipt, hostTranscript, { oracleEvaluator: registry, ...options }), 'kernel.verifyCompositeReceipt'),
    evaluateClaims: (...args: Parameters<typeof evaluateClaims>) => assertSynchronousVerdict(evaluateClaims(...args), 'kernel.evaluateClaims'),
    evaluateTerminalOracle: (factLog: HostFactLog, pointerRef: TerminalOraclePointerRef, policyContext: TerminalOraclePolicyContext = {}) =>
      assertSynchronousVerdict(registry.evaluate(factLog, pointerRef, policyContext), 'kernel.evaluateTerminalOracle'),
    classifyTerminalEffect: (...args: Parameters<typeof classifyTerminalEffect>) => assertSynchronousVerdict(classifyTerminalEffect(...args), 'kernel.classifyTerminalEffect'),
    hasAuthorityInTenant: (...args: Parameters<typeof hasAuthorityInTenant>) => assertSynchronousVerdict(hasAuthorityInTenant(...args), 'kernel.hasAuthorityInTenant'),
    resolveTerminalOracle: (id: string): TerminalOracleDescriptor | null => catalog.descriptors.get(id) ?? null,
    listTerminalOracleClasses: (): readonly string[] => catalog.classes,
  })
}
