/**
 * Test-only `kovo.cam.recipe/v1` draft builder: the one shape `emit_blueprint` (and every CLI-bridge blueprint) takes
 * since C34. Fixtures name only the fields their assertion is about (wire target + sink anchor); the rest default to a
 * valid cross-tenant read recipe so `canonicalizeRecipeDraft` admits the draft and Gate A / Gate B decide it.
 */
import type { SwarmWorkerAction } from '../../src/server/engine/swarm-worker.ts'

export interface CamRecipeDraftSpec {
  readonly vulnClass: string
  readonly method: string
  readonly endpoint: string
  readonly sinkFile: string
  readonly sinkLine?: number
  readonly transport?: 'rest' | 'graphql' | 'trpc' | 'next_action'
  /** GraphQL field, tRPC procedure, or a Server Action's Next-Action id / source-only export name. */
  readonly operation?: string
  readonly origin?: string
  readonly oracle?: string
  /** A staged `ctx.prove.*` method (bare or `ctx.prove.`-prefixed). */
  readonly proveMethod?: string
  readonly attackerRole?: string
  readonly handlerSymbol?: string
  readonly traceChain?: readonly string[]
  readonly guardChain?: readonly string[]
  readonly guardGapKind?: string
  readonly siblingGuardFile?: string
  readonly dominatingPredicateKind?: string
  readonly body?: unknown
}

export function camRecipeDraft(spec: CamRecipeDraftSpec): Record<string, unknown> {
  return {
    schema: 'kovo.cam.recipe/v1',
    wireTarget: {
      transport: spec.transport ?? 'rest',
      method: spec.method,
      endpoint: spec.endpoint,
      ...(spec.origin ? { origin: spec.origin } : {}),
      ...(spec.operation ? { operation: spec.operation } : {}),
    },
    requestTemplate:
      spec.body === undefined ? { contentType: 'none' } : { contentType: 'json', body: spec.body },
    prereqSteps: [],
    defect: {
      vulnClass: spec.vulnClass,
      oracle: spec.oracle ?? 'tenancy_canary',
      proveMethod: spec.proveMethod ?? 'isolation',
      attackerRole: spec.attackerRole ?? 'cross_tenant_member',
    },
    guardAnchor: {
      sinkFile: spec.sinkFile,
      sinkLine: spec.sinkLine ?? 1,
      handlerSymbol: spec.handlerSymbol ?? 'handler',
      ...(spec.siblingGuardFile ? { siblingGuardFile: spec.siblingGuardFile } : {}),
      traceChain: [...(spec.traceChain ?? [])],
      guardChain: [...(spec.guardChain ?? [])],
      guardGapKind: spec.guardGapKind ?? 'missing_tenant_scope',
    },
    cleanTwinFalsifier: {
      dominatingPredicateKind: spec.dominatingPredicateKind ?? 'tenant_scope_filter',
      expectedCleanBehavior: 'a caller outside the owning tenant is denied',
    },
  }
}

/** One `emit_blueprint` action carrying a recipe draft (`callId` optional, as a model turn issues it). */
export function emitRecipe(spec: CamRecipeDraftSpec, callId?: string): SwarmWorkerAction {
  return { tool: 'emit_blueprint', ...(callId ? { callId } : {}), ...camRecipeDraft(spec) }
}
