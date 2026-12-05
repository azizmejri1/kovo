/**
 * Host port for the trace-proof compiler sub-modules.
 *
 * A few trace-compiler predicates read vocabulary tables that are ratchet-pinned to the facade
 * (`src/server/trace-proof-compiler.ts`), so their definitions stay there. The facade binds them
 * once at module load (`bindTraceProofCompilerHost`), and the sub-modules call them through the
 * same-signature forwarders below. Sub-modules are only reachable through the facade, so the
 * binding always happens before the first compile; an unbound call fails fast instead of
 * silently degrading.
 */
import type { PersonaMetadataInput } from '../../persona-privilege.ts'
import type {
  BindingState,
  CollectionArrayMatch,
  CrossOwnerCompileCtx,
  ExtractedSource,
  RecordedRequestExchange,
  StepPlan,
} from './trace-proof-compiler-types.ts'

export interface TraceProofCompilerHost {
  readonly normalizeVulnClass: (
    raw: string,
    oracleFamily: string | undefined,
    hopCount: number,
    warnings: string[],
  ) => { terminalVulnClass: string; validOracleFamily: string | undefined }
  readonly shannonEntropy: (v: string) => number
  readonly extractSources: (ex: RecordedRequestExchange, stepIdx: number) => ExtractedSource[]
  readonly isOpaque: (
    v: string,
    src: ExtractedSource,
    blocked: ReadonlySet<string>,
    sinkKey?: string,
  ) => boolean
  readonly sanitizeControlHeaders: (headers?: Record<string, string>) => string | undefined
  readonly bindRequestHeaders: (
    st: BindingState,
    plan: StepPlan,
    toStepIdx: number,
    lookup: (val: string) => ExtractedSource | undefined,
  ) => void
  readonly resolveAuxPersona: (
    auxPlan: StepPlan,
    attackerPersona: string | undefined,
    allowedSet: ReadonlySet<string> | undefined,
    allowMultiTenant: boolean,
    metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
    crossOwner?: CrossOwnerCompileCtx,
  ) => string | undefined
  readonly isRevocationShapedExchange: (ex: RecordedRequestExchange) => boolean
  readonly extractEntityCollectionTargets: (
    pathAndQuery: string,
    blocked?: ReadonlySet<string>,
  ) => Array<{ entityId: string; collectionPath: string }>
  readonly findCollectionArrayMatch: (json: unknown, origId: string) => CollectionArrayMatch | null
}

let boundHost: TraceProofCompilerHost | undefined

/** Called exactly once by the facade at module load. */
export function bindTraceProofCompilerHost(host: TraceProofCompilerHost): void {
  if (boundHost && boundHost !== host) throw new Error('trace-proof compiler host is already bound')
  boundHost = host
}

const host = (): TraceProofCompilerHost => {
  if (!boundHost) {
    throw new Error(
      'trace-proof compiler host is unbound: import src/server/trace-proof-compiler.ts, not its sub-modules',
    )
  }
  return boundHost
}

export const normalizeVulnClass: TraceProofCompilerHost['normalizeVulnClass'] = (...a) =>
  host().normalizeVulnClass(...a)
export const shannonEntropy: TraceProofCompilerHost['shannonEntropy'] = (...a) =>
  host().shannonEntropy(...a)
export const extractSources: TraceProofCompilerHost['extractSources'] = (...a) =>
  host().extractSources(...a)
export const isOpaque: TraceProofCompilerHost['isOpaque'] = (...a) => host().isOpaque(...a)
export const sanitizeControlHeaders: TraceProofCompilerHost['sanitizeControlHeaders'] = (...a) =>
  host().sanitizeControlHeaders(...a)
export const bindRequestHeaders: TraceProofCompilerHost['bindRequestHeaders'] = (...a) =>
  host().bindRequestHeaders(...a)
export const resolveAuxPersona: TraceProofCompilerHost['resolveAuxPersona'] = (...a) =>
  host().resolveAuxPersona(...a)
export const isRevocationShapedExchange: TraceProofCompilerHost['isRevocationShapedExchange'] = (
  ...a
) => host().isRevocationShapedExchange(...a)
export const extractEntityCollectionTargets: TraceProofCompilerHost['extractEntityCollectionTargets'] =
  (...a) => host().extractEntityCollectionTargets(...a)
export const findCollectionArrayMatch: TraceProofCompilerHost['findCollectionArrayMatch'] = (
  ...a
) => host().findCollectionArrayMatch(...a)
