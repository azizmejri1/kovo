/**
 * Semantic-audit host port: the facade-owned primitives (bounds, sink/commit regex tables, the spec
 * schema, the bounded warning sink, worker-script builders and the bounded evidence windows) that the
 * stage sub-modules reach at call time. `semantic-audit.ts` binds the host once at module load, so every
 * importer of the stable facade path sees a bound host before any stage function can run.
 */
import type { StaticCodeLead } from '../graph/program-graph.ts'
import type {
  collectRepoContextForSpec,
  extractRemovedGuardsFromDiff,
  ProjectSecuritySpec,
  projectSecuritySpecSchema,
  validateSafeRegex,
} from './semantic-audit.ts'
import type { ValidatedDynamicRule } from './semantic-audit-rules.ts'
import type { AuditSinkKind, SemanticAuditWarning } from './semantic-audit-types.ts'

export interface CallGraphCustomPatterns {
  customGuardPatterns: string[]
  customSanitizerPatterns: string[]
  customSinkPatterns: Array<{ pattern: string; sinkKind: AuditSinkKind }>
}

export interface SemanticAuditHost {
  readonly MAX_DYNAMIC_RULES_PER_STAGE: number
  readonly MAX_GIT_COMMITS_TO_MINE: number
  readonly MAX_VARIANT_MATCHES_PER_FINDING: number
  readonly SECURITY_COMMIT_RE: RegExp
  readonly SINK_CALL_PATTERNS: Partial<Record<AuditSinkKind, RegExp>>
  readonly UNTRUSTED_INPUT_RE: RegExp
  readonly SANITIZER_CALL_RE: RegExp
  readonly DIRECT_SANITIZER_WRAP_RE: RegExp
  readonly projectSecuritySpecSchema: typeof projectSecuritySpecSchema
  readonly pushAuditWarning: (
    warnings: SemanticAuditWarning[],
    warning: SemanticAuditWarning,
  ) => void
  readonly validateSafeRegex: typeof validateSafeRegex
  readonly collectRepoContextForSpec: typeof collectRepoContextForSpec
  readonly extractRemovedGuardsFromDiff: typeof extractRemovedGuardsFromDiff
  /** Sandboxed opengrep / ast-grep runner script for one engine's validated rules. */
  readonly buildDynamicRuleWorkerScript: (
    cleanRepo: string,
    engine: 'opengrep' | 'ast-grep',
    engineRules: ReadonlyArray<ValidatedDynamicRule>,
  ) => string
  /** Guard symbol names that read as tenant / org / ownership scoping. */
  readonly isTenantScopedGuard: (guard: string) => boolean
  /** Opengrep languages for a deterministic custom-sink rule. */
  readonly dynamicRuleLanguages: (effectiveLangs: string[]) => string[]
  /** Bounded repo excerpts for the Stage-1 spec synthesis prompt. */
  readonly specPromptExcerpts: (
    snippets: ReadonlyArray<{ file: string; excerpt: string }>,
  ) => string
  /** Bounded spec-derived guard / sanitizer / sink patterns for the worker call-graph analyzer. */
  readonly callGraphCustomPatterns: (spec: ProjectSecuritySpec) => CallGraphCustomPatterns
  readonly boundedStaticLeads: (leads: readonly StaticCodeLead[]) => readonly StaticCodeLead[]
  /** Lower-cased security keywords matched in a commit subject. */
  readonly securityCommitKeywords: (subject: string) => string[]
  /** Bounded candidate-pattern seeds: removed guards, else the commit's first touched files. */
  readonly gitCandidateSeeds: <Removed, Touched>(
    removed: readonly Removed[],
    touchedFiles: readonly string[],
    fromTouched: (file: string) => Touched,
  ) => Array<Removed | Touched>
  readonly gitMinerSinkKind: (subject: string, snippet: string) => AuditSinkKind
  /** Structural sibling sink call (`obj.method(`) in a confirmed vulnerable snippet. */
  readonly variantSinkCallMatch: (snippet: string) => RegExpMatchArray | null
  readonly boundedVariantRules: (rules: unknown[]) => unknown[]
}

let boundHost: SemanticAuditHost | undefined

export function bindSemanticAuditHost(host: SemanticAuditHost): void {
  boundHost = Object.freeze({ ...host })
}

export function semanticAuditHost(): SemanticAuditHost {
  if (!boundHost) {
    throw new Error(
      'semantic-audit host is not bound: import the stable `semantic-audit.ts` facade.',
    )
  }
  return boundHost
}
