/**
 * Offline analyzer facade + dispatch table (session `analyze` op).
 *
 * Implementations live in `worker/analyzers/*.ts`; this module re-exports their public surface unchanged so
 * host (`src/server/**`) and worker (`bridge.ts`) importers keep a single stable entry point. Every new
 * sub-module must stay inside the `worker/.dockerignore` allowlist and both Dockerfile COPY steps.
 */
import { jsHarvest } from './analyzers/js-harvest.ts'
import { buildCallGraphFromFiles } from './analyzers/call-graph.ts'
import type { CallGraphBuildOptions, CallGraphFileInput } from './analyzers/call-graph-model.ts'
import {
  diffResponse,
  dnsTakeoverAnalyze,
  graphqlParse,
  jwtInspect,
  openapiParse,
  secretScan,
  techFingerprint,
} from './analyzers/inspectors.ts'

export { exceedsJsAstNestingDepth } from './analyzers/ast-utils.ts'
export { jsHarvest } from './analyzers/js-harvest.ts'
export type { JsHarvestOptions } from './analyzers/js-harvest.ts'
export { buildCallGraphFromFiles } from './analyzers/call-graph.ts'
export type {
  CallGraphBuildOptions,
  CallGraphBuildResult,
  CallGraphEdgeOut,
  CallGraphFileInput,
  CallGraphNodeOut,
  CallGraphSinkKind,
  CallGraphTaintPathOut,
} from './analyzers/call-graph-model.ts'
export {
  diffResponse,
  dnsTakeoverAnalyze,
  graphqlParse,
  jwtInspect,
  openapiParse,
  secretScan,
  techFingerprint,
} from './analyzers/inspectors.ts'

export type AnalyzerName =
  | 'js-harvest'
  | 'jwt-inspect'
  | 'graphql-parse'
  | 'openapi-parse'
  | 'diff-response'
  | 'dns-takeover'
  | 'secret-scan'
  | 'tech-fingerprint'
  | 'call-graph'

// ============================================================================
// Analyzer dispatch table (session `analyze` op)
// ============================================================================

/** Normalized invocation context, computed once (eagerly) by `runAnalyzer` before table lookup. */
export interface AnalyzerContext {
  /** Raw `analyze` args as received on the wire. */
  readonly args: Record<string, unknown>
  /** `args.file` when it is a string (staged evidence name). */
  readonly file: string | undefined
  /** Staged `args.file` contents, else `args.text`, else `''`. */
  readonly content: string
  /** `args.sourceName`, else `file`, else `'inline'`. */
  readonly sourceName: string
  readonly readEvidence: (name: string) => string
}

/**
 * Input shape an analyzer consumes:
 * - `text`: evidence text (`file` | `text`);
 * - `json-payload`: JSON evidence `file`, else the `args` object itself is the payload;
 * - `response-pair`: control/probe response snapshots (inline or staged JSON files);
 * - `file-list`: inline `files` array plus call-graph build options read from `args`.
 */
export type AnalyzerInputKind = 'text' | 'json-payload' | 'response-pair' | 'file-list'

export interface AnalyzerSpec {
  readonly id: AnalyzerName
  readonly description: string
  readonly input: AnalyzerInputKind
  /** Top-level `args` keys this analyzer reads (`json-payload` / `file-list` also read the whole `args` object). */
  readonly args: readonly string[]
  readonly run: (ctx: AnalyzerContext) => Record<string, unknown>
}

type ResponseSnapshot = { status?: number; body?: string; mediaType?: string }

function resolveJsHarvestSourceMap(ctx: AnalyzerContext): string | undefined {
  const { args, content, readEvidence } = ctx
  let sourceMapContent =
    typeof args.sourceMapContent === 'string' ? args.sourceMapContent : undefined
  if (!sourceMapContent && typeof args.sourceMapFile === 'string') {
    try {
      sourceMapContent = readEvidence(args.sourceMapFile)
    } catch {
      /* ignore */
    }
  }
  if (!sourceMapContent) {
    const inlineMatch = content.match(
      /\/\/[#@]\s*sourceMappingURL=data:application\/json[^,]*;base64,([A-Za-z0-9+/=]+)/,
    )
    if (inlineMatch) {
      try {
        sourceMapContent = Buffer.from(inlineMatch[1], 'base64').toString('utf8')
      } catch {
        /* ignore */
      }
    }
  }
  return sourceMapContent
}

function resolveResponseSnapshot(
  ctx: AnalyzerContext,
  fileKey: 'controlFile' | 'probeFile',
  inlineKey: 'control' | 'probe',
): ResponseSnapshot {
  const staged = ctx.args[fileKey]
  return typeof staged === 'string'
    ? (JSON.parse(ctx.readEvidence(staged)) as ResponseSnapshot)
    : ((ctx.args[inlineKey] as ResponseSnapshot) ?? {})
}

function jsonPayload<T>(ctx: AnalyzerContext): T {
  return ctx.file ? (JSON.parse(ctx.content) as T) : (ctx.args as T)
}

const TEXT_ARGS = ['file', 'text'] as const

function analyzerSpec(spec: AnalyzerSpec): AnalyzerSpec {
  return Object.freeze({ ...spec, args: Object.freeze([...spec.args]) })
}

/** Declarative registry of every offline analyzer; `runAnalyzer` is a thin lookup over it. */
export const ANALYZERS: Readonly<Record<AnalyzerName, AnalyzerSpec>> = Object.freeze({
  'js-harvest': analyzerSpec({
    id: 'js-harvest',
    description:
      'Harvest endpoints, routes, sinks and config from JS/TS bundles (optional source map).',
    input: 'text',
    args: [...TEXT_ARGS, 'sourceName', 'sourceMapContent', 'sourceMapFile'],
    run: ctx => {
      const sourceMapContent = resolveJsHarvestSourceMap(ctx)
      return jsHarvest(
        ctx.content,
        ctx.sourceName,
        sourceMapContent ? { sourceMapContent } : undefined,
      )
    },
  }),
  'jwt-inspect': analyzerSpec({
    id: 'jwt-inspect',
    description: 'Decode a JWT header/claims (no verification) and list structural warnings.',
    input: 'text',
    args: TEXT_ARGS,
    run: ctx => jwtInspect(ctx.content),
  }),
  'graphql-parse': analyzerSpec({
    id: 'graphql-parse',
    description: 'Summarize a GraphQL introspection result or document into types and operations.',
    input: 'text',
    args: TEXT_ARGS,
    run: ctx => graphqlParse(ctx.content),
  }),
  'openapi-parse': analyzerSpec({
    id: 'openapi-parse',
    description: 'Parse an OpenAPI/Swagger document into an operation inventory.',
    input: 'text',
    args: TEXT_ARGS,
    run: ctx => openapiParse(ctx.content),
  }),
  'diff-response': analyzerSpec({
    id: 'diff-response',
    description: 'Differential comparison of a control vs. variant HTTP response snapshot.',
    input: 'response-pair',
    args: ['controlFile', 'control', 'probeFile', 'probe'],
    run: ctx =>
      diffResponse(
        resolveResponseSnapshot(ctx, 'controlFile', 'control'),
        resolveResponseSnapshot(ctx, 'probeFile', 'probe'),
      ),
  }),
  'dns-takeover': analyzerSpec({
    id: 'dns-takeover',
    description: 'Match DNS CNAME/body evidence against dangling-provider takeover signatures.',
    input: 'json-payload',
    args: ['file'],
    run: ctx => dnsTakeoverAnalyze(jsonPayload<Parameters<typeof dnsTakeoverAnalyze>[0]>(ctx)),
  }),
  'secret-scan': analyzerSpec({
    id: 'secret-scan',
    description: 'Scan text for credential-shaped tokens and return masked previews.',
    input: 'text',
    args: [...TEXT_ARGS, 'sourceName'],
    run: ctx => secretScan(ctx.content, ctx.sourceName),
  }),
  'tech-fingerprint': analyzerSpec({
    id: 'tech-fingerprint',
    description:
      'Fingerprint technologies/versions from headers, body markers and package manifests.',
    input: 'json-payload',
    args: ['file'],
    run: ctx => techFingerprint(jsonPayload<Parameters<typeof techFingerprint>[0]>(ctx)),
  }),
  'call-graph': analyzerSpec({
    id: 'call-graph',
    description: 'Build a route/guard/sink call graph from an inline file list.',
    input: 'file-list',
    args: ['files'],
    run: ctx => {
      const files = Array.isArray(ctx.args.files) ? (ctx.args.files as CallGraphFileInput[]) : []
      return buildCallGraphFromFiles(files, ctx.args as CallGraphBuildOptions) as unknown as Record<
        string,
        unknown
      >
    },
  }),
})

/** Every analyzer id, in registry order. */
export const ANALYZER_NAMES: readonly AnalyzerName[] = Object.freeze(
  Object.keys(ANALYZERS) as AnalyzerName[],
)

const ANALYZER_NAME_SET: ReadonlySet<string> = new Set<string>(ANALYZER_NAMES)

/** Own-key membership check (never matches inherited `Object.prototype` keys). */
export function isAnalyzerName(value: unknown): value is AnalyzerName {
  return typeof value === 'string' && ANALYZER_NAME_SET.has(value)
}

/**
 * Dispatch one offline analyzer. Evidence (`args.file`) is read eagerly before lookup, so a
 * missing staged file throws for every tool; unknown tools return `undefined` (no throw).
 */
export function runAnalyzer(
  tool: AnalyzerName,
  args: Record<string, unknown>,
  readEvidence: (name: string) => string,
): Record<string, unknown> {
  const file = typeof args.file === 'string' ? args.file : undefined
  const content = file ? readEvidence(file) : typeof args.text === 'string' ? args.text : ''
  const sourceName = typeof args.sourceName === 'string' ? args.sourceName : (file ?? 'inline')
  if (!isAnalyzerName(tool)) return undefined as unknown as Record<string, unknown>
  return ANALYZERS[tool].run({ args, file, content, sourceName, readEvidence })
}
