/**
 * Program Graph — code-first structural analysis for v6 Phase 4.
 *
 * This module is deliberately dependency-free: it parses JavaScript/TypeScript,
 * Python, Java, Go and Ruby source with a delimiter-balanced structural scanner
 * (strings/comments/nesting aware) rather than line regexes. The resulting
 * graph keeps file:line for every route, handler, call edge and sink so live
 * findings can be reconciled back to exact code locations.
 *
 * Regexes are only used as an explicit last-resort fallback for constructs the
 * structural scanner cannot attribute to a handler; those routes are marked
 * with `extraction: 'regex'` and recorded in `warnings`.
 */
import type { StaticWorkspaceSnapshot } from '../../static-workspace-snapshot.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import {
  CODE_DATAFLOW_SLICE_MAX_BYTES, buildCodeDataflowSlice, guardDiffsForRoute, renderCodeDataflowSlice,
  type CodeDataflowSlice, type CodeSliceBuildOptions,
} from './program-graph-analysis.ts'
import type { CodeToRuntimeHypothesis, MountSpec, ProgramGraph, ProgramRoute } from './program-graph-types.ts'
import { buildSiblingGuardIndex } from './program-graph-query.ts'
import { extractFilesBounded, type ProgramGraphBuildHost } from './program-graph-build.ts'
import type { ClientCallTarget } from './program-graph-cross-service.ts'

export type {
  ProgramFramework, ProgramSinkKind, ProgramExtractionMode, ProgramRouteInput, ProgramRoute, ProgramNodeKind,
  ProgramNode, ProgramEdgeKind, ProgramEdge, ProgramGraph, RouteSinkPath, CodeHypothesisKind,
  CodeToRuntimeHypothesis, LineIndex, ReversePathOptions, ProgramGraphIndex, ResolvedRouteLocation,
  CodeSliceHint, MiddlewarePolicyDiff, StaticCodeLead, MonorepoService, ServiceOriginMapping,
  MonorepoOriginInput,
} from './program-graph-types.ts'
export { buildLineIndex, lineAtOffset, extractLineRange } from './program-graph-helpers.ts'
export {
  programGraphIndex, iterateRouteSinkPaths, resolveRouteSinkPaths, resolveRouteForLocation, routeModuleKey,
  diffMiddlewarePolicies, extractStaticSecretsAndIacLeads, deriveGraphCodeHints, collectModuleCodeHints,
} from './program-graph-query.ts'
export {
  mineSecurityRelevantCommitDiffs, deriveCodeToRuntimeHypotheses, CODE_DATAFLOW_SLICE_MAX_BYTES,
  buildCodeDataflowSlice, renderCodeDataflowSlice,
} from './program-graph-analysis.ts'
export type {
  CommitDiffLine, CommitDiffSignal, CommitDiffInput, CodeSliceHop, CodeSliceGuardDiff, CodeDataflowSlice,
  CodeSliceBuildOptions, RenderedCodeDataflowSlice,
} from './program-graph-analysis.ts'
export { mapServicesToOrigins } from './program-graph-origins.ts'

const CLIENT_HTTP_URL_RE = /\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?|got(?:\.(?:get|post|put|patch|delete))?|superagent(?:\.(?:get|post|put|patch|delete))?|http\.(?:get|request|Get|Post|NewRequest)|https\.(?:get|request)|requests\.(?:get|post|put|patch|delete|request)|session\.(?:get|post|put|patch|delete)|RestTemplate\.\w{1,24}|WebClient\.\w{1,24})[ \t]{0,8}\([ \t]{0,8}(['"`])([^'"`\r\n]{1,320})\1/g
const CLIENT_RPC_CALL_RE = /\b([A-Za-z_$][\w$]{0,63}(?:Client|Stub|Rpc|Service|Proxy))[ \t]{0,4}\.[ \t]{0,4}([A-Za-z_$][\w$]{1,63})[ \t]{0,4}\(/g
const CLIENT_TRPC_CALL_RE = /\btrpc[ \t]{0,4}\.[ \t]{0,4}([A-Za-z_$][\w$]{0,63})[ \t]{0,4}\.[ \t]{0,4}([A-Za-z_$][\w$]{0,63})[ \t]{0,4}\.[ \t]{0,4}(?:mutate|query)[ \t]{0,4}\(/g
const ASYNC_PRODUCER_CHANNEL_RE = /\b(?:[A-Za-z_$][\w$]{0,63}\.)?(?:sendToQueue|publish|basic_publish|enqueue|add_task|send_task|convertAndSend|emit|dispatchWebhook|sendWebhook|triggerWebhook|deliverWebhook|NewTask)[ \t]{0,8}\([ \t]{0,8}(['"`])([^'"`\r\n]{1,160})\1/g
const ASYNC_QUEUE_ADD_RE = /\b([A-Za-z_$][\w$]{0,63}(?:Queue|Bus|Broker|Topic|Producer|Publisher|Events?|Jobs?|Tasks?|Worker|Sqs|Kafka|Rabbit|Nats|Amqp|Redis))[ \t]{0,4}\.[ \t]{0,4}(?:add|send|publish|emit|enqueue|sendMessage|putEvents)[ \t]{0,8}\([ \t]{0,8}(?:(['"`])([^'"`\r\n]{1,160})\2|\{[^{}\r\n]{0,200}\b(?:topic|queue|channel|event|name|QueueUrl)[ \t]{0,4}:[ \t]{0,4}(['"`])([^'"`\r\n]{1,160})\3)/gi
const ASYNC_CELERY_DELAY_RE = /\b([A-Za-z_][\w]{1,63})\.(?:delay|apply_async|perform_async|perform_later)[ \t]{0,4}\(/g
const ASYNC_WEBHOOK_CALL_RE = /\b(?:dispatchWebhook|sendWebhook|triggerWebhook|deliverWebhook|postWebhook|fireWebhook)[ \t]{0,8}\(/g

const ASYNC_CONSUMER_CALL_RE = /\b(?:[A-Za-z_$][\w$]{0,63}\.)?(?:process|consume|subscribe|on|handle|registerHandler|registerTask|listen)[ \t]{0,8}\([ \t]{0,8}(?:(['"`])([^'"`\r\n]{1,160})\1|\{[^{}\r\n]{0,160}\b(?:topic|queue|channel|event|name)[ \t]{0,4}:[ \t]{0,4}(['"`])([^'"`\r\n]{1,160})\2)[ \t]{0,8},[ \t]{0,8}([A-Za-z_$][\w$]{0,127})/g
const ASYNC_DECORATOR_CONSUMER_RE = /@(?:KafkaListener|RabbitListener|SqsListener|EventPattern|MessagePattern|Cron|Task|shared_task|celery\.task)[ \t]{0,8}\(([^)\r\n]{0,200})\)/g

const looksLikeRouterMountTarget = (mount: MountSpec): boolean =>
  Boolean(mount.childKey)
  || Boolean(mount.childFile && mount.childFile !== mount.file)
  || /(?:router|routes|controller|subapp|blueprint|urls|api|v\d+)/i.test(mount.childName)

const isIgnoredRpcMethod = (rpcMethod: string): boolean =>
  /^(?:get|set|on|off|once|close|connect|disconnect|use|then|catch|finally|toString|valueOf)$/i.test(rpcMethod)

function parseClientTarget(rawUrl: string): ClientCallTarget | null {
  const trimmed = rawUrl.trim()
  if (!trimmed || trimmed.length > 320) return null
  let targetService: string | undefined
  let rawPath = ''

  if (/^https?:\/\//i.test(trimmed)) {
    // Strip template interpolations inside host/path cleanly without dynamic regex.
    const cleanForUrl = trimmed.replace(/\$\{[^}]{1,80}\}/g, ':param')
    try {
      const parsed = new URL(cleanForUrl)
      targetService = parsed.hostname.toLowerCase()
      rawPath = parsed.pathname || '/'
    } catch {
      return null
    }
  } else if (trimmed.startsWith('${')) {
    const closeBrace = trimmed.indexOf('}')
    if (closeBrace < 0) return null
    const envHint = trimmed.slice(2, closeBrace).trim()
    const svcHint = envHint
      .replace(/^process\.env\./, '')
      .replace(/(?:_URL|_BASE_URL|_ORIGIN|_HOST|_ENDPOINT|_SERVICE)$/i, '')
      .replace(/[^A-Za-z0-9_-]+/g, '')
      .toLowerCase()
    if (svcHint) targetService = svcHint
    rawPath = trimmed.slice(closeBrace + 1).replace(/\$\{[^}]{1,80}\}/g, ':param')
  } else if (trimmed.startsWith('/')) {
    rawPath = trimmed.replace(/\$\{[^}]{1,80}\}/g, ':param')
  } else {
    return null
  }

  const barePath = rawPath.split('?')[0] ?? ''
  if (!barePath.startsWith('/')) return null
  const normalizedPath = normalizeRouteTemplate(barePath, { preserveParamNames: true, collapseConcreteIds: false })
  const isWebhook = /\/webhooks?(?:\/|$)/i.test(normalizedPath) || (targetService ? /webhook|callback/i.test(targetService) : false)
  return { ...(targetService ? { targetService } : {}), targetPath: normalizedPath, isWebhook }
}

/** Ratchet-pinned pattern table + predicates handed to the graph-assembly sub-modules. */
const PROGRAM_GRAPH_HOST: ProgramGraphBuildHost = Object.freeze({
  CLIENT_HTTP_URL_RE, CLIENT_RPC_CALL_RE, CLIENT_TRPC_CALL_RE, ASYNC_PRODUCER_CHANNEL_RE, ASYNC_QUEUE_ADD_RE,
  ASYNC_CELERY_DELAY_RE, ASYNC_WEBHOOK_CALL_RE, ASYNC_CONSUMER_CALL_RE, ASYNC_DECORATOR_CONSUMER_RE,
  isIgnoredRpcMethod, parseClientTarget, looksLikeRouterMountTarget,
})

/** Extract the cross-framework Program Graph from a set of repository sources or a StaticWorkspaceSnapshot. */
export function extractProgramGraph(input: {
  files?: ReadonlyArray<{ path: string; content: string }>
  repo?: string
  maxFileBytes?: number
  staticSnapshot?: StaticWorkspaceSnapshot
}): ProgramGraph {
  if (input.staticSnapshot && (!input.files || input.files.length === 0)) {
    const snap = input.staticSnapshot
    const repoPrefix = input.repo && snap.files.some(f => f.startsWith(`${input.repo}/`))
      ? `${input.repo}/`
      : ''
    if (input.maxFileBytes === undefined && !repoPrefix) {
      if (!input.repo || input.repo === snap.programGraph.repo) {
        return snap.programGraph
      }
      return { ...snap.programGraph, repo: input.repo }
    }
    const maxBytes = Math.max(4096, input.maxFileBytes ?? 1024 * 1024)
    const files: Array<{ path: string; content: string }> = []
    for (const [path, content] of snap.sourceByPath.entries()) {
      if (repoPrefix && !path.startsWith(repoPrefix)) continue
      if (!/\.(?:[cm]?[jt]sx?|py|java|kt|go|rb)$/i.test(path)) continue
      if (content.length <= maxBytes) files.push({ path, content })
    }
    return extractFilesBounded(input.repo, files, PROGRAM_GRAPH_HOST)
  }
  const maxBytes = Math.max(4096, input.maxFileBytes ?? 1024 * 1024)
  const files = (input.files ?? []).filter(file => file.content.length <= maxBytes)
  return extractFilesBounded(input.repo, files, PROGRAM_GRAPH_HOST)
}
/** Expanded budget a coordinator may request when it wants the full hop chain. */
export const CODE_DATAFLOW_SLICE_EXPANDED_BYTES = 1600

/** Render a slice as compact JSON text, hard-truncated to the budget. */
export function renderCodeDataflowSliceText(input: CodeDataflowSlice, maxBytes = CODE_DATAFLOW_SLICE_MAX_BYTES): string {
  return renderCodeDataflowSlice(input, maxBytes).text
}

/**
 * Resolve a hop/sink `at` value back to its repo path. Hop and sink `at` values are relative to
 * `slice.root` (a shared directory prefix kept explicit to fit the byte cap); guard-diff and hint
 * `at` values are already repo-relative.
 */
export function expandCodeSlicePath(slice: CodeDataflowSlice, at: string): string {
  if (!slice.root || !at || at.startsWith(slice.root)) return at
  return `${slice.root}${at}`
}

/**
 * Explicit `missing_guard` evidence lines for hypothesis evidence arrays.
 * Format: `missing_guard=<family> <symbol>@<sibling file:line> (sibling <METHOD /path>)`.
 */
export function describeGuardDiffs(graph: ProgramGraph, route: ProgramRoute, limit = 2): string[] {
  return guardDiffsForRoute(route, buildSiblingGuardIndex(graph), { limit })
    .map(diff => `missing_guard=${diff.guard} ${diff.symbol}@${diff.at} (sibling ${diff.sibling})`)
}

/** Attach bounded slices to hypotheses so a planner can hand code evidence to specialists. */
export function attachCodeSlicesToHypotheses(
  graph: ProgramGraph,
  hypotheses: readonly CodeToRuntimeHypothesis[],
  options: CodeSliceBuildOptions = {},
): Array<CodeToRuntimeHypothesis & { codeSlice?: CodeDataflowSlice }> {
  return hypotheses.map(hypothesis => {
    if (!hypothesis.routeId && !hypothesis.path) return hypothesis
    const slice = buildCodeDataflowSlice(graph, hypothesis.routeId ?? { method: hypothesis.method, path: hypothesis.path as string }, options)
    return slice ? { ...hypothesis, codeSlice: slice } : hypothesis
  })
}
