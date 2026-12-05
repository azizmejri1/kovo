/**
 * Program Graph — first-class cross-service HTTP/RPC (`client_call`) and async queue/webhook/job
 * (`async_dispatch`) edges. The ratchet-pinned client/async pattern table stays owned by the
 * `program-graph.ts` facade and arrives here as a frozen {@link CrossServiceHost}.
 */
import type {
  CrossServiceExtractContext,
  ProgramEdge,
  ProgramFunction,
  ProgramNode,
  ProgramRoute,
} from './program-graph-types.ts'
import {
  MAX_CROSS_SERVICE_EDGES,
  MAX_FUNCTION_BODY_SCAN_BYTES,
  MAX_TOTAL_WARNINGS,
  buildNewlineOffsets,
  lineAtFromOffsets,
} from './program-graph-helpers.ts'

/** Client-call target parsed from a literal URL / template / path argument. */
export type ClientCallTarget = { targetService?: string; targetPath?: string; isWebhook?: boolean }

/** Facade-owned client/async pattern table and predicates (bound once in `program-graph.ts`). */
export type CrossServiceHost = {
  readonly CLIENT_HTTP_URL_RE: RegExp
  readonly CLIENT_RPC_CALL_RE: RegExp
  readonly CLIENT_TRPC_CALL_RE: RegExp
  readonly ASYNC_PRODUCER_CHANNEL_RE: RegExp
  readonly ASYNC_QUEUE_ADD_RE: RegExp
  readonly ASYNC_CELERY_DELAY_RE: RegExp
  readonly ASYNC_WEBHOOK_CALL_RE: RegExp
  readonly ASYNC_CONSUMER_CALL_RE: RegExp
  readonly ASYNC_DECORATOR_CONSUMER_RE: RegExp
  readonly isIgnoredRpcMethod: (rpcMethod: string) => boolean
  readonly parseClientTarget: (rawUrl: string) => ClientCallTarget | null
}

/** Shared edge/node writers for one extraction pass (dedup + global edge cap live in the closure). */
type CrossEdgeWriter = {
  readonly ensureSyntheticNode: (
    id: string,
    kind: 'service_endpoint' | 'async_channel',
    symbol: string,
    file: string,
    line: number,
  ) => ProgramNode
  readonly pushCrossEdge: (edge: ProgramEdge) => boolean
  readonly lineFor: (file: string, content: string, absIndex: number) => number
}

function serviceRootOfFile(filePath: string): string {
  const parts = filePath.replaceAll('\\', '/').split('/').filter(Boolean)
  if (parts.length >= 2 && /^(?:services|apps|packages|microservices|workers)$/i.test(parts[0]!)) {
    return `${parts[0]}/${parts[1]}`.toLowerCase()
  }
  return (parts[0] ?? '').toLowerCase()
}

function routeMatchesTargetPath(routePath: string, targetPath: string): boolean {
  if (routePath === targetPath) return true
  const rSegs = routePath.split('/').filter(Boolean)
  const tSegs = targetPath.split('/').filter(Boolean)
  if (rSegs.length !== tSegs.length || rSegs.length === 0) return false
  for (let i = 0; i < rSegs.length; i += 1) {
    const rs = rSegs[i]!
    const ts = tSegs[i]!
    if (rs === ts) continue
    if (rs.startsWith(':') || ts.startsWith(':')) continue
    return false
  }
  return true
}

/** 1. Index async consumers across files (queue/event/job/listener handlers -> nodeId). */
function indexAsyncConsumers(
  ctx: CrossServiceExtractContext,
  host: CrossServiceHost,
): Map<string, string[]> {
  const { files, routes, fnByFile, fnByName, fnId } = ctx
  const { ASYNC_CONSUMER_CALL_RE, ASYNC_DECORATOR_CONSUMER_RE } = host
  const consumersByChannel = new Map<string, string[]>()
  const addConsumer = (rawChannel: string, targetNodeId: string) => {
    const key = rawChannel.trim().toLowerCase()
    if (!key || key.length > 160) return
    const list = consumersByChannel.get(key) ?? []
    if (!list.includes(targetNodeId)) list.push(targetNodeId)
    consumersByChannel.set(key, list)
  }

  for (const file of files) {
    const content =
      file.content.length > 512 * 1024 ? file.content.slice(0, 512 * 1024) : file.content
    const fileFns = fnByFile.get(file.path)
    // Match `queue.process('job', handler)` / `eventBus.on('topic', handler)`
    for (const m of content.matchAll(ASYNC_CONSUMER_CALL_RE)) {
      const channel = (m[2] ?? m[4] ?? '').trim()
      const handlerName = (m[5] ?? '').trim()
      if (!channel || !handlerName) continue
      const targetFn =
        fileFns?.get(handlerName) ??
        (fnByName.get(handlerName)?.length === 1 ? fnByName.get(handlerName)![0] : undefined)
      if (targetFn) addConsumer(channel, fnId(targetFn))
    }
    // Match `@KafkaListener(topics = "orders")` / `@EventPattern('order.created')` / `@shared_task`
    for (const m of content.matchAll(ASYNC_DECORATOR_CONSUMER_RE)) {
      const inner = m[1] ?? ''
      const lit = /['"]([^'"\r\n]{1,120})['"]/.exec(inner)?.[1]
      const after = content.slice(
        (m.index ?? 0) + m[0].length,
        Math.min(content.length, (m.index ?? 0) + m[0].length + 240),
      )
      const fnMatch =
        /(?:def|async[ \t]+def|public|private|protected|async|function)[ \t]+(?:[A-Za-z0-9_<>,[\]? \t]{1,64}[ \t]+)?([A-Za-z_$][\w$]{0,127})[ \t]*\(/.exec(
          after,
        )
      const handlerName = fnMatch?.[1]
      const targetFn = handlerName ? fileFns?.get(handlerName) : undefined
      if (targetFn) {
        if (lit) addConsumer(lit, fnId(targetFn))
        addConsumer(targetFn.name, fnId(targetFn))
      }
    }
  }
  // Index webhook routes as consumers too (e.g. POST /webhooks/stripe).
  for (const route of routes) {
    if (/\/webhooks?(?:\/|$)/i.test(route.path)) {
      addConsumer(route.path, route.id)
      const tail = route.path.split('/').filter(Boolean).pop()
      if (tail && !tail.startsWith(':')) addConsumer(`webhook:${tail}`, route.id)
    }
  }
  return consumersByChannel
}

/** 2c. Async queue / event / job / webhook dispatches from one function body. */
function scanAsyncDispatches(
  ctx: CrossServiceExtractContext,
  host: CrossServiceHost,
  writer: CrossEdgeWriter,
  consumersByChannel: ReadonlyMap<string, string[]>,
  fn: ProgramFunction,
  content: string,
  body: string,
  sourceId: string,
): void {
  const { fnByFile, fnByName, fnId } = ctx
  const {
    ASYNC_PRODUCER_CHANNEL_RE,
    ASYNC_QUEUE_ADD_RE,
    ASYNC_CELERY_DELAY_RE,
    ASYNC_WEBHOOK_CALL_RE,
  } = host
  const { ensureSyntheticNode, pushCrossEdge, lineFor } = writer
  const recordAsync = (
    channel: string,
    protocol: 'queue' | 'webhook' | 'job' | 'event',
    matchIndex: number,
  ): boolean => {
    const cleanChannel = channel.trim()
    if (!cleanChannel || cleanChannel.length > 160) return true
    const line = lineFor(fn.file, content, fn.startIndex + matchIndex)
    const consumers = consumersByChannel.get(cleanChannel.toLowerCase()) ?? []
    if (consumers.length > 0) {
      for (const consumerId of consumers) {
        if (consumerId === sourceId) continue
        if (
          !pushCrossEdge({
            fromId: sourceId,
            toId: consumerId,
            file: fn.file,
            line,
            kind: 'async_dispatch',
            protocol,
            channel: cleanChannel,
          })
        )
          return false
      }
      return true
    }
    const chNode = ensureSyntheticNode(
      `async:${protocol}:${cleanChannel.toLowerCase()}`,
      'async_channel',
      cleanChannel,
      fn.file,
      line,
    )
    return pushCrossEdge({
      fromId: sourceId,
      toId: chNode.id,
      file: fn.file,
      line,
      kind: 'async_dispatch',
      protocol,
      channel: cleanChannel,
    })
  }

  for (const m of body.matchAll(ASYNC_PRODUCER_CHANNEL_RE)) {
    const raw = m[0]
    const channel = m[2] ?? ''
    const protocol: 'queue' | 'webhook' | 'job' | 'event' = /webhook/i.test(raw)
      ? 'webhook'
      : /emit/i.test(raw)
        ? 'event'
        : /task|enqueue/i.test(raw)
          ? 'job'
          : 'queue'
    if (!recordAsync(channel, protocol, m.index ?? 0)) break
  }
  for (const m of body.matchAll(ASYNC_QUEUE_ADD_RE)) {
    const objName = m[1] ?? ''
    const channel = (m[3] ?? m[4] ?? '').trim() || objName
    const protocol: 'queue' | 'job' | 'event' = /event|bus/i.test(objName)
      ? 'event'
      : /job|task|worker/i.test(objName)
        ? 'job'
        : 'queue'
    if (!recordAsync(channel, protocol, m.index ?? 0)) break
  }
  for (const m of body.matchAll(ASYNC_CELERY_DELAY_RE)) {
    const taskName = m[1]!
    const line = lineFor(fn.file, content, fn.startIndex + (m.index ?? 0))
    const taskFn =
      fnByFile.get(fn.file)?.get(taskName) ??
      (fnByName.get(taskName)?.length === 1 ? fnByName.get(taskName)![0] : undefined)
    if (taskFn && fnId(taskFn) !== sourceId) {
      if (
        !pushCrossEdge({
          fromId: sourceId,
          toId: fnId(taskFn),
          file: fn.file,
          line,
          kind: 'async_dispatch',
          protocol: 'job',
          channel: taskName,
        })
      )
        break
    } else {
      if (!recordAsync(taskName, 'job', m.index ?? 0)) break
    }
  }
  for (const m of body.matchAll(ASYNC_WEBHOOK_CALL_RE)) {
    // Only emit generic webhook channel if not already matched with a literal channel by ASYNC_PRODUCER_CHANNEL_RE.
    const after = body
      .slice((m.index ?? 0) + m[0].length, (m.index ?? 0) + m[0].length + 80)
      .trimStart()
    if (after.startsWith("'") || after.startsWith('"') || after.startsWith('`')) continue
    if (!recordAsync('webhook', 'webhook', m.index ?? 0)) break
  }
}

export function extractCrossServiceAndAsyncEdges(
  ctx: CrossServiceExtractContext,
  host: CrossServiceHost,
): void {
  const {
    functions,
    routes,
    nodes,
    edges,
    fnByName,
    fnId,
    contentByFile,
    newlineOffsetsByFile,
    warningsOut,
  } = ctx
  const {
    CLIENT_HTTP_URL_RE,
    CLIENT_RPC_CALL_RE,
    CLIENT_TRPC_CALL_RE,
    isIgnoredRpcMethod,
    parseClientTarget,
  } = host

  const syntheticNodes = new Map<string, ProgramNode>()
  const ensureSyntheticNode = (
    id: string,
    kind: 'service_endpoint' | 'async_channel',
    symbol: string,
    file: string,
    line: number,
  ): ProgramNode => {
    const existing = syntheticNodes.get(id)
    if (existing) return existing
    const node: ProgramNode = { id, kind, symbol, file, line, guards: [], calls: [] }
    syntheticNodes.set(id, node)
    nodes.push(node)
    return node
  }

  const consumersByChannel = indexAsyncConsumers(ctx, host)

  // Helper to resolve a client HTTP call to an extracted ProgramRoute when present in the graph.
  const findMatchingRoute = (
    callerFile: string,
    targetPath: string,
    targetService?: string,
  ): ProgramRoute | undefined => {
    const callerRoot = serviceRootOfFile(callerFile)
    const matching = routes.filter(r => routeMatchesTargetPath(r.path, targetPath))
    if (matching.length === 0) return undefined
    if (targetService) {
      const svcClean = targetService.replace(/[^a-z0-9_-]/g, '')
      const byService = matching.find(r => {
        const lowerFile = r.file.toLowerCase()
        return (
          svcClean.length > 0 &&
          (lowerFile.includes(`/${svcClean}/`) ||
            lowerFile.startsWith(`${svcClean}/`) ||
            serviceRootOfFile(r.file).includes(svcClean))
        )
      })
      if (byService) return byService
    }
    const crossService = matching.find(r => serviceRootOfFile(r.file) !== callerRoot)
    return crossService ?? matching[0]
  }

  const seenEdges = new Set<string>()
  let crossEdgeCount = 0
  let capWarned = false

  const pushCrossEdge = (edge: ProgramEdge): boolean => {
    if (crossEdgeCount >= MAX_CROSS_SERVICE_EDGES) {
      if (!capWarned && warningsOut.length < MAX_TOTAL_WARNINGS) {
        warningsOut.push(`Cross-service/async edges capped at ${MAX_CROSS_SERVICE_EDGES}`)
        capWarned = true
      }
      return false
    }
    const key = `${edge.fromId}|${edge.toId}|${edge.kind}|${edge.channel ?? edge.targetPath ?? ''}`
    if (seenEdges.has(key)) return true
    seenEdges.add(key)
    edges.push(edge)
    crossEdgeCount += 1
    return true
  }

  const lineFor = (file: string, content: string, absIndex: number): number => {
    let offsets = newlineOffsetsByFile.get(file)
    if (!offsets) {
      offsets = buildNewlineOffsets(content)
      newlineOffsetsByFile.set(file, offsets)
    }
    return lineAtFromOffsets(offsets, absIndex, content.length)
  }

  const writer: CrossEdgeWriter = { ensureSyntheticNode, pushCrossEdge, lineFor }

  for (const fn of functions) {
    if (crossEdgeCount >= MAX_CROSS_SERVICE_EDGES) break
    const content = contentByFile.get(fn.file)
    if (content === undefined) continue
    const body = content.slice(
      fn.startIndex,
      Math.min(fn.endIndex, fn.startIndex + MAX_FUNCTION_BODY_SCAN_BYTES),
    )
    const sourceId = fnId(fn)

    // 2a. Cross-service HTTP calls (`fetch`, `axios.*`, `requests.*`, `http.Post`, `RestTemplate`, etc.)
    for (const m of body.matchAll(CLIENT_HTTP_URL_RE)) {
      const target = parseClientTarget(m[2] ?? '')
      if (!target || !target.targetPath) continue
      const line = lineFor(fn.file, content, fn.startIndex + (m.index ?? 0))
      const matchedRoute = findMatchingRoute(fn.file, target.targetPath, target.targetService)
      // Avoid creating a self-loop from a handler to its own route in the same file.
      if (matchedRoute && matchedRoute.file === fn.file && matchedRoute.handler === fn.name)
        continue
      const toId = matchedRoute
        ? matchedRoute.id
        : ensureSyntheticNode(
            `svc:${target.targetService ?? 'http'}:${target.targetPath}`,
            target.isWebhook ? 'async_channel' : 'service_endpoint',
            target.targetService
              ? `${target.targetService}${target.targetPath}`
              : target.targetPath,
            fn.file,
            line,
          ).id
      if (target.isWebhook) {
        if (
          !pushCrossEdge({
            fromId: sourceId,
            toId,
            file: fn.file,
            line,
            kind: 'async_dispatch',
            protocol: 'webhook',
            ...(target.targetService ? { targetService: target.targetService } : {}),
            targetPath: target.targetPath,
            channel: target.targetPath,
          })
        )
          break
      } else {
        if (
          !pushCrossEdge({
            fromId: sourceId,
            toId,
            file: fn.file,
            line,
            kind: 'client_call',
            protocol: 'http',
            ...(target.targetService ? { targetService: target.targetService } : {}),
            targetPath: target.targetPath,
          })
        )
          break
      }
    }

    // 2b. Cross-service RPC / gRPC client calls (`billingClient.charge(...)`, `trpc.billing.settle.mutate(...)`)
    for (const m of body.matchAll(CLIENT_RPC_CALL_RE)) {
      const clientVar = m[1]!
      const rpcMethod = m[2]!
      if (isIgnoredRpcMethod(rpcMethod)) continue
      const line = lineFor(fn.file, content, fn.startIndex + (m.index ?? 0))
      const svcName =
        clientVar.replace(/(?:Client|Stub|Rpc|Service|Proxy)$/i, '').toLowerCase() ||
        clientVar.toLowerCase()
      const candidates = fnByName.get(rpcMethod) ?? []
      const remoteFn =
        candidates.find(
          c =>
            c.file !== fn.file &&
            (serviceRootOfFile(c.file).includes(svcName) || c.file.toLowerCase().includes(svcName)),
        ) ?? candidates.find(c => serviceRootOfFile(c.file) !== serviceRootOfFile(fn.file))
      const toId = remoteFn
        ? fnId(remoteFn)
        : ensureSyntheticNode(
            `rpc:${svcName}:${rpcMethod}`,
            'service_endpoint',
            `${svcName}.${rpcMethod}`,
            fn.file,
            line,
          ).id
      if (
        !pushCrossEdge({
          fromId: sourceId,
          toId,
          file: fn.file,
          line,
          kind: 'client_call',
          protocol: /stub|grpc/i.test(clientVar) ? 'grpc' : 'rpc',
          targetService: svcName,
          targetPath: `/${svcName}/${rpcMethod}`,
        })
      )
        break
    }
    for (const m of body.matchAll(CLIENT_TRPC_CALL_RE)) {
      const routerName = m[1]!
      const procName = m[2]!
      const line = lineFor(fn.file, content, fn.startIndex + (m.index ?? 0))
      const trpcPath = `/trpc/${routerName}.${procName}`
      const matchedRoute = findMatchingRoute(fn.file, trpcPath, routerName)
      const toId = matchedRoute
        ? matchedRoute.id
        : ensureSyntheticNode(
            `rpc:trpc:${routerName}.${procName}`,
            'service_endpoint',
            `trpc.${routerName}.${procName}`,
            fn.file,
            line,
          ).id
      if (
        !pushCrossEdge({
          fromId: sourceId,
          toId,
          file: fn.file,
          line,
          kind: 'client_call',
          protocol: 'rpc',
          targetService: routerName.toLowerCase(),
          targetPath: trpcPath,
        })
      )
        break
    }

    scanAsyncDispatches(ctx, host, writer, consumersByChannel, fn, content, body, sourceId)
  }
}
