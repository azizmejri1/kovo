/**
 * `EgressGateway` loopback proxy request handlers: authenticated plain-HTTP forwarding and HTTPS
 * `CONNECT` tunnelling. Every request re-resolves the live (default or per-context) policy and
 * passes the kill switch, `ScopePolicy`, and `resolveAndValidateHost` before dialing ONLY the
 * validated pinned IP.
 */
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http'
import { connect as netConnect } from 'node:net'
import type { Socket as NetSocket } from 'node:net'
import type { Duplex } from 'node:stream'
import { DEFAULT_MAX_TUNNEL_LIFETIME_MS } from '../../core/budgets/run-safety-budgets-bounds.ts'
import { defaultScopeEvaluator } from '../../core/scope/spi.ts'
import { isIpLiteralHost } from '../../public-suffix.ts'
import { createPinnedLookup, matchesOriginList, resolveAndValidateHost } from './gateway-address.ts'
import {
  bindEgressKillSwitchSignal,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  HOP_BY_HOP_HEADERS,
  parseRawHeadersNullProto,
  RESERVED_PROTO_HEADER_KEYS,
} from './gateway-headers.ts'
import { EgressDeniedError } from './gateway-types.ts'
import type { EgressGatewayHost, PinnedAddress } from './gateway-types.ts'
import type { EgressPolicy, LoopbackProxyPolicy } from './gateway.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'

export function parseConnectAuthority(
  rawAuthority: string,
): { hostname: string; port: number; hostHeader: string } | null {
  const trimmed = rawAuthority.trim()
  if (!trimmed || /[\s/@\\]/.test(trimmed)) return null
  if (trimmed.startsWith('[')) {
    const closeBracket = trimmed.indexOf(']')
    if (closeBracket <= 1) return null
    const hostname = trimmed.slice(1, closeBracket)
    const rest = trimmed.slice(closeBracket + 1)
    if (!rest.startsWith(':')) return null
    const port = Number(rest.slice(1))
    if (!Number.isInteger(port) || port < 1 || port > 65_535) return null
    return { hostname, port, hostHeader: `[${hostname}]:${port}` }
  }
  const colonIdx = trimmed.lastIndexOf(':')
  if (colonIdx <= 0) return null
  const hostname = trimmed.slice(0, colonIdx)
  const port = Number(trimmed.slice(colonIdx + 1))
  if (!hostname || !Number.isInteger(port) || port < 1 || port > 65_535) return null
  return { hostname, port, hostHeader: `${hostname}:${port}` }
}

export function writeProxyErrorResponse(
  res: ServerResponse,
  status: number,
  code: string,
  message: string,
  extraHeaders: Record<string, string> = {},
): void {
  if (res.headersSent) {
    res.destroy()
    return
  }
  res.writeHead(status, {
    'content-type': 'text/plain; charset=utf-8',
    'x-kovo-egress-denied': code,
    connection: 'close',
    ...extraHeaders,
  })
  res.end(message)
}

export function writeConnectError(
  socket: Duplex,
  status: number,
  statusText: string,
  code: string,
  extraHeaders: Record<string, string> = {},
): void {
  if (socket.destroyed || !socket.writable) return
  try {
    const extra = Object.entries(extraHeaders)
      .map(([k, v]) => `${k}: ${v}\r\n`)
      .join('')
    socket.end(
      `HTTP/1.1 ${status} ${statusText}\r\n` +
        `X-Kovo-Egress-Denied: ${code}\r\n` +
        extra +
        'Connection: close\r\n\r\n',
    )
  } catch {
    socket.destroy()
  }
}

/** Per-proxy state shared by the request handlers (owned by `startLoopbackProxy`). */
export interface LoopbackProxyRuntime {
  readonly host: EgressGatewayHost
  readonly defaultState: LoopbackProxyPolicy
  authenticate(req: IncomingMessage): LoopbackProxyPolicy | null
  /**
   * Track a live socket for proxy `close()`; when `binding` (the authenticated policy state) is
   * given, also for that binding's `severAll()` / `unregister()`.
   */
  trackSocket(socket: Duplex, binding?: LoopbackProxyPolicy): void
}

function killSwitchScopeLabel(tenantId: string | null): string {
  return tenantId ? `tenant "${tenantId}"` : 'global'
}

/**
 * Binds the live kill switch to one proxied flow right before dialing (closing the window between
 * the early `isActive` check and the dial). On failure it records `kill_switch_active` and returns
 * `null`; callers fail closed with 403.
 */
function bindLoopbackFlowKillSwitch(
  ks: GlobalKillSwitch,
  tenantId: string | null,
  policy: EgressPolicy,
  target: { url: string; origin: string },
): { signal: AbortSignal; release: () => void } | null {
  try {
    return bindEgressKillSwitchSignal(ks, undefined, tenantId)
  } catch {
    policy.onDenied?.({
      ...target,
      code: 'kill_switch_active',
      reason: `Kill switch active for ${killSwitchScopeLabel(tenantId)} scope.`,
    })
    return null
  }
}

/**
 * Arms one bound flow: a kill-switch trip records `kill_switch_active` and tears both legs down
 * immediately; hitting the `DEFAULT_MAX_TUNNEL_LIFETIME_MS` ceiling records `tunnel_lifetime_exceeded`
 * and tears them down the same way. The binding (signal listener,
 * timer, kill-switch registration) is released on the first `close` of any leg.
 */
function armLoopbackFlowGuards(flow: {
  bound: { signal: AbortSignal; release: () => void }
  tenantId: string | null
  policy: EgressPolicy
  target: { url: string; origin: string }
  legs: readonly { once(event: 'close', listener: () => void): unknown }[]
  teardown: () => void
}): void {
  const { bound, policy, target } = flow
  let done = false
  const finish = (): boolean => {
    if (done) return false
    done = true
    bound.signal.removeEventListener('abort', onAbort)
    clearTimeout(lifetimeTimer)
    bound.release()
    return true
  }
  const onAbort = () => {
    if (!finish()) return
    try {
      policy.onDenied?.({
        ...target,
        code: 'kill_switch_active',
        reason: `Kill switch tripped for ${killSwitchScopeLabel(flow.tenantId)} scope; open tunnel severed.`,
      })
    } finally {
      flow.teardown()
    }
  }
  const lifetimeTimer = setTimeout(() => {
    if (!finish()) return
    try {
      policy.onDenied?.({
        ...target,
        code: 'tunnel_lifetime_exceeded',
        reason: `Proxied flow exceeded the ${DEFAULT_MAX_TUNNEL_LIFETIME_MS} ms lifetime ceiling; tunnel severed.`,
      })
    } finally {
      flow.teardown()
    }
  }, DEFAULT_MAX_TUNNEL_LIFETIME_MS)
  lifetimeTimer.unref?.()
  for (const leg of flow.legs) leg.once('close', () => void finish())
  if (bound.signal.aborted) onAbort()
  else bound.signal.addEventListener('abort', onAbort, { once: true })
}

/** Authenticated plain-HTTP proxy request (absolute-form `http(s)://` request target). */
export async function handleLoopbackHttpRequest(
  runtime: LoopbackProxyRuntime,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  if (req.socket) runtime.trackSocket(req.socket)

  const state = runtime.authenticate(req)
  if (!state) {
    runtime.defaultState.onDenied?.({
      url: req.url ?? '',
      origin: '',
      code: 'proxy_auth_required',
      reason: 'Loopback proxy rejected unauthenticated request.',
    })
    writeProxyErrorResponse(res, 407, 'proxy_auth_required', 'Proxy authentication required.', {
      'proxy-authenticate': 'Basic realm="Kovo-Egress-Proxy"',
    })
    return
  }
  if (req.socket) runtime.trackSocket(req.socket, state)

  const rawUrl = req.url ?? ''
  let targetUrl: URL
  try {
    if (/^https?:\/\//i.test(rawUrl)) {
      targetUrl = new URL(rawUrl)
    } else {
      writeProxyErrorResponse(res, 400, 'invalid_url', 'Proxy requires an absolute http/https URL.')
      return
    }
  } catch {
    writeProxyErrorResponse(res, 400, 'invalid_url', 'Malformed proxy target URL.')
    return
  }

  const method = (req.method ?? 'GET').toUpperCase()
  const { egress: policy, scopePolicy } = runtime.host.resolveDynamicLoopbackPolicy(state)

  const { ks, tenantId } = runtime.host.resolveEgressKillSwitch(policy)
  if (ks.isActive(tenantId)) {
    const ksReason = `Kill switch active for ${killSwitchScopeLabel(tenantId)} scope.`
    policy.onDenied?.({
      url: targetUrl.href,
      origin: targetUrl.origin,
      code: 'kill_switch_active',
      reason: ksReason,
    })
    writeProxyErrorResponse(res, 403, 'kill_switch_active', ksReason)
    return
  }

  if (scopePolicy) {
    const decision = defaultScopeEvaluator.evaluateBrowserRequest(scopePolicy, {
      origin: targetUrl.origin,
      method,
      pathAndQuery: `${targetUrl.pathname}${targetUrl.search}`,
      redirectHop: true,
    })
    if (!decision.allowed) {
      policy.onDenied?.({
        url: targetUrl.href,
        origin: targetUrl.origin,
        code: 'scope_denied',
        reason: decision.reason,
      })
      writeProxyErrorResponse(res, 403, 'scope_denied', decision.reason)
      return
    }
  }

  let validated: { url: URL; hostname: string; addresses: PinnedAddress[] }
  try {
    validated = await resolveAndValidateHost(targetUrl, policy, method)
  } catch (err) {
    if (err instanceof EgressDeniedError) {
      writeProxyErrorResponse(res, 403, err.code, err.message)
      return
    }
    writeProxyErrorResponse(res, 403, 'scope_denied', 'Egress denied.')
    return
  }

  const pinned = validated.addresses[0]!
  policy.onAllow?.({
    url: validated.url.href,
    origin: validated.url.origin,
    pinnedAddress: pinned.address,
  })

  let forwardHeaders = Object.create(null) as Record<string, string>
  for (const [k, v] of Object.entries(parseRawHeadersNullProto(req.rawHeaders))) {
    if (v === undefined) continue
    const lower = k.toLowerCase()
    if (HOP_BY_HOP_HEADERS.has(lower) || RESERVED_PROTO_HEADER_KEYS.has(lower)) continue
    forwardHeaders[lower] = Array.isArray(v) ? v.join(', ') : v
  }
  forwardHeaders.host = validated.url.host
  if (state.transformRequestHeaders) {
    forwardHeaders = state.transformRequestHeaders(validated.url, forwardHeaders)
  }

  const flowTarget = { url: validated.url.href, origin: validated.url.origin }
  const ksBound = bindLoopbackFlowKillSwitch(ks, tenantId, policy, flowTarget)
  if (!ksBound) {
    writeProxyErrorResponse(res, 403, 'kill_switch_active', 'Kill switch active.')
    return
  }

  const timeoutMs = Math.max(250, policy.timeoutMs ?? DEFAULT_TIMEOUT_MS)
  const maxResponseBytes = Math.max(1024, policy.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES)
  const requestFn =
    validated.url.protocol === 'https:' ? runtime.host.httpsRequest : runtime.host.httpRequest
  const upstream = requestFn(
    {
      protocol: validated.url.protocol,
      hostname: validated.hostname,
      port: validated.url.port || undefined,
      path: `${validated.url.pathname}${validated.url.search}`,
      method,
      headers: forwardHeaders,
      agent: false,
      timeout: timeoutMs, // connect-phase deadline (see dialSinglePinnedHttp1)
      lookup: createPinnedLookup(validated.hostname, validated.addresses) as never,
      ...(validated.url.protocol === 'https:'
        ? {
            servername: !isIpLiteralHost(validated.hostname) ? validated.hostname : undefined,
            rejectUnauthorized: policy.rejectUnauthorized ?? true,
          }
        : {}),
    },
    upRes =>
      relayLoopbackUpstreamResponse({
        upRes,
        upstream,
        res,
        policy,
        validated,
        maxResponseBytes,
        state,
      }),
  )

  upstream.setTimeout(timeoutMs, () => {
    upstream.destroy(new Error('Upstream proxy request timed out.'))
  })
  upstream.on('error', () => {
    if (!res.headersSent) {
      writeProxyErrorResponse(res, 502, 'upstream_error', 'Upstream connection failed.')
    } else {
      res.destroy()
    }
  })
  armLoopbackFlowGuards({
    bound: ksBound,
    tenantId,
    policy,
    target: flowTarget,
    legs: [upstream, res],
    teardown: () => {
      upstream.destroy()
      res.destroy()
      req.socket?.destroy()
    },
  })
  req.on('aborted', () => upstream.destroy())
  // A closed client leg (lease sever, proxy close, client abort) never leaves the upstream dangling.
  res.once('close', () => upstream.destroy())
  req.pipe(upstream)
}

/** Streams one validated upstream response back to Chromium under `maxResponseBytes`. */
function relayLoopbackUpstreamResponse(flow: {
  upRes: IncomingMessage
  upstream: ClientRequest
  res: ServerResponse
  policy: EgressPolicy
  validated: { url: URL; hostname: string; addresses: PinnedAddress[] }
  maxResponseBytes: number
  state: LoopbackProxyPolicy
}): void {
  const { upRes, upstream, res, policy, validated, maxResponseBytes, state } = flow
  let abortedLarge = false
  const failUpstream = () => {
    abortedLarge = true
    try {
      upRes.destroy()
    } catch {
      /* ignore */
    }
    try {
      upstream.destroy()
    } catch {
      /* ignore */
    }
    if (!res.headersSent) {
      writeProxyErrorResponse(res, 502, 'upstream_error', 'Upstream response failed.')
    } else if (!res.destroyed) {
      res.destroy()
    }
  }
  try {
    let respHeaders: IncomingHttpHeaders = parseRawHeadersNullProto(upRes.rawHeaders)
    const rawContentLen = respHeaders['content-length']
    const declaredLen =
      typeof rawContentLen === 'string' && /^\d+$/.test(rawContentLen.trim())
        ? Number(rawContentLen.trim())
        : NaN
    if (Number.isFinite(declaredLen) && declaredLen > maxResponseBytes) {
      policy.onDenied?.({
        url: validated.url.href,
        origin: validated.url.origin,
        code: 'response_too_large',
        reason: `Proxied response declared Content-Length ${declaredLen} exceeding ${maxResponseBytes}-byte limit.`,
      })
      upRes.destroy()
      writeProxyErrorResponse(
        res,
        502,
        'response_too_large',
        `Proxied response exceeded the ${maxResponseBytes}-byte limit.`,
      )
      return
    }

    for (const h of HOP_BY_HOP_HEADERS) delete respHeaders[h]
    if (state.transformResponseHeaders) {
      respHeaders = state.transformResponseHeaders(validated.url, respHeaders)
    }

    let headersFlushed = false
    let totalReceived = 0

    const flushHeaders = () => {
      if (headersFlushed || res.headersSent) return
      headersFlushed = true
      res.writeHead(upRes.statusCode ?? 502, upRes.statusMessage, respHeaders)
    }

    upRes.on('data', (chunk: Buffer) => {
      try {
        if (abortedLarge) return
        totalReceived += chunk.byteLength
        if (totalReceived > maxResponseBytes) {
          abortedLarge = true
          policy.onDenied?.({
            url: validated.url.href,
            origin: validated.url.origin,
            code: 'response_too_large',
            reason: `Proxied response exceeded the ${maxResponseBytes}-byte limit.`,
          })
          upRes.destroy()
          upstream.destroy()
          if (!res.headersSent) {
            writeProxyErrorResponse(
              res,
              502,
              'response_too_large',
              `Proxied response exceeded the ${maxResponseBytes}-byte limit.`,
            )
          } else {
            res.destroy()
          }
          return
        }
        flushHeaders()
        if (!res.destroyed) {
          const ok = res.write(chunk)
          if (!ok) {
            upRes.pause()
            res.once('drain', () => {
              if (!abortedLarge && !upRes.destroyed) upRes.resume()
            })
          }
        }
      } catch {
        failUpstream()
      }
    })
    upRes.once('end', () => {
      try {
        if (abortedLarge) return
        flushHeaders()
        if (!res.destroyed) res.end()
      } catch {
        failUpstream()
      }
    })
    upRes.once('error', () => {
      if (abortedLarge) return
      if (!res.headersSent) {
        writeProxyErrorResponse(res, 502, 'upstream_error', 'Upstream response failed.')
      } else {
        res.destroy()
      }
    })
  } catch {
    failUpstream()
  }
}

/** Authenticated HTTPS `CONNECT` tunnel to the validated pinned IP. */
export async function handleLoopbackConnect(
  runtime: LoopbackProxyRuntime,
  req: IncomingMessage,
  clientSocket: NetSocket,
  head: Buffer,
): Promise<void> {
  runtime.trackSocket(clientSocket)
  clientSocket.on('error', () => {
    /* handled via close cleanup */
  })

  const state = runtime.authenticate(req)
  if (!state) {
    runtime.defaultState.onDenied?.({
      url: req.url ?? '',
      origin: '',
      code: 'proxy_auth_required',
      reason: 'Loopback proxy rejected unauthenticated CONNECT request.',
    })
    writeConnectError(clientSocket, 407, 'Proxy Authentication Required', 'proxy_auth_required', {
      'Proxy-Authenticate': 'Basic realm="Kovo-Egress-Proxy"',
    })
    return
  }
  runtime.trackSocket(clientSocket, state)

  const parsed = parseConnectAuthority(req.url ?? '')
  if (!parsed) {
    writeConnectError(clientSocket, 400, 'Bad Request', 'invalid_url')
    return
  }

  const { egress: policy, scopePolicy } = runtime.host.resolveDynamicLoopbackPolicy(state)
  const allowLocalLab = Boolean(policy.allowLocalLab)

  const candidateOrigin =
    parsed.port === 443
      ? `https://${parsed.hostname.includes(':') ? `[${parsed.hostname}]` : parsed.hostname}`
      : `https://${parsed.hostHeader}`

  const { ks, tenantId } = runtime.host.resolveEgressKillSwitch(policy)
  if (ks.isActive(tenantId)) {
    policy.onDenied?.({
      url: candidateOrigin,
      origin: candidateOrigin,
      code: 'kill_switch_active',
      reason: `Kill switch active for ${killSwitchScopeLabel(tenantId)} scope.`,
    })
    writeConnectError(clientSocket, 403, 'Forbidden', 'kill_switch_active')
    return
  }

  if (state.allowConnectPort) {
    if (!state.allowConnectPort(parsed.port, parsed.hostname)) {
      policy.onDenied?.({
        url: candidateOrigin,
        origin: candidateOrigin,
        code: 'proxy_connect_denied',
        reason: `CONNECT port ${parsed.port} is not permitted.`,
      })
      writeConnectError(clientSocket, 403, 'Forbidden', 'proxy_connect_denied')
      return
    }
  } else if (!allowLocalLab) {
    const defaultPorts = runtime.host.collectAllowedPortsFromPolicy(policy, scopePolicy)
    if (!defaultPorts.has(parsed.port)) {
      policy.onDenied?.({
        url: candidateOrigin,
        origin: candidateOrigin,
        code: 'proxy_connect_denied',
        reason: `CONNECT port ${parsed.port} is not permitted outside local-lab.`,
      })
      writeConnectError(clientSocket, 403, 'Forbidden', 'proxy_connect_denied')
      return
    }
  }

  if (scopePolicy) {
    const checkScope = (o: string): boolean =>
      defaultScopeEvaluator.evaluateBrowserRequest(scopePolicy, {
        origin: o,
        method: 'GET',
        pathAndQuery: '/',
        redirectHop: true,
      }).allowed
    const httpsOk = checkScope(candidateOrigin)
    const httpAltOk = allowLocalLab && checkScope(candidateOrigin.replace(/^https:/i, 'http:'))
    if (!httpsOk && !httpAltOk) {
      policy.onDenied?.({
        url: candidateOrigin,
        origin: candidateOrigin,
        code: 'scope_denied',
        reason: `CONNECT origin "${candidateOrigin}" is denied by ScopePolicy.`,
      })
      writeConnectError(clientSocket, 403, 'Forbidden', 'scope_denied')
      return
    }
  }

  // In local-lab mode, Chromium may tunnel `ws://` via CONNECT to a port allowlisted as `http://`.
  // `allowedOrigins` is folded into the intersecting `allowOrigin` below, so the derived policy drops it.
  const { allowedOrigins: _intersectedOrigins, ...policySansOrigins } = policy
  const effectivePolicy: EgressPolicy =
    allowLocalLab && (policy.allowOrigin || policy.allowedOrigins)
      ? {
          ...policySansOrigins,
          allowOrigin: (origin, method, url) => {
            const checkOne = (o: string): boolean => {
              // H10-egress: intersect allowedOrigins AND allowOrigin when both are set.
              if (
                policy.allowedOrigins !== undefined &&
                !matchesOriginList(o, policy.allowedOrigins)
              ) {
                return false
              }
              if (policy.allowOrigin) {
                const v = policy.allowOrigin(o, method, url)
                return typeof v === 'boolean' ? v : v.allowed
              }
              return true
            }
            if (checkOne(origin)) return true
            const httpAlt = origin.replace(/^https:/i, 'http:')
            return checkOne(httpAlt)
          },
        }
      : policy

  let validated: { url: URL; hostname: string; addresses: PinnedAddress[] }
  try {
    validated = await resolveAndValidateHost(candidateOrigin, effectivePolicy, 'CONNECT')
  } catch (err) {
    const code = err instanceof EgressDeniedError ? err.code : 'proxy_connect_denied'
    writeConnectError(clientSocket, 403, 'Forbidden', code)
    return
  }

  const pinned = validated.addresses[0]!
  policy.onAllow?.({
    url: validated.url.href,
    origin: validated.url.origin,
    pinnedAddress: pinned.address,
  })

  const flowTarget = { url: validated.url.href, origin: validated.url.origin }
  const ksBound = bindLoopbackFlowKillSwitch(ks, tenantId, policy, flowTarget)
  if (!ksBound) {
    writeConnectError(clientSocket, 403, 'Forbidden', 'kill_switch_active')
    return
  }

  const timeoutMs = Math.max(250, policy.timeoutMs ?? DEFAULT_TIMEOUT_MS)
  const upstream = netConnect({
    host: pinned.address,
    port: parsed.port,
    family: pinned.family,
  })
  runtime.trackSocket(upstream, state)
  upstream.setTimeout(timeoutMs, () => upstream.destroy())
  armLoopbackFlowGuards({
    bound: ksBound,
    tenantId,
    policy,
    target: flowTarget,
    legs: [upstream, clientSocket],
    teardown: () => {
      upstream.destroy()
      clientSocket.destroy()
    },
  })

  let established = false
  upstream.once('connect', () => {
    established = true
    if (clientSocket.destroyed) {
      upstream.destroy()
      return
    }
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    if (head && head.length > 0) upstream.write(head)
    upstream.pipe(clientSocket)
    clientSocket.pipe(upstream)
  })
  upstream.on('error', () => {
    if (!established) writeConnectError(clientSocket, 502, 'Bad Gateway', 'upstream_error')
    else clientSocket.destroy()
  })
  clientSocket.on('close', () => upstream.destroy())
  upstream.on('close', () => clientSocket.destroy())
}
