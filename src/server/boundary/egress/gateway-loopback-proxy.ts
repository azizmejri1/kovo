/**
 * `EgressGateway` host-loopback HTTP + HTTPS `CONNECT` proxy for Chromium contexts
 * (`createLoopbackProxy`): server lifecycle and per-instance / per-context proxy credentials.
 */
import { randomBytes } from 'node:crypto'
import { createServer as createHttpServer } from 'node:http'
import type { IncomingMessage, Server as HttpServer, ServerResponse } from 'node:http'
import type { AddressInfo, Socket as NetSocket } from 'node:net'
import type { Duplex } from 'node:stream'
import { parseRawHeadersNullProto } from './gateway-headers.ts'
import { handleLoopbackConnect, handleLoopbackHttpRequest } from './gateway-loopback-handlers.ts'
import type { LoopbackProxyRuntime } from './gateway-loopback-handlers.ts'
import type {
  EgressGatewayHost,
  EgressLoopbackProxy,
  LoopbackProxyContextBinding,
  LoopbackProxyCredentials,
} from './gateway-types.ts'
import type { LoopbackProxyPolicy } from './gateway.ts'

// ---------------------------------------------------------------------------
// Proxy Credentials
// ---------------------------------------------------------------------------

function mintLoopbackProxyCredentials(): {
  credentials: LoopbackProxyCredentials
  authorizationHeader: string
} {
  const username = `kovo-${randomBytes(8).toString('hex')}`
  const password = randomBytes(24).toString('base64url')
  const authorizationHeader = `Basic ${Buffer.from(`${username}:${password}`, 'utf8').toString('base64')}`
  return { credentials: { username, password }, authorizationHeader }
}

function parseBasicProxyAuthorization(
  rawHeader: string | string[] | undefined,
): { username: string; password: string } | null {
  const raw = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader
  if (!raw) return null
  const match = /^Basic\s+([A-Za-z0-9+/=_-]+)$/i.exec(raw.trim())
  if (!match?.[1]) return null
  let decoded: string
  try {
    decoded = Buffer.from(match[1], 'base64').toString('utf8')
  } catch {
    return null
  }
  const colonIdx = decoded.indexOf(':')
  if (colonIdx <= 0) return null
  return { username: decoded.slice(0, colonIdx), password: decoded.slice(colonIdx + 1) }
}

// ---------------------------------------------------------------------------
// Loopback Proxy Lifecycle (`createLoopbackProxy`)
// ---------------------------------------------------------------------------

/** `createLoopbackProxy` server lifecycle (public contract documented on the `gateway.ts` export). */
export async function startLoopbackProxy(
  host: EgressGatewayHost,
  initialPolicy: LoopbackProxyPolicy,
): Promise<EgressLoopbackProxy> {
  const defaultState: LoopbackProxyPolicy = { ...initialPolicy }
  const defaultAuth = mintLoopbackProxyCredentials()
  const contextPolicies = new Map<
    string,
    { credentials: LoopbackProxyCredentials; state: LoopbackProxyPolicy }
  >()
  const activeSockets = new Set<Duplex>()
  /** Live sockets per authenticated binding (keyed by its policy state) for `severAll()`. */
  const bindingSockets = new Map<LoopbackProxyPolicy, Set<Duplex>>()

  const trackSocket = (socket: Duplex, binding?: LoopbackProxyPolicy) => {
    if (!activeSockets.has(socket)) {
      activeSockets.add(socket)
      socket.once('close', () => activeSockets.delete(socket))
    }
    if (!binding || socket.destroyed) return
    let owned = bindingSockets.get(binding)
    if (!owned) {
      owned = new Set()
      bindingSockets.set(binding, owned)
    }
    if (owned.has(socket)) return
    const sockets = owned
    sockets.add(socket)
    socket.once('close', () => {
      sockets.delete(socket)
      if (sockets.size === 0 && bindingSockets.get(binding) === sockets) {
        bindingSockets.delete(binding)
      }
    })
  }

  const destroyAll = (sockets: Iterable<Duplex>) => {
    for (const socket of [...sockets]) {
      try {
        socket.destroy()
      } catch {
        /* ignore */
      }
    }
  }

  /** Destroys every live client + upstream socket tracked for `binding` (open tunnels included). */
  const severBinding = (binding: LoopbackProxyPolicy) => {
    const owned = bindingSockets.get(binding)
    if (!owned) return
    bindingSockets.delete(binding)
    destroyAll(owned)
  }

  const { constantTimeStringEqual } = host
  const authenticate = (req: IncomingMessage): LoopbackProxyPolicy | null => {
    const reqHeaders = parseRawHeadersNullProto(req.rawHeaders)
    const parsed = parseBasicProxyAuthorization(reqHeaders['proxy-authorization'])
    if (!parsed) return null
    if (
      constantTimeStringEqual(parsed.username, defaultAuth.credentials.username) &&
      constantTimeStringEqual(parsed.password, defaultAuth.credentials.password)
    ) {
      return defaultState
    }
    const ctxEntry = contextPolicies.get(parsed.username)
    if (
      ctxEntry &&
      constantTimeStringEqual(parsed.username, ctxEntry.credentials.username) &&
      constantTimeStringEqual(parsed.password, ctxEntry.credentials.password)
    ) {
      return ctxEntry.state
    }
    return null
  }

  const runtime: LoopbackProxyRuntime = { host, defaultState, authenticate, trackSocket }
  const server: HttpServer = createHttpServer((req: IncomingMessage, res: ServerResponse) => {
    void handleLoopbackHttpRequest(runtime, req, res)
  })

  server.on('connect', (req: IncomingMessage, clientSocket: NetSocket, head: Buffer) => {
    void handleLoopbackConnect(runtime, req, clientSocket, head)
  })

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject)
      resolve()
    })
  })

  if (defaultState.unref !== false) {
    server.unref()
  }

  const addr = server.address() as AddressInfo
  const url = `http://127.0.0.1:${addr.port}`
  let closed = false

  return {
    url,
    host: '127.0.0.1',
    port: addr.port,
    credentials: defaultAuth.credentials,
    authorizationHeader: defaultAuth.authorizationHeader,
    proxyConfig: {
      server: url,
      username: defaultAuth.credentials.username,
      password: defaultAuth.credentials.password,
    },
    registerContextPolicy(policy: LoopbackProxyPolicy): LoopbackProxyContextBinding {
      const ctxAuth = mintLoopbackProxyCredentials()
      const ctxState: LoopbackProxyPolicy = { ...policy }
      contextPolicies.set(ctxAuth.credentials.username, {
        credentials: ctxAuth.credentials,
        state: ctxState,
      })
      return {
        credentials: ctxAuth.credentials,
        authorizationHeader: ctxAuth.authorizationHeader,
        proxyConfig: {
          server: url,
          username: ctxAuth.credentials.username,
          password: ctxAuth.credentials.password,
        },
        updatePolicy(patch: Partial<LoopbackProxyPolicy>): void {
          Object.assign(ctxState, patch)
        },
        severAll(): void {
          severBinding(ctxState)
        },
        unregister(): void {
          contextPolicies.delete(ctxAuth.credentials.username)
          severBinding(ctxState)
        },
      }
    },
    updatePolicy(patch: Partial<LoopbackProxyPolicy>): void {
      Object.assign(defaultState, patch)
    },
    async close(): Promise<void> {
      if (closed) return
      closed = true
      contextPolicies.clear()
      bindingSockets.clear()
      destroyAll(activeSockets)
      activeSockets.clear()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}
