/**
 * `createDiscoveryEnv` — builds the `DiscoveryEnv` handed to every `DiscoveryProvider` (W2-B).
 *
 * The env is assembled from host-known run state only (approved origins, broker, grant, the
 * run-owned `ScopedBrowser`, the static program graph), so providers never wire transport, scope,
 * or graph access themselves:
 *   - `http`    -> `createScopedHttpClient` over one broker-backed send port (scope = approved
 *                  origins AND `grant.canRead`; dedupe + finite request budget before any byte leaves);
 *   - `browser` -> `createBrowserPort` leasing the run-owned `ScopedBrowser` (a lease close never
 *                  closes the shared browser: its lifecycle stays with the Phase-0 caller);
 *   - `graph`   -> `createGraphView` over the extracted program graph (empty graph when no repo);
 *   - `artifacts` -> injected parser, else a fail-fast parser that rejects with a typed error.
 */
import { httpMethods } from '../../../domain.ts'
import type { HttpMethod } from '../../../domain.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import { createBrowserPort } from '../../boundary/browser/port.ts'
import type { BrowserHandle } from '../../boundary/browser/port.ts'
import { createGraphView } from '../graph/view.ts'
import type { ProgramGraph } from '../graph/program-graph.ts'
import { createScopedHttpClient } from '../surface/http.ts'
import type { ArtifactKind, ArtifactParser, DiscoveryEnv, DiscoveryExchange, DiscoveryRequest, ParsedArtifact } from '../spi.ts'

export interface DiscoveryEnvInput {
  readonly broker: RequestBroker
  readonly grant: Grant
  /** Approved in-scope origins (any spelling; canonicalized here). */
  readonly origins: readonly string[]
  /** Hard ceiling on provider-issued discovery requests (finite, >= 0). */
  readonly maxRequests: number
  readonly signal: AbortSignal
  /** Static program graph; an empty graph is used when no repository is attached. */
  readonly graph?: ProgramGraph | null
  /** Run-owned browser; omitted when the run has no browser capability. */
  readonly browser?: BrowserHandle | null
  readonly artifacts?: ArtifactParser
  readonly runId?: string
  readonly assignmentId?: string
  /** Persona every provider request is sent as (omit for anonymous discovery). */
  readonly persona?: string
  readonly requestTimeoutMs?: number
  /** Broker exchange observer; a returned string becomes `DiscoveryExchange.exchangeId`. */
  readonly onExchange?: (ex: BrokerExchangeResult) => string | void
  readonly isSoft404?: (exchange: DiscoveryExchange) => boolean
}

/** Raised by the default artifact parser: no parser is registered for artifact-backed discovery yet. */
export class DiscoveryArtifactParserUnavailableError extends Error {
  readonly kind: ArtifactKind
  constructor(kind: ArtifactKind) {
    super(`discovery env: no artifact parser is configured for '${kind}' artifacts`)
    this.name = 'DiscoveryArtifactParserUnavailableError'
    this.kind = kind
  }
}

const UNAVAILABLE_ARTIFACT_PARSER: ArtifactParser = Object.freeze({
  parse<K extends ArtifactKind>(kind: K, _artifactId: string, signal: AbortSignal): Promise<ParsedArtifact<K>> {
    if (signal.aborted) return Promise.reject(signal.reason ?? new DOMException('artifact parse aborted', 'AbortError'))
    return Promise.reject(new DiscoveryArtifactParserUnavailableError(kind))
  },
})

/** Empty program graph used when no repository is attached (keeps `env.graph` total). */
export function emptyProgramGraph(): ProgramGraph {
  return { filesScanned: 0, frameworks: [], routes: [], nodes: [], edges: [], globalMiddleware: [], warnings: [] }
}

const HTTP_METHODS: ReadonlySet<string> = new Set(httpMethods)

/** Canonical `scheme://host[:port]` for an http(s) URL/origin, else `null`. */
export function canonicalHttpOrigin(raw: string): string | null {
  try {
    const url = new URL(raw)
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin : null
  } catch {
    return null
  }
}

function canonicalOrigins(origins: readonly string[]): Set<string> {
  const out = new Set<string>()
  for (const raw of origins) {
    const origin = canonicalHttpOrigin(raw)
    if (origin === null) throw new TypeError('createDiscoveryEnv: origins entries must be http(s) origins')
    out.add(origin)
  }
  return out
}

function brokerSendPort(input: DiscoveryEnvInput): (req: DiscoveryRequest, signal: AbortSignal | undefined) => Promise<DiscoveryExchange> {
  return async (req, signal) => {
    if (!HTTP_METHODS.has(req.method)) throw new TypeError(`discovery env: unsupported HTTP method '${req.method}'`)
    const ex = await input.broker.executeHttp({
      origin: req.origin,
      method: req.method as HttpMethod,
      pathAndQuery: req.path,
      ...(req.headers ? { headers: { ...req.headers } } : {}),
      ...(typeof req.body === 'string' ? { body: req.body } : {}),
      ...(input.persona ? { persona: input.persona } : {}),
      followRedirects: false,
      ...(input.requestTimeoutMs !== undefined ? { timeoutMs: input.requestTimeoutMs } : {}),
      ...(input.runId ? { runId: input.runId } : {}),
      ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
    }, input.grant, signal ?? input.signal)
    const exchangeId = input.onExchange?.(ex)
    return {
      request: req,
      status: ex.status,
      headers: ex.respHeaders,
      body: ex.body,
      truncated: ex.bodyTruncated,
      ...(typeof exchangeId === 'string' ? { exchangeId } : {}),
    }
  }
}

/** Assemble the provider env from host-known run state. */
export function createDiscoveryEnv(input: DiscoveryEnvInput): DiscoveryEnv {
  if (!input.broker || typeof input.broker.executeHttp !== 'function') throw new TypeError('createDiscoveryEnv: broker is required')
  if (!input.grant || typeof input.grant.canRead !== 'function') throw new TypeError('createDiscoveryEnv: grant is required')
  const allowed = canonicalOrigins(input.origins)
  const grant = input.grant
  const http = createScopedHttpClient({
    send: brokerSendPort(input),
    scope: { isInScope: origin => allowed.has(origin) && grant.canRead(origin) },
    maxRequests: input.maxRequests,
    signal: input.signal,
    ...(input.isSoft404 ? { isSoft404: input.isSoft404 } : {}),
  })
  const runBrowser = input.browser ?? null
  const browser = runBrowser
    ? createBrowserPort({ openBrowser: async () => ({ browser: runBrowser, close: async () => undefined }) })
    : undefined
  return Object.freeze({
    http,
    ...(browser ? { browser } : {}),
    artifacts: input.artifacts ?? UNAVAILABLE_ARTIFACT_PARSER,
    graph: createGraphView(input.graph ?? emptyProgramGraph()),
    signal: input.signal,
  })
}
