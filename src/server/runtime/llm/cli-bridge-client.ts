/**
 * Typed client for the opt-in host-side Generic Read-Only Agent Bridge (`scripts/kovo-cli-bridge.mjs`).
 *
 * Talks to the bridge over a Unix socket (`unix:///abs/path` or `unix:/abs/path`) or loopback-only TCP
 * (`http://127.0.0.1:<port>`) with the per-launch bearer token read from a token file or `KOVO_CLI_BRIDGE_TOKEN`.
 *
 * Privacy / fail-safe invariants:
 *   - the token rides only the `Authorization` header; it is never logged, echoed, or put in an error message;
 *   - the bridge address never leaves this module: every outcome is a fixed reason code (`bridge_unreachable`,
 *     `bridge_http_<status>`, ...) and the client's telemetry label is the normalized provider `'custom'`;
 *   - transport, HTTP and protocol failures resolve to `{ status: 'fallback' | 'error' }` (never a throw), so the
 *     Code Auditor backend can always fall back to the primary driver. Misconfiguration (bad address / missing
 *     token) throws at construction: a scan that asked for the bridge fails fast instead of silently running without.
 */
import { readFileSync } from 'node:fs'
import { request, type IncomingMessage } from 'node:http'
import { isAbsolute } from 'node:path'

export const CLI_BRIDGE_PROVIDER_NAMES = ['claude', 'codex', 'gemini'] as const
export type CliBridgeProviderName = (typeof CLI_BRIDGE_PROVIDER_NAMES)[number]

export const CLI_BRIDGE_TOKEN_ENV = 'KOVO_CLI_BRIDGE_TOKEN'
/** The bridge refuses tokens shorter than this (`createCliBridgeServer`). */
const MIN_TOKEN_CHARS = 32
// kovo-cap: physical:CLI_BRIDGE_RESPONSE_OOM_GUARD (bridge child output is itself bounded; this guards the socket)
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024
// kovo-cap: physical:CLI_BRIDGE_SOCKET_GRACE (bridge kills the CLI at timeoutMs; allow its group-kill + reply)
const SOCKET_GRACE_MS = 15_000
// kovo-cap: physical:CLI_BRIDGE_DEFAULT_MISSION_TIMEOUT (the bridge's own default when a request omits timeoutMs)
const BRIDGE_DEFAULT_TIMEOUT_MS = 180_000
// kovo-cap: physical:CLI_BRIDGE_HEALTH_TIMEOUT (health is a local, in-process reply)
const HEALTH_TIMEOUT_MS = 5_000
const REASON_RE = /^[a-z0-9_.:-]{1,64}$/i

export type CliBridgeTarget =
  | { readonly kind: 'unix'; readonly socketPath: string }
  | { readonly kind: 'tcp'; readonly port: number }

/** Parse a bridge address; only Unix sockets and `127.0.0.1` loopback are accepted (never a remote host). */
export function parseCliBridgeAddr(addr: string): CliBridgeTarget {
  const raw = addr.trim()
  if (raw.startsWith('unix:')) {
    const socketPath = raw.replace(/^unix:(\/\/)?/, '')
    if (!isAbsolute(socketPath)) throw new Error('cli bridge unix socket path must be absolute')
    return { kind: 'unix', socketPath }
  }
  const m = /^http:\/\/127\.0\.0\.1:(\d{1,5})\/?$/.exec(raw)
  const port = m ? Number(m[1]) : NaN
  if (!Number.isInteger(port) || port < 1 || port > 65_535)
    throw new Error('cli bridge address must be unix:///<socket> or http://127.0.0.1:<port>')
  return { kind: 'tcp', port }
}

/** Read the bridge bearer token (token file first, then `KOVO_CLI_BRIDGE_TOKEN`); never echoed. */
export function readCliBridgeToken(
  tokenFile: string | undefined,
  env: Readonly<Record<string, string | undefined>>,
): string {
  const token = (
    tokenFile ? readFileSync(tokenFile, 'utf8') : (env[CLI_BRIDGE_TOKEN_ENV] ?? '')
  ).trim()
  if (token.length < MIN_TOKEN_CHARS)
    throw new Error(
      `cli bridge token missing or too short (pass a token file or set ${CLI_BRIDGE_TOKEN_ENV})`,
    )
  return token
}

export interface CliBridgeMissionRequest {
  readonly taskId: string
  readonly provider: CliBridgeProviderName
  readonly model?: string
  readonly systemPrompt: string
  readonly userPrompt: string
  readonly repoSnapshotId?: string
  readonly outputJsonSchema?: Record<string, unknown>
  readonly maxTurns?: number
  readonly timeoutMs?: number
}

export interface CliBridgeUsage {
  readonly inputTokens?: number
  readonly outputTokens?: number
  readonly costUsd?: number
}

export type CliBridgeMissionResult =
  | {
      readonly status: 'ok'
      readonly outputText: string
      readonly outputJson?: unknown
      readonly usage?: CliBridgeUsage
    }
  | { readonly status: 'fallback' | 'error'; readonly reason: string }

export interface CliBridgeHealth {
  readonly ok: boolean
  /** Provider -> its CLI binary resolves on the bridge host. */
  readonly providers: Readonly<Record<string, boolean>>
}

export interface CliBridgeClient {
  /** Normalized, secret-free provider label for events / telemetry (never the address or token). */
  readonly telemetryProvider: 'custom'
  health(signal?: AbortSignal): Promise<CliBridgeHealth>
  runReadOnlyAgent(
    req: CliBridgeMissionRequest,
    signal?: AbortSignal,
  ): Promise<CliBridgeMissionResult>
}

interface RawReply {
  readonly status: number
  readonly body: unknown
}

type Transport = { kind: 'reply'; reply: RawReply } | { kind: 'fail'; reason: string }

const reasonCode = (v: unknown, fallback: string): string =>
  typeof v === 'string' && REASON_RE.test(v) ? v : fallback

function readReply(res: IncomingMessage): Promise<Transport> {
  return new Promise(resolve => {
    const chunks: Buffer[] = []
    let size = 0
    res.on('data', (c: Buffer) => {
      size += c.length
      if (size > MAX_RESPONSE_BYTES) {
        res.destroy()
        return resolve({ kind: 'fail', reason: 'bridge_response_too_large' })
      }
      chunks.push(c)
    })
    res.on('error', () => resolve({ kind: 'fail', reason: 'bridge_unreachable' }))
    res.on('end', () => {
      try {
        const body: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'))
        resolve({ kind: 'reply', reply: { status: res.statusCode ?? 0, body } })
      } catch {
        resolve({ kind: 'fail', reason: 'invalid_bridge_response' })
      }
    })
  })
}

/** Create a bridge client; throws on an invalid address or a missing token (fail fast on misconfiguration). */
export function createCliBridgeClient(opts: {
  readonly addr: string
  readonly tokenFile?: string
  /** Injected env (`runtimeConfigEnv()`): only `KOVO_CLI_BRIDGE_TOKEN` is read, when no token file is given. */
  readonly env: Readonly<Record<string, string | undefined>>
}): CliBridgeClient {
  const target = parseCliBridgeAddr(opts.addr)
  const token = readCliBridgeToken(opts.tokenFile, opts.env)
  const where =
    target.kind === 'unix'
      ? { socketPath: target.socketPath }
      : { host: '127.0.0.1', port: target.port }

  const call = (
    method: 'GET' | 'POST',
    path: string,
    body: unknown,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<Transport> =>
    new Promise(resolve => {
      if (signal?.aborted) return resolve({ kind: 'fail', reason: 'aborted' })
      const payload = body === undefined ? undefined : JSON.stringify(body)
      let settled = false
      const done = (t: Transport): void => {
        if (settled) return
        settled = true
        signal?.removeEventListener('abort', onAbort)
        resolve(t)
      }
      const req = request(
        {
          ...where,
          method,
          path,
          headers: {
            authorization: `Bearer ${token}`,
            ...(payload !== undefined
              ? {
                  'content-type': 'application/json',
                  'content-length': Buffer.byteLength(payload),
                }
              : {}),
          },
        },
        res => void readReply(res).then(done),
      )
      const onAbort = (): void => {
        req.destroy()
        done({ kind: 'fail', reason: 'aborted' })
      }
      signal?.addEventListener('abort', onAbort, { once: true })
      req.setTimeout(timeoutMs, () => {
        req.destroy()
        done({ kind: 'fail', reason: 'bridge_timeout' })
      })
      req.on('error', () => done({ kind: 'fail', reason: 'bridge_unreachable' }))
      req.end(payload)
    })

  return {
    telemetryProvider: 'custom',
    async health(signal) {
      const t = await call('GET', '/v1/health', undefined, HEALTH_TIMEOUT_MS, signal)
      if (t.kind !== 'reply' || t.reply.status !== 200) return { ok: false, providers: {} }
      const b = t.reply.body as {
        ok?: unknown
        providers?: Record<string, { available?: unknown }>
      }
      const providers: Record<string, boolean> = {}
      for (const p of CLI_BRIDGE_PROVIDER_NAMES) providers[p] = b.providers?.[p]?.available === true
      return { ok: b.ok === true, providers }
    },
    async runReadOnlyAgent(req, signal) {
      const t = await call(
        'POST',
        '/v1/read-only-agent',
        req,
        (req.timeoutMs ?? BRIDGE_DEFAULT_TIMEOUT_MS) + SOCKET_GRACE_MS,
        signal,
      )
      if (t.kind === 'fail')
        return { status: t.reason === 'aborted' ? 'error' : 'fallback', reason: t.reason }
      const b = (t.reply.body ?? {}) as Record<string, unknown>
      if (b.status === 'ok' && t.reply.status === 200) {
        const usage =
          b.usage && typeof b.usage === 'object' ? (b.usage as CliBridgeUsage) : undefined
        return {
          status: 'ok',
          outputText: typeof b.outputText === 'string' ? b.outputText : '',
          ...(b.outputJson !== undefined ? { outputJson: b.outputJson } : {}),
          ...(usage ? { usage } : {}),
        }
      }
      if (b.status === 'fallback')
        return { status: 'fallback', reason: reasonCode(b.fallbackReason, 'bridge_fallback') }
      return {
        status: 'error',
        reason: reasonCode(b.error, `bridge_http_${t.reply.status}`),
      }
    },
  }
}
