/**
 * Recall v11 Move 2 — 5-Primitive Plain Brokered Reproducer Runtime (`worker/kovo_verify/reproducer.ts`).
 *
 * ZERO claim DSL (`ch.prove`, `ctx.expect.*`, `ctx.prove_*`, `ctx.assert.*`) and ZERO `src/` imports.
 * Scripts execute strictly through 5 brokered primitives (`ctx.http`, `ctx.browser`, `ctx.canary`,
 * `ctx.race`, `ctx.oast`) plus derived credential provenance (`ctx.deriveCredential`), while the
 * host's `HostTranscriptAdjudicator` reads the HMAC-signed `HostFactLog` and adjudicates fail-closed
 * through the pure confirmation kernel. Universal host-settled proofs (`ctx.prove.{isolation,mutation,headerContract,
 * revocation,conservation}`) and `ctx.promoteCapability` are thin RPC forwards: the host runs every arm, the kernel
 * settles twice, and the worker only receives the scrubbed verdict.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import type { BrowserExchange, HttpExchange, HttpOptions, HttpTarget, OobCheck, OobHandle, RaceBurstHopResult, RpcContext, RpcEnvelope, SealedCapabilityResult } from '../rpc-contract.ts'

export const REPRODUCER_RUNTIME_VERSION = 'kovo_reproducer/v11'
export const KOVO_VERIFY_COMPAT_SDK_VERSION = 'kovo_verify/v8'

export interface DerivedCredentialHandle {
  readonly handle: string
  readonly mintedExchangeId: string
  readonly parentPersona: string | null
  readonly kind: string
  readonly headerName?: string
  asBearer(): { readonly handle: string; readonly target: 'bearer' }
  asHeader(headerName?: string): { readonly handle: string; readonly target: 'header'; readonly headerName: string }
  asCookie(cookieName?: string): { readonly handle: string; readonly target: 'cookie'; readonly cookieName?: string }
  asQuery(queryParam: string): { readonly handle: string; readonly target: 'url'; readonly queryParam: string }
}

export interface ReproducerHttpOptions extends Omit<HttpOptions, 'capability'> {
  readonly capability?: HttpOptions['capability'] | DerivedCredentialHandle
  readonly credential?: DerivedCredentialHandle | string
}

export interface ReproducerBrowserOptions {
  readonly as?: string
  readonly persona?: string
  readonly headers?: Record<string, string>
  readonly waitForSelector?: string
  readonly expectedSentinel?: string
  readonly timeoutMs?: number
}

export interface ReproducerRaceOptions {
  readonly count?: number
  readonly method?: string
  readonly as?: string
  readonly persona?: string
  readonly headers?: Record<string, string>
  readonly body?: unknown
  readonly json?: unknown
  readonly capability?: HttpOptions['capability'] | DerivedCredentialHandle
  readonly credential?: DerivedCredentialHandle | string
  readonly timeoutMs?: number
}

export interface ReproducerCanaryApi {
  mint(opts?: { readonly label?: string; readonly purpose?: string }): Promise<OobHandle>
  check(tokenOrHandle: string | OobHandle): Promise<OobCheck>
}

export interface ReproducerOastApi {
  mint(opts?: { readonly label?: string; readonly purpose?: string }): Promise<OobHandle>
  check(tokenOrHandle: string | OobHandle): Promise<OobCheck>
  wait(tokenOrHandle: string | OobHandle, opts?: { readonly timeoutMs?: number }): Promise<OobCheck>
}

export type ReproducerProveInput = Record<string, unknown>
export interface ReproducerProveApi {
  isolation(input: ReproducerProveInput): Promise<Record<string, unknown>>
  mutation(input: ReproducerProveInput): Promise<Record<string, unknown>>
  headerContract(input: ReproducerProveInput): Promise<Record<string, unknown>>
  revocation(input: ReproducerProveInput): Promise<Record<string, unknown>>
  conservation(input: ReproducerProveInput): Promise<Record<string, unknown>>
}
export interface ReproducerPromotedArm {
  readonly arm: string
  readonly target: string
  readonly sourceExchangeId: string
  readonly leafPath: string
}

export interface ReproducerSummaryInput {
  readonly title?: string
  readonly vulnClass?: string
  readonly severity?: 'info' | 'low' | 'medium' | 'high' | 'critical'
  readonly notes?: string
}

export interface ReproducerContext {
  readonly runId: string
  readonly targetOrigin: string
  readonly targetOrigins: readonly string[]
  readonly http: (target: HttpTarget, opts?: ReproducerHttpOptions) => Promise<HttpExchange>
  readonly browser: (target: HttpTarget, opts?: ReproducerBrowserOptions) => Promise<BrowserExchange>
  readonly canary: ReproducerCanaryApi
  readonly race: (target: HttpTarget, opts?: ReproducerRaceOptions) => Promise<RaceBurstHopResult>
  readonly oast: ReproducerOastApi
  readonly deriveCredential: (
    exchange: HttpExchange | string,
    selector: string | { readonly jsonPath?: string; readonly header?: string; readonly setCookie?: string; readonly locationQuery?: string },
    opts?: { readonly kind?: string; readonly headerName?: string; readonly parentPersona?: string; readonly allowedOrigins?: string[] },
  ) => Promise<DerivedCredentialHandle>
  readonly prove: ReproducerProveApi
  readonly promoteCapability: (input: {
    readonly exchangeId?: string
    readonly exchange?: HttpExchange | string
    readonly leafPath: string
    readonly target?: 'bearer' | 'header' | 'cookie'
    readonly name?: string
  }) => Promise<ReproducerPromotedArm>
  readonly summary: (meta: ReproducerSummaryInput) => ReproducerRunOutput
}

/** Universal `ctx.prove.*` method -> host RPC op (served by `VerifyRpcServer`). */
export const REPRODUCER_PROVE_OPS = Object.freeze({
  isolation: 'prove.isolation',
  mutation: 'prove.mutation',
  headerContract: 'prove.headerContract',
  revocation: 'prove.revocation',
  conservation: 'prove.conservation',
} as const)

export interface ReproducerRunOutput {
  readonly mode: 'plain_reproducer'
  readonly runtimeVersion: string
  readonly title: string
  readonly vulnClass?: string
  readonly severity?: string
  readonly notes?: string
  readonly exchangeIds: readonly string[]
  readonly browserTraceIds: readonly string[]
  readonly oobTokens: readonly string[]
  readonly raceBatchIds: readonly string[]
  readonly derivedCredentials: ReadonlyArray<{
    readonly handle: string
    readonly mintedExchangeId: string
    readonly parentPersona: string | null
    readonly kind: string
  }>
}

export type ReproducerRpcCaller = (op: string, args: Record<string, unknown>, timeoutMs?: number) => Promise<unknown>

interface RpcTransport { readonly socketPath: string; readonly token: string; readonly nonce: string }

function readRpcContext(): RpcContext {
  const raw = JSON.parse(readFileSync(process.env.KOVO_RPC_CONTEXT_FILE ?? '/kovo-rpc/context.json', 'utf8')) as Record<string, unknown>
  return {
    nonce: typeof raw.nonce === 'string' ? raw.nonce : '',
    runId: typeof raw.runId === 'string' ? raw.runId : 'unknown-run',
    targetOrigins: Array.isArray(raw.targetOrigins) ? raw.targetOrigins.filter((v): v is string => typeof v === 'string') : [],
    sdkVersion: typeof raw.sdkVersion === 'string' ? raw.sdkVersion : KOVO_VERIFY_COMPAT_SDK_VERSION,
  }
}

function createSocketRpcCaller(transport: RpcTransport): ReproducerRpcCaller {
  return (op, args, timeoutMs = 60_000) => {
    const payload = JSON.stringify({ op, args })
    return new Promise((resolve, reject) => {
      const req = httpRequest({
        socketPath: transport.socketPath,
        path: '/rpc',
        method: 'POST',
        timeout: timeoutMs,
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          'x-kovo-rpc-token': transport.token,
          'x-kovo-verify-nonce': transport.nonce,
          'x-kovo-sdk-version': KOVO_VERIFY_COMPAT_SDK_VERSION,
        },
      }, res => {
        const chunks: Buffer[] = []
        let size = 0
        res.on('data', (c: Buffer) => {
          size += c.length
          if (size > 8 * 1024 * 1024) { res.destroy(); reject(new Error('Reproducer RPC response exceeded 8MB limit.')); return }
          chunks.push(c)
        })
        res.on('end', () => {
          let env: RpcEnvelope
          try { env = JSON.parse(Buffer.concat(chunks).toString('utf8')) as RpcEnvelope } catch { reject(new Error('Reproducer RPC returned malformed JSON.')); return }
          if (!env.ok) reject(new Error(env.error ?? 'Reproducer RPC call failed.'))
          else resolve(env.result)
        })
      })
      req.on('timeout', () => req.destroy(new Error('Reproducer RPC call timed out.')))
      req.on('error', reject)
      req.end(payload)
    })
  }
}

function splitTarget(target: HttpTarget, defaultOrigin: string): { origin: string; path: string; method?: string } {
  if (typeof target === 'string') {
    const t = target.trim()
    const m = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(.+)$/i.exec(t)
    const raw = m ? m[2]!.trim() : t
    if (/^https?:\/\//i.test(raw)) {
      const u = new URL(raw)
      return { origin: u.origin, path: `${u.pathname}${u.search}`, ...(m ? { method: m[1]!.toUpperCase() } : {}) }
    }
    return { origin: defaultOrigin, path: raw.startsWith('/') ? raw : `/${raw}`, ...(m ? { method: m[1]!.toUpperCase() } : {}) }
  }
  const raw = target.url ?? target.path ?? target.pathAndQuery ?? target.endpoint ?? target.route ?? '/'
  const nested = splitTarget(raw, target.origin ?? defaultOrigin)
  return { origin: target.origin ?? nested.origin, path: nested.path, ...(target.method ? { method: target.method.toUpperCase() } : nested.method ? { method: nested.method } : {}) }
}

function unwrapCredential(raw: HttpOptions['capability'] | DerivedCredentialHandle | string | undefined): unknown {
  if (!raw) return undefined
  if (typeof raw === 'string') return raw
  if ('asBearer' in raw && typeof raw.asBearer === 'function') {
    return raw.headerName ? raw.asHeader(raw.headerName) : raw.handle
  }
  return raw
}

function hydrateHttp(raw: HttpExchange): HttpExchange {
  const body = typeof raw.body === 'string' ? raw.body : ''
  let parsed = raw.json
  if (parsed == null && body.trim()) {
    try { parsed = JSON.parse(body) } catch { parsed = null }
  }
  return { ...raw, body, text: body, json: parsed ?? null, data: parsed ?? null, headers: raw.headers ?? {} }
}

function parseSelector(sel: string): Record<string, unknown> {
  const t = sel.trim()
  if (/^header:/i.test(t)) return { header: t.slice(7).trim() }
  if (/^(?:set)?cookie:/i.test(t)) return { setCookie: t.replace(/^(?:set)?cookie:/i, '').trim() }
  if (/^(?:location)?query:/i.test(t)) return { locationQuery: t.replace(/^(?:location)?query:/i, '').trim() }
  return { jsonPath: t.startsWith('$') ? t : `$.${t}` }
}

function tokenOf(tokenOrHandle: string | OobHandle): string {
  return typeof tokenOrHandle === 'string' ? tokenOrHandle.trim() : tokenOrHandle.token
}

/** Build the 5-primitive plain brokered `ReproducerContext` (accepts an injected RPC caller for hermetic tests). */
export function createReproducerContext(opts?: {
  readonly rpc?: ReproducerRpcCaller
  readonly context?: Pick<RpcContext, 'runId' | 'targetOrigins'>
}): { readonly ctx: ReproducerContext; readonly collectOutput: (meta?: ReproducerSummaryInput) => ReproducerRunOutput } {
  const rpcCtx = opts?.context ?? readRpcContext()
  const callRpc: ReproducerRpcCaller = opts?.rpc ?? createSocketRpcCaller({
    socketPath: process.env.KOVO_RPC_SOCKET ?? '/kovo-rpc/verify.sock',
    token: readFileSync(process.env.KOVO_RPC_TOKEN_FILE ?? '/kovo-rpc/token', 'utf8').trim(),
    nonce: process.env.KOVO_VERIFY_NONCE ?? (rpcCtx as RpcContext).nonce ?? '',
  })
  const targetOrigins = [...rpcCtx.targetOrigins]
  const targetOrigin = targetOrigins[0] ?? ''
  const exchangeIds: string[] = []
  const browserTraceIds: string[] = []
  const oobTokens: string[] = []
  const raceBatchIds: string[] = []
  const exchangePersonas = new Map<string, string | null>()
  const derivedCredentials: Array<{ handle: string; mintedExchangeId: string; parentPersona: string | null; kind: string }> = []

  const http = async (target: HttpTarget, reqOpts: ReproducerHttpOptions = {}): Promise<HttpExchange> => {
    const split = splitTarget(target, targetOrigin)
    const rawBody = reqOpts.json ?? reqOpts.jsonBody ?? reqOpts.body ?? reqOpts.textBody
    const body = rawBody === undefined || rawBody === null ? undefined : (typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody))
    const headers = reqOpts.headers ? { ...reqOpts.headers } : undefined
    const effectiveHeaders = body !== undefined && typeof rawBody !== 'string' && !Object.keys(headers ?? {}).some(k => k.toLowerCase() === 'content-type')
      ? { 'content-type': 'application/json', ...(headers ?? {}) } : headers
    const persona = reqOpts.as ?? reqOpts.persona
    const cap = unwrapCredential(reqOpts.credential ?? reqOpts.capability)
    const res = hydrateHttp(await callRpc('http', {
      origin: split.origin,
      method: (reqOpts.method ?? split.method ?? 'GET').toUpperCase(),
      pathAndQuery: split.path,
      ...(effectiveHeaders ? { headers: effectiveHeaders } : {}),
      ...(body !== undefined ? { body } : {}),
      ...(persona && !cap ? { persona } : {}),
      ...(cap !== undefined ? { capability: cap } : {}),
      ...(reqOpts.arm ? { arm: reqOpts.arm } : {}),
      ...(reqOpts.followRedirects !== undefined ? { followRedirects: reqOpts.followRedirects } : {}),
      ...(reqOpts.timeoutMs !== undefined ? { timeoutMs: reqOpts.timeoutMs } : {}),
    }, reqOpts.timeoutMs) as HttpExchange)
    if (res.exchangeId) {
      exchangeIds.push(res.exchangeId)
      exchangePersonas.set(res.exchangeId, persona ?? null)
    }
    return res
  }

  const browser = async (target: HttpTarget, bOpts: ReproducerBrowserOptions = {}): Promise<BrowserExchange> => {
    const split = splitTarget(target, targetOrigin)
    const url = `${split.origin}${split.path}`
    const persona = bOpts.as ?? bOpts.persona
    const res = await callRpc('browser', {
      url,
      origin: split.origin,
      ...(persona ? { persona } : {}),
      ...(bOpts.headers ? { headers: bOpts.headers } : {}),
      ...(bOpts.waitForSelector ? { waitForSelector: bOpts.waitForSelector } : {}),
      ...(bOpts.timeoutMs !== undefined ? { timeoutMs: bOpts.timeoutMs } : {}),
    }, bOpts.timeoutMs) as BrowserExchange
    if (res.exchangeId) browserTraceIds.push(res.exchangeId)
    return res
  }

  const mintOob = async (mOpts?: { readonly label?: string; readonly purpose?: string }): Promise<OobHandle> => {
    const handle = await callRpc('oob', { action: 'mint', ...(mOpts?.label ? { label: mOpts.label } : {}), ...(mOpts?.purpose ? { purpose: mOpts.purpose } : {}) }) as OobHandle
    if (handle.token) oobTokens.push(handle.token)
    return handle
  }

  const checkOob = async (tokenOrHandle: string | OobHandle): Promise<OobCheck> =>
    await callRpc('oob', { action: 'check', token: tokenOf(tokenOrHandle) }) as OobCheck

  const waitOob = async (tokenOrHandle: string | OobHandle, wOpts?: { readonly timeoutMs?: number }): Promise<OobCheck> =>
    await callRpc('oob', { action: 'wait', token: tokenOf(tokenOrHandle), ...(wOpts?.timeoutMs !== undefined ? { timeoutMs: wOpts.timeoutMs } : {}) }, (wOpts?.timeoutMs ?? 15_000) + 5_000) as OobCheck

  const race = async (target: HttpTarget, rOpts: ReproducerRaceOptions = {}): Promise<RaceBurstHopResult> => {
    const split = splitTarget(target, targetOrigin)
    const count = Math.max(2, Math.min(20, Math.floor(rOpts.count ?? 4)))
    const rawBody = rOpts.json ?? rOpts.body
    const body = rawBody === undefined || rawBody === null ? undefined : (typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody))
    const persona = rOpts.as ?? rOpts.persona
    const cap = unwrapCredential(rOpts.credential ?? rOpts.capability)
    const one = {
      origin: split.origin,
      method: (rOpts.method ?? split.method ?? 'POST').toUpperCase(),
      pathAndQuery: split.path,
      ...(rOpts.headers ? { headers: rOpts.headers } : {}),
      ...(body !== undefined ? { body } : {}),
      ...(persona && !cap ? { persona } : {}),
      ...(cap !== undefined ? { capability: cap } : {}),
    }
    const res = await callRpc('race', { requests: Array.from({ length: count }, () => one), ...(rOpts.timeoutMs !== undefined ? { timeoutMs: rOpts.timeoutMs } : {}) }, rOpts.timeoutMs) as RaceBurstHopResult
    if (res.raceBatchId) raceBatchIds.push(res.raceBatchId)
    for (const ex of res.exchanges ?? []) if (ex.exchangeId) exchangeIds.push(ex.exchangeId)
    return res
  }

  const deriveCredential: ReproducerContext['deriveCredential'] = async (exchange, selector, dOpts = {}) => {
    const mintedExchangeId = typeof exchange === 'string' ? exchange.trim() : exchange.exchangeId
    const sel = typeof selector === 'string' ? parseSelector(selector) : selector
    const sealed = await callRpc('capability.seal', {
      exchangeId: mintedExchangeId,
      slot: dOpts.kind ?? 'derived_credential',
      ...sel,
      ...(dOpts.kind ? { kind: dOpts.kind } : {}),
      ...(dOpts.headerName ? { defaultHeaderName: dOpts.headerName } : {}),
      ...(dOpts.allowedOrigins ? { allowedOrigins: dOpts.allowedOrigins } : {}),
    }) as SealedCapabilityResult
    const parentPersona = dOpts.parentPersona ?? exchangePersonas.get(mintedExchangeId) ?? null
    const metaKind = typeof sealed.meta?.kind === 'string' ? sealed.meta.kind : undefined
    const kind = dOpts.kind ?? metaKind ?? 'api_key'
    derivedCredentials.push({ handle: sealed.handle, mintedExchangeId, parentPersona, kind })
    return {
      handle: sealed.handle,
      mintedExchangeId,
      parentPersona,
      kind,
      ...(dOpts.headerName ? { headerName: dOpts.headerName } : {}),
      asBearer: () => ({ handle: sealed.handle, target: 'bearer' as const }),
      asHeader: (headerName = dOpts.headerName ?? 'x-api-key') => ({ handle: sealed.handle, target: 'header' as const, headerName }),
      asCookie: cookieName => ({ handle: sealed.handle, target: 'cookie' as const, ...(cookieName ? { cookieName } : {}) }),
      asQuery: queryParam => ({ handle: sealed.handle, target: 'url' as const, queryParam }),
    }
  }

  const proveVia = (op: string, timeoutMs: number) => async (input: ReproducerProveInput): Promise<Record<string, unknown>> => {
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error(`ctx.${op} requires an argument object.`)
    return await callRpc(op, { ...input }, timeoutMs) as Record<string, unknown>
  }
  const prove: ReproducerProveApi = Object.freeze({
    isolation: proveVia(REPRODUCER_PROVE_OPS.isolation, 70_000),
    mutation: proveVia(REPRODUCER_PROVE_OPS.mutation, 70_000),
    headerContract: proveVia(REPRODUCER_PROVE_OPS.headerContract, 90_000),
    revocation: proveVia(REPRODUCER_PROVE_OPS.revocation, 90_000),
    conservation: proveVia(REPRODUCER_PROVE_OPS.conservation, 120_000),
  })
  const promoteCapability: ReproducerContext['promoteCapability'] = async input => {
    const { exchange, ...rest } = input
    const exchangeId = rest.exchangeId ?? (typeof exchange === 'string' ? exchange : exchange?.exchangeId)
    return await callRpc('promoteCapability', { ...rest, ...(exchangeId ? { exchangeId } : {}) }, 30_000) as ReproducerPromotedArm
  }

  const collectOutput = (meta: ReproducerSummaryInput = {}): ReproducerRunOutput => ({
    mode: 'plain_reproducer',
    runtimeVersion: REPRODUCER_RUNTIME_VERSION,
    title: meta.title?.trim() || 'Plain brokered reproducer transcript',
    ...(meta.vulnClass ? { vulnClass: meta.vulnClass } : {}),
    ...(meta.severity ? { severity: meta.severity } : {}),
    ...(meta.notes ? { notes: meta.notes } : {}),
    exchangeIds: [...exchangeIds],
    browserTraceIds: [...browserTraceIds],
    oobTokens: [...oobTokens],
    raceBatchIds: [...raceBatchIds],
    derivedCredentials: [...derivedCredentials],
  })

  const ctx: ReproducerContext = Object.freeze({
    runId: rpcCtx.runId,
    targetOrigin,
    targetOrigins: Object.freeze(targetOrigins),
    http,
    browser,
    canary: Object.freeze({ mint: mintOob, check: checkOob }),
    race,
    oast: Object.freeze({ mint: mintOob, check: checkOob, wait: waitOob }),
    deriveCredential,
    prove,
    promoteCapability,
    summary: collectOutput,
  })
  return { ctx, collectOutput }
}

/** Run a plain 5-primitive brokered reproducer and emit its transcript summary (zero claim DSL). */
export async function runReproducer(
  fn: (ctx: ReproducerContext) => Promise<ReproducerSummaryInput | ReproducerRunOutput | void>,
  opts?: { readonly rpc?: ReproducerRpcCaller; readonly context?: Pick<RpcContext, 'runId' | 'targetOrigins'>; readonly resultPath?: string | null },
): Promise<ReproducerRunOutput> {
  const { ctx, collectOutput } = createReproducerContext(opts)
  const raw = await fn(ctx)
  const out: ReproducerRunOutput = raw && typeof raw === 'object' && 'mode' in raw && raw.mode === 'plain_reproducer'
    ? raw
    : collectOutput(raw && typeof raw === 'object' ? (raw as ReproducerSummaryInput) : {})
  const resultFile = opts?.resultPath === undefined ? process.env.KOVO_VERIFY_RESULT_FILE : opts.resultPath
  if (resultFile) writeFileSync(resultFile, JSON.stringify(out), 'utf8')
  return out
}
