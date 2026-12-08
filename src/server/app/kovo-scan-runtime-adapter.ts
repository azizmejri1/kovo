/**
 * Live host binding of the `KovoScanRuntime` port (EXPERIMENT-HARNESS-ARCH b, closes Opus pre-merge review R1).
 *
 * Binds the six capability ports to real host primitives so `scripts/arena-race.ts` can drive
 * `KovoEngine.run(KovoScanRuntime, KovoEngineConfig)` end to end:
 *   - broker    — in-scope HTTP sender with a per-persona header / cookie / CSRF jar; every exchange is recorded into a
 *                 run-scoped HMAC-signed `HostFactLog`, the Plane-1 `CapturedWireVault`, and the `LiveRoleDenialLedger`;
 *   - kernel    — the public confirmation-kernel facade (`createKernel().evaluateTerminalOracle`); the adapter never mints
 *                 `confirmed: true` itself and only forwards evidence refs recorded by this runtime's own fact log;
 *   - vault     — live vault templates + live role-denial ledger pair count;
 *   - browser   — an injected Playwright-style page when attached, else an HTTP GET through the broker;
 *   - repo      — read-only, realpath-jailed slice reader (`null` in black-box runs);
 *   - telemetry — counter map, injected spend meter, elapsed seconds.
 * The host owns disposal: `dispose()` clears every per-run store.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { readFile, realpath } from 'node:fs/promises'
import { isAbsolute, relative, resolve } from 'node:path'
import type {
  KovoScanRuntime,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeProveResult,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import { egressFetch } from '../boundary/egress/gateway.ts'
import { CSRF_HEADER_NAMES, CapturedWireVault } from '../engine/captured-wire-vault.ts'
import { LiveRoleDenialLedger } from '../engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../host-fact-log.ts'
import { createKernel } from '../kernel/index.ts'

/** Response header carrying the host fact-log exchange id an engine passes back as `kernel.prove` evidence. */
export const RUNTIME_EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'

/** Static per-persona wire credentials (headers + cookies) and the persona's tenant (role-denial pairing). */
export interface RuntimePersonaWire {
  readonly headers?: Readonly<Record<string, string>>
  readonly cookies?: Readonly<Record<string, string>>
  readonly tenant?: string | null
}

/** The subset of a Playwright `Page` the browser port drives. */
export interface RuntimeBrowserPage {
  goto(url: string): Promise<{ status(): number } | null>
  title(): Promise<string>
}

export interface KovoScanRuntimeOptions {
  /** In-scope target URL; the broker refuses every other origin (fail-closed). */
  readonly target: string
  readonly runId?: string
  readonly personas?: Readonly<Record<string, RuntimePersonaWire>>
  readonly fetchImpl?: typeof fetch
  /** Per-persona headless page; personas without one fall back to an HTTP GET through the broker. */
  readonly browserPages?: Readonly<Record<string, RuntimeBrowserPage>>
  /** Repository root for white-box runs; `null` / absent => black-box (`repo: null`). */
  readonly repoDir?: string | null
  /** Host LLM spend meter in USD; zero-LLM runs spend nothing. */
  readonly spendMeter?: () => number
  readonly nowMs?: () => number
}

export interface HostedKovoScanRuntime extends KovoScanRuntime {
  readonly runId: string
  counters(): Readonly<Record<string, number>>
  dispose(): void
}

const TITLE_RE = /<title[^>]*>([^<]*)<\/title>/i
const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

function headersToRecord(h: Headers): Record<string, string> {
  const out: Record<string, string> = {}
  h.forEach((v, k) => {
    if (k !== 'set-cookie') out[k] = v
  })
  return out
}

function cookieHeader(jar: ReadonlyMap<string, string>): string | null {
  return jar.size === 0 ? null : [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
}

function absorbSetCookies(jar: Map<string, string>, h: Headers): void {
  for (const line of h.getSetCookie()) {
    const pair = line.split(';', 1)[0] ?? ''
    const eq = pair.indexOf('=')
    const [name, value] = [pair.slice(0, eq).trim(), pair.slice(eq + 1).trim()]
    if (eq > 0) void (value === '' ? jar.delete(name) : jar.set(name, value))
  }
}

/** Read lines `start..end` (1-based, inclusive) of a file inside `rootDir`; `null` when it resolves outside. */
async function readJailedSlice(rootDir: string, relPath: string, start: number, end: number) {
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end < start) {
    throw new RangeError(`repo.readSlice needs 1-based start <= end (got ${start}..${end})`)
  }
  const root = await realpath(resolve(rootDir))
  const abs = await realpath(resolve(root, relPath))
  const rel = relative(root, abs)
  if (rel.startsWith('..') || isAbsolute(rel)) return null
  return (await readFile(abs, 'utf8'))
    .split('\n')
    .slice(start - 1, end)
    .join('\n')
}

export function createKovoScanRuntime(opts: KovoScanRuntimeOptions): HostedKovoScanRuntime {
  const targetUrl = new URL(opts.target)
  const origin = targetUrl.origin
  const runId = opts.runId ?? `rt-${randomUUID()}`
  // Default dialer is the canonical EgressGateway pinned to the in-scope origin (metadata blocked, no redirects).
  const egressPolicy = {
    allowedOrigins: [origin],
    allowedPrivateHosts: [targetUrl.hostname],
    followRedirects: false,
  }
  const fetchImpl: typeof fetch =
    opts.fetchImpl ??
    ((input, init) => egressFetch(input instanceof Request ? input.url : input, init, egressPolicy))
  const now = opts.nowMs ?? Date.now
  const startedMs = now()
  const personas = opts.personas ?? {}
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1): void => {
    counters.set(name, (counters.get(name) ?? 0) + delta)
  }
  const factLog = new HostFactLog({ signingKey: randomBytes(32).toString('hex'), runId })
  const recordedIds = new Set<string>()
  const vault = new CapturedWireVault()
  vault.bindRun(runId)
  const ledger = new LiveRoleDenialLedger({ count: c => bump(c) })
  const kernel = createKernel()
  const cookieJars = new Map<string, Map<string, string>>()
  const csrfJars = new Map<string, Map<string, string>>()
  const jarFor = <V>(m: Map<string, Map<string, V>>, persona: string): Map<string, V> => {
    let jar = m.get(persona)
    if (!jar) m.set(persona, (jar = new Map()))
    return jar
  }
  let seq = 0
  let disposed = false

  async function send(persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> {
    if (disposed) throw new Error(`KovoScanRuntime ${runId} is disposed`)
    const url = new URL(req.url, targetUrl)
    if (url.origin !== origin) {
      bump('broker.off_scope_refused')
      throw new Error(`broker refused off-scope origin ${url.origin} (in scope: ${origin})`)
    }
    const method = req.method.toUpperCase()
    const wire = personas[persona]
    const cookies = jarFor(cookieJars, persona)
    if (cookies.size === 0)
      Object.entries(wire?.cookies ?? {}).forEach(([k, v]) => cookies.set(k, v))
    const headers: Record<string, string> = { ...wire?.headers, ...req.headers }
    const cookie = cookieHeader(cookies)
    if (cookie !== null && headers.cookie === undefined) headers.cookie = cookie
    if (!READ_METHODS.has(method)) {
      for (const [name, value] of jarFor(csrfJars, persona)) headers[name] ??= value
    }
    const exchangeId = `${runId}:x${++seq}`
    const startedAt = now()
    const res = await fetchImpl(url, { method, headers, body: req.body, redirect: 'manual' })
    const body = await res.text()
    absorbSetCookies(cookies, res.headers)
    const respHeaders = headersToRecord(res.headers)
    for (const name of CSRF_HEADER_NAMES) {
      const v = respHeaders[name]
      if (v) jarFor(csrfJars, persona).set(name, v)
    }
    const pathAndQuery = `${url.pathname}${url.search}`
    const status = res.status
    const common = { exchangeId, origin, method, pathAndQuery, status, requestHeaders: headers }
    const tenant = wire?.tenant ?? null
    const requestBody = req.body ?? null
    factLog.recordExchange({
      ...common,
      ...{ op: 'http', url: url.href, rawRequestBody: requestBody, responseHeaders: respHeaders },
      ...{ rawResponseBody: body, actor: persona, actorTenant: tenant, startedAt, endedAt: now() },
    })
    recordedIds.add(exchangeId)
    const ledgerEx = { credKey: wire ? persona : null, tenant, requestBody, responseBody: body }
    ledger.recordExchange({ ...common, ...ledgerEx, responseHeaders: respHeaders })
    vault.record({
      ...{ origin, method, path: pathAndQuery, requestHeaders: headers, requestBody: req.body },
      ...{ responseStatus: status, responseHeaders: respHeaders, responseBody: body },
      ...{ personaLabel: persona, hostExchangeId: exchangeId },
    })
    bump('broker.exchanges')
    return { status, headers: { ...respHeaders, [RUNTIME_EXCHANGE_ID_HEADER]: exchangeId }, body }
  }

  const reject = (oracle: string, reasonCode: string): RuntimeProveResult => {
    bump(`kernel.rejected.${reasonCode}`)
    return { confirmed: false, oracle, reasonCode }
  }

  const repoDir = opts.repoDir ?? null
  const repo: KovoScanRuntime['repo'] =
    repoDir === null
      ? null
      : {
          rootDir: resolve(repoDir),
          readSlice: async (relPath, startLine, endLine) => {
            const slice = await readJailedSlice(repoDir, relPath, startLine, endLine)
            bump(slice === null ? 'repo.jail_refused' : 'repo.slices_read')
            if (slice === null)
              throw new Error(`repo.readSlice refused path outside the jail: ${relPath}`)
            return slice
          },
        }

  return {
    runId,
    broker: { send, factLogCount: () => factLog.size },
    kernel: {
      async prove(input) {
        bump('kernel.prove_calls')
        const family = kernel.terminalOracles
          .listRegisteredV8Families()
          .find(f => f === input.oracle)
        if (family === undefined) return reject(input.oracle, 'oracle_not_routable')
        const refs = [...new Set(input.evidenceRefs)]
        if (refs.length === 0 || refs.some(r => !recordedIds.has(r))) {
          return reject(input.oracle, 'evidence_not_in_fact_log')
        }
        const res = kernel.evaluateTerminalOracle(
          factLog,
          {
            kind: 'v8_family',
            family,
            rawInput: { hypothesis: input.hypothesis, opId: input.opId ?? null, exchangeIds: refs },
          },
          { runId, allowedExchangeIds: new Set(refs) },
        )
        if (!res.confirmed) return reject(input.oracle, 'kernel_rejected')
        bump('kernel.confirmed')
        const receiptId = `${runId}:${refs.join('+')}`
        // Relay the kernel's own verdict; the adapter never mints a constant confirmation.
        return { confirmed: res.confirmed, oracle: input.oracle, reasonCode: res.reason, receiptId }
      },
    },
    vault: {
      listTemplates(limit?: number): readonly RuntimeWireTemplate[] {
        const seen = new Map<string, RuntimeWireTemplate>()
        for (const f of vault.listTemplates(limit === undefined ? {} : { limit })) {
          const key = `${f.method} ${f.pathTemplate}`
          if (!seen.has(key))
            seen.set(key, { method: f.method, pathTemplate: f.pathTemplate, opId: f.operationKey })
        }
        return [...seen.values()]
      },
      roleDenialCount: () => ledger.pairsRecorded,
    },
    browser: {
      async navigate(persona: string, url: string) {
        const page = opts.browserPages?.[persona]
        if (page) {
          const abs = new URL(url, targetUrl)
          if (abs.origin !== origin)
            throw new Error(`browser refused off-scope origin ${abs.origin}`)
          const res = await page.goto(abs.href)
          bump('browser.page_navigations')
          return { status: res?.status() ?? 0, title: await page.title() }
        }
        bump('browser.http_fallback')
        const res = await send(persona, { method: 'GET', url })
        const title = TITLE_RE.exec(res.body)?.[1]?.trim()
        return title ? { status: res.status, title } : { status: res.status }
      },
    },
    repo,
    telemetry: {
      recordCounter: (name, delta = 1) => bump(name, delta),
      spendUsd: () => opts.spendMeter?.() ?? 0,
      elapsedSec: () => (now() - startedMs) / 1000,
    },
    counters: () => Object.fromEntries([...counters].sort(([a], [b]) => a.localeCompare(b))),
    dispose(): void {
      if (disposed) return
      disposed = true
      vault.dispose()
      ledger.dispose()
      recordedIds.clear()
      cookieJars.clear()
      csrfJars.clear()
    },
  }
}
