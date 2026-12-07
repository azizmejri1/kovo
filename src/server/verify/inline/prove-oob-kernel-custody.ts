/**
 * `prove.oob` kernel custody (Council 27 W2): the ONLY confirmation authority of a `ctx.prove.oob` call is
 * `evaluateOobCustody`, fed by `assembleOobCustodyFromTrace` over the host-recorded session exchanges and the run's
 * `CanaryBroker` (`hostOobCollectorFromBroker`: run-bound carriers, callback receipts, `readback_served` /
 * `imds_hit` boundary receipts). The host itself sends the inert-carrier control twin first: the SAME inject
 * template with every canary placeholder rendered as a bare (non-fetching) broker token of a second mint, so the
 * kernel can exclude generic URL prefetchers, and a blind external callback alone fails closed
 * (`oob_external_blind_webhook_only`).
 */
import { HostFactLog } from '../../host-fact-log.ts'
import { tokenPattern } from '../../boundary/transport/canary-broker-callback.ts'
import { asRecord, type VerifyCanaryBroker } from '../../verify-claims.ts'
import {
  assembleOobCustodyFromTrace,
  hostOobCollectorFromBroker,
  type HostOobBrokerView,
  type OobReadbackBodies,
} from '../compiler/oob-custody-trace-assembly.ts'
import { dispatchNonAuthzCustody, type NonAuthzCustodyOutcome } from './non-authz-dispatch.ts'
import type { OobSsrfCanaries } from './oob-ssrf-canaries.ts'
import { pauseForImdsControlWatch, runOobReadbackStep } from './oob-ssrf-readback-step.ts'
import {
  cleanPersona,
  hostAssignedStamp,
  normalizeArmTarget,
  parseJsonSafe,
  type ProveHandlerHost,
  type ProveHttpExchangeResult,
  type ProveHttpExchangeStamps,
} from './verify-prove-handlers-shared.ts'

/** Every canary placeholder a `prove.oob` inject template may carry (OOB collector + SSRF companions). */
const CANARY_PLACEHOLDERS: readonly string[] = [
  '{{canaryUrl}}',
  '{{canaryToken}}',
  '{{canaryHost}}',
  '{{readbackUrl}}',
  '{{readbackJsonUrl}}',
  '{{imdsUrl}}',
  '{{imdsBaseUrl}}',
]

const LIVE_URL_RUN_RE = /(?:https?:\/\/|\/\/)[^\s"'<>`\\]+/gi
const HOP_BY_HOP_HEADERS = new Set([
  'host',
  'content-length',
  'connection',
  'transfer-encoding',
  'authorization',
  'cookie',
])
const MAX_POST_PROBE_CONTROL_WATCH_MS = 1_500

/** Plain JSON object or array (the shapes an RPC caller can send as a structured OOB injection body). */
function isStructuredBody(value: unknown): value is Record<string, unknown> | unknown[] {
  if (Array.isArray(value)) return true
  if (value === null || typeof value !== 'object') return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

/** Deep-copies a structured body, rendering canary placeholders in string values only (keys/primitives untouched). */
function renderStringLeaves(value: unknown, render: (tpl: string) => string): unknown {
  if (typeof value === 'string') return render(value)
  if (Array.isArray(value)) return value.map(item => renderStringLeaves(item, render))
  // Object.fromEntries defines own properties, so a JSON `__proto__` key stays data (never a prototype swap).
  if (isStructuredBody(value))
    return Object.fromEntries(
      Object.entries(value).map(([k, item]) => [k, renderStringLeaves(item, render)]),
    )
  return value
}

/**
 * Transport args of one inject arm: object/array bodies stay structured (placeholders rendered in string leaves) so the
 * shared normalizer serializes them and stamps `content-type: application/json`; string bodies keep the raw-text path.
 */
export function oobInjectArgs(
  host: ProveHandlerHost,
  injectSpec: unknown,
  render: (tpl: string) => string,
  role: 'probe' | 'control',
): Record<string, unknown> {
  const specRec = asRecord(injectSpec)
  const rawBody = specRec?.body !== undefined ? specRec.body : specRec?.json
  const renderedBody =
    rawBody !== undefined
      ? isStructuredBody(rawBody)
        ? renderStringLeaves(rawBody, render)
        : render(typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody))
      : undefined
  const targetSource =
    typeof injectSpec === 'string'
      ? render(injectSpec)
      : {
          ...specRec,
          ...(typeof specRec?.target === 'string' ? { target: render(specRec.target) } : {}),
          ...(typeof specRec?.url === 'string' ? { url: render(specRec.url) } : {}),
          ...(typeof specRec?.path === 'string' ? { path: render(specRec.path) } : {}),
        }
  return normalizeArmTarget(host.defaultOrigin, targetSource, {
    method: typeof specRec?.method === 'string' ? specRec.method.toUpperCase() : 'POST',
    ...(renderedBody !== undefined ? { body: renderedBody } : {}),
    sessionGroupRole: role,
    // Own session per arm: the live probe stays a clean-session exchange for the downstream ProofReceipt replay.
    session: role === 'control' ? 'oob-inert-twin' : 'oob-injection',
  })
}

/** Render every canary placeholder as one bare (inert, non-fetching) broker token. */
export const inertCarrierRender =
  (token: string) =>
  (tpl: string): string =>
    CANARY_PLACEHOLDERS.reduce((s, p) => s.split(p).join(token), tpl)

/**
 * Host-sent inert-carrier control twin: a second broker mint rendered bare into the same slots, sent BEFORE the live
 * probe (its collector watch then spans the probe's whole callback latency). `null` when the broker cannot mint.
 */
export async function sendOobInertTwin(
  host: ProveHandlerHost,
  injectSpec: unknown,
  nonce: string,
  stamp: ProveHttpExchangeStamps,
): Promise<ProveHttpExchangeResult | null> {
  if (injectSpec === undefined || injectSpec === null) return null
  const minted = asRecord(await host.runOob({ action: 'mint', label: 'oob-inert-twin' }))
  const token = typeof minted?.token === 'string' ? minted.token : ''
  if (!token) return null
  const args = oobInjectArgs(host, injectSpec, inertCarrierRender(token), 'control')
  return await host.runHttpExchange(args, nonce, stamp)
}

const replaceLiveUrls = (text: string, inertToken: string): string =>
  text.replace(LIVE_URL_RUN_RE, match => (tokenPattern.test(match) ? inertToken : match))

function rewriteQueryToInert(pathAndQuery: string, inertToken: string): string {
  const qIdx = pathAndQuery.indexOf('?')
  if (qIdx < 0) return replaceLiveUrls(pathAndQuery, inertToken)
  const base = replaceLiveUrls(pathAndQuery.slice(0, qIdx), inertToken)
  const out = new URLSearchParams()
  for (const [k, v] of new URLSearchParams(pathAndQuery.slice(qIdx + 1)).entries()) {
    out.append(k, replaceLiveUrls(v, inertToken))
  }
  return `${base}?${out.toString()}`
}

function rewriteBodyToInert(body: string, contentType: string, inertToken: string): string {
  const parsed = parseJsonSafe(body)
  if (parsed !== undefined && isStructuredBody(parsed)) {
    return JSON.stringify(renderStringLeaves(parsed, s => replaceLiveUrls(s, inertToken)))
  }
  if (contentType.toLowerCase().includes('x-www-form-urlencoded')) {
    const out = new URLSearchParams()
    for (const [k, v] of new URLSearchParams(body).entries()) {
      out.append(k, replaceLiveUrls(v, inertToken))
    }
    return out.toString()
  }
  return replaceLiveUrls(body, inertToken)
}

/**
 * Function-form `prove.oob` inert-control synthesis: replays the recorded probe request shape with a fresh bare
 * broker token substituted into every live canary URL slot, then watches it long enough to cover the probe latency.
 */
export async function synthesizeOobInertTwin(
  host: ProveHandlerHost,
  probeExchange: ProveHttpExchangeResult,
  nonce: string,
): Promise<ProveHttpExchangeResult | null> {
  const txRec = host.transcript.get(probeExchange.exchangeId)
  if (!txRec?.request) return null
  const minted = asRecord(await host.runOob({ action: 'mint', label: 'oob-inert-twin' }))
  const inertToken = typeof minted?.token === 'string' ? minted.token : ''
  if (!inertToken) return null
  const headers: Record<string, string> = {}
  let contentType = ''
  let changed = false
  for (const [k, v] of Object.entries(txRec.request.headers ?? {})) {
    const low = k.toLowerCase()
    if (low === 'content-type') contentType = v
    if (HOP_BY_HOP_HEADERS.has(low)) continue
    const next = replaceLiveUrls(v, inertToken)
    if (next !== v) changed = true
    headers[k] = next
  }
  const nextPath = rewriteQueryToInert(txRec.request.pathAndQuery, inertToken)
  if (nextPath !== txRec.request.pathAndQuery) changed = true
  const rawBody = host.transcript.requestBody(probeExchange.exchangeId)
  const nextBody =
    rawBody !== undefined ? rewriteBodyToInert(rawBody, contentType, inertToken) : undefined
  if (nextBody !== rawBody) changed = true
  if (!changed) return null
  const persona = cleanPersona(txRec.request.personaHandle ?? probeExchange.personaHandle)
  const ctrl = await host.runHttpExchange(
    {
      ...(txRec.request.origin ? { origin: txRec.request.origin } : {}),
      path: nextPath,
      method: txRec.request.method,
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      ...(nextBody !== undefined ? { body: nextBody } : {}),
      ...(persona ? { persona } : {}),
      sessionGroupRole: 'control',
      session: 'oob-inert-twin',
    },
    nonce,
    hostAssignedStamp('control'),
  )
  const probeWindowMs = Math.max(txRec.durationMs, probeExchange.durationMs, 10)
  const ctrlStart = host.transcript.get(ctrl.exchangeId)?.startedAt ?? Date.now()
  const waitMs =
    ctrlStart + Math.min(probeWindowMs + 15, MAX_POST_PROBE_CONTROL_WATCH_MS) - Date.now()
  if (waitMs > 0) await new Promise<void>(resolve => setTimeout(resolve, waitMs))
  return ctrl
}

export interface OobArmExecutionResult {
  readonly inertTwin: ProveHttpExchangeResult | null
  readonly controlReadback: ProveHttpExchangeResult | null
  readonly injection: ProveHttpExchangeResult | null
  readonly probeReadback: ProveHttpExchangeResult | null
  readonly injectionError: string | null
}

/** Resolve the effective OOB class from explicit args, falling back to an OOB/SSRF host default class. */
export function resolveOobVulnClass(
  args: Record<string, unknown>,
  defaultVulnClass: string | undefined,
): string {
  const explicit = args.vulnClass ?? args.vuln_class
  if (typeof explicit === 'string' && explicit.trim()) return explicit.trim()
  const fallback = typeof defaultVulnClass === 'string' ? defaultVulnClass.trim() : ''
  if (/^(?:ssrf|xxe|blind_oob)$/i.test(fallback)) return fallback.toLowerCase()
  if (/ssrf|outbound[-_\s]?fetch/i.test(fallback)) return 'ssrf'
  return 'blind_oob'
}

/** Execute object-form inert twin (+ readback), IMDS pre-probe watch pause, and live probe (+ readback). */
export async function executeOobObjectArms(
  host: ProveHandlerHost,
  opts: {
    readonly injectSpec: unknown
    readonly readbackSpec: unknown
    readonly render: (tpl: string) => string
    readonly ssrfCanaries: OobSsrfCanaries
    readonly defaultPersona?: string
    readonly immediateMs: number
    readonly nonce: string
  },
): Promise<OobArmExecutionResult> {
  let inertTwin: ProveHttpExchangeResult | null = null
  let controlReadback: ProveHttpExchangeResult | null = null
  let injection: ProveHttpExchangeResult | null = null
  let probeReadback: ProveHttpExchangeResult | null = null
  let injectionError: string | null = null
  const personaOpt = opts.defaultPersona ? { defaultPersona: opts.defaultPersona } : {}
  try {
    if (opts.injectSpec !== undefined && opts.injectSpec !== null) {
      inertTwin = await sendOobInertTwin(
        host,
        opts.injectSpec,
        opts.nonce,
        hostAssignedStamp('control'),
      )
      if (opts.readbackSpec !== null && inertTwin) {
        controlReadback = (
          await runOobReadbackStep(host, opts.readbackSpec, inertTwin, {
            role: 'control',
            nonce: opts.nonce,
            ...personaOpt,
          })
        ).exchange
      }
      const injectArgs = oobInjectArgs(host, opts.injectSpec, opts.render, 'probe')
      await pauseForImdsControlWatch(
        host,
        inertTwin,
        injectArgs,
        opts.ssrfCanaries.imds?.token,
        opts.immediateMs,
      )
      injection = await host.runHttpExchange(injectArgs, opts.nonce, hostAssignedStamp('probe'))
      if (opts.readbackSpec !== null && injection) {
        probeReadback = (
          await runOobReadbackStep(host, opts.readbackSpec, injection, {
            role: 'probe',
            nonce: opts.nonce,
            ...personaOpt,
          })
        ).exchange
      }
    }
  } catch (error) {
    injectionError = error instanceof Error ? error.message : 'OOB injection failed.'
  }
  return { inertTwin, controlReadback, injection, probeReadback, injectionError }
}

/** Complete function-form `finish` arms: synthesize inert control if missing and run optional readback steps. */
export async function completeOobFinishArms(
  host: ProveHandlerHost,
  opts: {
    readonly injection: ProveHttpExchangeResult
    readonly inertTwin: ProveHttpExchangeResult | null
    readonly probeReadback: ProveHttpExchangeResult | null
    readonly controlReadback: ProveHttpExchangeResult | null
    readonly readbackSpec: unknown
    readonly defaultPersona?: string
    readonly nonce: string
  },
): Promise<{
  readonly inertTwin: ProveHttpExchangeResult | null
  readonly probeReadback: ProveHttpExchangeResult | null
  readonly controlReadback: ProveHttpExchangeResult | null
}> {
  const personaOpt = opts.defaultPersona ? { defaultPersona: opts.defaultPersona } : {}
  let probeReadback = opts.probeReadback
  if (!probeReadback && opts.readbackSpec !== null) {
    probeReadback = (
      await runOobReadbackStep(host, opts.readbackSpec, opts.injection, {
        role: 'probe',
        nonce: opts.nonce,
        ...personaOpt,
      })
    ).exchange
  }
  const inertTwin =
    opts.inertTwin ?? (await synthesizeOobInertTwin(host, opts.injection, opts.nonce))
  let controlReadback = opts.controlReadback
  if (!controlReadback && opts.readbackSpec !== null && inertTwin) {
    controlReadback = (
      await runOobReadbackStep(host, opts.readbackSpec, inertTwin, {
        role: 'control',
        nonce: opts.nonce,
        ...personaOpt,
      })
    ).exchange
  }
  return { inertTwin, probeReadback, controlReadback }
}

/** Extract host-recorded raw bodies for optional 2-step probe and control readback exchanges. */
export function oobReadbackBodiesOf(
  host: ProveHandlerHost,
  probeReadback: ProveHttpExchangeResult | null,
  controlReadback: ProveHttpExchangeResult | null,
): { readonly readbackBodies?: OobReadbackBodies; readonly probeReadbackBody: string } {
  const probeReadbackBody = probeReadback
    ? (host.transcript.body(probeReadback.exchangeId) ?? probeReadback.body)
    : ''
  const controlReadbackBody = controlReadback
    ? (host.transcript.body(controlReadback.exchangeId) ?? controlReadback.body)
    : ''
  return {
    probeReadbackBody,
    ...(probeReadbackBody || controlReadbackBody
      ? { readbackBodies: { probeReadbackBody, controlReadbackBody } }
      : {}),
  }
}

/** Settle the probe (and its host inert twin) through `evaluateOobCustody` over host-recorded custody only. */
export function settleOobKernelCustody(
  host: ProveHandlerHost,
  vulnClass: string,
  broker: VerifyCanaryBroker | undefined,
  arms: readonly (ProveHttpExchangeResult | null)[],
  readbackBodies?: OobReadbackBodies,
): NonAuthzCustodyOutcome {
  const factLog = HostFactLog.fromTranscriptStore(host.transcript, { runId: host.runId })
  const ids = arms.flatMap(a => (a ? [a.exchangeId] : []))
  const facts = factLog.orderedExchanges(ids)
  const collector = broker
    ? hostOobCollectorFromBroker(broker as HostOobBrokerView, host.runId, () =>
        factLog.orderedExchanges(),
      )
    : undefined
  return dispatchNonAuthzCustody(
    assembleOobCustodyFromTrace(vulnClass, facts, collector, host.runId, readbackBodies).request,
  )
}
