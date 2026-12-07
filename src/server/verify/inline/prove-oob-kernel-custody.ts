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
import { asRecord, type VerifyCanaryBroker } from '../../verify-claims.ts'
import {
  assembleOobCustodyFromTrace,
  hostOobCollectorFromBroker,
  type HostOobBrokerView,
} from '../compiler/oob-custody-trace-assembly.ts'
import { dispatchNonAuthzCustody, type NonAuthzCustodyOutcome } from './non-authz-dispatch.ts'
import {
  normalizeArmTarget,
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
  '{{imdsUrl}}',
  '{{imdsBaseUrl}}',
]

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

/** Settle the probe (and its host inert twin) through `evaluateOobCustody` over host-recorded custody only. */
export function settleOobKernelCustody(
  host: ProveHandlerHost,
  vulnClass: string,
  broker: VerifyCanaryBroker | undefined,
  arms: readonly (ProveHttpExchangeResult | null)[],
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
    assembleOobCustodyFromTrace(vulnClass, facts, collector, host.runId).request,
  )
}
