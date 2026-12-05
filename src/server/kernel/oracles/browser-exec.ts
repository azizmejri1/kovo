/**
 * `browser-exec` oracle (pure, sync, fail-closed) for `xss_stored` / `xss_reflected` / `xss_dom`.
 *
 * Confirms only a witness from the host's isolated Playwright `exposeBinding` sink: binding invoked from the
 * isolated-binding context with the per-run host-minted nonce, from the target origin, during the probe navigation.
 * Raw HTML reflection, dialog/alert hooks, wrong nonce or foreign frame origin never confirm. A clean (uninjected) twin
 * of the same page, binding installed, must fire ZERO sink calls (rules out page scripts calling the binding). Stored
 * XSS also needs write -> later render in a separate browser context whose navigation did not carry the payload.
 */
import { normalizeHttpOrigin } from './sca-corroborated-cve.ts'

export type BrowserExecVulnClass = 'xss_stored' | 'xss_reflected' | 'xss_dom'

/** One binding call recorded by the host sink. */
export interface BrowserSinkWitness {
  readonly nonce: string
  /** Origin of the frame that invoked the binding. */
  readonly origin: string
  /** Host-recorded call channel; only `isolated_binding` can confirm (not `dialog`, `console`, `dom_text`, ...). */
  readonly context: string
  readonly bindingInvoked: boolean
  readonly navigationId: string
  readonly observedAtMs: number
}

/** One host-driven browser navigation with the sink binding (possibly) installed. */
export interface BrowserNavigation {
  readonly navigationId: string
  readonly browserContextId: string
  readonly persona: string | null
  readonly origin: string
  readonly pathTemplate: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  /** Host installed the isolated sink binding before any page script ran. */
  readonly bindingInstalled: boolean
  /** Host observed ANY call of the sink binding during this navigation (well-formed or not). */
  readonly bindingInvoked: boolean
  /** Host-computed: the navigation request (URL incl. fragment, body, headers) itself carried the sink nonce. */
  readonly carriesNonce: boolean
  readonly witnesses: readonly BrowserSinkWitness[]
}

/** The state-changing write that planted a stored payload (stored XSS only). */
export interface BrowserWriteStep {
  readonly exchangeId: string
  readonly browserContextId: string
  readonly persona: string | null
  readonly completedAtMs: number
}

export interface BrowserExecInput {
  readonly vulnClass: string
  readonly runId: string
  readonly targetOrigin: string
  readonly sinkNonce: { readonly runId: string; readonly nonce: string }
  readonly probe: BrowserNavigation
  readonly cleanTwin?: BrowserNavigation | null
  readonly write?: BrowserWriteStep | null
  /** Informational only: payload text reflected in markup. Never sufficient on its own. */
  readonly reflectedInMarkup?: boolean
}

export type BrowserExecReasonCode =
  | 'confirmed'
  | 'xss_unsupported_class'
  | 'xss_malformed_input'
  | 'xss_nonce_run_mismatch'
  | 'xss_weak_nonce'
  | 'xss_probe_binding_absent'
  | 'xss_raw_reflection_only'
  | 'xss_no_sink_witness'
  | 'xss_not_isolated_binding'
  | 'xss_binding_not_invoked'
  | 'xss_nonce_mismatch'
  | 'xss_origin_mismatch'
  | 'xss_witness_out_of_navigation'
  | 'xss_reflected_navigation_lacks_payload'
  | 'xss_missing_clean_twin'
  | 'xss_clean_twin_not_same_page'
  | 'xss_clean_twin_binding_absent'
  | 'xss_clean_twin_injected'
  | 'xss_clean_twin_fired'
  | 'xss_stored_missing_write'
  | 'xss_stored_same_context'
  | 'xss_stored_not_after_write'
  | 'xss_stored_render_carries_payload'

export interface BrowserExecVerdict {
  readonly oracle: 'browser_exec'
  readonly confirmed: boolean
  readonly reasonCode: BrowserExecReasonCode
  readonly reason: string
  readonly navigationId: string | null
  readonly cleanTwinNavigationId: string | null
}

const SUPPORTED_CLASSES: ReadonlySet<string> = new Set(['xss_stored', 'xss_reflected', 'xss_dom'])
const NONCE_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-'
const NONCE_MIN_CHARS = 22
const NONCE_MAX_CHARS = 128 // stay under MAX_FIELD_CHARS
const NONCE_MIN_DISTINCT = 10
const MAX_WITNESSES = 64
const MAX_FIELD_CHARS = 2048

/** Witness-stage ordering: the furthest stage any witness reached decides the rejection reason. */
const WITNESS_STAGES: readonly BrowserExecReasonCode[] = Object.freeze([
  'xss_not_isolated_binding',
  'xss_binding_not_invoked',
  'xss_nonce_mismatch',
  'xss_origin_mismatch',
  'xss_witness_out_of_navigation',
  'confirmed',
])

const WITNESS_REASONS: Readonly<Record<string, string>> = Object.freeze({
  xss_not_isolated_binding: 'sink call did not come through the isolated binding (dialog/console/DOM text claims)',
  xss_binding_not_invoked: 'witness records no binding invocation (reflection without execution)',
  xss_nonce_mismatch: 'sink call carried a nonce other than the per-run host-minted sink nonce',
  xss_origin_mismatch: 'sink call came from a frame outside the target origin',
  xss_witness_out_of_navigation: 'sink call is not bound to the probe navigation or its time window',
})

function verdict(
  reasonCode: BrowserExecReasonCode,
  reason: string,
  navigationId: string | null = null,
  cleanTwinNavigationId: string | null = null,
): BrowserExecVerdict {
  return Object.freeze({
    oracle: 'browser_exec' as const,
    confirmed: reasonCode === 'confirmed',
    reasonCode,
    reason,
    navigationId,
    cleanTwinNavigationId,
  })
}

const okText = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= MAX_FIELD_CHARS
const okMs = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0

function nonceStrong(nonce: string): boolean {
  if (nonce.length < NONCE_MIN_CHARS || nonce.length > NONCE_MAX_CHARS) return false
  for (const ch of nonce) if (!NONCE_ALPHABET.includes(ch)) return false
  return new Set(nonce).size >= NONCE_MIN_DISTINCT
}

function navShapeOk(n: BrowserNavigation | null | undefined): n is BrowserNavigation {
  if (!n || typeof n !== 'object') return false
  if (!okText(n.navigationId) || !okText(n.browserContextId) || !okText(n.pathTemplate)) return false
  if (normalizeHttpOrigin(n.origin) === null || !okMs(n.startedAtMs) || !okMs(n.endedAtMs) || n.endedAtMs < n.startedAtMs) return false
  if (typeof n.bindingInstalled !== 'boolean' || typeof n.bindingInvoked !== 'boolean' || typeof n.carriesNonce !== 'boolean') return false
  return Array.isArray(n.witnesses) && n.witnesses.length <= MAX_WITNESSES
}

function witnessStage(w: BrowserSinkWitness, nav: BrowserNavigation, nonce: string, origin: string): BrowserExecReasonCode {
  if (!w || typeof w !== 'object' || w.context !== 'isolated_binding') return 'xss_not_isolated_binding'
  if (w.bindingInvoked !== true) return 'xss_binding_not_invoked'
  if (w.nonce !== nonce) return 'xss_nonce_mismatch'
  if (normalizeHttpOrigin(w.origin) !== origin) return 'xss_origin_mismatch'
  const inWindow = okMs(w.observedAtMs) && w.observedAtMs >= nav.startedAtMs && w.observedAtMs <= nav.endedAtMs
  if (w.navigationId !== nav.navigationId || !inWindow) return 'xss_witness_out_of_navigation'
  return 'confirmed'
}

/** Stored-XSS persistence: write first, then a separate browser context renders it without carrying the payload. */
function storedSeparation(input: BrowserExecInput): BrowserExecVerdict | null {
  const { write, probe } = input
  const nav = probe.navigationId
  if (!write || typeof write !== 'object' || !okText(write.exchangeId) || !okText(write.browserContextId) || !okMs(write.completedAtMs)) {
    return verdict('xss_stored_missing_write', 'stored XSS needs the planting write step', nav)
  }
  if (write.browserContextId === probe.browserContextId) {
    return verdict('xss_stored_same_context', 'render reused the writer browser context; persistence is not shown', nav)
  }
  if (probe.startedAtMs < write.completedAtMs) {
    return verdict('xss_stored_not_after_write', 'render navigation started before the write completed', nav)
  }
  if (probe.carriesNonce) {
    return verdict('xss_stored_render_carries_payload', 'render navigation itself carried the payload (reflection, not storage)', nav)
  }
  return null
}

/** Pure synchronous browser execution verdict over a probe navigation and its clean twin. */
export function evaluateBrowserExec(input: BrowserExecInput): BrowserExecVerdict {
  if (!input || typeof input !== 'object' || !SUPPORTED_CLASSES.has(String(input.vulnClass))) {
    return verdict('xss_unsupported_class', 'browser-exec covers xss_stored, xss_reflected and xss_dom only')
  }
  const origin = normalizeHttpOrigin(input.targetOrigin)
  const mint = input.sinkNonce
  const probe = input.probe
  if (!okText(input.runId) || origin === null || !mint || typeof mint !== 'object' || typeof mint.nonce !== 'string') {
    return verdict('xss_malformed_input', 'runId, targetOrigin or sinkNonce is missing or malformed')
  }
  if (mint.runId !== input.runId) return verdict('xss_nonce_run_mismatch', 'sink nonce was minted for a different run')
  if (!nonceStrong(mint.nonce)) return verdict('xss_weak_nonce', 'sink nonce is too short, low-entropy or outside base64url')
  if (!navShapeOk(probe) || normalizeHttpOrigin(probe.origin) !== origin) {
    return verdict('xss_malformed_input', 'probe navigation is malformed or not on the target origin')
  }
  const nav = probe.navigationId
  if (!probe.bindingInstalled) return verdict('xss_probe_binding_absent', 'sink binding was not installed on the probe navigation', nav)

  if (probe.witnesses.length === 0 || !probe.bindingInvoked) {
    return input.reflectedInMarkup === true
      ? verdict('xss_raw_reflection_only', 'payload reflected in markup but the sink binding never executed', nav)
      : verdict('xss_no_sink_witness', 'no sink binding call was observed on the probe navigation', nav)
  }
  let best = -1
  for (const w of probe.witnesses) best = Math.max(best, WITNESS_STAGES.indexOf(witnessStage(w, probe, mint.nonce, origin)))
  const code = WITNESS_STAGES[best] ?? 'xss_not_isolated_binding'
  if (code !== 'confirmed') return verdict(code, WITNESS_REASONS[code] ?? 'sink witness rejected', nav)

  if (input.vulnClass === 'xss_reflected' && !probe.carriesNonce) {
    return verdict('xss_reflected_navigation_lacks_payload', 'reflected XSS navigation did not carry the payload', nav)
  }
  if (input.vulnClass === 'xss_stored') {
    const rejected = storedSeparation(input)
    if (rejected) return rejected
  }

  const twin = input.cleanTwin
  if (twin === null || twin === undefined) {
    return verdict('xss_missing_clean_twin', 'no clean-twin navigation; page scripts calling the sink cannot be excluded', nav)
  }
  if (!navShapeOk(twin)) return verdict('xss_malformed_input', 'clean-twin navigation is malformed', nav)
  const tid = twin.navigationId
  if (normalizeHttpOrigin(twin.origin) !== origin || twin.pathTemplate !== probe.pathTemplate || tid === nav) {
    return verdict('xss_clean_twin_not_same_page', 'clean twin is not an independent navigation of the same page', nav, tid)
  }
  if (!twin.bindingInstalled) {
    return verdict('xss_clean_twin_binding_absent', 'clean twin lacked the sink binding, so zero calls proves nothing', nav, tid)
  }
  if (twin.carriesNonce) return verdict('xss_clean_twin_injected', 'clean twin carried the payload', nav, tid)
  if (twin.bindingInvoked || twin.witnesses.length !== 0) {
    return verdict('xss_clean_twin_fired', 'clean twin also invoked the sink (page script, not the payload)', nav, tid)
  }
  return verdict('confirmed', 'isolated sink binding fired with the run nonce on the target origin; clean twin stayed silent', nav, tid)
}
