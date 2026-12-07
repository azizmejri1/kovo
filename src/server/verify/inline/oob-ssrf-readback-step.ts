/**
 * Host-side optional 2-step `readback` choreography for `prove.oob`: executes the same readback request
 * for both the inert control twin and the live probe, interpolating `{{probe.<jsonPath>}}` leaves from
 * each arm's recorded JSON response body, plus Tier-B pre-probe watch pacing and function-form arg unpacking.
 */
import { asRecord } from '../../verify-claims.ts'
import {
  hostAssignedStamp,
  normalizeArmTarget,
  parseJsonSafe,
  type ProveHandlerHost,
  type ProveHttpExchangeResult,
} from './verify-prove-handlers-shared.ts'

const PROBE_PLACEHOLDER_RE = /\{\{\s*probe\.([A-Za-z0-9_$\[\].-]+)\s*\}\}/g
const FORBIDDEN_PATH_KEYS = new Set(['__proto__', 'constructor', 'prototype'])
const MAX_PATH_DEPTH = 16
const MIN_IMDS_PRE_PROBE_WATCH_MS = 150
const MAX_IMDS_PRE_PROBE_WATCH_MS = 500

export interface OobReadbackStepResult {
  readonly exchange: ProveHttpExchangeResult | null
  readonly body: string
  readonly skippedReason?: string
}

export interface UnpackedOobFinishArgs {
  readonly injection: ProveHttpExchangeResult | null
  readonly inertControl: ProveHttpExchangeResult | null
  readonly probeReadback: ProveHttpExchangeResult | null
  readonly controlReadback: ProveHttpExchangeResult | null
}

/** Optional 2-step readback spec: `inject.readback` takes precedence over top-level `args.readback`. */
export function resolveOobReadbackSpec(
  args: Record<string, unknown>,
  injectRec: Record<string, unknown> | null,
): unknown {
  const candidate = injectRec?.readback ?? args.readback
  if (candidate === undefined || candidate === null) return null
  if (typeof candidate === 'string' && !candidate.trim()) return null
  return candidate
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

/** Resolve a dot / `[index]` JSON path on a parsed probe/control response to a safe scalar string. */
export function resolveProbeJsonPath(parsed: unknown, rawPath: string): string | null {
  const trimmed = rawPath.trim().replace(/^\$\.?/, '')
  if (!trimmed) return null
  const segments: Array<string | number> = []
  for (const part of trimmed.replace(/\[(\d+)\]/g, '.$1').split('.')) {
    if (!part) continue
    if (FORBIDDEN_PATH_KEYS.has(part)) return null
    segments.push(/^\d+$/.test(part) ? Number(part) : part)
  }
  if (segments.length === 0 || segments.length > MAX_PATH_DEPTH) return null
  let cur: unknown = parsed
  for (const seg of segments) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return null
    if (Array.isArray(cur)) {
      if (typeof seg !== 'number' || seg < 0 || seg >= cur.length) return null
      cur = cur[seg]
      continue
    }
    const key = String(seg)
    if (!Object.hasOwn(cur, key)) return null
    cur = (cur as Record<string, unknown>)[key]
  }
  if (typeof cur !== 'string' && typeof cur !== 'number' && typeof cur !== 'boolean') return null
  const text = String(cur)
  return /[\x00-\x1f\x7f]/.test(text) ? null : text
}

/** Recursively replace `{{probe.<jsonPath>}}` in strings / string leaves; collects unresolved paths. */
export function interpolateProbePlaceholders(
  value: unknown,
  parsedJson: unknown,
  unresolved: string[] = [],
): { value: unknown; unresolved: string[] } {
  if (typeof value === 'string') {
    const replaced = value.replace(PROBE_PLACEHOLDER_RE, (full, path: string) => {
      const resolved = resolveProbeJsonPath(parsedJson, path)
      if (resolved === null) {
        unresolved.push(path)
        return full
      }
      return resolved
    })
    return { value: replaced, unresolved }
  }
  if (Array.isArray(value)) {
    return {
      value: value.map(item => interpolateProbePlaceholders(item, parsedJson, unresolved).value),
      unresolved,
    }
  }
  if (isPlainObject(value)) {
    return {
      value: Object.fromEntries(
        Object.entries(value).map(([k, v]) => [
          k,
          interpolateProbePlaceholders(v, parsedJson, unresolved).value,
        ]),
      ),
      unresolved,
    }
  }
  return { value, unresolved }
}

function hasExplicitPersona(spec: unknown): boolean {
  const rec = asRecord(spec)
  if (!rec) return false
  const nested = asRecord(rec.options)
  const target = asRecord(rec.target)
  return [
    nested?.persona,
    nested?.as_persona,
    nested?.as,
    rec.persona,
    rec.as_persona,
    rec.as,
    target?.persona,
    target?.as_persona,
    target?.as,
  ].some(v => v !== undefined && v !== null)
}

/**
 * Host-sent 2-step readback request executed identically for control and probe arms. Skips cleanly
 * when `{{probe.<jsonPath>}}` is absent from the arm's response JSON (e.g., an inert control that
 * received a 400 validation error) instead of sending a literal unresolved placeholder.
 */
export async function runOobReadbackStep(
  host: ProveHandlerHost,
  readbackSpec: unknown,
  armExchange: ProveHttpExchangeResult | null,
  opts: {
    readonly role: 'control' | 'probe'
    readonly nonce: string
    readonly defaultPersona?: string
  },
): Promise<OobReadbackStepResult> {
  if (!armExchange || readbackSpec === null || readbackSpec === undefined) {
    return { exchange: null, body: '' }
  }
  const rawArmBody = host.transcript.body(armExchange.exchangeId) ?? armExchange.body
  const parsed = parseJsonSafe(rawArmBody)
  const { value: rendered, unresolved } = interpolateProbePlaceholders(readbackSpec, parsed)
  if (unresolved.length > 0) {
    return { exchange: null, body: '', skippedReason: 'probe_placeholder_unresolved' }
  }
  const specRec = asRecord(rendered)
  const method =
    typeof specRec?.method === 'string' && specRec.method.trim()
      ? specRec.method.trim().toUpperCase()
      : 'GET'
  const inheritedPersona =
    !hasExplicitPersona(rendered) && opts.defaultPersona ? { persona: opts.defaultPersona } : {}
  const args = normalizeArmTarget(host.defaultOrigin, rendered, {
    method,
    ...inheritedPersona,
    sessionGroupRole: opts.role,
    session: opts.role === 'control' ? 'oob-inert-twin-readback' : 'oob-readback',
  })
  const exchange = await host.runHttpExchange(args, opts.nonce, hostAssignedStamp(opts.role))
  const body = host.transcript.body(exchange.exchangeId) ?? exchange.body
  return { exchange, body }
}

const asExchange = (value: unknown): ProveHttpExchangeResult | null => {
  const rec = asRecord(value)
  return rec && typeof rec.exchangeId === 'string' && rec.exchangeId
    ? (rec as ProveHttpExchangeResult)
    : null
}

/** Unpack function-form `phase === 'finish'` return shapes (single exchange or structured bundle). */
export function unpackOobFinishArgs(args: Record<string, unknown>): UnpackedOobFinishArgs {
  const direct = asExchange(args.injection)
  const bundle = direct ? null : asRecord(args.injection)
  return {
    injection: direct ?? asExchange(bundle?.injection) ?? asExchange(bundle?.probe),
    inertControl:
      asExchange(args.inertControl) ??
      asExchange(args.control) ??
      asExchange(bundle?.inertControl) ??
      asExchange(bundle?.control),
    probeReadback:
      asExchange(args.probeReadback) ??
      asExchange(args.readbackExchange) ??
      asExchange(bundle?.probeReadback) ??
      asExchange(bundle?.readback),
    controlReadback: asExchange(args.controlReadback) ?? asExchange(bundle?.controlReadback),
  }
}

/**
 * Pause briefly after the pre-probe inert control when the probe carries an IMDS sentinel, ensuring
 * `ctrl.endedAtMs < probe.startedAtMs` and a non-zero pre-probe watch window for Tier B attribution.
 */
export async function pauseForImdsControlWatch(
  host: ProveHandlerHost,
  inertTwin: ProveHttpExchangeResult | null,
  probeArgs: Record<string, unknown>,
  imdsToken: string | undefined,
  immediateMs: number,
): Promise<void> {
  if (!inertTwin || !imdsToken) return
  if (!JSON.stringify(probeArgs).toLowerCase().includes(imdsToken.toLowerCase())) return
  const startedAt = host.transcript.get(inertTwin.exchangeId)?.startedAt ?? Date.now()
  const targetWatchMs = Math.min(
    Math.max(MIN_IMDS_PRE_PROBE_WATCH_MS, Math.floor(immediateMs / 4)),
    MAX_IMDS_PRE_PROBE_WATCH_MS,
  )
  const waitMs = startedAt + targetWatchMs - Date.now()
  if (waitMs > 0) await new Promise<void>(resolve => setTimeout(resolve, waitMs))
}
