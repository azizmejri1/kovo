/**
 * Captured-slot arm expansion for `prove.differential` / `prove.injection` (split from
 * `verify-prove-handlers.ts`): when the worker names a captured exchange + slot instead of
 * explicit arms, rebuild control/variant arms from the host-captured request.
 */
import { asRecord } from '../../verify-claims.ts'
import { replaceParam } from './boolean-diff-arm-normalizer.ts'
import { rejectDifferential } from './boolean-diff-style-ladder.ts'
import {
  normalizeArmTarget,
  paramMapFromArmArgs,
  type ProveHandlerHost,
} from './verify-prove-handlers-shared.ts'

export const CAPTURED_SLOT_HOST_PAIR_COUNTER = 'differential.captured_slot_host_pair_proved'

export interface CapturedSlotOrigin {
  readonly captureId: string
  readonly slot: string
  readonly baseValue: string
}

type CapturedProveHost = ProveHandlerHost & {
  readonly capturedTemplate?: (id: string) =>
    | {
        readonly origin: string
        readonly method: string
        readonly pathAndQuery: string
        readonly headers: Readonly<Record<string, string>>
        readonly body?: string
        readonly status?: number
        readonly personaHandle?: string | null
      }
    | undefined
  readonly bump?: (counter: string) => void
  readonly emitTelemetryCounter?: (ev: {
    readonly type: 'swarm.verify_finding.telemetry_counter'
    readonly counter: string
    readonly oracleId: string
  }) => void
}

const SKIP_CAPTURED_HEADERS: ReadonlySet<string> = new Set(['host', 'content-length'])
const cleanSlotArg = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

export interface CapturedExchangeSeed {
  readonly captureId: string
  readonly rawSlot: string
  readonly arm: Record<string, unknown>
}

export type CapturedExchangeLookup =
  | { readonly ok: true; readonly seed: CapturedExchangeSeed }
  | {
      readonly ok: false
      readonly rejectedBy: string
      readonly missing: string
      readonly reason: string
    }

/** Look up a 2xx `{ captureId, slot }` seed from `host.capturedTemplate` OR `host.transcript`. */
export function lookupCapturedExchange(
  host: ProveHandlerHost,
  rawArgs: Record<string, unknown>,
): CapturedExchangeLookup | null {
  const captureId = cleanSlotArg(
    rawArgs.captureId ?? rawArgs.capture_id ?? rawArgs.templateId ?? rawArgs.template_id,
  )
  const rawSlot = cleanSlotArg(
    rawArgs.slot ?? rawArgs.slotPath ?? rawArgs.slot_path ?? rawArgs.param,
  )
  if (!captureId) return null
  const miss = (rejectedBy: string, missing: string, reason: string): CapturedExchangeLookup => ({
    ok: false,
    rejectedBy,
    missing,
    reason,
  })
  if (!rawSlot) {
    return miss('captured_slot_missing', 'captured_slot', 'captureId requires a slot name.')
  }
  const tpl = (host as CapturedProveHost).capturedTemplate?.(captureId)
  const txRec = host.transcript.get(captureId)
  const id = captureId.slice(0, 64)
  if (!tpl && !txRec?.request) {
    return miss(
      'captured_exchange_not_found',
      'captured_2xx_exchange',
      `Captured "${id}" not found.`,
    )
  }
  const status = tpl?.status ?? txRec?.response?.status ?? (tpl ? 200 : null)
  if (typeof status !== 'number' || status < 200 || status >= 300) {
    return miss(
      'captured_exchange_not_2xx',
      'captured_2xx_exchange',
      `Captured "${id}" returned HTTP ${status ?? 0}; { captureId, slot } requires a 2xx capture.`,
    )
  }
  const rawHeaders = tpl
    ? { ...(txRec?.request?.headers ?? {}), ...tpl.headers }
    : (txRec?.request?.headers ?? {})
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(rawHeaders)) {
    const lc = k.trim().toLowerCase()
    if (!lc || lc.startsWith(':') || SKIP_CAPTURED_HEADERS.has(lc) || v.includes('[redacted'))
      continue
    headers[k] = v
  }
  for (const [k, v] of Object.entries(asRecord(rawArgs.headers) ?? {})) {
    if (typeof v === 'string') headers[k] = v
  }
  const rawBody = tpl?.body !== undefined ? tpl.body : host.transcript.requestBody(captureId)
  const origin = tpl?.origin ?? txRec?.request?.origin ?? host.defaultOrigin
  const persona =
    rawArgs.persona ??
    rawArgs.as ??
    rawArgs.as_persona ??
    tpl?.personaHandle ??
    txRec?.request?.personaHandle
  const arm = normalizeArmTarget(host.defaultOrigin, {
    ...(origin ? { origin } : {}),
    method: (tpl?.method ?? txRec?.request?.method ?? 'GET').toUpperCase(),
    path: tpl?.pathAndQuery ?? txRec?.request?.pathAndQuery ?? '/',
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
    ...(rawBody !== undefined ? { body: rawBody } : {}),
    ...(persona ? { persona } : {}),
  })
  return { ok: true, seed: { captureId, rawSlot, arm } }
}

export function emitCapturedSlotProved(host: ProveHandlerHost, oracleId: string): void {
  const cHost = host as CapturedProveHost
  cHost.bump?.(CAPTURED_SLOT_HOST_PAIR_COUNTER)
  cHost.emitTelemetryCounter?.({
    type: 'swarm.verify_finding.telemetry_counter',
    counter: CAPTURED_SLOT_HOST_PAIR_COUNTER,
    oracleId,
  })
}

const cleanArgStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

function resolveCapturedSlot(host: ProveHandlerHost, rawArgs: Record<string, unknown>) {
  const hit = lookupCapturedExchange(host, rawArgs)
  if (!hit || !hit.ok) return hit
  const { captureId, rawSlot: raw, arm } = hit.seed
  const params = paramMapFromArmArgs(arm)
  const lc = raw.toLowerCase()
  const alt =
    lc.startsWith('query:') || lc.startsWith('query.')
      ? raw.slice(6)
      : lc.startsWith('body.')
        ? `body:${raw.slice(5)}`
        : !lc.startsWith('body:')
          ? `body:${raw}`
          : ''
  let paramKey: string | null = null
  for (const c of alt ? [raw, alt] : [raw]) {
    if (Object.hasOwn(params, c)) {
      paramKey = c
      break
    }
    if (!c.startsWith('body:')) continue
    const rest = c.slice(5)
    for (const v of [
      `body:${rest.replace(/(?:^|\.)(\d+)(?=\.|$)/g, '[$1]')}`,
      `body:${rest.replace(/\[(\d+)\]/g, '.$1').replace(/^\./, '')}`,
    ]) {
      if (Object.hasOwn(params, v)) {
        paramKey = v
        break
      }
    }
    if (paramKey) break
  }
  if (!paramKey && !/[.:[]/.test(raw)) {
    const m = Object.keys(params).filter(
      k => k === `body:${raw}` || (k.startsWith('body:') && k.endsWith(`.${raw}`)),
    )
    if (m.length === 1) paramKey = m[0]!
  }
  if (!paramKey) {
    return {
      ok: false as const,
      rejectedBy: 'captured_slot_not_found',
      missing: 'captured_slot',
      reason: `Slot "${String(raw).slice(0, 64)}" not found (${Object.keys(params).join(', ') || 'none'}).`,
    }
  }
  const baseValue = params[paramKey] ?? ''
  if (!baseValue.trim()) {
    return {
      ok: false as const,
      rejectedBy: 'boolean_base_mismatch',
      missing: 'boolean_base_value_parity',
      reason: `Captured slot "${paramKey}" is empty.`,
    }
  }
  return {
    ok: true as const,
    arm,
    captured: { captureId, slot: paramKey, baseValue },
  }
}

export function expandCapturedDifferential(
  host: ProveHandlerHost,
  rawArgs: Record<string, unknown>,
  mode: 'boolean' | 'timing',
):
  | {
      readonly ok: true
      readonly args: Record<string, unknown>
      readonly captured?: CapturedSlotOrigin
    }
  | { readonly ok: false; readonly response: Record<string, unknown> } {
  const hasArms =
    rawArgs.control != null ||
    rawArgs.variant != null ||
    rawArgs.trueArm != null ||
    rawArgs.falseArm != null ||
    rawArgs.probe != null
  if (hasArms) return { ok: true, args: rawArgs }
  const res = resolveCapturedSlot(host, rawArgs)
  if (!res) return { ok: true, args: rawArgs }
  if (!res.ok) {
    return {
      ok: false,
      response: rejectDifferential(host, mode, res.rejectedBy, res.missing, res.reason, null),
    }
  }
  const { headers: _h, persona: _p, as: _a, as_persona: _ap, ...rest } = rawArgs
  if (mode === 'timing') {
    const ctlTpl = cleanArgStr(rawArgs.controlTemplate) || '{{delayToken}}'
    const varTpl = cleanArgStr(rawArgs.variantTemplate ?? rawArgs.probeTemplate) || '{{delayToken}}'
    return {
      ok: true,
      captured: res.captured,
      args: {
        ...rest,
        timingFamily: rawArgs.timingFamily ?? rawArgs.timing_family ?? 'sqli',
        control: replaceParam(res.arm, res.captured.slot, ctlTpl),
        variant: replaceParam(res.arm, res.captured.slot, varTpl),
      },
    }
  }
  return {
    ok: true,
    captured: res.captured,
    args: {
      ...rest,
      booleanBase: res.captured.baseValue,
      baseline: replaceParam(res.arm, res.captured.slot, '{{boolBase}}'),
      control: replaceParam(res.arm, res.captured.slot, '{{boolTrue}}'),
      variant: replaceParam(res.arm, res.captured.slot, '{{boolFalse}}'),
    },
  }
}

export function expandCapturedInjection(
  host: ProveHandlerHost,
  rawArgs: Record<string, unknown>,
):
  | {
      readonly ok: true
      readonly args: Record<string, unknown>
      readonly captured?: CapturedSlotOrigin
    }
  | { readonly ok: false; readonly response: Record<string, unknown> } {
  const hasArms =
    rawArgs.control != null ||
    rawArgs.probe != null ||
    rawArgs.variant != null ||
    rawArgs.controlArm != null ||
    rawArgs.probeArm != null ||
    rawArgs.controlBody != null ||
    rawArgs.probeBody != null
  if (hasArms) return { ok: true, args: rawArgs }
  const res = resolveCapturedSlot(host, rawArgs)
  if (!res) return { ok: true, args: rawArgs }
  if (!res.ok) {
    return {
      ok: false,
      response: host.scrubRecord({
        ok: false,
        confirmed: false,
        endpoint: '',
        evaluated: false,
        claims: [],
        rejectedBy: res.rejectedBy,
        missingEvidence: [res.missing],
        reason: res.reason,
        transcriptSummary: [],
      }),
    }
  }
  const { headers: _h, persona: _p, as: _a, as_persona: _ap, ...rest } = rawArgs
  const controlVal =
    cleanArgStr(rawArgs.controlValue ?? rawArgs.benignLiteral) || res.captured.baseValue
  const probeTpl =
    cleanArgStr(rawArgs.probeTemplate ?? rawArgs.probeValue ?? rawArgs.expressionTemplate) ||
    '{{expr}}'
  return {
    ok: true,
    captured: res.captured,
    args: {
      ...rest,
      control: replaceParam(res.arm, res.captured.slot, controlVal),
      probe: replaceParam(res.arm, res.captured.slot, probeTpl),
    },
  }
}
