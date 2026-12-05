/**
 * Floor recipe engine — declarative replay step helpers: `{{var}}` interpolation, extract rules,
 * broker request shaping, control-status guards, and the retired/inconclusive result projections.
 * Split out of `floor-recipe-engine.ts`, which re-exports the public surface.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { POSTURE_CATEGORY_RE, POSTURE_CWES } from '../../floor-heuristics.ts'
import type { RetestHealthAssessment } from '../../retest-health.ts'
import type { ReplayVerificationResult } from '../replay/replay-verifier.ts'
import type { AuthMutation, DeclarativeReplaySpec, ReplayStep } from '../../../replay-spec.ts'
import type { BrokerExchangeResult, BrokerHttpRequest } from '../../boundary/transport/broker.ts'

// ---------------------------------------------------------------------------------------------
// Verification assessment + receipt helpers (moved from replay-verifier.ts, Cut 3f)
//
// These helpers implement the legacy declarative VM's impact/proof-strength gates and the receipt
// gate. They live with the recipe engine so `replay-verifier.ts` stays a thin validation/dispatch
// module; every public symbol is re-exported from the verifier.
// ---------------------------------------------------------------------------------------------

function interpolateString(template: string, vars: Record<string, string>): string {
  return template.replace(/\{\{([a-zA-Z_][a-zA-Z0-9_]*)\}\}/g, (full, name: string) =>
    Object.prototype.hasOwnProperty.call(vars, name) ? vars[name] : full,
  )
}

export function interpolateValue(value: unknown, vars: Record<string, string>): unknown {
  if (typeof value === 'string') return interpolateString(value, vars)
  if (Array.isArray(value)) return value.map(v => interpolateValue(v, vars))
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = interpolateValue(v, vars)
    }
    return out
  }
  return value
}

function readJsonPath(obj: unknown, path: string): string | null {
  const clean = path.replace(/^\$\.?/, '')
  const segments = clean.split('.').filter(Boolean)
  let cur: unknown = obj
  for (const seg of segments) {
    if (cur === null || cur === undefined) return null
    const arrayMatch = seg.match(/^([a-zA-Z0-9_-]*)\[(\d+)\]$/)
    if (arrayMatch) {
      const [, key, idxStr] = arrayMatch
      if (key) cur = (cur as Record<string, unknown>)[key]
      if (!Array.isArray(cur)) return null
      cur = cur[Number(idxStr)]
    } else if (typeof cur === 'object') {
      cur = (cur as Record<string, unknown>)[seg]
    } else {
      return null
    }
  }
  if (cur === null || cur === undefined) return null
  return typeof cur === 'string' ? cur : JSON.stringify(cur)
}

export function extractVariables(
  step: ReplayStep,
  exchange: BrokerExchangeResult,
  vars: Record<string, string>,
) {
  for (const rule of step.extract ?? []) {
    let extracted: string | null = null
    if (rule.from === 'status') {
      extracted = String(exchange.status)
    } else if (rule.from === 'header') {
      extracted = exchange.respHeaders[rule.selector.toLowerCase()] ?? null
    } else if (rule.from === 'json') {
      try {
        const parsed = JSON.parse(exchange.body) as unknown
        extracted = readJsonPath(parsed, rule.selector)
      } catch {
        extracted = null
      }
    } else if (rule.from === 'regex') {
      try {
        const re = new RegExp(rule.selector)
        const m = exchange.body.match(re)
        extracted = m ? (m[1] ?? m[0] ?? null) : null
      } catch {
        extracted = null
      }
    }
    if (extracted !== null) vars[rule.varName] = extracted.slice(0, 512)
  }
}

export const RETIRED_LEGACY_SPEC_KINDS: ReadonlySet<string> = new Set([
  'dns_takeover',
  'tls_audit',
  'browser_dom',
  'ws_chain',
  'upload_probe',
  'sql_boolean_diff',
  'sql_time_diff',
  'race_burst',
  'browser_chain',
])
export const RETIRED_LEGACY_SPEC_REASON = 'retired_legacy_spec_kind: use kovo_verify'

export function retiredLegacyResult(
  kind: string,
  exchanges: BrokerExchangeResult[],
  exchangeIds: string[],
): ReplayVerificationResult {
  const evidencePayload = { kind, retired: true, reason: RETIRED_LEGACY_SPEC_REASON }
  const evidenceSha256 = createHash('sha256').update(JSON.stringify(evidencePayload)).digest('hex')
  return {
    verdict: 'dismissed',
    outcome: {
      confirmed: false,
      controlPassed: false,
      observed: RETIRED_LEGACY_SPEC_REASON,
      expected: 'Proof submitted via kovo_verify or a wired floor recipe.',
      reason: RETIRED_LEGACY_SPEC_REASON,
    },
    exchangeIds,
    exchanges,
    evidencePayload,
    evidenceSha256,
  }
}

export function retiredFloorRecipeResult(
  kind: string,
  recipeId: string,
  includeRetestHealth = false,
): ReplayVerificationResult {
  const retestHealth: RetestHealthAssessment = {
    healthy: false,
    code: 'receipt_unbuildable',
    failureReason: 'receipt_unbuildable',
    reason: RETIRED_LEGACY_SPEC_REASON,
  }
  return inconclusiveResult(RETIRED_LEGACY_SPEC_REASON, [], [], {
    kind,
    recipeId,
    retired: true,
    reason: RETIRED_LEGACY_SPEC_REASON,
    ...(includeRetestHealth ? { retestHealth } : {}),
  })
}

export function inconclusiveResult(
  reason: string,
  exchanges: BrokerExchangeResult[],
  exchangeIds: string[],
  evidencePayload: Record<string, unknown>,
): ReplayVerificationResult {
  const payload = { ...evidencePayload, error: reason }
  const evidenceSha256 = createHash('sha256').update(JSON.stringify(payload)).digest('hex')
  return {
    verdict: 'inconclusive',
    outcome: {
      confirmed: false,
      controlPassed: false,
      observed: reason.slice(0, 1200),
      expected: 'Clean replay execution passing control and deterministic assertions.',
      reason: reason.slice(0, 1200),
    },
    exchangeIds,
    exchanges,
    evidencePayload: payload,
    evidenceSha256,
  }
}

/**
 * Mint a throw-away signing key and a fresh timestamp, then compute the HMAC over the documented
 * canonical form. Used only for self-signed webhook proof (no real secret ever enters the spec).
 */

function applyBodySignature(
  interpolated: unknown,
  signable: NonNullable<ReplayStep['request']['bodySignature']>,
): unknown {
  const input =
    interpolated && typeof interpolated === 'object' && !Array.isArray(interpolated)
      ? { ...(interpolated as Record<string, unknown>) }
      : {}
  const key = `kovo_whk_${randomBytes(8).toString('hex')}`
  const ts = String(Math.floor(Date.now() / 1000))
  if (signable.timestampField) input[signable.timestampField] = ts
  input[signable.keyField] = key
  const withoutSig = { ...input }
  delete withoutSig[signable.signatureField]
  const event = signable.eventField
    ? withoutSig[signable.eventField]
    : (withoutSig.event ?? withoutSig.payload ?? withoutSig.data ?? withoutSig)
  const asText = (value: unknown): string =>
    typeof value === 'string' ? value : JSON.stringify(value)
  const canonical =
    signable.canonical === 'ts_event'
      ? `${ts}.${asText(event)}`
      : signable.canonical === 'ts_body'
        ? `${ts}.${JSON.stringify(withoutSig)}`
        : signable.canonical === 'event'
          ? asText(event)
          : JSON.stringify(withoutSig)
  input[signable.signatureField] = createHmac('sha256', key)
    .update(canonical)
    .digest(signable.encoding)
  return input
}

function requestShapeToBrokerRequest(
  req: ReplayStep['request'],
  vars: Record<string, string>,
  opts?: {
    sessionId?: string
    sessionGroupRole?: 'setup' | 'control' | 'probe' | 'cleanup'
    runId?: string
    assignmentId?: string
  },
): BrokerHttpRequest {
  const pathAndQuery = interpolateString(req.pathAndQuery, vars)
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(req.headers ?? {})) {
    headers[k] = interpolateString(v, vars)
  }
  let body: string | undefined
  if (req.textBody !== undefined) {
    body = interpolateString(req.textBody, vars)
  } else if (req.jsonBody !== undefined) {
    const interpolated = interpolateValue(req.jsonBody, vars)
    const signable = (req as ReplayStep['request']).bodySignature
    const signed = signable ? applyBodySignature(interpolated, signable) : interpolated
    body = JSON.stringify(signed)
    if (!headers['Content-Type'] && !headers['content-type']) {
      headers['Content-Type'] = 'application/json'
    }
  }
  const maybeReq = req as ReplayStep['request']
  let authMutation: AuthMutation | undefined = maybeReq.authMutation
  if (authMutation && authMutation.kind === 'jku_x5u_canary') {
    const rawUrl = authMutation.url ?? authMutation.value
    const interpUrl = rawUrl !== undefined ? interpolateString(rawUrl, vars) : undefined
    authMutation = {
      ...authMutation,
      ...(authMutation.url !== undefined && interpUrl !== undefined ? { url: interpUrl } : {}),
      ...(authMutation.value !== undefined && interpUrl !== undefined ? { value: interpUrl } : {}),
    }
  }
  return {
    origin: req.origin,
    method: req.method,
    pathAndQuery,
    headers,
    body,
    persona: req.persona,
    ...((opts?.sessionId ?? req.session) ? { session: opts?.sessionId ?? req.session } : {}),
    ...(opts?.sessionGroupRole ? { sessionGroupRole: opts.sessionGroupRole } : {}),
    ...(req.csrfBind !== undefined ? { csrfBind: req.csrfBind } : {}),
    ...(authMutation ? { authMutation } : {}),
    ...(maybeReq.traceId ? { traceId: maybeReq.traceId } : {}),
    ...(opts?.runId ? { runId: opts.runId } : {}),
    ...(opts?.assignmentId ? { assignmentId: opts.assignmentId } : {}),
    followRedirects: req.followRedirects,
  }
}

export function stepToBrokerRequest(
  step: ReplayStep,
  vars: Record<string, string>,
  opts?: { replayJarPrefix?: string; runId?: string; assignmentId?: string },
): BrokerHttpRequest {
  let sessionId: string | undefined
  if (step.request.session) {
    if (opts?.replayJarPrefix) {
      const candidate = `rv-${opts.replayJarPrefix}-${step.request.session}`
      sessionId =
        candidate.length <= 32
          ? candidate
          : `rv-${opts.replayJarPrefix}-${createHash('sha256').update(step.request.session).digest('hex').slice(0, 12)}`.slice(
              0,
              32,
            )
    } else {
      sessionId = step.request.session
    }
  }
  return requestShapeToBrokerRequest(step.request, vars, {
    sessionId,
    sessionGroupRole: step.role,
    runId: opts?.runId,
    assignmentId: opts?.assignmentId,
  })
}

/** requireControlNonError defaults to true for posture / auth-bypass style specs. */
export function defaultRequireControlNonError(spec: DeclarativeReplaySpec): boolean {
  if (spec.kind === 'static_ast_proof') return false
  return POSTURE_CWES.has(spec.cwe) || POSTURE_CATEGORY_RE.test(spec.category)
}

function statusMatchesExpected(expected: number | number[] | undefined, status: number): boolean {
  if (expected === undefined) return false
  return Array.isArray(expected) ? expected.includes(status) : expected === status
}

export function isUnexpectedErrorStatus(
  status: number,
  ...expected: Array<number | number[] | undefined>
): boolean {
  if (status !== 404 && status < 500) return false
  return !expected.some(e => statusMatchesExpected(e, status))
}
