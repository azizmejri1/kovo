/**
 * `verify_finding` replay guards (split from `verify-finding.ts`):
 *   - raw-wire-only exchanges (`ctx.prove.fileBoundary` dot-segment / encoded-separator request targets that ordinary
 *     admission refuses) are never re-sent through the ordinary witness-replay transport, which (by design) cannot set
 *     the host-only `rawWirePath`: Mode D keeps its original rejection, Modes A-C fail closed with a structured code;
 *   - a broker admission denial thrown by the transport surfaces as `admission_denied` (closed-enum reason code), never
 *     as `transport_error` ("target unreachable"), which stays reserved for socket / DNS / TLS / timeout failures.
 */
import ts from 'typescript'
import { admissionDenialCode } from '../../boundary/transport/admission-denial.ts'
import { hasUnsafeAdmissionPath } from '../../core/scope/policy.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { ScriptWitnessFallback } from '../../verify/adjudicator/script-proof-adjudication.ts'
import { fileBoundaryAliasHint } from '../../verify/compiler/non-authz-script-hints.ts'
import { nextHintFor } from '../../verify/compiler/trace-to-kernel.ts'

export interface ReproducerFailure {
  readonly ok: false
  readonly failureCode: 'reproducer_step_ref_unresolved' | 'transport_error' | 'admission_denied'
  /** Secret-free metadata only: step index, the caller's own placeholder, status, media kind, KEY paths (never values). */
  readonly detail: string
  readonly nextHint: string
}

/** Reproducer step whose transport threw: admission denials keep their reason code; network failures stay transport. */
export function reproducerTransportFailure(err: unknown, stepIndex: number): ReproducerFailure {
  const denied = admissionDenialCode(err)
  const failureCode = denied ? 'admission_denied' : 'transport_error'
  return {
    ok: false,
    failureCode,
    detail: denied
      ? `step ${stepIndex}: host admission denied the request (${denied})`
      : `step ${stepIndex}: transport failed before a response was recorded`,
    nextHint: nextHintFor(failureCode),
  }
}

export const RAW_WIRE_REPLAY_UNSUPPORTED = 'raw_wire_replay_unsupported'
export const RAW_WIRE_REPLAY_HINT =
  'The cited exchanges were sent on a host-only raw wire path (ctx.prove.fileBoundary); witness replay cannot re-send ' +
  'them. Settle path traversal / file-boundary findings with script: ctx.prove.fileBoundary({ mode, ... }).'

/** Cited exchanges whose recorded request-target only the host raw-wire path can send (ordinary admission refuses it). */
export const rawWireExchangeCount = (log: HostFactLog, ids: readonly string[]): number =>
  log.orderedExchanges(ids).filter(f => hasUnsafeAdmissionPath(f.pathAndQuery)).length

/** True when `script` calls `<ctx>.prove.fileBoundary(...)` (parser-only AST scan). */
export function scriptCallsFileBoundary(script: string): boolean {
  const find = (node: ts.Node): boolean => {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const target = node.expression.expression
      if (
        node.expression.name.text === 'fileBoundary' &&
        ts.isPropertyAccessExpression(target) &&
        target.name.text === 'prove'
      )
        return true
    }
    return ts.forEachChild(node, find) ?? false
  }
  return find(ts.createSourceFile('verify-script.ts', script, ts.ScriptTarget.Latest, false))
}

/**
 * Signed transcript exchanges eligible for the Mode D AuthZ witness fallback (allowed origins only when the seam scopes
 * them). Non-AuthZ families, file-boundary scripts / aliases, and any raw-wire exchange keep the original rejection.
 */
export function witnessFallbackIds(
  fb: ScriptWitnessFallback | undefined,
  gate: {
    readonly allowedOrigins: readonly string[] | undefined
    readonly script: string
    readonly oracleArg: string | undefined
    readonly nonAuthzFamily: string | undefined
  },
): { factLog: HostFactLog; ids: readonly string[] } | undefined {
  if (!fb || gate.nonAuthzFamily || fileBoundaryAliasHint(gate.oracleArg) !== null) return undefined
  if (scriptCallsFileBoundary(gate.script)) return undefined
  const allowed = gate.allowedOrigins?.length
    ? new Set(gate.allowedOrigins.map(o => o.trim().toLowerCase()))
    : null
  const facts = fb.factLog
    .orderedExchanges(fb.exchangeIds)
    .filter(f => !allowed || allowed.has(f.origin.trim().toLowerCase()))
  if (facts.some(f => hasUnsafeAdmissionPath(f.pathAndQuery))) return undefined
  const ids = facts.map(f => f.exchangeId)
  return ids.length > 0 ? { factLog: fb.factLog, ids } : undefined
}
