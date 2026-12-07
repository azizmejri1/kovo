/**
 * Captured-request fork sources for the swarm tools (`http_send({ forkFrom })`, `verify_finding` Mode C
 * `reproducer` steps `{ captureId }`): ONE resolver turns a run capture handle into a concrete outbound request through
 * the universal `forkCapturedRequest` primitive (`forkCapturedFrame`), so an investigator re-sends a working captured
 * frame (REST, JSON, GraphQL, tRPC SuperJSON, Next.js Flight) as another persona with framing-safe slot edits instead
 * of re-typing it.
 *
 * Source order: the run's Plane-1 `CapturedWireVault.getById` (resolves a `captureId` OR the host exchange id it was
 * recorded under; vault frames carry classified `entityIds`, the default `swapEntityId.from` set), then the session
 * `HostFactLog` (any host-recorded exchange id). Credential / CSRF / hop-by-hop / persona credential headers never
 * survive the fork; the broker re-binds the acting persona. Pure structural logic: zero app-specific vocabulary.
 */
import { arr, map, obj, opt, str, unknown, type Static } from '@earendil-works/pi-schema'
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { ForkSourceFrame } from '../protocol/fork-captured-request.ts'
import { forkCapturedFrame, personaCredentialHeaders } from '../verify/rpc/explore-rpc-captured.ts'

/** Entity-id rebinding of a fork (`from` omitted = the vault frame's classified entity ids). */
export const SWAP_ENTITY_ID_SCHEMA = obj({ from: opt(str()), to: str() })
/** `http_send.forkFrom`: the captured frame to fork (a Plane-1 `captureId` or a recorded `hostExchangeId`). */
export const FORK_FROM_SCHEMA = obj({ captureId: opt(str()), hostExchangeId: opt(str()) })
/**
 * One Mode C reproducer step: a literal request (`method` + `path`), or `captureId` (Plane-1 capture / recorded host
 * exchange id) forked as `principalId` with optional slot `patch` / `swapEntityId` (explicit `method` / `path` /
 * `headers` / `body` still win).
 */
export const REPRODUCER_STEP_SCHEMA = obj({
  principalId: str(),
  origin: str(),
  method: opt(str()),
  path: opt(str()),
  headers: opt(map(str())),
  body: opt(str()),
  captureId: opt(str()),
  patch: opt(map(unknown())),
  swapEntityId: opt(SWAP_ENTITY_ID_SCHEMA),
})
export const REPRODUCER_SCHEMA = arr(REPRODUCER_STEP_SCHEMA)
export type ReproducerStepInput = Static<typeof REPRODUCER_STEP_SCHEMA>
/** A concrete (capture-resolved) reproducer step the Mode C executor sends verbatim. */
export interface ReproducerStep {
  readonly principalId: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers?: Record<string, string>
  readonly body?: string
}

/** Where fork frames come from (live: the run vault + the session fact log; personas name credential headers). */
export interface CapturedForkSources {
  readonly vault?: Pick<CapturedWireVaultPort, 'getById'> | null
  readonly factLog?: Pick<HostFactLog, 'getExchange'> | null
  readonly personas?: ReadonlyMap<
    string,
    {
      readonly headerName?: string | null
      readonly extraHeaders?: Readonly<Record<string, string>> | null
    }
  >
}

/** Tool-error hint for an unresolvable fork. */
export const FORK_HINT =
  'Fork a captureId (ctx.captured()) or a recorded hostExchangeId; patch only captured slots.'

/** The run's capture handles a tool may fork (Plane-1 vault, then the session fact log). */
export function capturedForkSources(ctx: {
  readonly deps: {
    readonly capturedWireVault?: CapturedForkSources['vault']
    readonly personas?: CapturedForkSources['personas'] | null
  }
  readonly factLog: CapturedForkSources['factLog']
}): CapturedForkSources {
  return {
    vault: ctx.deps.capturedWireVault ?? null,
    factLog: ctx.factLog,
    ...(ctx.deps.personas ? { personas: ctx.deps.personas } : {}),
  }
}

export interface CapturedForkEdits {
  readonly patch?: Readonly<Record<string, unknown>>
  readonly swapEntityId?: { readonly from?: string; readonly to: string }
  readonly method?: string
  readonly pathOverride?: string
  readonly body?: string
  readonly headers?: Readonly<Record<string, string>>
}

export interface CapturedForkRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Record<string, string>
  readonly body?: string
}

export type CapturedForkResult =
  | { readonly ok: true; readonly request: CapturedForkRequest }
  | { readonly ok: false; readonly errorCode: string; readonly message: string }

const text = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

/** Resolve a capture handle to a fork source frame (+ its origin): vault first, then the session fact log. */
function frameOf(
  sources: CapturedForkSources,
  id: string,
): (ForkSourceFrame & { readonly origin: string }) | undefined {
  const f = sources.vault?.getById(id)
  if (f) {
    return {
      ...{ origin: f.origin, method: f.method, pathAndQuery: f.pathAndQuery },
      ...{ headers: f.requestHeaders, body: f.rawRequestBody, entityIds: f.entityIds },
      ...(f.pathTruncated ? {} : { pathTemplate: f.pathTemplate }),
    }
  }
  const x = sources.factLog?.getExchange(id)
  return x
    ? {
        ...{ origin: x.origin, method: x.method, pathAndQuery: x.pathAndQuery },
        ...{ headers: x.requestHeaders, body: x.rawRequestBody },
      }
    : undefined
}

/**
 * Fork the captured frame `id` into a concrete request (fails closed with a typed error code: unknown handle, an
 * unresolvable slot patch, or a `swapEntityId` matching no entity id slot).
 */
export function resolveCapturedFork(
  sources: CapturedForkSources,
  id: string,
  edits: CapturedForkEdits,
): CapturedForkResult {
  const frame = id ? frameOf(sources, id) : undefined
  if (!frame)
    return {
      ok: false,
      errorCode: 'UNKNOWN_CAPTURE',
      message: `unknown capture handle '${id.slice(0, 80)}' (use a captureId or a recorded hostExchangeId)`,
    }
  try {
    const forked = forkCapturedFrame(frame, {
      credentialHeaders: personaCredentialHeaders(sources.personas?.values() ?? []),
      ...(edits.patch && Object.keys(edits.patch).length > 0 ? { patch: edits.patch } : {}),
      ...(edits.swapEntityId ? { swapEntityId: edits.swapEntityId } : {}),
      ...(text(edits.method) ? { method: text(edits.method) } : {}),
      ...(text(edits.pathOverride) ? { pathOverride: text(edits.pathOverride) } : {}),
      ...(edits.body !== undefined ? { body: edits.body } : {}),
      ...(edits.headers ? { headerPatch: edits.headers } : {}),
    })
    if (edits.swapEntityId && forked.rebound.length === 0)
      return {
        ok: false,
        errorCode: 'FORK_SWAP_UNBOUND',
        message: `swapEntityId matches no entity id slot of capture '${id.slice(0, 80)}'`,
      }
    return {
      ok: true,
      request: {
        origin: frame.origin,
        method: forked.method,
        path: forked.pathAndQuery,
        headers: { ...forked.headers },
        ...(forked.body !== undefined ? { body: forked.body } : {}),
      },
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : 'fork failed'
    return { ok: false, errorCode: 'FORK_PATCH_UNRESOLVED', message }
  }
}

/** `{ from?, to }` from untyped tool args (`to` required; numbers coerced). */
export function swapEntityIdOf(v: unknown): { from?: string; to: string } | undefined {
  const r = v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
  const scalar = (x: unknown) => (typeof x === 'string' || typeof x === 'number' ? String(x) : '')
  const to = scalar(r?.to)
  if (!to) return undefined
  const from = scalar(r?.from)
  return from ? { from, to } : { to }
}

const recordOf = (v: unknown): Record<string, unknown> | undefined =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined

/**
 * Mode C: resolve every `{ captureId }` reproducer step into a concrete step (literal steps pass through; a literal
 * step must carry `method` + `path`). The first unresolvable step fails the whole reproducer (index + typed code).
 */
export function resolveReproducerCaptureSteps(
  steps: readonly ReproducerStepInput[],
  sources: CapturedForkSources,
): { readonly ok: true; readonly steps: ReproducerStep[] } | (CapturedForkResult & { ok: false }) {
  const out: ReproducerStep[] = []
  for (const [i, step] of steps.entries()) {
    const id = text(step.captureId)
    const literal = { principalId: step.principalId, origin: step.origin }
    const extra = {
      ...(step.headers ? { headers: step.headers } : {}),
      ...(step.body !== undefined ? { body: step.body } : {}),
    }
    if (!id) {
      if (!text(step.method) || !text(step.path))
        return {
          ok: false,
          errorCode: 'REPRODUCER_STEP_INCOMPLETE',
          message: `step ${i}: pass method + path, or a captureId to fork`,
        }
      out.push({ ...literal, method: step.method!, path: step.path!, ...extra })
      continue
    }
    const swap = swapEntityIdOf(step.swapEntityId)
    const res = resolveCapturedFork(sources, id, {
      ...(recordOf(step.patch) ? { patch: recordOf(step.patch)! } : {}),
      ...(swap ? { swapEntityId: swap } : {}),
      ...(step.method ? { method: step.method } : {}),
      ...(step.path ? { pathOverride: step.path } : {}),
      ...extra,
    })
    if (!res.ok) return { ...res, message: `step ${i}: ${res.message}` }
    const { method, path, headers, body } = res.request
    out.push({ ...literal, method, path, headers, ...(body !== undefined ? { body } : {}) })
  }
  return { ok: true, steps: out }
}
