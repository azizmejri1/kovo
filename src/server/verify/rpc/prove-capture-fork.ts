/**
 * `ctx.prove.*` captured-frame fork: the ONE resolver every `ctx.prove.*` arm spec carrying `{ captureId }` goes
 * through (all 10 methods, top-level and nested arms) before any host proof executor runs. Each spec forks the run's
 * captured wire frame through the universal `forkCapturedRequest` (`buildCapturedReplay`), so the executors only ever
 * see concrete wire requests. Pure structural logic: zero app-specific vocabulary.
 */
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'
import { asRecord } from '../../verify-claims.ts'
import { armBodyOf, normalizeArmTarget } from '../inline/verify-prove-handlers-shared.ts'
import { buildCapturedReplay } from './explore-rpc-captured.ts'

/** Concrete captured request a `{ captureId }` prove arm forks (replay-safe headers, verbatim body). */
export interface ProveCaptureTemplate {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
}

/** Arm keys a `{ captureId }` spec consumes as fork inputs (never forwarded beside the forked wire request). */
const CAPTURE_FORK_KEYS: ReadonlySet<string> = new Set([
  ...['captureId', 'templateId', 'patch', 'pathPatch', 'queryPatch', 'swapEntityId', 'unset'],
  ...['url', 'path', 'pathAndQuery', 'endpoint', 'route', 'method', 'headers'],
  ...['body', 'jsonBody', 'json', 'textBody'],
])
/** Payload-bearing keys never searched for nested specs (a JSON body may carry a literal `captureId` key). */
const OPAQUE_SPEC_KEYS: ReadonlySet<string> = new Set([
  ...['body', 'jsonBody', 'json', 'textBody', 'headers', 'query'],
  ...['patch', 'pathPatch', 'queryPatch', 'swapEntityId', 'unset', 'capability'],
])

const text = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
/** The captured template id a spec names (`captureId`, legacy alias `templateId`), else `''`. */
const captureIdOf = (spec: unknown): string =>
  text(asRecord(spec)?.captureId) || text(asRecord(spec)?.templateId)
/** Slot-naming keys of a top-level `{ captureId, slot }` seed (same aliases `lookupCapturedExchange` reads). */
const SLOT_SEED_KEYS = ['slot', 'slotPath', 'slot_path', 'param'] as const

/**
 * `ctx.prove.*` ops whose executors own a top-level `{ captureId, slot }` seed end to end
 * (`expandCapturedDifferential` / `expandCapturedInjection` resolve `host.capturedTemplate` OR same-script
 * `host.transcript` ids, keep the 2xx gate and stamp the captured-slot host pair). Their root seed is never forked.
 */
const CAPTURED_SLOT_SEED_OPS: ReadonlySet<string> = new Set([
  'prove.differential',
  'prove.injection',
])

/** True when `op` owns its top-level `{ captureId, slot | param }` seed (root spec must reach the executor intact). */
export function ownsCapturedSlotSeed(op: string, args: Record<string, unknown>): boolean {
  return (
    CAPTURED_SLOT_SEED_OPS.has(op) &&
    Boolean(captureIdOf(args)) &&
    SLOT_SEED_KEYS.some(k => Boolean(text(args[k])))
  )
}

/**
 * Resolve ONE `{ captureId, patch?, pathPatch?, queryPatch?, swapEntityId?, unset?, method?, path?, headers?, body? }`
 * arm spec into a concrete wire request through the universal `forkCapturedRequest` (`buildCapturedReplay`):
 * credential / CSRF / hop-by-hop headers stripped, slot edits framing-safe (REST, JSON, GraphQL, tRPC SuperJSON,
 * Flight). Explicit spec fields win over the captured frame; every other arm key (persona, session, arm role, ...) is
 * kept verbatim. Specs without a capture id pass through untouched; an unknown id fails closed.
 */
export function resolveProveArmRequest(
  spec: Record<string, unknown>,
  lookup: (captureId: string) => ProveCaptureTemplate | undefined,
): Record<string, unknown> {
  const id = captureIdOf(spec)
  if (!id) return spec
  const tpl = lookup(id)
  if (!tpl)
    throw new Error(
      `Unknown captured template "${id.slice(0, 80)}"; list working templates with ctx.captured().`,
    )
  const rawPath = [spec.url, spec.path, spec.pathAndQuery, spec.endpoint, spec.route].map(text)
  const target = rawPath.find(Boolean)
    ? normalizeArmTarget(tpl.origin, rawPath.find(Boolean))
    : null
  const body = armBodyOf(spec)
  const opts: Record<string, unknown> = {
    ...Object.fromEntries(
      ['patch', 'pathPatch', 'queryPatch', 'swapEntityId', 'unset', 'method', 'headers']
        .filter(k => spec[k] !== undefined)
        .map(k => [k, spec[k]]),
    ),
    ...(target ? { pathOverride: target.path } : {}),
    ...(body !== undefined ? { body } : {}),
  }
  const { request } = buildCapturedReplay(
    {
      ...{ captureId: id, operationKey: '', exchangeIds: [] },
      ...{ origin: tpl.origin, method: tpl.method, pathAndQuery: tpl.pathAndQuery },
      replayHeaders: tpl.headers,
      ...(tpl.body !== undefined ? { concreteBody: tpl.body } : {}),
    },
    opts,
    { persona: null, tenantHeaders: {}, credentialHeaders: new Set() },
  )
  const { persona: _persona, ...wire } = request
  const kept = Object.entries(spec).filter(([k]) => !CAPTURE_FORK_KEYS.has(k))
  const origin = text(spec.origin) || text(target?.origin) || tpl.origin
  return { ...Object.fromEntries(kept), ...wire, origin }
}

/**
 * Resolve every `{ captureId }` request spec in a `ctx.prove.*` argument tree (top-level args, nested arms such as
 * `control` / `probe` / `mutation` / `readRoute` / `requests[i]`, and `{ target: { captureId }, options }` arms, whose
 * forked request is hoisted beside the arm's own keys). Payload keys are never searched; walk depth is bounded by
 * `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`. `onResolved` fires once per forked spec. `keepRootSeed` leaves the root spec's
 * own `{ captureId }` for its executor (see `ownsCapturedSlotSeed`) while nested arm specs still fork.
 */
export function resolveProveCaptures(
  args: Record<string, unknown>,
  lookup: (captureId: string) => ProveCaptureTemplate | undefined,
  onResolved: () => void = () => {},
  keepRootSeed = false,
): Record<string, unknown> {
  const fork = (spec: Record<string, unknown>) => {
    onResolved()
    return resolveProveArmRequest(spec, lookup)
  }
  const visit = (node: unknown, depth: number): unknown => {
    if (depth > VERIFY_PAYLOAD_MAX_LEAF_DEPTH || !node || typeof node !== 'object') return node
    if (Array.isArray(node)) return node.map(n => visit(n, depth + 1))
    const rec = node as Record<string, unknown>
    if (captureIdOf(rec) && !(keepRootSeed && depth === 0)) return fork(rec)
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(rec))
      out[k] = OPAQUE_SPEC_KEYS.has(k) ? v : visit(v, depth + 1)
    const target = asRecord(rec.target)
    if (!target || !captureIdOf(target)) return out
    const { target: forked, ...own } = out
    const req = forked as Record<string, unknown>
    const headers = { ...asRecord(req.headers), ...asRecord(own.headers) }
    return { ...req, ...own, ...(Object.keys(headers).length > 0 ? { headers } : {}) }
  }
  return visit(args, 0) as Record<string, unknown>
}
