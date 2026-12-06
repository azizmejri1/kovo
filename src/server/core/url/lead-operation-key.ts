/**
 * BH16-04: the ONE canonical `verification_leads.operation_key` identity, shared by every producer and consumer:
 * the rejection tap (save), the finding sink + leads repository (cross-session supersede), and the run session's
 * in-session confirmed-operation suppression.
 *
 *   rest         `METHOD /orgs/:id/members`              concrete ids and `{x}` / `:x` route params all fold into `:id`
 *   multiplexed  `POST /graphql#gql:mutation:createWidget`  the protocol opId (`#gql:` / `#trpc:` / `#next-action:` /
 *                                                         `#jsonrpc:` / `#msg:`) is part of the identity, so distinct
 *                                                         operations on one transport never collide or supersede
 *                                                         each other.
 *
 * Pure leaf (core layer): depends only on the route-shape normalizer and the canonical operation-key primitives.
 */
import {
  mintOperationKey,
  protocolOpIdOf,
  splitOperationSuffix,
  withOperationSuffix,
} from '../../protocol/operation-key.ts'
import { normalizePathTemplate } from './path-shape.ts'

const TEMPLATE_SEGMENT_RE = /^(?::[^/]+|\{[^/}]+\})$/

/**
 * Canonical lead operation key from a method, a raw/template path (may carry a protocol `#<opId>` suffix), and an
 * optional explicit protocol opId (wins over the path suffix; REST opIds are ignored so REST keys stay suffix-free).
 */
export function canonicalLeadOperationKey(
  method: string,
  rawPath: string,
  opId?: string | null,
): string {
  const split = splitOperationSuffix(rawPath)
  const shaped =
    normalizePathTemplate(split.path)
      .split('/')
      .map(seg => (TEMPLATE_SEGMENT_RE.test(seg) ? ':id' : seg))
      .join('/') || '/'
  return mintOperationKey({
    method,
    endpoint: withOperationSuffix(shaped, protocolOpIdOf(opId) || split.opId),
  })
}

/** Split a `METHOD path[#opId]` key into its method and path (method `''` when the key has no method token). */
export function splitLeadOperationKey(operationKey: string): { method: string; path: string } {
  const trimmed = operationKey.trim()
  const space = trimmed.indexOf(' ')
  return space > 0
    ? { method: trimmed.slice(0, space), path: trimmed.slice(space + 1).trim() }
    : { method: '', path: trimmed }
}

/** Re-canonicalize any stored / minted `METHOD path[#opId]` key (e.g. `GET /orgs/{orgId}/x` -> `GET /orgs/:id/x`). */
export function canonicalizeLeadOperationKey(operationKey: string): string {
  const { method, path } = splitLeadOperationKey(operationKey)
  return method ? canonicalLeadOperationKey(method, path) : operationKey.trim()
}

/**
 * Template coverage between two canonical lead keys: same method, same protocol opId (a multiplexed operation never
 * covers a different one, nor an opId-less key on the same transport), same segment count, and every segment of
 * `templateOp` either `:id` or equal to `concreteOp`'s.
 */
export function leadOperationKeyCovers(templateOp: string | null, concreteOp: string): boolean {
  if (!templateOp) return false
  if (templateOp === concreteOp) return true
  const t = splitLeadOperationKey(templateOp)
  const c = splitLeadOperationKey(concreteOp)
  if (t.method !== c.method) return false
  const tp = splitOperationSuffix(t.path)
  const cp = splitOperationSuffix(c.path)
  if (tp.opId !== cp.opId) return false
  const ts = tp.path.split('/'),
    cs = cp.path.split('/')
  return ts.length === cs.length && ts.every((seg, i) => seg === ':id' || seg === cs[i])
}
