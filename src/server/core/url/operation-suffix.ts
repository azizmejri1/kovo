/**
 * Canonical multiplexed-operation identity on a route template.
 *
 * One transport path carries many logical operations: `POST /graphql#gql:mutation:updateMember`,
 * `POST /api/trpc#trpc:member.update`, `POST /settings#next-action:<fnOrId>` (Operation IR key shapes).
 * `normalizePathTemplate` shapes the URL path only and strips everything after `#`, so it must never be used to
 * dedup, triage, or render multiplexed operations: every distinct operation would collapse into one `/graphql` row.
 * Dedup / directory / triage keys go through `canonicalOperationTemplate` instead. Pure, zero I/O.
 */
import { normalizePathTemplate } from './path-shape.ts'

const OPERATION_SUFFIX_RE = /#(?:gql|trpc|next-action):[^\s#?]+/
const CAMEL_SPLIT_RE = /(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/
const MAX_OPERATION_STEM_CHARS = 24

/** Protocol operation suffix (`#gql:…` / `#trpc:…` / `#next-action:…`) of a route template, or `''` for plain REST. */
export function operationSuffixOfTemplate(path: string): string {
  return OPERATION_SUFFIX_RE.exec(path)?.[0] ?? ''
}

/** Transport path of an operation-keyed template (`/graphql#gql:query:x` -> `/graphql`). */
export function transportPathOfTemplate(path: string): string {
  const suffix = operationSuffixOfTemplate(path)
  return suffix ? path.slice(0, path.indexOf(suffix)) : path
}

/** URL-shape normalization that keeps the canonical operation suffix: the dedup key for multiplexed endpoints. */
export function canonicalOperationTemplate(path: string): string {
  return normalizePathTemplate(path) + operationSuffixOfTemplate(path)
}

/**
 * Lower-case semantic stems of the operation name (`#gql:mutation:updateWorkspaceMember` -> update/workspace/member,
 * `#trpc:team.removeMember` -> team/remove/member). Opaque ids (digits, over-long tokens) yield nothing.
 */
export function operationNameStems(path: string): string[] {
  const suffix = operationSuffixOfTemplate(path)
  if (!suffix) return []
  const name = suffix.slice(suffix.lastIndexOf(':') + 1)
  return name.split(/[^A-Za-z0-9]+/).flatMap(part => part.split(CAMEL_SPLIT_RE)).map(s => s.toLowerCase())
    .filter(s => s.length > 1 && s.length <= MAX_OPERATION_STEM_CHARS && /^[a-z]+$/.test(s))
}
