/**
 * Canonical multiplexed-operation suffix extraction (`#gql:…`, `#trpc:…`, `#next-action:…`).
 * Pure, zero I/O.
 */
const OPERATION_SUFFIX_RE = /#(?:gql|trpc|next-action):[^\s#?]+/

/** Protocol operation suffix (`#gql:…` / `#trpc:…` / `#next-action:…`) of a route template, or `''` for plain REST. */
export function operationSuffixOfTemplate(path: string): string {
  return OPERATION_SUFFIX_RE.exec(path)?.[0] ?? ''
}
