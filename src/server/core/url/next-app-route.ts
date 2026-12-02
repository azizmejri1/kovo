/**
 * Next.js App Router filesystem -> runtime URL segment rules (single shared primitive).
 *
 * Next.js removes two kinds of `app/` folder segments from the URL it serves:
 *   - route groups `(group)` — e.g. `src/app/(backend)/api/graphql/route.ts` serves `/api/graphql`
 *     (or `<basePath>/api/graphql`), never `/(backend)/api/graphql`;
 *   - parallel-route slots `@slot` — e.g. `app/@modal/login/page.tsx` renders under `/login`.
 * Intercepting-route markers (`(.)x`, `(..)x`, `(...)x`) are NOT pure groups and are left to callers.
 * Only apply these helpers to App Router filesystem paths: a literal `@me` / `(v1)` segment in a regex or
 * framework route literal of another stack is a real URL segment.
 */

/** Pure route-group folder: `(name)` with no trailing characters (intercepting markers never match). */
export const NEXT_ROUTE_GROUP_SEGMENT_RE = /^\([^)]+\)$/
/** Parallel-route slot folder: `@name`. */
export const NEXT_PARALLEL_SLOT_SEGMENT_RE = /^@.+$/

/** True for an App Router folder segment that never appears in the runtime URL (route group or parallel slot). */
export function isNextAppRouterUrlLessSegment(segment: string): boolean {
  return NEXT_ROUTE_GROUP_SEGMENT_RE.test(segment) || NEXT_PARALLEL_SLOT_SEGMENT_RE.test(segment)
}

/** Drop route-group and parallel-slot segments from App Router folder segments (order preserved). */
export function stripNextAppRouterUrlLessSegments(segments: readonly string[]): string[] {
  return segments.filter(seg => !isNextAppRouterUrlLessSegment(seg))
}

/**
 * Strip route-group / parallel-slot segments from an App Router relative path (`(backend)/api/graphql` ->
 * `api/graphql`); a leading `/` is preserved and empty segments collapse.
 */
export function stripNextAppRouterUrlLessPath(appRelPath: string): string {
  const lead = appRelPath.startsWith('/') ? '/' : ''
  return `${lead}${stripNextAppRouterUrlLessSegments(appRelPath.split('/').filter(seg => seg.length > 0)).join('/')}`
}
