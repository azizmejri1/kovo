/**
 * Structural App Router `[param]` binding from observed response bodies (Next.js Server Action page seeding).
 *
 * Authenticated SPA roots often carry the session's entity ids only inside an RSC flight payload
 * (`self.__next_f.push([1,"...\"<key>\":[{\"id\":\"<id>\"}]..."])`) or an API JSON body instead of an HTTP redirect, so
 * positional URL binding never sees them. Every 2xx HTML / JSON / RSC body Phase-0 fetches is indexed into a bounded,
 * per-origin candidate set (three structural shapes, no vocabulary):
 *   - `key`:       `"<name>Id":"<value>"` / `"<name>_id"` / `"<name>Slug"` (an explicit id-suffixed key);
 *   - `container`: `"<key>":[{ ... "id":"<value>" ... }]` / `"<key>":{ ... "id":"<value>" ... }` (first record id)
 *                  and string arrays `"<key>":["<v1>","<v2>"]` (every element);
 *   - `path`:      `/<segment>/<value>` hrefs / paths (value must carry a digit: opaque ids, never static slugs).
 * Binding is template-aware and uses ONLY the template's own parameter name: `:param` binds from a `key` candidate whose
 * key equals the param (case-insensitive), from a `path` candidate whose segment equals the template's preceding static
 * segment, or from a `container` candidate whose key ends with the param's stem (`<anyPrefix><stem>s?`).
 * Every value must have an opaque-identifier shape ({@link isOpaqueRouteParamValue}): human-readable labels
 * (`"organizationId":"Organisations-ID"` in an i18n dictionary) are never route ids.
 */
import { NEXT_POST_HARVEST_PAGE_LANE } from '../run-safety-budgets.ts'
import type { RouteParamIdSource } from './nextjs-server-actions.ts'

export interface RouteParamCandidate {
  readonly kind: 'key' | 'container' | 'path'
  /** Lower-cased alphanumeric key (`key` / `container`) or the exact path segment (`path`). */
  readonly key: string
  readonly value: string
}

// Bounded quantifiers only (linear scans over a byte-capped window).
const KEY_RE =
  /"([A-Za-z_$][A-Za-z0-9_$]{0,63}?(?:Id|ID|_id|Slug|_slug))"\s{0,4}:\s{0,4}"([A-Za-z0-9][A-Za-z0-9._~-]{0,127})"/g
const CONTAINER_RE =
  /"([A-Za-z_$][A-Za-z0-9_$]{0,63})"\s{0,4}:\s{0,4}\[?\s{0,4}\{[^{}[\]]{0,512}?"id"\s{0,4}:\s{0,4}"([A-Za-z0-9][A-Za-z0-9._~-]{0,127})"/g
const PATH_RE =
  /\/([A-Za-z][A-Za-z0-9_-]{0,63})\/([A-Za-z0-9][A-Za-z0-9_~-]{2,127})(?=[/"'?#\s<>)\\]|$)/g
const STRING_ARRAY_RE =
  /"([A-Za-z_$][A-Za-z0-9_$]{0,63})"\s{0,4}:\s{0,4}\[(\s{0,4}"[^"\\[\]{}]{1,128}"(?:\s{0,4},\s{0,4}"[^"\\[\]{}]{1,128}"){0,255})\s{0,4}\]/g
const ARRAY_ELEMENT_RE = /"([^"]{1,128})"/g
const HAS_DIGIT_RE = /\d/
const OPAQUE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$/
/** Slugs are human-readable by design, but URL slugs are lower-case kebab (never capitalised UI copy). */
const URL_SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/
const SLUG_KEY_RE = /(?:Slug|_slug)$/

/**
 * Pure opaque-identifier shape: numeric ids, UUIDs, CUID / ULID / ObjectId / NanoID / prefixed tokens all carry a digit
 * and no whitespace or template braces; purely alphabetic / hyphenated labels (`Organisations-ID`) are rejected.
 */
export const isOpaqueRouteParamValue = (value: string): boolean =>
  OPAQUE_ID_RE.test(value) && HAS_DIGIT_RE.test(value)
const STATIC_SEG_RE = /^[A-Za-z0-9._~-]{1,128}$/

const normKey = (raw: string): string => raw.toLowerCase().replace(/[^a-z0-9]/g, '')
/** Param stem: its lower-cased alphanumeric name minus a trailing `id` / `ids` / `slug` / `key` suffix. */
export const routeParamStem = (param: string): string =>
  normKey(param).replace(/(?:id|ids|slug|key)$/, '')

/** Pure: every structural candidate in one body (escaped flight strings are unescaped first). */
export function extractRouteParamCandidates(body: string): RouteParamCandidate[] {
  if (!body || !body.includes('"')) return []
  const text = body
    .slice(0, NEXT_POST_HARVEST_PAGE_LANE.paramScanBodyBytes)
    .replace(/\\+(["/])/g, '$1')
  const out: RouteParamCandidate[] = []
  for (const m of text.matchAll(KEY_RE)) {
    const value = m[2]!
    const ok = SLUG_KEY_RE.test(m[1]!) ? URL_SLUG_RE.test(value) : isOpaqueRouteParamValue(value)
    if (ok) out.push({ kind: 'key', key: normKey(m[1]!), value })
  }
  for (const m of text.matchAll(CONTAINER_RE))
    if (isOpaqueRouteParamValue(m[2]!))
      out.push({ kind: 'container', key: normKey(m[1]!), value: m[2]! })
  for (const m of text.matchAll(STRING_ARRAY_RE)) {
    const key = normKey(m[1]!)
    for (const el of m[2]!.matchAll(ARRAY_ELEMENT_RE))
      if (isOpaqueRouteParamValue(el[1]!)) out.push({ kind: 'container', key, value: el[1]! })
  }
  for (const m of text.matchAll(PATH_RE))
    if (isOpaqueRouteParamValue(m[2]!)) out.push({ kind: 'path', key: m[1]!, value: m[2]! })
  return out
}

interface CandidateIndex {
  readonly candidates: RouteParamCandidate[]
  readonly seen: Set<string>
  clipped: number
}
const indexByScope = new WeakMap<object, CandidateIndex>()

/** Index one observed body under `scope` (the Phase-0 origin context); bounded by the registered per-origin ceiling. */
export function noteRouteParamBody(scope: object, body: string | undefined): void {
  if (!body) return
  const found = extractRouteParamCandidates(body)
  if (found.length === 0) return
  const index = indexByScope.get(scope) ?? { candidates: [], seen: new Set<string>(), clipped: 0 }
  indexByScope.set(scope, index)
  for (const c of found) {
    const id = `${c.kind}|${c.key}|${c.value}`
    if (index.seen.has(id)) continue
    if (index.candidates.length >= NEXT_POST_HARVEST_PAGE_LANE.paramCandidatesPerOrigin) {
      index.clipped += 1
      continue
    }
    index.seen.add(id)
    index.candidates.push(c)
  }
}

/** Candidates indexed under `scope` plus how many were clipped by the per-origin ceiling (truncation telemetry). */
export function routeParamCandidatesFor(scope: object): {
  readonly candidates: readonly RouteParamCandidate[]
  readonly clipped: number
} {
  const index = indexByScope.get(scope)
  return { candidates: index?.candidates ?? [], clipped: index?.clipped ?? 0 }
}

const templateSegs = (template: string): string[] =>
  (template.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean)
const isParamSeg = (seg: string): boolean =>
  seg.startsWith(':') || (seg.startsWith('[') && seg.endsWith(']'))
const paramName = (seg: string): string =>
  seg
    .replace(/^:/, '')
    .replace(/^\[+(?:\.\.\.)?/, '')
    .replace(/\]+$/, '')

/**
 * Pure, template-aware binding: one id source per (template param, candidate) match, ordered `key` > `path` > `container`
 * per param. `fieldName` is the template's own param name, so {@link materializeAppRouterRoute} binds it by stem.
 */
export function bindRouteParamCandidates(
  candidates: readonly RouteParamCandidate[],
  templates: readonly string[],
): RouteParamIdSource[] {
  const out: RouteParamIdSource[] = []
  const emitted = new Set<string>()
  const emit = (param: string, stem: string, value: string): void => {
    const id = `${normKey(param)}|${value}`
    if (emitted.has(id) || !STATIC_SEG_RE.test(value)) return
    emitted.add(id)
    out.push({ fieldName: param, entityKind: stem, resourceId: value })
  }
  for (const template of templates) {
    const segs = templateSegs(template)
    segs.forEach((seg, i) => {
      if (!isParamSeg(seg)) return
      const param = paramName(seg),
        key = normKey(param),
        stem = routeParamStem(param)
      if (stem.length < 2) return
      const parent = i > 0 && !isParamSeg(segs[i - 1]!) ? segs[i - 1]! : undefined
      for (const c of candidates) if (c.kind === 'key' && c.key === key) emit(param, stem, c.value)
      if (parent)
        for (const c of candidates)
          if (c.kind === 'path' && c.key === parent) emit(param, stem, c.value)
      if (stem.length >= 3)
        for (const c of candidates)
          if (c.kind === 'container' && (c.key.endsWith(stem) || c.key.endsWith(`${stem}s`)))
            emit(param, stem, c.value)
    })
  }
  return out
}
