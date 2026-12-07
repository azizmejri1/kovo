/**
 * Pure non-kernel ergonomic shaping & encoding helpers for `ctx.prove.injection` (`prove.injection`):
 *   - Canonical expression placeholder normalization (raw + percent-encoded `{{expr}}` / `{{operandA}}` / `{{operandB}}`)
 *   - Query-string `#` -> `%23` encoding so URL parsing never silently truncates template probes at `#`
 *   - `params` -> `query` alias promotion and top-level / `request` shared `query` inheritance
 *   - Path-segment `{{expr}}` shaping for path-routed template engines (`/render/{{expr}}` -> `/render/<literal>`)
 *   - Single-template auto-control expansion (Form 1: omitted `control`; Form 2: top-level/template request;
 *     Form 3: bare scalar `control` literal) strictly fail-closed on != 1 placeholder leaf
 *   - Zero-conflict absent dispatch-guard alignment on query arms (leaves any conflict/extra key/body mismatch untouched)
 *
 * Zero confirmation-kernel imports; every shaped arm still passes through `checkArmIdentityParity` and the untouched
 * confirmation kernel (`evaluateComputeExprOracle` / `verifyHostExpressionProbe` / `evaluateClaim`).
 */
import { parseJsonSafe } from './verify-prove-handlers-shared.ts'

const CANONICAL_EXPR_TOKENS: readonly string[] = Object.freeze([
  '{{expr}}',
  '{{operandA}}',
  '{{operandB}}',
])

const EXPR_PLACEHOLDER_RULES: readonly (readonly [RegExp, string])[] = Object.freeze([
  [
    /(?:%7b){2}(?:%20|\+|[ \t])*(?:expr|expression|expr[_-]?syntax)(?:%20|\+|[ \t])*(?:%7d){2}/gi,
    '{{expr}}',
  ],
  [/(?:%7b){2}(?:%20|\+|[ \t])*operand[_-]?a(?:%20|\+|[ \t])*(?:%7d){2}/gi, '{{operandA}}'],
  [/(?:%7b){2}(?:%20|\+|[ \t])*operand[_-]?b(?:%20|\+|[ \t])*(?:%7d){2}/gi, '{{operandB}}'],
  [/\{\{\s*(?:expr|expression|expr[_-]?syntax)\s*\}\}/gi, '{{expr}}'],
  [/\{\{\s*operand[_-]?a\s*\}\}/gi, '{{operandA}}'],
  [/\{\{\s*operand[_-]?b\s*\}\}/gi, '{{operandB}}'],
])

const PATH_STRING_KEYS: readonly string[] = Object.freeze([
  'url',
  'path',
  'pathAndQuery',
  'endpoint',
  'route',
])
const TARGET_KEYS: readonly string[] = Object.freeze([...PATH_STRING_KEYS, 'target', 'origin'])
const TEMPLATE_REQUEST_KEYS: readonly string[] = Object.freeze([
  ...TARGET_KEYS,
  'method',
  'headers',
  'persona',
  'as',
  'as_persona',
  'query',
  'params',
  'body',
  'json',
  'jsonBody',
  'textBody',
  'actionId',
  'action_id',
  'nextAction',
  'next_action',
])
const BODY_KEYS = ['body', 'jsonBody', 'json', 'textBody'] as const
type BodyKey = (typeof BODY_KEYS)[number]

const INJECTION_ARM_ALIASES: Readonly<Record<'control' | 'probe', readonly string[]>> =
  Object.freeze({
    control: ['control', 'controlArm', 'control_arm'],
    probe: ['probe', 'probeArm', 'probe_arm', 'variant'],
  })
const INJECTION_BODY_ALIASES: Readonly<Record<'control' | 'probe', readonly string[]>> =
  Object.freeze({
    control: ['controlBody', 'control_body'],
    probe: ['probeBody', 'probe_body'],
  })

/** Resolve raw `control` and `probe` arm candidates from aliases (`controlArm`/`probeArm`/`variant`/`*Body`). */
export function resolveInjectionArmCandidates(args: Record<string, unknown>): {
  readonly control: unknown
  readonly probe: unknown
} {
  const pick = (slot: 'control' | 'probe'): unknown => {
    const alias = INJECTION_ARM_ALIASES[slot].find(k => args[k] !== undefined && args[k] !== null)
    if (alias) return args[alias]
    const bodyKey = INJECTION_BODY_ALIASES[slot].find(k => args[k] !== undefined)
    return bodyKey ? { body: args[bodyKey] } : undefined
  }
  return { control: pick('control'), probe: pick('probe') }
}

const asPlainRecord = (v: unknown): Record<string, unknown> | null =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null

const isScalar = (v: unknown): v is string | number | boolean =>
  typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'

const hasCanonicalExprPlaceholder = (text: string): boolean =>
  CANONICAL_EXPR_TOKENS.some(tok => text.includes(tok))

const hasAnyKey = (rec: Record<string, unknown>, keys: readonly string[]): boolean =>
  keys.some(k => rec[k] !== undefined)

function canonicalizeWalk(value: unknown, seen: WeakSet<object>): unknown {
  if (typeof value === 'string') {
    if (!value.includes('{{') && !/%7b/i.test(value)) return value
    let out = value
    for (const [pattern, replacement] of EXPR_PLACEHOLDER_RULES) {
      out = out.replace(pattern, replacement)
    }
    return out
  }
  if (!value || typeof value !== 'object' || seen.has(value)) return value
  seen.add(value)
  try {
    if (Array.isArray(value)) return value.map(item => canonicalizeWalk(item, seen))
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = canonicalizeWalk(v, seen)
    }
    return out
  } finally {
    seen.delete(value)
  }
}

/** Recursively canonicalize unambiguous raw and percent-encoded host expression placeholders. */
export function canonicalizeExpressionPlaceholders(value: unknown): unknown {
  return canonicalizeWalk(value, new WeakSet<object>())
}

function encodeHashInUrlString(raw: string): string {
  const qIdx = raw.indexOf('?')
  if (qIdx < 0) return raw
  const hashIdx = raw.indexOf('#')
  if (hashIdx < 0 || hashIdx < qIdx) return raw
  return `${raw.slice(0, qIdx + 1)}${raw.slice(qIdx + 1).replaceAll('#', '%23')}`
}

function encodeQueryHashWalk(arm: unknown, seen: WeakSet<object>): unknown {
  if (typeof arm === 'string') return encodeHashInUrlString(arm)
  const rec = asPlainRecord(arm)
  if (!rec || seen.has(rec)) return arm
  seen.add(rec)
  try {
    let changed = false
    const out: Record<string, unknown> = { ...rec }
    for (const k of PATH_STRING_KEYS) {
      const v = rec[k]
      if (typeof v === 'string') {
        const next = encodeHashInUrlString(v)
        if (next !== v) {
          out[k] = next
          changed = true
        }
      }
    }
    if (typeof rec.target === 'string') {
      const next = encodeHashInUrlString(rec.target)
      if (next !== rec.target) {
        out.target = next
        changed = true
      }
    } else if (asPlainRecord(rec.target)) {
      const next = encodeQueryHashWalk(rec.target, seen)
      if (next !== rec.target) {
        out.target = next
        changed = true
      }
    }
    if (asPlainRecord(rec.request)) {
      const next = encodeQueryHashWalk(rec.request, seen)
      if (next !== rec.request) {
        out.request = next
        changed = true
      }
    }
    return changed ? out : rec
  } finally {
    seen.delete(rec)
  }
}

/** Encode `#` -> `%23` inside URL query substrings (when `?` precedes `#`) so fragment parsing never truncates probes. */
export function encodeQueryHashInPath(arm: unknown): unknown {
  return encodeQueryHashWalk(arm, new WeakSet<object>())
}

/** Promote object-valued `params` -> `query` (removing `params`) when `query` is absent; also normalizes nested `request`. */
export function normalizeParamsAlias(rec: Record<string, unknown>): Record<string, unknown> {
  const innerReq = asPlainRecord(rec.request)
  const nextReq =
    innerReq && innerReq.query === undefined && asPlainRecord(innerReq.params)
      ? normalizeParamsAlias(innerReq)
      : innerReq
  const params = rec.query === undefined ? asPlainRecord(rec.params) : null
  if (!params && nextReq === innerReq) return rec
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(rec)) {
    if (k === 'params' && params) continue
    out[k] = k === 'request' && nextReq ? nextReq : v
  }
  if (params) out.query = params
  return out
}

/** Extract top-level / `args.request` shared query object (top-level keys win over `request` keys). */
export function extractSharedQuery(args: Record<string, unknown>): Record<string, unknown> | null {
  const reqRec = asPlainRecord(args.request)
  const reqQuery = reqRec ? (asPlainRecord(reqRec.query) ?? asPlainRecord(reqRec.params)) : null
  const topQuery = asPlainRecord(args.query) ?? asPlainRecord(args.params)
  if (!reqQuery && !topQuery) return null
  const merged = { ...(reqQuery ?? {}), ...(topQuery ?? {}) }
  return Object.keys(merged).length > 0 ? merged : null
}

function activePathEntry(
  rec: Record<string, unknown>,
): { readonly key: string; readonly value: string } | null {
  for (const k of PATH_STRING_KEYS) {
    const v = rec[k]
    if (typeof v === 'string' && v.trim()) return { key: k, value: v }
  }
  if (typeof rec.target === 'string' && rec.target.trim()) {
    return { key: 'target', value: rec.target }
  }
  return null
}

function pathQueryKeys(rawPath: string | null): Set<string> {
  const keys = new Set<string>()
  if (!rawPath) return keys
  const qIdx = rawPath.indexOf('?')
  if (qIdx < 0) return keys
  for (const k of new URLSearchParams(rawPath.slice(qIdx + 1)).keys()) keys.add(k)
  return keys
}

/** Shallow-merge top-level shared query keys onto an arm without overwriting the arm's own query or path-query keys. */
export function mergeSharedQuery(
  arm: unknown,
  sharedQuery: Record<string, unknown> | null,
): unknown {
  if (!sharedQuery || Object.keys(sharedQuery).length === 0) return arm
  if (typeof arm === 'string') {
    const existing = pathQueryKeys(arm)
    const missing: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(sharedQuery)) {
      if (!existing.has(k)) missing[k] = v
    }
    return Object.keys(missing).length > 0 ? { path: arm, query: missing } : arm
  }
  const rec = asPlainRecord(arm)
  if (!rec) return arm
  const existingPathKeys = pathQueryKeys(activePathEntry(rec)?.value ?? null)
  const armQuery = asPlainRecord(rec.query)
  const inherited: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(sharedQuery)) {
    if (existingPathKeys.has(k)) continue
    if (armQuery && Object.hasOwn(armQuery, k)) continue
    inherited[k] = v
  }
  if (Object.keys(inherited).length === 0) return rec
  return { ...rec, query: { ...inherited, ...(armQuery ?? {}) } }
}

type ExprPlaceholderLeaf =
  | { readonly kind: 'query'; readonly key: string }
  | { readonly kind: 'query_array'; readonly key: string; readonly index: number }
  | { readonly kind: 'path_query'; readonly pathKey: string | null; readonly entryIndex: number }
  | {
      readonly kind: 'path_segment'
      readonly pathKey: string | null
      readonly segmentIndex: number
    }
  | {
      readonly kind: 'json'
      readonly bodyKey: BodyKey
      readonly wasString: boolean
      readonly segs: readonly (string | number)[]
    }
  | { readonly kind: 'form'; readonly bodyKey: BodyKey; readonly entryIndex: number }
  | { readonly kind: 'raw_body'; readonly bodyKey: BodyKey }
  | { readonly kind: 'unsupported' }

function activeBodyEntry(
  rec: Record<string, unknown>,
): { readonly key: BodyKey; readonly value: unknown } | null {
  for (const key of BODY_KEYS) {
    if (rec[key] !== undefined) return { key, value: rec[key] }
  }
  return null
}

function scanJsonLeaves(
  val: unknown,
  bodyKey: BodyKey,
  wasString: boolean,
  segs: readonly (string | number)[],
  seen: WeakSet<object>,
  out: ExprPlaceholderLeaf[],
): void {
  if (typeof val === 'string') {
    if (hasCanonicalExprPlaceholder(val)) out.push({ kind: 'json', bodyKey, wasString, segs })
    return
  }
  if (!val || typeof val !== 'object' || seen.has(val)) return
  seen.add(val)
  try {
    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i += 1) {
        scanJsonLeaves(val[i], bodyKey, wasString, [...segs, i], seen, out)
      }
      return
    }
    for (const [k, child] of Object.entries(val as Record<string, unknown>)) {
      if (hasCanonicalExprPlaceholder(k)) out.push({ kind: 'unsupported' })
      scanJsonLeaves(child, bodyKey, wasString, [...segs, k], seen, out)
    }
  } finally {
    seen.delete(val)
  }
}

function scanPathString(
  rawPath: string,
  pathKey: string | null,
  overridden: ReadonlySet<string>,
  out: ExprPlaceholderLeaf[],
): void {
  const qIdx = rawPath.indexOf('?')
  const basePath = qIdx >= 0 ? rawPath.slice(0, qIdx) : rawPath
  // Path-routed template engines (`/render/{{expr}}`): the placeholder may own one path segment safely.
  const segments = basePath.split('/')
  for (let idx = 0; idx < segments.length; idx += 1) {
    if (hasCanonicalExprPlaceholder(segments[idx]!)) {
      out.push({ kind: 'path_segment', pathKey, segmentIndex: idx })
    }
  }
  if (qIdx < 0) return
  const entries = [...new URLSearchParams(rawPath.slice(qIdx + 1)).entries()]
  for (let idx = 0; idx < entries.length; idx += 1) {
    const [k, v] = entries[idx]!
    if (overridden.has(k)) continue
    if (hasCanonicalExprPlaceholder(k)) out.push({ kind: 'unsupported' })
    else if (hasCanonicalExprPlaceholder(v))
      out.push({ kind: 'path_query', pathKey, entryIndex: idx })
  }
}

function scanPlaceholderLeaves(arm: unknown): ExprPlaceholderLeaf[] {
  const out: ExprPlaceholderLeaf[] = []
  if (typeof arm === 'string') {
    scanPathString(arm, null, new Set(), out)
    return out
  }
  const rec = asPlainRecord(arm)
  if (!rec) return out
  const overridden = new Set<string>()
  const armQuery = asPlainRecord(rec.query)
  if (armQuery) {
    for (const [k, v] of Object.entries(armQuery)) {
      if (hasCanonicalExprPlaceholder(k)) out.push({ kind: 'unsupported' })
      if (isScalar(v)) {
        overridden.add(k)
        if (typeof v === 'string' && hasCanonicalExprPlaceholder(v))
          out.push({ kind: 'query', key: k })
      } else if (Array.isArray(v)) {
        for (let i = 0; i < v.length; i += 1) {
          if (!isScalar(v[i])) continue
          overridden.add(k)
          if (typeof v[i] === 'string' && hasCanonicalExprPlaceholder(v[i] as string)) {
            out.push({ kind: 'query_array', key: k, index: i })
          }
        }
      }
    }
  }
  const activePath = activePathEntry(rec)
  if (activePath) scanPathString(activePath.value, activePath.key, overridden, out)
  const bodyEntry = activeBodyEntry(rec)
  if (bodyEntry && bodyEntry.value !== null) {
    const { key: bodyKey, value: rawBody } = bodyEntry
    if (typeof rawBody === 'object') {
      scanJsonLeaves(rawBody, bodyKey, false, [], new WeakSet(), out)
    } else if (typeof rawBody === 'string' && rawBody.trim()) {
      const parsed = parseJsonSafe(rawBody)
      if (parsed && typeof parsed === 'object') {
        scanJsonLeaves(parsed, bodyKey, true, [], new WeakSet(), out)
      } else if (rawBody.includes('=')) {
        const entries = [...new URLSearchParams(rawBody).entries()]
        for (let idx = 0; idx < entries.length; idx += 1) {
          const [k, v] = entries[idx]!
          if (hasCanonicalExprPlaceholder(k)) out.push({ kind: 'unsupported' })
          else if (hasCanonicalExprPlaceholder(v))
            out.push({ kind: 'form', bodyKey, entryIndex: idx })
        }
      } else if (hasCanonicalExprPlaceholder(rawBody)) {
        out.push({ kind: 'raw_body', bodyKey })
      }
    }
  }
  const headers = asPlainRecord(rec.headers)
  if (headers) {
    for (const [k, v] of Object.entries(headers)) {
      if (
        hasCanonicalExprPlaceholder(k) ||
        (typeof v === 'string' && hasCanonicalExprPlaceholder(v))
      ) {
        out.push({ kind: 'unsupported' })
      }
    }
  }
  return out
}

function replaceQueryEntryInPath(rawPath: string, entryIndex: number, literal: string): string {
  const qIdx = rawPath.indexOf('?')
  const basePath = rawPath.slice(0, qIdx)
  const entries = [...new URLSearchParams(rawPath.slice(qIdx + 1)).entries()]
  const target = entries[entryIndex]
  if (target) entries[entryIndex] = [target[0], literal]
  return `${basePath}?${new URLSearchParams(entries).toString()}`
}

function replacePathSegmentInPath(rawPath: string, segmentIndex: number, literal: string): string {
  const qIdx = rawPath.indexOf('?')
  const basePath = qIdx >= 0 ? rawPath.slice(0, qIdx) : rawPath
  const suffix = qIdx >= 0 ? rawPath.slice(qIdx) : ''
  const segments = basePath.split('/')
  if (segmentIndex < 0 || segmentIndex >= segments.length) return rawPath
  if (!hasCanonicalExprPlaceholder(segments[segmentIndex]!)) return rawPath
  segments[segmentIndex] = encodeURIComponent(literal)
  return `${segments.join('/')}${suffix}`
}

function replaceSingleLeaf(
  arm: unknown,
  leaf: ExprPlaceholderLeaf,
  literal: string,
): unknown | null {
  if (leaf.kind === 'unsupported') return null
  if (typeof arm === 'string') {
    if (leaf.kind === 'path_query' && leaf.pathKey === null)
      return replaceQueryEntryInPath(arm, leaf.entryIndex, literal)
    if (leaf.kind === 'path_segment' && leaf.pathKey === null)
      return replacePathSegmentInPath(arm, leaf.segmentIndex, literal)
    return null
  }
  const rec = asPlainRecord(arm)
  if (!rec) return null
  const clone = structuredClone(rec)
  if (leaf.kind === 'query') {
    ;(clone.query as Record<string, unknown>)[leaf.key] = literal
    return clone
  }
  if (leaf.kind === 'query_array') {
    ;((clone.query as Record<string, unknown>)[leaf.key] as unknown[])[leaf.index] = literal
    return clone
  }
  if (leaf.kind === 'path_query' && leaf.pathKey) {
    clone[leaf.pathKey] = replaceQueryEntryInPath(
      String(clone[leaf.pathKey]),
      leaf.entryIndex,
      literal,
    )
    return clone
  }
  if (leaf.kind === 'path_segment') {
    if (leaf.pathKey) {
      clone[leaf.pathKey] = replacePathSegmentInPath(
        String(clone[leaf.pathKey]),
        leaf.segmentIndex,
        literal,
      )
      return clone
    }
    return null
  }
  if (leaf.kind === 'json') {
    const root = leaf.wasString ? parseJsonSafe(clone[leaf.bodyKey]) : clone[leaf.bodyKey]
    if (!root || typeof root !== 'object' || leaf.segs.length === 0) return null
    let cur: unknown = root
    for (let i = 0; i < leaf.segs.length - 1; i += 1) {
      const seg = leaf.segs[i]!
      cur = Array.isArray(cur) ? cur[seg as number] : (cur as Record<string, unknown>)[String(seg)]
    }
    const last = leaf.segs.at(-1)!
    if (Array.isArray(cur)) cur[last as number] = literal
    else (cur as Record<string, unknown>)[String(last)] = literal
    if (leaf.wasString) clone[leaf.bodyKey] = JSON.stringify(root)
    return clone
  }
  if (leaf.kind === 'form') {
    const entries = [...new URLSearchParams(String(clone[leaf.bodyKey])).entries()]
    const target = entries[leaf.entryIndex]
    if (target) entries[leaf.entryIndex] = [target[0], literal]
    clone[leaf.bodyKey] = new URLSearchParams(entries).toString()
    return clone
  }
  if (leaf.kind === 'raw_body') {
    clone[leaf.bodyKey] = literal
    return clone
  }
  return null
}

function shapeTemplateCandidate(
  candidate: unknown,
  shared: Record<string, unknown>,
  sharedQuery: Record<string, unknown> | null,
): unknown {
  const canon = canonicalizeExpressionPlaceholders(candidate)
  if (typeof canon === 'string') {
    const withoutTarget = Object.fromEntries(
      Object.entries(shared).filter(([k]) => !TARGET_KEYS.includes(k)),
    )
    const arm = Object.keys(withoutTarget).length > 0 ? { ...withoutTarget, path: canon } : canon
    return encodeQueryHashInPath(mergeSharedQuery(arm, sharedQuery))
  }
  let rec = asPlainRecord(canon)
  if (!rec) return null
  rec = normalizeParamsAlias(rec)
  const inner = asPlainRecord(rec.request)
  if (inner && !hasAnyKey(rec, TARGET_KEYS)) {
    const rest = Object.fromEntries(Object.entries(rec).filter(([k]) => k !== 'request'))
    rec = normalizeParamsAlias({ ...inner, ...rest })
  }
  const hasSharedTarget = hasAnyKey(shared, TARGET_KEYS)
  const requestKeys = [...TARGET_KEYS, 'method', 'body', 'json', 'jsonBody', 'textBody', 'request']
  if (hasSharedTarget && !hasAnyKey(rec, requestKeys) && !asPlainRecord(rec.query)) {
    const method = typeof shared.method === 'string' ? shared.method.trim().toUpperCase() : 'GET'
    const getLike = method === 'GET' || method === 'HEAD'
    rec = getLike && Object.values(rec).every(isScalar) ? { query: rec } : { json: rec }
  }
  const withoutTarget = Object.fromEntries(
    Object.entries(shared).filter(([k]) => !TARGET_KEYS.includes(k)),
  )
  const base = hasAnyKey(rec, TARGET_KEYS) ? withoutTarget : shared
  const bh = asPlainRecord(base.headers)
  const rh = asPlainRecord(rec.headers)
  const merged = {
    ...base,
    ...rec,
    ...(bh && rh ? { headers: { ...bh, ...rh } } : {}),
  }
  return encodeQueryHashInPath(mergeSharedQuery(merged, sharedQuery))
}

function hasTargetRoute(arm: unknown): boolean {
  if (typeof arm === 'string') return arm.trim().length > 0
  const rec = asPlainRecord(arm)
  return rec !== null && activePathEntry(rec) !== null
}

function resolveControlLiteral(
  args: Record<string, unknown>,
  bareControl: string | null,
): string | null {
  const raw =
    bareControl !== null
      ? bareControl
      : (args.controlLiteral ?? args.controlValue ?? args.benignLiteral)
  if (raw === undefined || raw === null) return 'kovo'
  if (typeof raw !== 'string' || !raw.trim()) return null
  const canon = canonicalizeExpressionPlaceholders(raw)
  return typeof canon === 'string' && !hasCanonicalExprPlaceholder(canon) ? raw : null
}

/**
 * Expand single-template `ctx.prove.injection` calls into `{ control, probe }` arms:
 *   - Form 1: `probe` provided, `control` omitted.
 *   - Form 2: neither `control` nor `probe` provided, top-level / `template` / `request` carries a placeholder.
 *   - Form 3: `probe` provided and `control` is a bare scalar string containing no `/`, `?`, or `=`.
 * Fails closed (`null`) unless the shaped probe has a target route, a valid non-placeholder control literal, and
 * strictly ONE placeholder-bearing parameter leaf.
 */
export function expandSingleTemplateInjectionArgs(
  args: Record<string, unknown>,
  shared: Record<string, unknown>,
  sharedQuery: Record<string, unknown> | null,
  probeCandidate: unknown,
  controlCandidate: unknown,
): { readonly control: unknown; readonly probe: unknown } | null {
  const hasProbe = probeCandidate !== undefined && probeCandidate !== null
  const hasControl = controlCandidate !== undefined && controlCandidate !== null
  const isBareControl = typeof controlCandidate === 'string' && !/[/?=]/.test(controlCandidate)
  if (hasControl && (!hasProbe || !isBareControl)) return null
  const bareControl = isBareControl ? controlCandidate : null

  let rawTemplate: unknown
  if (hasProbe) {
    rawTemplate = probeCandidate
  } else {
    const explicit = args.template ?? args.armTemplate ?? args.request
    if (explicit !== undefined && explicit !== null) {
      rawTemplate = explicit
    } else if (hasAnyKey(args, TARGET_KEYS)) {
      rawTemplate = Object.fromEntries(
        TEMPLATE_REQUEST_KEYS.filter(k => args[k] !== undefined).map(k => [k, args[k]]),
      )
    } else {
      return null
    }
  }

  const shapedProbe = shapeTemplateCandidate(rawTemplate, shared, sharedQuery)
  if (!shapedProbe || !hasTargetRoute(shapedProbe)) return null
  const literal = resolveControlLiteral(args, bareControl)
  if (literal === null) return null

  const leaves = scanPlaceholderLeaves(shapedProbe)
  if (leaves.length !== 1) return null
  const control = replaceSingleLeaf(shapedProbe, leaves[0]!, literal)
  return control !== null ? { control, probe: shapedProbe } : null
}

function effectiveQueryEntries(arm: unknown): Map<string, string[]> | null {
  const out = new Map<string, string[]>()
  const addPath = (rawPath: string | null): void => {
    if (!rawPath) return
    const qIdx = rawPath.indexOf('?')
    if (qIdx < 0) return
    for (const [k, v] of new URLSearchParams(rawPath.slice(qIdx + 1)).entries()) {
      const list = out.get(k)
      if (list) list.push(v)
      else out.set(k, [v])
    }
  }
  if (typeof arm === 'string') {
    addPath(arm)
    return out
  }
  const rec = asPlainRecord(arm)
  if (!rec) return null
  addPath(activePathEntry(rec)?.value ?? null)
  const query = asPlainRecord(rec.query)
  if (query) {
    const objEntries = new Map<string, string[]>()
    for (const [k, v] of Object.entries(query)) {
      for (const item of Array.isArray(v) ? v : [v]) {
        if (!isScalar(item)) continue
        const list = objEntries.get(k)
        if (list) list.push(String(item))
        else objEntries.set(k, [String(item)])
      }
    }
    for (const [k, vals] of objEntries) out.set(k, vals)
  }
  return out
}

function rawPathnameOf(arm: unknown): string | null {
  const rawPath =
    typeof arm === 'string'
      ? arm
      : (() => {
          const rec = asPlainRecord(arm)
          return rec ? (activePathEntry(rec)?.value ?? null) : null
        })()
  if (!rawPath) return null
  const trimmed = rawPath.trim()
  if (!trimmed) return null
  const withoutOrigin = /^https?:\/\//i.test(trimmed)
    ? trimmed.replace(/^https?:\/\/[^/?#]*/i, '')
    : trimmed
  const cut = withoutOrigin.split(/[?#]/, 1)[0] ?? ''
  return cut.startsWith('/') ? cut : `/${cut}`
}

function serializedBodyOf(arm: unknown): string | null {
  const rec = asPlainRecord(arm)
  if (!rec) return null
  const entry = activeBodyEntry(rec)
  if (!entry || entry.value === null) return null
  return typeof entry.value === 'string' ? entry.value : JSON.stringify(entry.value)
}

function armMethodOf(arm: unknown): string {
  const rec = asPlainRecord(arm)
  return typeof rec?.method === 'string' && rec.method.trim()
    ? rec.method.trim().toUpperCase()
    : 'GET'
}

/**
 * Strictly fail-closed static dispatch-guard alignment on query arms: copies probe-only non-placeholder query
 * params onto `control` ONLY when probe has placeholders in exactly 1 query key `S`, `control` has a non-empty
 * placeholder-free value for `S`, methods/pathnames/bodies match, every shared non-`S` key has identical values,
 * and `control` has no extra query keys absent from `probe`.
 */
export function alignAbsentControlQueryParams(control: unknown, probe: unknown): unknown {
  if (armMethodOf(control) !== armMethodOf(probe)) return control
  const ctlPath = rawPathnameOf(control)
  const prbPath = rawPathnameOf(probe)
  if (!ctlPath || !prbPath || ctlPath !== prbPath) return control
  if (serializedBodyOf(control) !== serializedBodyOf(probe)) return control

  const probeLeaves = scanPlaceholderLeaves(probe)
  if (
    probeLeaves.length === 0 ||
    probeLeaves.some(l => l.kind !== 'query' && l.kind !== 'query_array' && l.kind !== 'path_query')
  ) {
    return control
  }
  const ctlMap = effectiveQueryEntries(control)
  const prbMap = effectiveQueryEntries(probe)
  if (!ctlMap || !prbMap) return control

  const placeholderKeys: string[] = []
  for (const [k, vals] of prbMap) {
    if (hasCanonicalExprPlaceholder(k)) return control
    if (vals.some(hasCanonicalExprPlaceholder)) placeholderKeys.push(k)
  }
  if (placeholderKeys.length !== 1) return control
  const slotKey = placeholderKeys[0]!

  const ctlSlot = ctlMap.get(slotKey)
  if (
    !ctlSlot ||
    ctlSlot.length === 0 ||
    ctlSlot.some(v => !v.trim() || hasCanonicalExprPlaceholder(v))
  ) {
    return control
  }
  for (const [k, cVals] of ctlMap) {
    if (k === slotKey) continue
    const pVals = prbMap.get(k)
    if (!pVals || cVals.length !== pVals.length || cVals.some((v, i) => v !== pVals[i])) {
      return control
    }
  }
  const missing: Record<string, unknown> = {}
  for (const [k, pVals] of prbMap) {
    if (k === slotKey || ctlMap.has(k)) continue
    missing[k] = pVals.length === 1 ? pVals[0]! : [...pVals]
  }
  if (Object.keys(missing).length === 0) return control
  if (typeof control === 'string') return { path: control, query: missing }
  const ctlRec = asPlainRecord(control)
  if (!ctlRec) return control
  return { ...ctlRec, query: { ...missing, ...(asPlainRecord(ctlRec.query) ?? {}) } }
}
