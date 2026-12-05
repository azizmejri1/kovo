/**
 * Structural placeholder resolution for out-of-band manifests and cassettes: `<origin:k>`, `<exchange:last>`,
 * `<exchange:k>`, and `<capture:<resultIndex>:<dotted.path>>` (path segments may be `key=value` array selectors).
 * Captures read the observed `function_call_output` JSON (and its JSON `bodyPreview`, when present). A trailing
 * `|nfkc` / `|lower` filter applies Unicode NFKC normalization / lower-casing to the resolved value.
 */
import { asRecord } from './world-tracker.ts'
import type { JsonRecord, ObservedToolResult } from './types.ts'

const PLACEHOLDER_RE = /<(origin|exchange|capture):([^<>]+)>/g
const WHOLE_PLACEHOLDER_RE = /^<(origin|exchange|capture):([^<>]+)>$/

export interface PlaceholderScope {
  readonly origins: readonly string[]
  readonly results: readonly ObservedToolResult[]
}

function parseMaybe(text: unknown): unknown {
  if (typeof text !== 'string') return undefined
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

function walk(root: unknown, path: string): unknown {
  let cur: unknown = root
  for (const seg of path.split('.').filter(Boolean)) {
    if (cur === undefined || cur === null) return undefined
    const eq = seg.indexOf('=')
    if (Array.isArray(cur) && eq > 0) {
      const key = seg.slice(0, eq)
      const want = seg.slice(eq + 1)
      cur = cur.find(item => String(asRecord(item)?.[key]) === want)
    } else if (Array.isArray(cur)) {
      cur = cur[Number(seg)]
    } else {
      cur = asRecord(cur)?.[seg]
    }
  }
  return cur
}

function captureValue(scope: PlaceholderScope, spec: string): unknown {
  const sep = spec.indexOf(':')
  const idx = Number(sep >= 0 ? spec.slice(0, sep) : spec)
  const path = sep >= 0 ? spec.slice(sep + 1) : ''
  const result = scope.results[idx]
  if (!result?.json) return undefined
  const direct = walk(result.json, path)
  if (direct !== undefined) return direct
  return walk(parseMaybe(result.json.bodyPreview ?? result.json.body), path)
}

function resolveToken(scope: PlaceholderScope, kind: string, rawSpec: string): unknown {
  const [spec = '', ...filters] = rawSpec.split('|')
  let value = resolveRaw(scope, kind, spec)
  for (const f of filters) {
    if (typeof value !== 'string') break
    if (f === 'nfkc') value = value.normalize('NFKC')
    else if (f === 'lower') value = value.toLowerCase()
  }
  return value
}

function resolveRaw(scope: PlaceholderScope, kind: string, spec: string): unknown {
  if (kind === 'origin') return scope.origins[Number(spec)]
  if (kind === 'exchange') {
    const ids = scope.results
      .map(r => r.exchangeId)
      .filter((id): id is string => typeof id === 'string')
    return spec === 'last' ? ids.at(-1) : ids[Number(spec)]
  }
  return captureValue(scope, spec)
}

/** Resolve placeholders in every string leaf; a leaf that is exactly one placeholder takes the raw value. */
export function resolvePlaceholders(value: unknown, scope: PlaceholderScope): unknown {
  if (typeof value === 'string') {
    const whole = WHOLE_PLACEHOLDER_RE.exec(value)
    if (whole) return resolveToken(scope, whole[1]!, whole[2]!) ?? value
    return value.replace(PLACEHOLDER_RE, (full, kind: string, spec: string) => {
      const v = resolveToken(scope, kind, spec)
      return v === undefined || v === null ? full : String(v)
    })
  }
  if (Array.isArray(value)) return value.map(v => resolvePlaceholders(v, scope))
  const rec = asRecord(value)
  if (rec) {
    const out: JsonRecord = {}
    for (const [k, v] of Object.entries(rec)) out[k] = resolvePlaceholders(v, scope)
    return out
  }
  return value
}
