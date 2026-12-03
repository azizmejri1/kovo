/**
 * Injected-parameter carriers for the host-minted boolean pair of the `boolean_or_timing` floor
 * recipe (R4-C-1). The recipe reads the proven operand from whichever carrier holds the injected
 * parameter, mints the baseline/true/false pair, and writes each minted value back byte for byte.
 * The kernel re-extracts the parameter from that same carrier and requires an exact match.
 *
 * Carriers: query string and JSON body (path/body shortcuts), plus url-encoded form body, XML
 * element, and request header (per-arm `controlRequest`/`probeRequest` overrides).
 */
import type { BooleanPairStyle } from '../../proof-receipt.ts'

export type FloorBooleanCarrier = 'query' | 'json' | 'form' | 'xml' | 'header'

export interface FloorBooleanMintSpec {
  baseValue: string
  style: BooleanPairStyle
  carrier: FloorBooleanCarrier
}

/** The override fields a non-path/JSON carrier lives in. */
export interface FloorBooleanCarrierRequest {
  textBody?: string
  headers?: Record<string, string>
}

const XML_ENTITY_DECODE: Readonly<Record<string, string>> = { '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'", '&amp;': '&' }

function decodeXmlText(value: string): string {
  return value.replace(/&(?:lt|gt|quot|apos|amp);/g, entity => XML_ENTITY_DECODE[entity] ?? entity)
}

function encodeXmlText(value: string): string {
  return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
}

/** First `<tag ...>text</tag>` element range (case-insensitive tag name), mirroring the kernel's reader. */
function findXmlElement(text: string, tag: string): { openEnd: number; closeStart: number } | null {
  const lower = text.toLowerCase()
  const open = `<${tag.toLowerCase()}`
  let pos = 0
  while (pos < lower.length) {
    const start = lower.indexOf(open, pos)
    if (start < 0) return null
    const after = lower[start + open.length]
    if (after === '>' || after === ' ' || after === '\t' || after === '\n' || after === '\r') {
      const openEnd = lower.indexOf('>', start) + 1
      const closeStart = lower.indexOf(`</${tag.toLowerCase()}>`, openEnd)
      return openEnd > 0 && closeStart >= openEnd ? { openEnd, closeStart } : null
    }
    pos = start + open.length
  }
  return null
}

function leafName(param: string): string {
  return param.split('.').pop() ?? param
}

/** Read the injected parameter from a form / XML / header override carrier. */
export function readFloorBooleanCarrier(
  req: FloorBooleanCarrierRequest | undefined,
  param: string,
): { value: string; carrier: 'form' | 'xml' | 'header' } | null {
  const text = req?.textBody?.trim()
  const wanted = leafName(param)
  if (text && text.startsWith('<')) {
    const range = findXmlElement(text, wanted)
    if (range) return { value: decodeXmlText(text.slice(range.openEnd, range.closeStart)), carrier: 'xml' }
  } else if (text && text.includes('=')) {
    const form = new URLSearchParams(text)
    const value = form.get(param) ?? form.get(wanted)
    if (value !== null) return { value, carrier: 'form' }
  }
  const header = Object.entries(req?.headers ?? {}).find(([name]) => name.toLowerCase() === param.toLowerCase())
  return header ? { value: header[1], carrier: 'header' } : null
}

/** Write a minted value into the same override carrier; other carriers are returned unchanged. */
export function writeFloorBooleanCarrier<R extends FloorBooleanCarrierRequest>(
  req: R | undefined,
  param: string,
  carrier: FloorBooleanCarrier,
  value: string,
): R | undefined {
  if (!req) return req
  const wanted = leafName(param)
  if (carrier === 'xml' && req.textBody) {
    const range = findXmlElement(req.textBody, wanted)
    if (range) return { ...req, textBody: `${req.textBody.slice(0, range.openEnd)}${encodeXmlText(value)}${req.textBody.slice(range.closeStart)}` }
  }
  if (carrier === 'form' && req.textBody) {
    const form = new URLSearchParams(req.textBody.trim())
    form.set(form.has(param) ? param : wanted, value)
    return { ...req, textBody: form.toString() }
  }
  if (carrier === 'header' && req.headers) {
    const name = Object.keys(req.headers).find(key => key.toLowerCase() === param.toLowerCase())
    if (name) return { ...req, headers: { ...req.headers, [name]: value } }
  }
  return req
}

/**
 * Proven operand (predicate stripped), quote style, and carrier of a boolean proof's control arm.
 * Query string first, then a JSON body, then the per-arm override carriers.
 */
export function extractFloorBooleanBaseAndStyle(
  param: string,
  controlPath: string,
  probePath: string,
  controlJson: unknown,
  probeJson: unknown,
  controlRequest?: FloorBooleanCarrierRequest,
  probeRequest?: FloorBooleanCarrierRequest,
): FloorBooleanMintSpec | null {
  let rawControl: string | null = null
  let rawProbe: string | null = null
  let carrier: FloorBooleanCarrier = 'query'
  try {
    const ctlUrl = new URL(controlPath, 'http://kovo.invalid')
    if (ctlUrl.searchParams.has(param)) {
      rawControl = ctlUrl.searchParams.get(param)
      rawProbe = new URL(probePath, 'http://kovo.invalid').searchParams.get(param)
    }
  } catch { /* not a parseable path: fall through to the body carriers */ }
  if (rawControl === null && controlJson && typeof controlJson === 'object' && !Array.isArray(controlJson)) {
    const ctlObj = controlJson as Record<string, unknown>
    if (typeof ctlObj[param] === 'string' || typeof ctlObj[param] === 'number') {
      rawControl = String(ctlObj[param])
      const prbObj = probeJson && typeof probeJson === 'object' && !Array.isArray(probeJson) ? probeJson as Record<string, unknown> : null
      rawProbe = prbObj && (typeof prbObj[param] === 'string' || typeof prbObj[param] === 'number') ? String(prbObj[param]) : null
      carrier = 'json'
    }
  }
  if (rawControl === null) {
    const control = readFloorBooleanCarrier(controlRequest, param)
    if (control) {
      rawControl = control.value
      rawProbe = readFloorBooleanCarrier(probeRequest, param)?.value ?? null
      carrier = control.carrier
    }
  }
  if (!rawControl || !rawControl.trim()) return null
  const strippedBase = rawControl.replace(/['"]?\s*\b(?:AND|OR)\b[\s\S]*$/i, '').trim()
  if (!strippedBase) return null
  const sample = rawProbe ?? rawControl
  const style: BooleanPairStyle = sample.includes("'")
    ? 'single_quote'
    : sample.includes('"')
      ? 'double_quote'
      : 'numeric'
  return { baseValue: strippedBase, style, carrier }
}

export function withReplacedQueryParam(pathAndQuery: string, param: string, value: string): string {
  try {
    const parsed = new URL(pathAndQuery, 'http://kovo.invalid')
    parsed.searchParams.set(param, value)
    return `${parsed.pathname}${parsed.search}`
  } catch {
    return pathAndQuery
  }
}
