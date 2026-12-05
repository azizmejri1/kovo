/**
 * Injected-parameter carriers for the host-minted boolean pair of the `boolean_or_timing` floor
 * recipe (R4-C-1). The recipe reads the proven operand from whichever carrier holds the injected
 * parameter, mints the baseline/true/false pair, and writes each minted value back byte for byte.
 * The kernel re-extracts the parameter from that same carrier and requires an exact match.
 *
 * Carriers: query string and JSON body (path/body shortcuts), plus url-encoded form / multipart body,
 * XML element, and request header (per-arm `controlRequest`/`probeRequest` overrides). Structured
 * envelopes (GraphQL variables, JSON-RPC `params`, tRPC SuperJSON/batch, Next-Flight arrays, tRPC
 * `?input=` queries, form-urlencoded, multipart) resolve through the layer-`core` `SlotTree` +
 * `RequestCompiler`, so a nested slot is written with Invariant I1 (operation identity) enforced.
 */
import type { BooleanPairStyle } from '../../proof-receipt.ts'
import { resolveEntitySlots } from '../../protocol/entity-slot.ts'
import {
  compileVariant,
  decodeTemplate,
  type WireOperationInput,
} from '../../protocol/request-compiler.ts'

export type FloorBooleanCarrier = 'query' | 'json' | 'form' | 'xml' | 'header'

export interface FloorBooleanMintSpec {
  baseValue: string
  style: BooleanPairStyle
  carrier: FloorBooleanCarrier
  /** `SlotTree` slot path when the parameter lives inside a structured envelope. */
  slotPath?: string
}

/** One arm's wire envelope as the floor recipe sends it. */
export interface FloorBooleanEnvelope {
  method: string
  pathAndQuery: string
  jsonBody?: unknown
  textBody?: string
  headers?: Record<string, string>
}

const FORM_CONTENT_TYPE = 'application/x-www-form-urlencoded'

function envelopeOperation(env: FloorBooleanEnvelope): WireOperationInput {
  const hasCt = Object.keys(env.headers ?? {}).some(k => k.toLowerCase() === 'content-type')
  const body = env.jsonBody !== undefined ? env.jsonBody : env.textBody
  return {
    method: env.method,
    path: env.pathAndQuery,
    headers: {
      ...(env.textBody !== undefined && env.jsonBody === undefined && !hasCt
        ? { 'content-type': FORM_CONTENT_TYPE }
        : {}),
      ...(env.headers ?? {}),
    },
    ...(body !== undefined ? { body } : {}),
  }
}

/**
 * Resolve the injected parameter's `EntitySlot` (explicit dotted path first, then logical field
 * name) inside the arm's structured envelope. Path segments and headers are never boolean slots.
 */
export function locateFloorBooleanSlot(
  env: FloorBooleanEnvelope,
  param: string,
  location: 'query' | 'body',
): { slotPath: string; value: string } | null {
  const tree = decodeTemplate(envelopeOperation(env)).tree
  const wanted = leafName(param)
  const slot = resolveEntitySlots(tree, {
    explicitSlotPath: `${location}.${param}`,
    fieldName: wanted,
    preferredLocation: location,
  }).find(
    s => s.location === location && (s.source === 'explicit_slot_path' || s.fieldName === wanted),
  )
  return slot ? { slotPath: slot.slotPath, value: slot.value } : null
}

/** Current scalar text at `slotPath` in the arm's envelope (`null` when absent or non-scalar). */
export function readFloorBooleanSlot(env: FloorBooleanEnvelope, slotPath: string): string | null {
  const v = decodeTemplate(envelopeOperation(env)).tree.nodes.get(slotPath)?.value
  return typeof v === 'string' || typeof v === 'number' ? String(v) : null
}

/**
 * Compile the arm with `value` patched onto `slotPath` (`compileVariant` fails closed on protocol
 * control slots and operation-identity drift; the caller aborts on `null`).
 */
export function writeFloorBooleanSlot(
  env: FloorBooleanEnvelope,
  slotPath: string,
  value: string,
): { pathAndQuery: string; body?: string } | null {
  const r = compileVariant(decodeTemplate(envelopeOperation(env)), { slotPath, value })
  if (!r.ok) return null
  return {
    pathAndQuery: r.request.path,
    ...(r.request.body !== undefined ? { body: r.request.body } : {}),
  }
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

/** Form / multipart override bodies carry no route; framing is decided by the content type. */
function textCarrierEnvelope(req: FloorBooleanCarrierRequest): FloorBooleanEnvelope {
  return {
    method: 'POST',
    pathAndQuery: '/',
    ...(req.textBody !== undefined ? { textBody: req.textBody } : {}),
    ...(req.headers ? { headers: req.headers } : {}),
  }
}


/** Read the injected parameter from a form / XML / header override carrier. */
export function readFloorBooleanCarrier(
  req: FloorBooleanCarrierRequest | undefined,
  param: string,
): { value: string; carrier: 'form' | 'xml' | 'header'; slotPath?: string } | null {
  const text = req?.textBody?.trim()
  const wanted = leafName(param)
  if (text && text.startsWith('<')) {
    const range = findXmlElement(text, wanted)
    if (range) return { value: decodeXmlText(text.slice(range.openEnd, range.closeStart)), carrier: 'xml' }
  } else if (text && req?.textBody) {
    const slot = locateFloorBooleanSlot(textCarrierEnvelope(req), param, 'body')
    if (slot) return { value: slot.value, carrier: 'form', slotPath: slot.slotPath }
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
    const env = textCarrierEnvelope(req)
    const slot = locateFloorBooleanSlot(env, param, 'body')
    const out = slot ? writeFloorBooleanSlot(env, slot.slotPath, value) : null
    if (out?.body !== undefined) return { ...req, textBody: out.body }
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
  method = 'POST',
): FloorBooleanMintSpec | null {
  let rawControl: string | null = null
  let rawProbe: string | null = null
  let carrier: FloorBooleanCarrier = 'query'
  let slotPath: string | undefined
  const ctlEnv: FloorBooleanEnvelope = { method, pathAndQuery: controlPath, jsonBody: controlJson }
  const prbEnv: FloorBooleanEnvelope = { method, pathAndQuery: probePath, jsonBody: probeJson }
  const fromSlot = (location: 'query' | 'body', kind: FloorBooleanCarrier): void => {
    const slot = locateFloorBooleanSlot(ctlEnv, param, location)
    if (!slot) return
    rawControl = slot.value
    rawProbe = readFloorBooleanSlot(prbEnv, slot.slotPath)
    carrier = kind
    slotPath = slot.slotPath
  }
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
  // Structured envelopes: GraphQL variables / JSON-RPC params / tRPC json, then tRPC `?input=`.
  if (rawControl === null && controlJson !== undefined) fromSlot('body', 'json')
  if (rawControl === null) fromSlot('query', 'query')
  if (rawControl === null) {
    const control = readFloorBooleanCarrier(controlRequest, param)
    if (control) {
      rawControl = control.value
      rawProbe = readFloorBooleanCarrier(probeRequest, param)?.value ?? null
      carrier = control.carrier
    }
  }
  const control: string | null = rawControl
  const probe: string | null = rawProbe
  if (!control || !control.trim()) return null
  const strippedBase = control.replace(/['"]?\s*\b(?:AND|OR)\b[\s\S]*$/i, '').trim()
  if (!strippedBase) return null
  const sample = probe ?? control
  const style: BooleanPairStyle = sample.includes("'")
    ? 'single_quote'
    : sample.includes('"')
      ? 'double_quote'
      : 'numeric'
  return { baseValue: strippedBase, style, carrier, ...(slotPath ? { slotPath } : {}) }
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
