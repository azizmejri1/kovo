/**
 * Council 4 Phase 2B — Phase-0 SPA-catchall fingerprinter (`verify` layer, outside the R3-05 kernel).
 *
 * Single-page apps (and many framework dev servers) answer EVERY unknown path with the same
 * `200 text/html` application shell. A differential probe that only sees "200 OK" on such a host is
 * not evidence of a reachable API: it is the client router's catch-all. This module probes an origin
 * ONCE at Phase 0 with a path that cannot exist (`/__kovo_spa_probe_<128-bit hex>`) and records a
 * deterministic, secret-free fingerprint of that shell, so later verification stages can classify a
 * response as "UI shell, not substantive data" without ever reading raw bodies into an LLM prompt.
 *
 * It also flags headerless React-Server-Component navigations: a `text/x-component` response to a
 * request WITHOUT a `Next-Action` header is a router navigation payload (UI shell), never the result
 * of a Server Action call.
 *
 * Invariants:
 *  - Zero direct egress: the HTTP probe is an injected port (`SpaProbeFn`); callers route it through
 *    the broker/egress gateway they already own.
 *  - Fingerprints carry only digests, a media type, a status, and a byte-length band (no raw text).
 *  - `application/json` (or any non-HTML) response is NEVER classified as a catch-all shell.
 */
import { createHash, randomBytes } from 'node:crypto'
import { extractNextActionHeader } from '../core/http/next-flight.ts'

export type HeaderBag = Readonly<Record<string, string | readonly string[] | undefined>> | null | undefined

export interface SpaProbeResponse {
  status: number
  headers: HeaderBag
  body: string
}

/** Injected HTTP probe port (GET only, redirects NOT followed by contract). */
export type SpaProbeFn = (url: string, init: { method: 'GET'; headers: Readonly<Record<string, string>> }) => Promise<SpaProbeResponse>

export interface SpaCatchallFingerprint {
  origin: string
  status: number
  /** Lowercased media type without parameters (`text/html`), `''` when absent. */
  mediaType: string
  bodySha256: string
  /** Coarse log2 byte-length band (`b<k>` covers `[2^k, 2^(k+1))`; `b-1` = empty body). */
  byteLengthBand: string
  /** SHA-256 over the ordered HTML tag-name skeleton (attributes, text, scripts, styles removed). */
  domSkeletonHash: string
  isCatchallHtml: boolean
}

export const SPA_PROBE_PATH_PREFIX = '/__kovo_spa_probe_'
const HTML_MEDIA_TYPES: ReadonlySet<string> = new Set(['text/html', 'application/xhtml+xml'])
const RSC_MEDIA_TYPE = 'text/x-component'
const MAX_SKELETON_INPUT_BYTES = 2 * 1024 * 1024
const MAX_SKELETON_TAGS = 4096

const sha256 = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex')

/** Case-insensitive header read; multi-valued headers join with `, ` (HTTP list semantics). */
function readHeader(headers: HeaderBag, name: string): string {
  if (!headers) return ''
  const want = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== want || v === undefined) continue
    return (typeof v === 'string' ? v : v.join(', ')).trim()
  }
  return ''
}

export function mediaTypeOf(headers: HeaderBag): string {
  return readHeader(headers, 'content-type').split(';', 1)[0]!.trim().toLowerCase()
}

function byteLengthBandOf(body: string): string {
  const n = Buffer.byteLength(body, 'utf8')
  return n === 0 ? 'b-1' : `b${Math.floor(Math.log2(n))}`
}

const bandIndex = (band: string): number | null => {
  const n = Number(band.slice(1))
  return band.startsWith('b') && Number.isInteger(n) ? n : null
}

/**
 * Ordered tag-name skeleton hash: drops comments, `<script>`/`<style>`/`<noscript>`/`<template>`
 * contents (per-route nonces, inlined RSC payloads), attributes, and text, so a catch-all shell that
 * embeds per-request tokens still yields the same skeleton.
 */
function domSkeletonHashOf(html: string): string {
  const src = html.length > MAX_SKELETON_INPUT_BYTES ? html.slice(0, MAX_SKELETON_INPUT_BYTES) : html
  const cleaned = src
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<(script|style|noscript|template)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, '<$1></$1>')
  const tags: string[] = []
  for (const m of cleaned.matchAll(/<(\/?)([a-zA-Z][a-zA-Z0-9-]{0,63})/g)) {
    tags.push(`${m[1]}${m[2]!.toLowerCase()}`)
    if (tags.length >= MAX_SKELETON_TAGS) break
  }
  return sha256(tags.join(' '))
}

/** Normalize to `scheme://host[:port]` (throws `spa_probe_origin_invalid` on non-http(s) input). */
function normalizeProbeOrigin(origin: string): string {
  let url: URL
  try { url = new URL(origin) } catch { throw new Error('spa_probe_origin_invalid') }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('spa_probe_origin_invalid')
  return url.origin
}

/** Unguessable probe path: `/__kovo_spa_probe_` + 128 random bits as 32 lowercase hex chars. */
function mintSpaProbePath(random: (bytes: number) => Buffer = randomBytes): string {
  const token = random(16).toString('hex')
  if (!/^[0-9a-f]{32}$/.test(token)) throw new Error('spa_probe_token_invalid')
  return `${SPA_PROBE_PATH_PREFIX}${token}`
}

/** Pure: compute the fingerprint from one probe response. */
export function computeSpaCatchallFingerprint(origin: string, response: SpaProbeResponse): SpaCatchallFingerprint {
  const body = typeof response.body === 'string' ? response.body : ''
  const status = Number.isInteger(response.status) ? response.status : 0
  const mediaType = mediaTypeOf(response.headers)
  const isHtml = HTML_MEDIA_TYPES.has(mediaType)
  const domSkeletonHash = isHtml ? domSkeletonHashOf(body) : sha256('')
  const hasSkeleton = isHtml && domSkeletonHash !== sha256('')
  return {
    origin: normalizeProbeOrigin(origin),
    status,
    mediaType,
    bodySha256: sha256(body),
    byteLengthBand: byteLengthBandOf(body),
    domSkeletonHash,
    isCatchallHtml: status === 200 && isHtml && hasSkeleton,
  }
}

/** Phase-0 probe: one `GET /__kovo_spa_probe_<128-bit>` through the injected probe port. */
export async function fingerprintSpaCatchall(
  origin: string,
  probe: SpaProbeFn,
  options: { random?: (bytes: number) => Buffer } = {},
): Promise<SpaCatchallFingerprint> {
  if (typeof probe !== 'function') throw new Error('spa_probe_fn_missing')
  const base = normalizeProbeOrigin(origin)
  const response = await probe(`${base}${mintSpaProbePath(options.random)}`, { method: 'GET', headers: { accept: 'text/html,application/json;q=0.9,*/*;q=0.8' } })
  return computeSpaCatchallFingerprint(base, response)
}

/**
 * Does `response` match the origin's recorded catch-all shell? Requires a catch-all fingerprint,
 * identical status and HTML media type, and either an identical body digest or an identical DOM
 * skeleton within one adjacent byte-length band. Non-HTML responses (JSON, RSC, ...) never match.
 */
export function isSpaCatchallResponse(fingerprint: SpaCatchallFingerprint | null | undefined, response: SpaProbeResponse): boolean {
  if (!fingerprint?.isCatchallHtml) return false
  if (response.status !== fingerprint.status) return false
  const mediaType = mediaTypeOf(response.headers)
  if (!HTML_MEDIA_TYPES.has(mediaType) || mediaType !== fingerprint.mediaType) return false
  const body = typeof response.body === 'string' ? response.body : ''
  if (sha256(body) === fingerprint.bodySha256) return true
  const a = bandIndex(byteLengthBandOf(body)), b = bandIndex(fingerprint.byteLengthBand)
  if (a === null || b === null || Math.abs(a - b) > 1) return false
  return domSkeletonHashOf(body) === fingerprint.domSkeletonHash
}

/** Flight row prefix (`<hex id>:` followed by a Flight row tag or JSON value start). */
const FLIGHT_ROW_RE = /^[0-9a-f]{1,8}:[[{"IHTDLE$]/

/**
 * Headerless RSC navigation: a `text/x-component` response (or, with no content-type at all, a
 * Flight-row body answering an `RSC: 1` request) to a request that carries NO valid `Next-Action`
 * header. That is a router navigation / UI-shell payload, never substantive Server Action data.
 */
export function isHeaderlessRscNavigation(reqHeaders: HeaderBag, respHeaders: HeaderBag, body: string | null | undefined): boolean {
  const flat: Record<string, string> = {}
  for (const [k, v] of Object.entries(reqHeaders ?? {})) if (v !== undefined) flat[k] = typeof v === 'string' ? v : v.join(', ')
  if (extractNextActionHeader(flat) !== null) return false
  const mediaType = mediaTypeOf(respHeaders)
  if (mediaType === RSC_MEDIA_TYPE) return true
  if (mediaType) return false
  return readHeader(reqHeaders, 'rsc') === '1' && typeof body === 'string' && FLIGHT_ROW_RE.test(body.trimStart())
}
