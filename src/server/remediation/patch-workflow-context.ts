/**
 * Composite patch-retest replay context: stored-exchange header/slot/token helpers and live capability
 * inference shared by the hop-replay, precondition and terminal-readback stages.
 *
 * Split from `patch-workflow.ts` (Council 15).
 */
import type { HttpMethod } from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { Grant } from '../boundary/transport/broker.ts'
import type { CausalEdgeBinding, HopReceipt } from '../composite-receipt.ts'
import { is2xx } from './patch-workflow-git.ts'
import {
  hasVaultScrubbedToken,
  sha256Hex,
  type ExtractedSlotToken,
  type LiveReboundValue,
  type OriginalValueSlot,
} from './patch-workflow-types.ts'

const VALID_HTTP_METHODS = new Set<HttpMethod>([
  'GET',
  'HEAD',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'OPTIONS',
])

export function normalizeReplayHttpMethod(raw: string | undefined): HttpMethod {
  const upper = (raw ?? 'GET').trim().toUpperCase() as HttpMethod
  return VALID_HTTP_METHODS.has(upper) ? upper : 'GET'
}

const TRANSPORT_SKIP_HEADERS = new Set([
  'host',
  'content-length',
  'connection',
  'transfer-encoding',
  'accept-encoding',
])
const PERSONA_AUTH_HEADERS = new Set(['authorization', 'cookie', 'x-api-key'])

export function rebuildStoredReplayHeaders(params: {
  rawHeaders: Readonly<Record<string, string>> | undefined
  personaHandle: string | null
  grant: Grant
  overrideHeaders?: Record<string, string>
}): { headers: Record<string, string> | undefined; redactedHeaders: string[] } {
  if (params.overrideHeaders) {
    const redactedHeaders = Object.entries(params.overrideHeaders)
      .filter(([, v]) => hasVaultScrubbedToken(v))
      .map(([k]) => k)
    return {
      headers:
        Object.keys(params.overrideHeaders).length > 0 ? { ...params.overrideHeaders } : undefined,
      redactedHeaders,
    }
  }
  if (!params.rawHeaders) return { headers: undefined, redactedHeaders: [] }
  const persona = params.personaHandle
    ? params.grant.personas?.get(params.personaHandle)
    : undefined
  const personaHeaderLower = persona?.headerName?.trim().toLowerCase() || ''
  const out: Record<string, string> = {}
  const redactedHeaders: string[] = []
  for (const [k, v] of Object.entries(params.rawHeaders)) {
    const lk = k.trim().toLowerCase()
    if (!lk || !v) continue
    if (TRANSPORT_SKIP_HEADERS.has(lk)) continue
    const isPersonaSuppliedAuth =
      Boolean(persona) &&
      (PERSONA_AUTH_HEADERS.has(lk) || (personaHeaderLower !== '' && lk === personaHeaderLower))
    if (isPersonaSuppliedAuth) continue
    if (hasVaultScrubbedToken(v)) {
      redactedHeaders.push(k)
      continue
    }
    out[k] = v
  }
  return { headers: Object.keys(out).length > 0 ? out : undefined, redactedHeaders }
}

export function tryParseJsonBody(body: string): unknown {
  const trimmed = body.trim()
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return undefined
  try {
    return JSON.parse(trimmed)
  } catch {
    return undefined
  }
}

export function normalizeSlotName(raw: string): string {
  return raw.toLowerCase().replace(/[^a-z0-9]/g, '')
}

export function extractResponseSlotTokens(
  body: string,
  json: unknown,
  headers: Readonly<Record<string, string>>,
): ExtractedSlotToken[] {
  const out: ExtractedSlotToken[] = []
  const seen = new Set<string>()
  const push = (source: ExtractedSlotToken['source'], path: string, value: string) => {
    const trimmed = value.trim()
    if (!trimmed || trimmed.length > 2048 || out.length >= 256) return
    const key = `${source}:${path}:${trimmed}`
    if (seen.has(key)) return
    seen.add(key)
    const leafName = path.split('.').pop() ?? path
    out.push({
      source,
      path,
      keyNorm: normalizeSlotName(leafName),
      value: trimmed,
      digest: sha256Hex(trimmed),
    })
  }
  const walk = (v: unknown, prefix: string, depth: number) => {
    if (depth > 5 || v == null || out.length >= 256) return
    if (typeof v === 'string') {
      if (prefix) push('json', prefix, v)
    } else if (typeof v === 'number' || typeof v === 'boolean') {
      if (prefix) push('json', prefix, String(v))
    } else if (Array.isArray(v)) {
      for (let i = 0; i < Math.min(v.length, 32); i += 1)
        walk(v[i], prefix ? `${prefix}.${i}` : String(i), depth + 1)
    } else if (typeof v === 'object') {
      for (const [k, child] of Object.entries(v as Record<string, unknown>)) {
        walk(child, prefix ? `${prefix}.${k}` : k, depth + 1)
      }
    }
  }
  if (json !== undefined) walk(json, '', 0)
  for (const [hk, hv] of Object.entries(headers)) {
    const lk = hk.trim().toLowerCase()
    const tv = hv.trim()
    if (!lk || !tv) continue
    push('header', lk, tv)
    const m = /^(?:Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(tv)
    if (m?.[1]) push('header', `${lk}:token`, m[1].trim())
    if (tv.includes('=')) {
      for (const part of tv.split(';')) {
        const eq = part.indexOf('=')
        if (eq > 0 && part.slice(eq + 1).trim()) {
          push(
            'header',
            `${lk}:${part.slice(0, eq).trim().toLowerCase()}`,
            part.slice(eq + 1).trim(),
          )
        }
      }
    }
  }
  if (json === undefined && body.trim() && body.trim().length <= 2048) {
    push('body', '$body', body.trim())
  }
  return out
}

export function readSlotValueFromResponse(
  slot: { source: 'json' | 'header' | 'body'; path: string },
  body: string,
  json: unknown,
  headers: Readonly<Record<string, string>>,
): string | null | undefined {
  if (slot.source === 'json') {
    if (!json || typeof json !== 'object') return undefined
    let cur: unknown = json
    for (const seg of slot.path.split('.')) {
      if (cur == null || typeof cur !== 'object') return undefined
      if (Array.isArray(cur)) {
        const idx = Number(seg)
        if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return undefined
        cur = cur[idx]
      } else {
        if (!(seg in (cur as Record<string, unknown>))) return undefined
        cur = (cur as Record<string, unknown>)[seg]
      }
    }
    if (cur === null || cur === undefined || cur === false) return null
    if (typeof cur === 'string') return cur
    if (typeof cur === 'number' || typeof cur === 'boolean') return String(cur)
    return undefined
  }
  if (slot.source === 'header') {
    const colon = slot.path.indexOf(':')
    const hName = colon >= 0 ? slot.path.slice(0, colon) : slot.path
    const subKey = colon >= 0 ? slot.path.slice(colon + 1) : null
    const raw = Object.entries(headers).find(([k]) => k.toLowerCase() === hName)?.[1]
    if (raw === undefined) return undefined
    if (!subKey) return raw
    if (subKey === 'token') {
      const m = /^(?:Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(raw.trim())
      return m?.[1]?.trim() ?? raw.trim()
    }
    for (const part of raw.split(';')) {
      const eq = part.indexOf('=')
      if (eq > 0 && part.slice(0, eq).trim().toLowerCase() === subKey)
        return part.slice(eq + 1).trim()
    }
    return undefined
  }
  return body.trim() || null
}

function isSanitizedTokenString(val: string | null | undefined): boolean {
  if (val === null || val === undefined) return true
  const t = val.trim().toLowerCase()
  return !t || t === '[redacted]' || t === 'redacted' || t === '***' || hasVaultScrubbedToken(val)
}

export function findReplaySpecStepBody(
  spec: DeclarativeReplaySpec | undefined,
  method: string,
  pathAndQuery: string,
): string | undefined {
  if (!spec) return undefined
  const m = method.toUpperCase()
  const normPath = pathAndQuery.split('?')[0] ?? pathAndQuery
  if ('steps' in spec && Array.isArray(spec.steps)) {
    for (const st of spec.steps) {
      if (!('request' in st) || !st.request) continue
      const req = st.request
      if (req.method.toUpperCase() !== m) continue
      const stPath = req.pathAndQuery.split('?')[0] ?? req.pathAndQuery
      if (req.pathAndQuery === pathAndQuery || stPath === normPath) {
        if (typeof req.textBody === 'string') return req.textBody
        if (req.jsonBody !== undefined) return JSON.stringify(req.jsonBody)
      }
    }
  }
  if (spec.recipe?.args && typeof spec.recipe.args === 'object') {
    const args = spec.recipe.args as Record<string, unknown>
    const argPath = typeof args.pathAndQuery === 'string' ? args.pathAndQuery.split('?')[0] : ''
    if (argPath && argPath === normPath && args.body !== undefined) {
      return typeof args.body === 'string' ? args.body : JSON.stringify(args.body)
    }
  }
  return undefined
}

export function replaceAllToken(
  text: string,
  from: string,
  to: string,
  urlEncode = false,
): { value: string; changed: boolean } {
  if (!from || from === to) return { value: text, changed: false }
  let out = text
  let changed = false
  if (out.includes(from)) {
    out = out.split(from).join(to)
    changed = true
  }
  if (urlEncode) {
    const encFrom = encodeURIComponent(from)
    const encTo = encodeURIComponent(to)
    if (encFrom !== from && out.includes(encFrom)) {
      out = out.split(encFrom).join(encTo)
      changed = true
    }
  }
  return { value: out, changed }
}

function isCapabilityValueSanitized(json: unknown, body: string, capHandle: string): boolean {
  const slotRaw = capHandle.split(':').pop()?.trim().toLowerCase() ?? ''
  const slotNorm = slotRaw.replace(/[^a-z0-9]/g, '')
  if (json && typeof json === 'object' && !Array.isArray(json)) {
    const entries = Object.entries(json as Record<string, unknown>)
    if (entries.length === 0) return true
    if (slotNorm.length >= 3) {
      for (const [k, v] of entries) {
        const kn = k.toLowerCase().replace(/[^a-z0-9]/g, '')
        if (kn === slotNorm || kn.endsWith(slotNorm) || slotNorm.endsWith(kn)) {
          if (v === null || v === undefined || v === false) return true
          if (typeof v === 'string') {
            const tv = v.trim().toLowerCase()
            if (!tv || tv === '[redacted]' || tv === 'redacted' || tv === '***') return true
          }
        }
      }
    }
    const vals = entries.map(([, v]) => (typeof v === 'string' ? v.trim().toLowerCase() : v))
    if (vals.some(v => v === '[redacted]')) return true
  } else if (body.trim() === '' || body.trim().toLowerCase() === '[redacted]') {
    return true
  }
  return false
}

export function inferEmittedCapabilitiesForHop(
  hop: HopReceipt,
  outgoingEdges: readonly CausalEdgeBinding[],
  status: number,
  body: string,
  json: unknown,
  respHeaders: Record<string, string>,
  origSlotsByEdge: ReadonlyMap<string, OriginalValueSlot>,
): {
  emitted: string[]
  reboundByEdge: Map<string, LiveReboundValue>
  observedDigests: string[]
  unresolvedFreshValueReason: string | null
} {
  const reboundByEdge = new Map<string, LiveReboundValue>()
  const observedDigests: string[] = []
  if (!is2xx(status))
    return { emitted: [], reboundByEdge, observedDigests, unresolvedFreshValueReason: null }

  const declared = new Set<string>(hop.producedCapabilities)
  const digestRequiredByCap = new Map<string, string>()
  const tokens = extractResponseSlotTokens(body, json, respHeaders)
  const leafDigests = new Set<string>(tokens.map(t => t.digest))
  if (body.trim()) leafDigests.add(sha256Hex(body.trim()))

  const reboundCapOk = new Set<string>()
  const sanitizedCap = new Set<string>()
  let unresolvedFreshValueReason: string | null = null

  for (const edge of outgoingEdges) {
    if (edge.kind === 'value_binding') {
      const edgeKey = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
      if (edge.capabilityHandle) {
        declared.add(edge.capabilityHandle)
        if (edge.valueDigest)
          digestRequiredByCap.set(edge.capabilityHandle, edge.valueDigest.toLowerCase())
      }
      const origSlot = origSlotsByEdge.get(edgeKey)
      let matchedToken: { value: string; digest: string; path: string } | null = null
      let explicitlySanitized = false

      if (origSlot) {
        const freshRaw = readSlotValueFromResponse(
          { source: origSlot.slotSource, path: origSlot.slotPath },
          body,
          json,
          respHeaders,
        )
        if (
          freshRaw === null ||
          (typeof freshRaw === 'string' && isSanitizedTokenString(freshRaw))
        ) {
          explicitlySanitized = true
        } else if (typeof freshRaw === 'string') {
          matchedToken = {
            value: freshRaw.trim(),
            digest: sha256Hex(freshRaw.trim()),
            path: origSlot.slotPath,
          }
        } else if (edge.valueDigest && leafDigests.has(edge.valueDigest.toLowerCase())) {
          const hit = tokens.find(t => t.digest === edge.valueDigest!.toLowerCase())
          if (hit) matchedToken = { value: hit.value, digest: hit.digest, path: hit.path }
        } else {
          // Field completely omitted from JSON/headers after patch!
          explicitlySanitized = true
        }
      } else {
        // No original exchange stored for producer; match by exact digest or capability slot name.
        if (edge.valueDigest && leafDigests.has(edge.valueDigest.toLowerCase())) {
          const hit = tokens.find(t => t.digest === edge.valueDigest!.toLowerCase())
          if (hit && !isSanitizedTokenString(hit.value))
            matchedToken = { value: hit.value, digest: hit.digest, path: hit.path }
        }
        if (!matchedToken && edge.capabilityHandle) {
          const capSlot = normalizeSlotName(edge.capabilityHandle.split(':').pop() ?? '')
          if (capSlot.length >= 3) {
            const slotHit = tokens.find(
              t =>
                t.keyNorm === capSlot || t.keyNorm.endsWith(capSlot) || capSlot.endsWith(t.keyNorm),
            )
            if (slotHit) {
              if (isSanitizedTokenString(slotHit.value)) explicitlySanitized = true
              else
                matchedToken = { value: slotHit.value, digest: slotHit.digest, path: slotHit.path }
            }
          }
        }
        if (!matchedToken && !explicitlySanitized && edge.valueDigest) {
          if (
            edge.capabilityHandle &&
            isCapabilityValueSanitized(json, body, edge.capabilityHandle)
          ) {
            explicitlySanitized = true
          } else if (tokens.length > 0) {
            // Producer returned 2xx with non-sanitized data whose digest changed (likely a fresh nonce),
            // but we have no original producer exchange to map the slot — fail closed as inconclusive!
            unresolvedFreshValueReason = `Hop "${hop.hopId}" returned HTTP ${status} with fresh output that does not match stored valueDigest and cannot be structurally re-bound without host factLog/original producer capture.`
          }
        }
      }

      if (matchedToken) {
        observedDigests.push(matchedToken.digest)
        reboundByEdge.set(edgeKey, {
          edgeKey,
          capabilityHandle: edge.capabilityHandle,
          originalValue: origSlot?.originalValue ?? null,
          originalDigest: origSlot?.originalDigest ?? edge.valueDigest?.toLowerCase() ?? null,
          freshValue: matchedToken.value,
          freshDigest: matchedToken.digest,
          slotPath: matchedToken.path,
          appearsInConsumer: origSlot?.appearsInConsumer ?? Boolean(edge.valueDigest),
        })
        if (edge.capabilityHandle) reboundCapOk.add(edge.capabilityHandle)
      } else if (explicitlySanitized && edge.capabilityHandle) {
        sanitizedCap.add(edge.capabilityHandle)
      }
    } else if (edge.kind === 'derived_crypto_binding') {
      declared.add(edge.sourceCapabilityId)
    }
  }

  if (declared.size === 0)
    return { emitted: [], reboundByEdge, observedDigests, unresolvedFreshValueReason }
  const emitted: string[] = []
  for (const cap of declared) {
    if (sanitizedCap.has(cap)) continue
    if (reboundCapOk.has(cap)) {
      emitted.push(cap)
      continue
    }
    const requiredDigest = digestRequiredByCap.get(cap)
    if (requiredDigest && !leafDigests.has(requiredDigest)) continue
    if (isCapabilityValueSanitized(json, body, cap)) continue
    emitted.push(cap)
  }
  return { emitted, reboundByEdge, observedDigests, unresolvedFreshValueReason }
}
