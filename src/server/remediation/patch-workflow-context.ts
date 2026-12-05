/**
 * Composite patch-retest replay context: stored-exchange header/slot/token helpers, live capability
 * inference, the per-runner broker replay state, and pre-chain precondition setup.
 *
 * Split from `patch-workflow.ts` (Council 15).
 */
import { randomUUID } from 'node:crypto'
import type { HttpMethod } from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant } from '../boundary/transport/broker.ts'
import type { CausalEdgeBinding, CompositeProofReceipt, HopReceipt, HostTranscriptEntry } from '../composite-receipt.ts'
import type { HostExchangeFact } from '../host-fact-log.ts'
import type { ImpactStep } from '../proof-receipt.ts'
import type { BrokerExchange } from '../storage/store-session.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../verify/script/agent-script-proof.ts'
import { errCodeOf, is2xx, isTransportOr5xx } from './patch-workflow-git.ts'
import {
  buildActorDescriptor, detectHttpPreconditionDrift, hasVaultScrubbedToken, sha256Hex, signHostRecord,
  type BrokerCompositeReplayContext, type CompositePatchReplayRunner, type CompositePreconditionSetupResult,
  type ExtractedSlotToken, type LiveReboundValue, type OriginalValueSlot,
} from './patch-workflow-types.ts'

const VALID_HTTP_METHODS = new Set<HttpMethod>(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])

export function normalizeReplayHttpMethod(raw: string | undefined): HttpMethod {
  const upper = (raw ?? 'GET').trim().toUpperCase() as HttpMethod
  return VALID_HTTP_METHODS.has(upper) ? upper : 'GET'
}

const TRANSPORT_SKIP_HEADERS = new Set([
  'host', 'content-length', 'connection', 'transfer-encoding', 'accept-encoding',
])
const PERSONA_AUTH_HEADERS = new Set([
  'authorization', 'cookie', 'x-api-key',
])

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
      headers: Object.keys(params.overrideHeaders).length > 0 ? { ...params.overrideHeaders } : undefined,
      redactedHeaders,
    }
  }
  if (!params.rawHeaders) return { headers: undefined, redactedHeaders: [] }
  const persona = params.personaHandle ? params.grant.personas?.get(params.personaHandle) : undefined
  const personaHeaderLower = persona?.headerName?.trim().toLowerCase() || ''
  const out: Record<string, string> = {}
  const redactedHeaders: string[] = []
  for (const [k, v] of Object.entries(params.rawHeaders)) {
    const lk = k.trim().toLowerCase()
    if (!lk || !v) continue
    if (TRANSPORT_SKIP_HEADERS.has(lk)) continue
    const isPersonaSuppliedAuth = Boolean(persona) && (PERSONA_AUTH_HEADERS.has(lk) || (personaHeaderLower !== '' && lk === personaHeaderLower))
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
  try { return JSON.parse(trimmed) } catch { return undefined }
}

export function normalizeSlotName(raw: string): string {
  return raw.toLowerCase().replace(/[^a-z0-9]/g, '')
}

function extractResponseSlotTokens(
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
    out.push({ source, path, keyNorm: normalizeSlotName(leafName), value: trimmed, digest: sha256Hex(trimmed) })
  }
  const walk = (v: unknown, prefix: string, depth: number) => {
    if (depth > 5 || v == null || out.length >= 256) return
    if (typeof v === 'string') { if (prefix) push('json', prefix, v) }
    else if (typeof v === 'number' || typeof v === 'boolean') { if (prefix) push('json', prefix, String(v)) }
    else if (Array.isArray(v)) {
      for (let i = 0; i < Math.min(v.length, 32); i += 1) walk(v[i], prefix ? `${prefix}.${i}` : String(i), depth + 1)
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
          push('header', `${lk}:${part.slice(0, eq).trim().toLowerCase()}`, part.slice(eq + 1).trim())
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
      if (eq > 0 && part.slice(0, eq).trim().toLowerCase() === subKey) return part.slice(eq + 1).trim()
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

export function replaceAllToken(text: string, from: string, to: string, urlEncode = false): { value: string; changed: boolean } {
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
  if (!is2xx(status)) return { emitted: [], reboundByEdge, observedDigests, unresolvedFreshValueReason: null }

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
        if (edge.valueDigest) digestRequiredByCap.set(edge.capabilityHandle, edge.valueDigest.toLowerCase())
      }
      const origSlot = origSlotsByEdge.get(edgeKey)
      let matchedToken: { value: string; digest: string; path: string } | null = null
      let explicitlySanitized = false

      if (origSlot) {
        const freshRaw = readSlotValueFromResponse({ source: origSlot.slotSource, path: origSlot.slotPath }, body, json, respHeaders)
        if (freshRaw === null || (typeof freshRaw === 'string' && isSanitizedTokenString(freshRaw))) {
          explicitlySanitized = true
        } else if (typeof freshRaw === 'string') {
          matchedToken = { value: freshRaw.trim(), digest: sha256Hex(freshRaw.trim()), path: origSlot.slotPath }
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
          if (hit && !isSanitizedTokenString(hit.value)) matchedToken = { value: hit.value, digest: hit.digest, path: hit.path }
        }
        if (!matchedToken && edge.capabilityHandle) {
          const capSlot = normalizeSlotName(edge.capabilityHandle.split(':').pop() ?? '')
          if (capSlot.length >= 3) {
            const slotHit = tokens.find(t => t.keyNorm === capSlot || t.keyNorm.endsWith(capSlot) || capSlot.endsWith(t.keyNorm))
            if (slotHit) {
              if (isSanitizedTokenString(slotHit.value)) explicitlySanitized = true
              else matchedToken = { value: slotHit.value, digest: slotHit.digest, path: slotHit.path }
            }
          }
        }
        if (!matchedToken && !explicitlySanitized && edge.valueDigest) {
          if (edge.capabilityHandle && isCapabilityValueSanitized(json, body, edge.capabilityHandle)) {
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
          originalDigest: origSlot?.originalDigest ?? (edge.valueDigest?.toLowerCase() ?? null),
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

  if (declared.size === 0) return { emitted: [], reboundByEdge, observedDigests, unresolvedFreshValueReason }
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

/** Per-runner replay state shared by the precondition, hop-replay and terminal-readback stages. */
export function createBrokerReplayRunnerState(
  ctx: BrokerCompositeReplayContext,
  signingKey: string,
  nowFn: () => number,
) {
  let lastTs = Math.max(0, nowFn() - 100)
  const nextTs = () => {
    lastTs = Math.max(lastTs + 10, nowFn())
    return lastTs
  }
  const grantOpts = buildCompositeVerifyOptionsFromGrant(ctx.grant)
  const defaultAttackerPersona = grantOpts?.attackerPersonas?.[0] ?? null
  const cachedOrigExchanges = new Map<string, (BrokerExchange & { body: string }) | null>()
  const lookupOriginalExchange = (exId: string): (BrokerExchange & { body: string }) | null => {
    if (cachedOrigExchanges.has(exId)) return cachedOrigExchanges.get(exId) ?? null
    if (!ctx.storage || !ctx.runId) {
      cachedOrigExchanges.set(exId, null)
      return null
    }
    try {
      const row = ctx.storage.getExchange(ctx.runId, exId)
      cachedOrigExchanges.set(exId, row)
      return row
    } catch {
      cachedOrigExchanges.set(exId, null)
      return null
    }
  }
  const lookupFact = (exId: string): HostExchangeFact | null => ctx.factLog?.getExchange(exId) ?? null

  const liveRebindingsByEdge = new Map<string, LiveReboundValue>()
  const origSlotsByEdge = new Map<string, OriginalValueSlot>()
  const cryptoMaterialChangedEdges = new Set<string>()
  const origDerivedTokensByEdge = new Map<string, { slotSource: 'json' | 'header' | 'body'; slotPath: string; originalValue: string }>()
  let analyzedReceiptChainId: string | null = null

  const ensureOriginalEdgeAnalysis = (receipt: CompositeProofReceipt) => {
    if (analyzedReceiptChainId === receipt.chainId) return
    analyzedReceiptChainId = receipt.chainId
    const hopsById = new Map(receipt.hops.map(h => [h.hopId, h]))
    for (const edge of receipt.causalEdges) {
      const edgeKey = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
      const fromHop = hopsById.get(edge.fromHopId)
      const toHop = hopsById.get(edge.toHopId)
      const srcExId = (edge.kind === 'value_binding' ? edge.sourceExchangeId : undefined) ?? fromHop?.exchangeIds[0]
      const tgtExId = (edge.kind === 'value_binding' ? edge.targetExchangeId : undefined) ?? toHop?.exchangeIds[0]
      const srcFact = srcExId ? lookupFact(srcExId) : null
      const srcRow = srcExId ? lookupOriginalExchange(srcExId) : null
      const tgtFact = tgtExId ? lookupFact(tgtExId) : null
      const tgtRow = tgtExId ? lookupOriginalExchange(tgtExId) : null
      const srcBody = srcFact?.rawResponseBody ?? srcRow?.body ?? ''
      const srcHeaders = srcFact?.responseHeaders ?? srcRow?.respHeaders ?? {}
      const srcJson = tryParseJsonBody(srcBody)
      const srcTokens = extractResponseSlotTokens(srcBody, srcJson, srcHeaders)
      if (srcTokens.length === 0) continue

      const tgtTextParts: string[] = []
      if (tgtFact?.pathAndQuery) tgtTextParts.push(tgtFact.pathAndQuery)
      else if (tgtRow?.pathAndQuery) tgtTextParts.push(tgtRow.pathAndQuery)
      if (tgtFact?.rawRequestBody) tgtTextParts.push(tgtFact.rawRequestBody)
      for (const hv of Object.values(tgtFact?.requestHeaders ?? tgtRow?.reqHeaders ?? {})) tgtTextParts.push(hv)
      const tgtText = tgtTextParts.join('\n')

      const tokenInConsumer = (val: string): boolean => {
        if (val.length < 4 || !tgtText) return false
        if (tgtText.includes(val)) return true
        const enc = encodeURIComponent(val)
        return enc !== val && tgtText.includes(enc)
      }

      if (edge.kind === 'value_binding') {
        let picked: ExtractedSlotToken | undefined
        if (edge.valueDigest) {
          picked = srcTokens.find(t => t.digest === edge.valueDigest!.toLowerCase())
        }
        if (!picked) {
          picked = srcTokens.find(t => t.value.length >= 6 && tokenInConsumer(t.value))
        }
        if (!picked && edge.capabilityHandle) {
          const capSlot = normalizeSlotName(edge.capabilityHandle.split(':').pop() ?? '')
          if (capSlot.length >= 3) {
            picked = srcTokens.find(t => t.keyNorm === capSlot || t.keyNorm.endsWith(capSlot) || capSlot.endsWith(t.keyNorm))
          }
        }
        if (picked) {
          origSlotsByEdge.set(edgeKey, {
            edgeKey,
            capabilityHandle: edge.capabilityHandle,
            originalValue: picked.value,
            originalDigest: picked.digest,
            slotSource: picked.source,
            slotPath: picked.path,
            appearsInConsumer: tokenInConsumer(picked.value),
          })
        }
      } else if (edge.kind === 'derived_crypto_binding') {
        const capSlot = normalizeSlotName(edge.sourceCapabilityId.split(':').pop() ?? '')
        const picked = capSlot.length >= 3
          ? srcTokens.find(t => t.keyNorm === capSlot || t.keyNorm.endsWith(capSlot) || capSlot.endsWith(t.keyNorm))
          : undefined
        if (picked) {
          origDerivedTokensByEdge.set(edgeKey, { slotSource: picked.source, slotPath: picked.path, originalValue: picked.value })
        }
      }
    }
  }

  let runScopeRev = 1
  if (ctx.storage && ctx.runId) {
    try { runScopeRev = ctx.storage.run(ctx.runId).scopeRevision } catch { /* default */ }
  }

  const recordReplayedExchange = (res: BrokerExchangeResult, fallbackPrefix: string): string => {
    const customId = ctx.onExchange?.(res)
    if (typeof customId === 'string' && customId.trim()) return customId
    if (ctx.storage && ctx.runId && ctx.assignmentId) {
      try {
        const saved = ctx.storage.recordExchange({
          runId: ctx.runId,
          assignmentId: ctx.assignmentId,
          scopeRevision: runScopeRev,
          origin: res.origin,
          finalOrigin: res.finalOrigin,
          redirectOrigins: res.redirectOrigins,
          method: res.method,
          pathAndQuery: res.pathAndQuery,
          personaHandle: res.personaHandle ?? null,
          status: res.status,
          mediaType: res.mediaType,
          reqHeaders: res.reqHeaders,
          respHeaders: res.respHeaders,
          body: res.body,
          durationMs: res.durationMs,
        })
        return saved.id
      } catch { /* fall back to synthetic id */ }
    }
    return `retest-${fallbackPrefix}-${randomUUID().slice(0, 8)}`
  }

  const buildSignedEntry = (params: {
    exchangeId: string
    res: BrokerExchangeResult
    arm: ImpactStep['arm']
    personaHandle: string | null
    requestBody?: string
    evidenceRole?: ImpactStep['evidenceRole']
    replayAttempt?: HostTranscriptEntry['replayAttempt']
    entityId?: string
    correlationIds?: string[]
    emittedCapabilities?: string[]
    consumedCapabilities?: string[]
    observedResponseDigests?: string[]
    injectedRequestDigests?: string[]
    cryptoAttestations?: HostTranscriptEntry['cryptoAttestations']
  }): HostTranscriptEntry => {
    const json = tryParseJsonBody(params.res.body)
    const reqJson = params.requestBody !== undefined ? tryParseJsonBody(params.requestBody) : undefined
    const persona = params.personaHandle ? ctx.grant.personas?.get(params.personaHandle) : undefined
    const step: ImpactStep = {
      id: params.exchangeId,
      arm: params.arm,
      method: params.res.method,
      status: params.res.status,
      actor: buildActorDescriptor(ctx.grant, params.personaHandle),
      pathAndQuery: params.res.pathAndQuery,
      route: params.res.pathAndQuery.split('?')[0] || '/',
      ...(json !== undefined ? { json } : {}),
      ...(params.res.body ? { body: params.res.body } : {}),
      ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
      ...(params.requestBody !== undefined ? { requestBody: params.requestBody } : {}),
      ...(Object.keys(params.res.reqHeaders).length ? { requestHeaders: params.res.reqHeaders } : {}),
      ...(Object.keys(params.res.respHeaders).length ? { responseHeaders: params.res.respHeaders } : {}),
      ...(params.evidenceRole ? { evidenceRole: params.evidenceRole } : {}),
    }
    const base: HostTranscriptEntry = {
      exchangeId: params.exchangeId,
      origin: params.res.origin,
      step,
      timestampMs: nextTs(),
      actorPersona: params.personaHandle,
      ...(persona?.roleLabel ? { actorRoleLabel: persona.roleLabel } : {}),
      cleanSession: true,
      replayAttempt: params.replayAttempt ?? 'mode_a',
      ...(params.entityId ? { entityId: params.entityId } : {}),
      ...(params.correlationIds?.length ? { correlationIds: params.correlationIds } : {}),
      ...(params.emittedCapabilities?.length ? { emittedCapabilities: params.emittedCapabilities } : {}),
      ...(params.consumedCapabilities?.length ? { consumedCapabilities: params.consumedCapabilities } : {}),
      ...(params.observedResponseDigests?.length ? { observedResponseDigests: [...new Set(params.observedResponseDigests)] } : {}),
      ...(params.injectedRequestDigests?.length ? { injectedRequestDigests: [...new Set(params.injectedRequestDigests)] } : {}),
      ...(params.cryptoAttestations?.length ? { cryptoAttestations: params.cryptoAttestations } : {}),
    }
    return { ...base, hostSignature: signHostRecord(base, signingKey) }
  }

  return { ctx, signingKey, nextTs, defaultAttackerPersona, lookupOriginalExchange, lookupFact, liveRebindingsByEdge, origSlotsByEdge, cryptoMaterialChangedEdges, origDerivedTokensByEdge, ensureOriginalEdgeAnalysis, recordReplayedExchange, buildSignedEntry }
}
export type BrokerReplayRunnerState = ReturnType<typeof createBrokerReplayRunnerState>

export async function prepareBrokerCompositePreconditions(
  s: BrokerReplayRunnerState,
  { receipt, signal }: Parameters<NonNullable<CompositePatchReplayRunner['preparePreconditions']>>[0],
): Promise<CompositePreconditionSetupResult> {
  const { ctx, defaultAttackerPersona, lookupOriginalExchange, lookupFact, ensureOriginalEdgeAnalysis, recordReplayedExchange, buildSignedEntry } = s
  ensureOriginalEdgeAnalysis(receipt)
  const missingPersonas = new Set<string>()
  const checkPersona = (handle: string | null | undefined) => {
    if (!handle || !handle.trim()) return
    const norm = handle.trim()
    if (/^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i.test(norm)) return
    if (!ctx.grant.personas?.has(norm)) missingPersonas.add(norm)
  }
  for (const hop of receipt.hops) {
    checkPersona(ctx.hopActors?.[hop.hopId])
    for (const exId of hop.exchangeIds) {
      const fact = lookupFact(exId)
      if (fact?.actor) checkPersona(fact.actor)
      const orig = lookupOriginalExchange(exId)
      if (orig?.personaHandle) checkPersona(orig.personaHandle)
    }
  }
  if (missingPersonas.size > 0) {
    return {
      status: 'auth_setup_failed',
      errorCode: 'AUTH_SETUP_FAILED',
      reason: `Required composite retest persona(s) missing from grant: ${[...missingPersonas].join(', ')}`,
    }
  }

  const entries: HostTranscriptEntry[] = []
  const preCtrlIds: string[] = []
  for (const ctrlId of receipt.terminalImpact.preChainControlExchangeIds) {
    const fact = lookupFact(ctrlId)
    const orig = lookupOriginalExchange(ctrlId)
    if (!fact && !orig) continue
    const origin = fact?.origin ?? orig!.origin
    const method = normalizeReplayHttpMethod(fact?.method ?? orig!.method)
    const pathAndQuery = fact?.pathAndQuery ?? orig!.pathAndQuery
    const persona = fact?.actor ?? orig?.personaHandle ?? defaultAttackerPersona
    const { headers, redactedHeaders } = rebuildStoredReplayHeaders({
      rawHeaders: fact?.requestHeaders ?? orig?.reqHeaders,
      personaHandle: persona,
      grant: ctx.grant,
    })
    if (redactedHeaders.length > 0 || hasVaultScrubbedToken(pathAndQuery)) {
      return {
        status: 'inconclusive',
        errorCode: 'REDACTED_CONTROL_UNAVAILABLE',
        reason: `Pre-chain control exchange "${ctrlId}" contains redacted request material unavailable in host factLog.`,
      }
    }
    const body = fact?.rawRequestBody ?? findReplaySpecStepBody(ctx.replaySpec, method, pathAndQuery)
    const req: BrokerHttpRequest = {
      origin,
      method,
      pathAndQuery,
      ...(persona ? { persona } : {}),
      ...(headers ? { headers } : {}),
      ...(body !== undefined && body !== null ? { body } : {}),
      followRedirects: false,
      sessionGroupRole: 'control',
      ...(ctx.runId ? { runId: ctx.runId } : {}),
      ...(ctx.assignmentId ? { assignmentId: ctx.assignmentId } : {}),
    }
    let res: BrokerExchangeResult
    try {
      res = await ctx.broker.executeHttp(req, ctx.grant, signal ?? AbortSignal.timeout(30_000))
    } catch (err) {
      return {
        status: 'transport_error',
        errorCode: errCodeOf(err) ?? 'TRANSPORT_ERROR',
        reason: `Pre-chain control replay failed: ${err instanceof Error ? err.message : String(err)}`,
      }
    }
    if (isTransportOr5xx(res.status)) {
      return {
        status: 'transport_error',
        httpStatus: res.status,
        errorCode: res.status > 0 ? `HTTP_${res.status}` : 'TRANSPORT_ERROR',
        reason: `Pre-chain control returned HTTP ${res.status}`,
      }
    }
    if (res.status === 401 && persona) {
      return {
        status: 'auth_setup_failed',
        httpStatus: res.status,
        errorCode: 'SESSION_DRIFTED',
        reason: `Authenticated pre-chain control returned HTTP 401 (session drifted for persona "${persona}").`,
      }
    }
    const origStatus = fact?.status ?? orig?.status ?? null
    if (origStatus !== null && (origStatus === 401 || origStatus === 403 || origStatus === 404) && is2xx(res.status)) {
      return {
        status: 'precondition_changed',
        httpStatus: res.status,
        errorCode: 'CONTROL_STATE_DRIFT',
        reason: `Pre-chain denied control ${method} ${pathAndQuery} returned HTTP ${res.status} instead of expected denial (HTTP ${origStatus}); target state drifted.`,
      }
    }
    if (is2xx(origStatus)) {
      const drift = detectHttpPreconditionDrift({ status: res.status, body: res.body, isTerminalHop: false, hopIndex: 0, originalStatus: origStatus })
      if (drift) {
        return {
          status: 'precondition_changed',
          httpStatus: res.status,
          errorCode: 'PRECONDITION_CHANGED',
          reason: `Pre-chain control ${method} ${pathAndQuery}: ${drift}`,
        }
      }
    }
    const newId = recordReplayedExchange(res, 'prectrl')
    preCtrlIds.push(newId)
    entries.push(buildSignedEntry({ exchangeId: newId, res, arm: 'control', personaHandle: persona, ...(body ? { requestBody: body } : {}), replayAttempt: 'mode_a' }))
  }
  return {
    status: 'ok',
    ...(entries.length ? { entries } : {}),
    ...(preCtrlIds.length ? { preChainControlExchangeIds: preCtrlIds } : {}),
  }
}
