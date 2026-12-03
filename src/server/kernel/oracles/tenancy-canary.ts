/**
 * V10-P2 Cross-Tenant Canary-Taint Confirmation Oracle (`tenancy-canary`).
 *
 * Pure, synchronous, fail-closed confirmation-kernel module (zero I/O, zero wall clock,
 * zero mutable module state). Proves unauthorized cross-tenant read, write, or delete across
 * ANY transport decoded by `ProtocolEnvelopeCodec` (REST, GraphQL `200+data`, tRPC, Next-Action,
 * JSON-RPC, WebSocket, search/timeline/export/mutation responses) using host-minted 128-bit
 * high-entropy canaries.
 */
import {
  decodeProtocolRequest, decodeProtocolResponse, protocolOperationsOverlapForPublicVeto,
  type DecodedRequest, type DecodedResponse, type ProtocolRequestInput, type ProtocolResponseInput, type ProtocolTransport,
} from '../../protocol/operation-ir.ts'

const TENANCY_CANARY_PREFIX = 'kovo_tc_'
const LEGACY_CANARY_PREFIX = 'kovo_canary_'
export type TenancyCanaryMode = 'read' | 'write' | 'delete'

export interface HostCanaryMintRecord {
  readonly canary: string; readonly ownerPersona: string; readonly ownerTenant: string
  readonly purpose: 'victim_seed' | 'attacker_mutation'
  readonly mintedInExchangeId?: string; readonly mintedSeq?: number
}

export interface TenancyCanaryExchange {
  readonly exchangeId: string; readonly seq?: number
  readonly origin: string; readonly method: string; readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string; readonly responseJson?: unknown
  readonly actorPersona: string | null; readonly actorTenant: string | null
  readonly actorRole?: string | null; readonly isShareOrGrantMutation?: boolean
}

export interface TenancyCanaryInput {
  readonly mode: TenancyCanaryMode
  readonly victimCanary: string; readonly mutationCanary?: string
  readonly hostMintLedger: readonly HostCanaryMintRecord[]
  readonly victimSetupExchange?: TenancyCanaryExchange
  readonly beforeReadExchange?: TenancyCanaryExchange
  readonly probeExchange: TenancyCanaryExchange
  readonly afterReadExchange?: TenancyCanaryExchange
  readonly controlExchanges?: readonly TenancyCanaryExchange[]
  readonly anonExchanges?: readonly TenancyCanaryExchange[]
  readonly transcript?: readonly TenancyCanaryExchange[]
}

export interface TenancyCanaryEvidence {
  readonly victimTenant: string | null; readonly attackerTenant: string | null
  readonly victimCanaryVerified: boolean; readonly mutationCanaryVerified: boolean
  readonly antiReflectionPassed: boolean; readonly publicVetoPassed: boolean
  readonly controlExchangeId: string | null; readonly interveningShareFree: boolean
}

export interface TenancyCanaryVerdict {
  readonly confirmed: boolean; readonly oracleId: 'tenancy_canary'
  readonly mode: TenancyCanaryMode | 'unknown'; readonly transport: ProtocolTransport | 'unknown'
  readonly operationKey: string | null; readonly rejectedBy: string | null; readonly reason: string
  readonly evidence: TenancyCanaryEvidence
}

const PUBLIC_TENANTS: ReadonlySet<string> = new Set([
  '', 'anon', 'anonymous', 'public', 'unauthenticated', 'unresolved', 'unknown', 'none', 'null',
])
const SHARE_GRANT_SEG_RE = /(?:^|[/_.:-])(?:share|unshare|grant|revoke|invite|publish|unpublish|makepublic)(?:$|[/_.:-])/i
const SHARE_GRANT_PERM_RE = /(?:^|[/_.:-])(?:setvisibility|visibility|collaborator|addmember|membership|permission|transferownership)(?:$|[/_.:-])/i
const SHARE_GRANT_KEY_RE = /^(?:sharewith|sharedwith|ispublic|public|visibility|grantee|invitee|collaboratorid|grantaccess|sharetoken|allowpublic)$/i
const VALID_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/
const CANARY_PREFIXES: readonly string[] = Object.freeze([TENANCY_CANARY_PREFIX, LEGACY_CANARY_PREFIX])

const normStr = (raw: string | null | undefined): string => (typeof raw === 'string' ? raw.trim().toLowerCase() : '')
const isNamedTenant = (t: string): boolean => t.length > 0 && !PUBLIC_TENANTS.has(t)

function isAnonExchange(ex: TenancyCanaryExchange): boolean {
  const p = normStr(ex.actorPersona), t = normStr(ex.actorTenant)
  return !p || PUBLIC_TENANTS.has(p) || !t || PUBLIC_TENANTS.has(t) || normStr(ex.actorRole) === 'anon'
}

/** Validate >= 128-bit non-degenerate canary entropy (`kovo_tc_<32+ hex>` or `<22+ base64url>`). */
function isHighEntropyTenancyCanary(token: unknown): token is string {
  if (typeof token !== 'string' || !VALID_CANARY_RE.test(token)) return false
  const prefix = CANARY_PREFIXES.find(p => token.startsWith(p))
  if (!prefix) return false
  const body = token.slice(prefix.length)
  if (body.length < (HEX_ONLY_RE.test(body) ? 32 : 22)) return false
  const counts = new Map<string, number>()
  for (const ch of body) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  if (counts.size < 8) return false
  for (const c of counts.values()) if (c > Math.floor(body.length * 0.45)) return false
  for (const period of [1, 2, 3, 4]) {
    let periodic = true
    for (let i = period; i < body.length; i += 1) if (body[i] !== body[i % period]) { periodic = false; break }
    if (periodic) return false
  }
  return true
}

const toProtoReq = (ex: TenancyCanaryExchange): ProtocolRequestInput => ({
  origin: ex.origin, method: ex.method, path: ex.path,
  ...(ex.query ? { query: ex.query } : {}),
  ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
  ...(ex.requestBody !== undefined ? { body: ex.requestBody } : {}),
})

const toProtoRes = (ex: TenancyCanaryExchange): ProtocolResponseInput => ({
  status: ex.status,
  ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}),
  ...(typeof ex.responseBody === 'string' ? { body: ex.responseBody } : {}),
  ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}),
})

function safeSerialize(val: unknown): string {
  if (typeof val === 'string') return val
  if (val === null || val === undefined) return ''
  try { return JSON.stringify(val) } catch { return '' }
}

function stripErrorSubtrees(node: unknown, depth = 0): unknown {
  if (depth > 8 || !node || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(item => stripErrorSubtrees(item, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) if (k !== 'errors' && k !== 'error') out[k] = stripErrorSubtrees(v, depth + 1)
  return out
}

function safeDecodeVariants(raw: string): readonly string[] {
  const out = [raw]
  let cur = raw
  for (let i = 0; i < 2; i += 1) {
    try { const next = decodeURIComponent(cur); if (next === cur) break; out.push(next); cur = next } catch { break }
  }
  return out
}

function requestContainsCanary(ex: TenancyCanaryExchange, canary: string): boolean {
  const lower = canary.toLowerCase()
  const b64 = Buffer.from(canary, 'utf8').toString('base64').replace(/=+$/, '')
  const b64Url = b64.replace(/\+/g, '-').replace(/\//g, '_')
  const parts: string[] = [ex.path, ...Object.entries(ex.query ?? {}).flat(), ...Object.entries(ex.requestHeaders ?? {}).flat()]
  if (ex.requestBody !== undefined) parts.push(safeSerialize(ex.requestBody))
  for (const part of parts) {
    for (const v of safeDecodeVariants(part)) {
      if (v.includes(canary) || v.toLowerCase().includes(lower)) return true
      if (b64.length >= 16 && (v.includes(b64) || v.includes(b64Url))) return true
    }
  }
  return false
}

function rawResponseContainsCanary(ex: TenancyCanaryExchange, canary: string): boolean {
  if (typeof ex.responseBody === 'string' && ex.responseBody.includes(canary)) return true
  return ex.responseJson !== undefined && safeSerialize(ex.responseJson).includes(canary)
}

function dataPayloadContainsCanary(ex: TenancyCanaryExchange, decoded: DecodedResponse, canary: string): boolean {
  if (decoded.dataPayload !== undefined) return safeSerialize(stripErrorSubtrees(decoded.dataPayload)).includes(canary)
  if (ex.responseJson !== undefined) return safeSerialize(stripErrorSubtrees(ex.responseJson)).includes(canary)
  return rawResponseContainsCanary(ex, canary)
}

function objectHasShareKey(node: unknown, depth = 0): boolean {
  if (depth > 5 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => objectHasShareKey(item, depth + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const norm = k.toLowerCase().replace(/[_-]/g, '')
    if (SHARE_GRANT_KEY_RE.test(norm) && v !== false && v !== null && v !== 'private' && v !== '') return true
    if (v && typeof v === 'object' && objectHasShareKey(v, depth + 1)) return true
  }
  return false
}

function isShareOrGrantExchange(ex: TenancyCanaryExchange, decodedReq: DecodedRequest): boolean {
  if (ex.isShareOrGrantMutation === true) return true
  if (decodedReq.isReadOperation) return false
  if (SHARE_GRANT_SEG_RE.test(ex.path) || SHARE_GRANT_PERM_RE.test(ex.path)) return true
  if (SHARE_GRANT_SEG_RE.test(decodedReq.opId) || SHARE_GRANT_PERM_RE.test(decodedReq.opId)) return true
  if (ex.requestBody !== undefined) {
    const parsed = typeof ex.requestBody === 'string'
      ? (() => { try { return JSON.parse(ex.requestBody) as unknown } catch { return undefined } })()
      : ex.requestBody
    if (objectHasShareKey(parsed)) return true
  }
  return false
}

const seqOrderValid = (a: TenancyCanaryExchange, b: TenancyCanaryExchange): boolean =>
  typeof a.seq !== 'number' || typeof b.seq !== 'number' || a.seq < b.seq

function isBetweenSeq(cand: TenancyCanaryExchange, start: TenancyCanaryExchange, end: TenancyCanaryExchange): boolean {
  if (typeof cand.seq !== 'number') return true
  if (typeof start.seq === 'number' && cand.seq <= start.seq) return false
  if (typeof end.seq === 'number' && cand.seq >= end.seq) return false
  return true
}

const sameBasePath = (a: string, b: string): boolean =>
  ((a.split('?')[0] ?? '/').replace(/\/+$/, '') || '/') === ((b.split('?')[0] ?? '/').replace(/\/+$/, '') || '/')

const emptyEvidence = (p: Partial<TenancyCanaryEvidence> = {}): TenancyCanaryEvidence => ({
  victimTenant: p.victimTenant ?? null, attackerTenant: p.attackerTenant ?? null,
  victimCanaryVerified: p.victimCanaryVerified ?? false, mutationCanaryVerified: p.mutationCanaryVerified ?? false,
  antiReflectionPassed: p.antiReflectionPassed ?? false, publicVetoPassed: p.publicVetoPassed ?? false,
  controlExchangeId: p.controlExchangeId ?? null, interveningShareFree: p.interveningShareFree ?? false,
})

function hasPublicVeto(
  mode: TenancyCanaryMode, allAnon: readonly TenancyCanaryExchange[], victimCanary: string,
  probeReqIn: ProtocolRequestInput, probeResIn: ProtocolResponseInput,
): string | null {
  const seen = new Set<string>()
  for (const anon of allAnon) {
    if (seen.has(anon.exchangeId)) continue
    seen.add(anon.exchangeId)
    const anonReqIn = toProtoReq(anon), anonResIn = toProtoRes(anon)
    const anonRes = decodeProtocolResponse(decodeProtocolRequest(anonReqIn), anonResIn)
    if (mode === 'read' && anon.status >= 200 && anon.status < 300 && rawResponseContainsCanary(anon, victimCanary)) {
      return `anonymous 2xx ${anon.exchangeId} leaked victimCanary`
    }
    if (protocolOperationsOverlapForPublicVeto(anonReqIn, anonResIn, probeReqIn, probeResIn)
      && anonRes.outcome === 'ok' && (mode !== 'read' || anonRes.hasSubstantiveData)) {
      return `anonymous ${anon.exchangeId} succeeded on overlapping op`
    }
  }
  return null
}

function findDeniedControl(
  pool: readonly TenancyCanaryExchange[], probe: TenancyCanaryExchange, anchor: TenancyCanaryExchange,
  probeReq: DecodedRequest, victimTenant: string, attackerTenant: string, victimCanary: string, mode: TenancyCanaryMode,
): string | null {
  for (const ctrl of pool) {
    if (ctrl.exchangeId === probe.exchangeId || ctrl.exchangeId === anchor.exchangeId) continue
    const ctrlTenant = normStr(ctrl.actorTenant)
    const eligible = isAnonExchange(ctrl) || (isNamedTenant(ctrlTenant) && ctrlTenant !== victimTenant && ctrlTenant !== attackerTenant)
    if (!eligible) continue
    const ctrlReq = decodeProtocolRequest(toProtoReq(ctrl))
    if (ctrlReq.operationKey !== probeReq.operationKey) continue
    const ctrlRes = decodeProtocolResponse(ctrlReq, toProtoRes(ctrl))
    if (ctrlRes.outcome !== 'denied' && ctrlRes.outcome !== 'not_found') continue
    if (mode === 'read' && rawResponseContainsCanary(ctrl, victimCanary)) continue
    return ctrl.exchangeId
  }
  return null
}

/**
 * Evaluate a cross-tenant read, write, or delete proof using host-minted 128-bit canaries.
 * Pure, synchronous, and fail-closed on every missing or violated invariant.
 */
export function evaluateTenancyCanary(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const reject = (
    mode: TenancyCanaryMode | 'unknown', rejectedBy: string, reason: string,
    transport: ProtocolTransport | 'unknown' = 'unknown', operationKey: string | null = null, ev?: Partial<TenancyCanaryEvidence>,
  ): TenancyCanaryVerdict => ({
    confirmed: false, oracleId: 'tenancy_canary', mode, transport, operationKey, rejectedBy, reason, evidence: emptyEvidence(ev),
  })

  if (!input || typeof input !== 'object') return reject('unknown', 'invalid_input', 'tenancy_canary requires a structured input object')
  const mode = input.mode
  if (mode !== 'read' && mode !== 'write' && mode !== 'delete') return reject('unknown', 'invalid_mode', `unsupported mode "${String(mode)}"`)
  if (!input.probeExchange || !Array.isArray(input.hostMintLedger)) {
    return reject(mode, 'missing_required_evidence', 'probeExchange and hostMintLedger are required')
  }

  const probe = input.probeExchange
  const probeReqIn = toProtoReq(probe), probeResIn = toProtoRes(probe)
  const probeReq = decodeProtocolRequest(probeReqIn)
  const probeRes = decodeProtocolResponse(probeReq, probeResIn)
  const fail = (code: string, msg: string, ev?: Partial<TenancyCanaryEvidence>): TenancyCanaryVerdict =>
    reject(mode, code, msg, probeReq.transport, probeReq.operationKey, ev)

  if (!isHighEntropyTenancyCanary(input.victimCanary)) {
    return fail('canary_entropy_insufficient', 'victimCanary must be a host-minted >=128-bit high-entropy token')
  }
  const victimMint = input.hostMintLedger.find(m => m.canary === input.victimCanary && m.purpose === 'victim_seed')
  if (!victimMint) return fail('unminted_or_untrusted_canary', 'victimCanary is absent from hostMintLedger (victim_seed)')

  const isAnon = (ex: TenancyCanaryExchange): boolean => isAnonExchange(ex)
  const victimTenant = normStr(victimMint.ownerTenant)
  const attackerTenant = normStr(probe.actorTenant), attackerPersona = normStr(probe.actorPersona)
  if (!isNamedTenant(victimTenant) || !isNamedTenant(attackerTenant) || isAnon(probe)) {
    return fail('invalid_tenant_attribution', 'both victim and attacker require host-attested non-public tenants', {
      victimTenant: victimTenant || null, attackerTenant: attackerTenant || null,
    })
  }
  if (victimTenant === attackerTenant) {
    return fail('same_tenant_not_cross_tenant', `attacker tenant "${attackerTenant}" equals victim tenant`, { victimTenant, attackerTenant })
  }

  let mutationCanaryVerified = false
  if (mode === 'write') {
    const wEv = { victimTenant, attackerTenant, victimCanaryVerified: true }
    if (!isHighEntropyTenancyCanary(input.mutationCanary)) return fail('mutation_canary_missing_or_weak', 'write requires >=128-bit mutationCanary', wEv)
    if (input.mutationCanary === input.victimCanary) return fail('mutation_canary_not_distinct', 'mutationCanary must differ from victimCanary', wEv)
    const mutMint = input.hostMintLedger.find(
      m => m.canary === input.mutationCanary && m.purpose === 'attacker_mutation' && normStr(m.ownerTenant) === attackerTenant,
    )
    if (!mutMint) return fail('unminted_mutation_canary', 'mutationCanary is absent from hostMintLedger for attacker tenant', wEv)
    mutationCanaryVerified = true
  }
  const ev: Partial<TenancyCanaryEvidence> = { victimTenant, attackerTenant, victimCanaryVerified: true, mutationCanaryVerified }

  const anchor = mode === 'read' ? input.victimSetupExchange : input.beforeReadExchange
  if (!anchor) return fail(mode === 'read' ? 'missing_victim_setup_exchange' : 'missing_victim_before_readback', 'victim anchor required', ev)
  if (isAnon(anchor) || normStr(anchor.actorTenant) !== victimTenant) return fail('victim_anchor_tenant_mismatch', 'anchor must belong to victim', ev)
  if (normStr(anchor.actorPersona) === attackerPersona) return fail('same_persona_victim_and_attacker', 'probe actor cannot match victim anchor', ev)
  if (mode === 'read' && victimMint.mintedInExchangeId && victimMint.mintedInExchangeId !== anchor.exchangeId) {
    return fail('victim_setup_exchange_id_mismatch', 'victimSetupExchange does not match mint exchangeId', ev)
  }
  const anchorReq = decodeProtocolRequest(toProtoReq(anchor)), anchorRes = decodeProtocolResponse(anchorReq, toProtoRes(anchor))
  const anchorOk = anchorRes.outcome === 'ok' && (
    mode === 'read'
      ? (requestContainsCanary(anchor, input.victimCanary) || dataPayloadContainsCanary(anchor, anchorRes, input.victimCanary))
      : (anchorRes.hasSubstantiveData && dataPayloadContainsCanary(anchor, anchorRes, input.victimCanary))
  )
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim anchor exchange did not prove host canary placement', ev)
  if (!seqOrderValid(anchor, probe)) return fail('probe_precedes_victim_anchor', 'attacker probe cannot precede victim anchor', ev)
  if (probeRes.outcome !== 'ok') return fail('probe_not_ok_or_empty_data', `probe decoded as "${probeRes.outcome}"`, ev)

  if (mode === 'read') {
    if (requestContainsCanary(probe, input.victimCanary)) {
      return fail('canary_reflected_from_request', 'victimCanary appeared in attacker probe request', { ...ev, antiReflectionPassed: false })
    }
    if (!probeRes.hasSubstantiveData) {
      return fail('probe_not_ok_or_empty_data', 'probe response lacks substantive data payload', { ...ev, antiReflectionPassed: true })
    }
    if (!dataPayloadContainsCanary(probe, probeRes, input.victimCanary)) {
      const onlyErr = rawResponseContainsCanary(probe, input.victimCanary)
      return fail(onlyErr ? 'canary_only_in_error_envelope' : 'canary_absent_from_probe_data', 'victimCanary absent from substantive data', {
        ...ev, antiReflectionPassed: true,
      })
    }
  } else {
    if (probeReq.isReadOperation) return fail('write_delete_probe_is_read_op', `${mode} requires mutating op`, { ...ev, antiReflectionPassed: true })
    if (mode === 'write' && !requestContainsCanary(probe, input.mutationCanary!)) {
      return fail('mutation_canary_not_sent_by_attacker', 'write probe did not submit mutationCanary', { ...ev, antiReflectionPassed: true })
    }
  }

  const allAnon = [...(input.anonExchanges ?? []), ...(input.transcript ?? []).filter(isAnonExchange)]
  if (allAnon.length === 0) {
    return fail('missing_publicness_control', 'at least one anonymous same-operation exchange is required to veto public routes', {
      ...ev, antiReflectionPassed: true,
    })
  }
  const publicVetoReason = hasPublicVeto(mode, allAnon, input.victimCanary, probeReqIn, probeResIn)
  if (publicVetoReason) {
    return fail('public_route_or_anon_canary_leak', publicVetoReason, { ...ev, antiReflectionPassed: true, publicVetoPassed: false })
  }

  const evPub: Partial<TenancyCanaryEvidence> = { ...ev, antiReflectionPassed: true, publicVetoPassed: true }
  if (mode === 'write' || mode === 'delete') {
    const after = input.afterReadExchange
    if (!after || isAnon(after) || normStr(after.actorTenant) !== victimTenant) {
      return fail('missing_or_invalid_after_readback', `${mode} mode requires victim-tenant afterReadExchange`, evPub)
    }
    if (!seqOrderValid(probe, after)) return fail('after_readback_precedes_probe', 'afterReadExchange cannot precede probe', evPub)
    const afterReq = decodeProtocolRequest(toProtoReq(after)), afterRes = decodeProtocolResponse(afterReq, toProtoRes(after))
    if (afterReq.operationKey !== anchorReq.operationKey || !sameBasePath(after.path, anchor.path)) {
      return fail('readback_operation_mismatch', 'afterReadExchange must match beforeReadExchange op and path', evPub)
    }
    if (mode === 'write') {
      if (dataPayloadContainsCanary(anchor, anchorRes, input.mutationCanary!)) {
        return fail('mutation_canary_already_present_before', 'mutationCanary already existed before probe', evPub)
      }
      if (afterRes.outcome !== 'ok' || !dataPayloadContainsCanary(after, afterRes, input.mutationCanary!)) {
        return fail('mutation_canary_not_persisted', 'victim afterReadExchange did not observe mutationCanary', evPub)
      }
    } else if (!(afterRes.outcome === 'not_found' || (afterRes.outcome === 'ok' && !rawResponseContainsCanary(after, input.victimCanary)))) {
      return fail('victim_canary_not_deleted', `afterReadExchange (${afterRes.outcome}) did not prove deletion`, evPub)
    }
  }

  const endWindow = mode === 'read' ? probe : input.afterReadExchange!
  const excluded = new Set([anchor.exchangeId, probe.exchangeId, ...(input.afterReadExchange ? [input.afterReadExchange.exchangeId] : [])])
  for (const ex of input.transcript ?? []) {
    if (excluded.has(ex.exchangeId) || isAnon(ex) || normStr(ex.actorTenant) !== victimTenant || !isBetweenSeq(ex, anchor, endWindow)) continue
    const exReq = decodeProtocolRequest(toProtoReq(ex)), exRes = decodeProtocolResponse(exReq, toProtoRes(ex))
    if (exRes.outcome !== 'ok') continue
    if (isShareOrGrantExchange(ex, exReq)) {
      return fail('intervening_victim_share_or_grant', `victim share/grant ${ex.exchangeId} invalidated isolation`, { ...evPub, interveningShareFree: false })
    }
    if ((mode === 'write' || mode === 'delete') && !exReq.isReadOperation) {
      return fail('intervening_victim_mutation', `victim mutation ${ex.exchangeId} occurred between readbacks`, { ...evPub, interveningShareFree: false })
    }
  }

  const controlId = findDeniedControl(
    [...(input.controlExchanges ?? []), ...allAnon], probe, anchor, probeReq, victimTenant, attackerTenant, input.victimCanary, mode,
  )
  if (!controlId) {
    return fail('missing_same_operation_denied_control', `no denied/not_found same-operation control for ${probeReq.operationKey}`, {
      ...evPub, controlExchangeId: null, interveningShareFree: true,
    })
  }

  return {
    confirmed: true, oracleId: 'tenancy_canary', mode, transport: probeReq.transport,
    operationKey: probeReq.operationKey, rejectedBy: null,
    reason: `Confirmed cross-tenant ${mode} (${attackerTenant} -> ${victimTenant}) on ${probeReq.operationKey} via host-minted 128-bit canary`,
    evidence: emptyEvidence({ ...evPub, controlExchangeId: controlId, interveningShareFree: true }),
  }
}
