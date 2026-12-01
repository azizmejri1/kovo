/**
 * V9-A4 Causal Chain Auto-Compiler emission helpers: `ReplaySpec` assembly and sealed-handle
 * `kovo_verify` snippet synthesis.
 *
 * Type-only imports from `./causal-autocompiler.ts` (zero runtime cycle), zero dynamic `RegExp`,
 * zero prose regexes, zero raw secret values in any emitted artifact.
 */
import { httpChainReplaySpecSchema } from '../../replay-spec.ts'
import type {
  BrokerExchangeRecord, CompiledReplaySpec, ControlDescriptor, DerivedCryptoBindingRecord,
  ImpactTier, ReadbackDescriptor, ReplayRequestDescriptor, TerminalSelection,
} from './causal-autocompiler.ts'
import { extractCreatedResourceIds, inferEconomicEquationFromJson } from './option7-helpers.ts'

type ReplayStepDraft = CompiledReplaySpec['steps'][number]

const FORBIDDEN_HEADER_NAME_RE = /^(?:authorization|proxy-authorization|cookie)$/i
const AUTHORIZATION_HEADER_RE = /^authorization$/i
const JSON_PATH_RE = /^\$\.([A-Za-z0-9_.-]+)$/
const MUTATING_TIERS: ReadonlySet<ImpactTier> = new Set(['privileged_state_mutation', 'resource_mutation'])
const PREREQ_MUTATING: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const PREREQ_READ: ReadonlySet<string> = new Set(['GET', 'HEAD'])
const PREREQ_VERSION_RE = /^v\d+$/i
const PREREQ_ID_SEG_RE = /^(?:\d+|[0-9a-f]{8,}|[a-z]{2,10}_[A-Za-z0-9_-]{4,}|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*)$/i

const baseAccountOf = (personaId?: string): string => {
  const norm = (personaId ?? '').trim().toLowerCase()
  return !norm || norm === 'anon' || norm === 'anonymous' ? '' : (norm.split('__')[0] ?? '')
}
const sameActorOrAccount = (a?: string, b?: string): boolean => {
  const na = (a ?? '').trim().toLowerCase(), nb = (b ?? '').trim().toLowerCase()
  if (!na || !nb || na === 'anon' || na === 'anonymous' || nb === 'anon' || nb === 'anonymous') return false
  return na === nb || baseAccountOf(na) === baseAccountOf(nb)
}
const pathEntityIds = (path: string): string[] =>
  path.split('?')[0]!.split('/').filter(s => s.length >= 4 && !PREREQ_VERSION_RE.test(s) && PREREQ_ID_SEG_RE.test(s))
const collectionPrefixOf = (path: string): string =>
  path.split('?')[0]!.toLowerCase().split('/').find(s => s.length > 0 && !PREREQ_VERSION_RE.test(s)) ?? ''

/** Select up to `maxCount` bounded prior stateful prerequisite exchanges (2xx writes, 202 async triggers, or dual-account primes). */
export function selectStatefulPrerequisites(params: {
  exchanges: readonly BrokerExchangeRecord[]
  target: BrokerExchangeRecord
  excluded: ReadonlySet<string>
  depth: number
  maxCount: number
  resourceFamilyOf: (path: string) => string
  chronologicalKey: (ex: Pick<BrokerExchangeRecord, 'seq' | 'timestamp' | 'exchangeId'>) => string
}): BrokerExchangeRecord[] {
  const { exchanges, target, excluded, depth, maxCount, resourceFamilyOf, chronologicalKey } = params
  if (maxCount <= 0) return []
  const targetIs4xx5xx = depth >= 1 && target.status >= 400 && target.status < 600
  const targetIs2xx = target.status >= 200 && target.status < 300
  if (!targetIs4xx5xx && !targetIs2xx) return []
  const targetIds = new Set(pathEntityIds(target.path))
  const targetColl = collectionPrefixOf(target.path)
  const targetIsReadAtRoot = depth === 0 && PREREQ_READ.has(target.method)
  const sharesEntity = (ex: BrokerExchangeRecord): boolean => targetIds.size > 0 && pathEntityIds(ex.path).some(id => targetIds.has(id))
  const cands = exchanges.filter(prior => {
    if (prior.seq >= target.seq || prior.status < 200 || prior.status >= 300) return false
    if (prior.exchangeId === target.exchangeId || excluded.has(prior.exchangeId)) return false
    if (prior.origin === target.origin && prior.method === target.method && prior.path === target.path && prior.personaId === target.personaId) return false
    const sameOrig = prior.origin === target.origin, sameAcc = sameActorOrAccount(prior.personaId, target.personaId)
    const isMut = PREREQ_MUTATING.has(prior.method), isRead = PREREQ_READ.has(prior.method)
    if (targetIs4xx5xx) return sameOrig && isMut
    if (!sameAcc) return false
    const entMatch = sharesEntity(prior), collMatch = targetColl.length > 0 && collectionPrefixOf(prior.path) === targetColl
    if (!sameOrig && !(isMut && (entMatch || collMatch))) return false
    if (isMut) return !targetIsReadAtRoot || entMatch || collMatch || prior.status === 202
    return isRead && (entMatch || (prior.personaId !== target.personaId && sameAcc))
  })
  cands.sort((a, b) =>
    Number(sharesEntity(b)) - Number(sharesEntity(a))
    || Number(b.status === 202) - Number(a.status === 202)
    || Number(PREREQ_MUTATING.has(b.method)) - Number(PREREQ_MUTATING.has(a.method))
    || Number(b.personaId === target.personaId) - Number(a.personaId === target.personaId)
    || compareStr(chronologicalKey(b), chronologicalKey(a)),
  )
  const out: BrokerExchangeRecord[] = [], seenFam = new Set<string>()
  const cap = targetIs4xx5xx ? 1 : maxCount
  for (const c of cands) {
    const key = `${c.origin}|${c.method}|${resourceFamilyOf(c.path)}`
    if (seenFam.has(key)) continue
    seenFam.add(key); out.push(c)
    if (out.length >= cap) break
  }
  return out
}

export interface EmitCapInfo {
  handle: string
  minterExchangeId?: string
  derivation?: { kind: 'hmac' | 'hash'; alg?: string; inputHandles: string[] }
  bindingLocation?: string
  sourceSelector?: string
}

export interface EmitHopModel {
  hopId: string
  exchange: BrokerExchangeRecord
  consumed: Array<{ cap: EmitCapInfo }>
  mintedHandles: string[]
  derivations: DerivedCryptoBindingRecord[]
  request: {
    origin: string; method: string; pathAndQuery: string; headers: Record<string, string>; body: unknown
    personaId?: string; extracts: Array<{ varName: string; from: 'header' | 'json'; selector: string }>
  }
}

export const compareStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
export const clampText = (text: string, max: number): string => (text.length <= max ? text : `${text.slice(0, Math.max(1, max - 3))}...`)

export function pathAndQueryOf(path: string, query?: Record<string, string>): string {
  if (!query || Object.keys(query).length === 0) return path
  const qs = Object.keys(query).sort(compareStr).map(k => `${encodeURIComponent(k)}=${encodeURIComponent(query[k]!)}`).join('&')
  return qs.length > 0 ? `${path}?${qs}` : path
}

function stepRequestOf(request: { origin: string; method: string; pathAndQuery: string; headers: Record<string, string>; body: unknown; personaId?: string }): ReplayStepDraft['request'] {
  return {
    origin: request.origin, method: request.method as ReplayStepDraft['request']['method'], pathAndQuery: request.pathAndQuery,
    ...(Object.keys(request.headers).length > 0 ? { headers: request.headers } : {}),
    ...(request.personaId !== undefined ? { persona: request.personaId } : {}),
    ...(request.body !== undefined ? (typeof request.body === 'string' ? { textBody: clampText(request.body, 32_768) } : { jsonBody: request.body }) : {}),
    followRedirects: false,
  }
}

function hopStepOf(hop: EmitHopModel, hopCtx: { index: number; total: number; tier: ImpactTier; family: string }): ReplayStepDraft {
  const isTerminalStep = hop.hopId === `hop_${hopCtx.index + 1}`, shortPath = clampText(hop.exchange.path, 160)
  const description = isTerminalStep ? `Terminal probe (${hopCtx.tier}): ${hop.exchange.method} ${shortPath} on resource family ${hopCtx.family}.`
    : `Causal hop ${hopCtx.index + 1}/${hopCtx.total}: ${hop.exchange.method} ${shortPath} (observed ${hop.exchange.status}; consumed ${hop.consumed.length} sealed capability binding(s); minted ${hop.mintedHandles.length}).`
  return {
    id: hop.hopId, role: isTerminalStep ? 'probe' : 'setup', description: clampText(description, 400),
    expectedStatus: hop.exchange.status, request: stepRequestOf(hop.request),
    ...(hop.request.extracts.length > 0 ? { extract: hop.request.extracts } : {}),
  }
}

function descriptorStepOf(id: string, role: ReplayStepDraft['role'], prefix: string, descriptor: { request: ReplayRequestDescriptor }, family: string): ReplayStepDraft {
  const request = descriptor.request
  return {
    id, role, description: clampText(`${prefix} (${family}): ${request.method} ${clampText(request.path, 160)}.`, 400),
    ...(role === 'control' ? { expectedStatus: [401, 403, 404] } : { expectedStatus: [200] }),
    request: stepRequestOf({
      origin: request.origin, method: request.method, pathAndQuery: pathAndQueryOf(request.path, request.query),
      headers: Object.fromEntries(Object.entries(request.headers ?? {}).filter(([name]) => !FORBIDDEN_HEADER_NAME_RE.test(name)).sort(([a], [b]) => compareStr(a, b))),
      body: request.body, personaId: request.personaId,
    }),
  }
}

/** Assemble and schema-validate the `http_chain` `ReplaySpec` for a compiled causal draft. */
export function buildReplaySpec(params: {
  terminal: TerminalSelection
  control: ControlDescriptor
  hops: readonly EmitHopModel[]
  readbacks: { preMutation?: ReadbackDescriptor; postMutation?: ReadbackDescriptor }
  onInvalidSpec: (message: string) => Error
}): CompiledReplaySpec {
  const { terminal, control, hops, readbacks, onInvalidSpec } = params
  const mutating = MUTATING_TIERS.has(terminal.impactTier)
  const capCount = new Set(hops.flatMap(hop => [...hop.consumed.map(entry => entry.cap.handle), ...hop.mintedHandles])).size
  const title = clampText(`Auto-compiled causal chain: ${terminal.impactTier} via ${terminal.method} ${terminal.resourceFamily}`, 200)
  const severityRationale = clampText(`The ${terminal.impactTier} terminal on resource family ${terminal.resourceFamily} is reachable only through a ${hops.length}-hop capability chain; the paired control request is expected to be denied (401/403/404).`, 800)
  const impact = clampText(`A ${hops.length}-hop capability chain binding ${capCount} sealed capabilities unlocks ${terminal.method} ${terminal.resourceFamily}; the differential control on the same route fails with 401/403/404, demonstrating that the terminal lacks authorization enforcement.`, 1200)
  const remediation = clampText(`Enforce server-side authorization on the ${terminal.resourceFamily} route family: validate the acting persona's role and the terminal precondition; never accept chain-derived handles or capability bindings as proof of authorization.`, 1500)
  const recheckInstructions = clampText(`Replay the control step (${terminal.method} ${clampText(terminal.path, 120)}) with the base persona and confirm denial; then replay the hop chain and confirm the terminal no longer succeeds.`, 1000)
  const steps: ReplayStepDraft[] = [descriptorStepOf('control', 'control', control.source === 'observed' ? 'Differential control (observed)' : 'Differential control (synthesized)', control, terminal.resourceFamily)]
  for (let i = 0; i < hops.length; i += 1) {
    if (i === hops.length - 1 && readbacks.preMutation !== undefined) steps.push(descriptorStepOf('readback_pre', 'setup', `Pre-mutation readback (${readbacks.preMutation.source})`, readbacks.preMutation, terminal.resourceFamily))
    steps.push(hopStepOf(hops[i]!, { index: i, total: hops.length, tier: terminal.impactTier, family: terminal.resourceFamily }))
  }
  if (readbacks.postMutation !== undefined) steps.push(descriptorStepOf('readback_post', 'probe', `Post-mutation readback (${readbacks.postMutation.source})`, readbacks.postMutation, terminal.resourceFamily))
  const spec: CompiledReplaySpec = {
    version: 1, kind: 'http_chain', origin: terminal.origin, title, category: 'broken-access-control',
    cwe: mutating ? 'CWE-862' : 'CWE-200', severity: mutating ? 'high' : 'medium',
    severityRationale, impact, remediation, recheckInstructions, expectControlDenied: true, spaCatchallControl: false, steps,
  }
  const parsed = httpChainReplaySpecSchema.safeParse(spec)
  if (!parsed.success) throw onInvalidSpec(`Compiled replay draft failed Kovo's ReplaySpec validator (${parsed.error.issues.map(issue => `${issue.path.join('.')}: ${issue.message}`).join('; ')}).`)
  return spec
}

function collectRequestLiteralTokens(pathAndQuery: string, body: unknown, out: Set<string>): void {
  const qIdx = pathAndQuery.indexOf('?')
  const pathPart = qIdx >= 0 ? pathAndQuery.slice(0, qIdx) : pathAndQuery
  const queryPart = qIdx >= 0 ? pathAndQuery.slice(qIdx + 1) : ''
  for (const seg of pathPart.split('/')) {
    if (seg.length >= 4) {
      out.add(seg)
      try { const dec = decodeURIComponent(seg); if (dec.length >= 4) out.add(dec) } catch { /* ignore */ }
    }
  }
  if (queryPart) {
    for (const [, v] of new URLSearchParams(queryPart).entries()) if (v.length >= 4) out.add(v)
  }
  const walk = (node: unknown, depth: number): void => {
    if (depth > 4 || node === null || node === undefined) return
    if (typeof node === 'string') { const t = node.trim(); if (t.length >= 4) out.add(t); return }
    if (Array.isArray(node)) { for (let i = 0; i < Math.min(node.length, 16); i += 1) walk(node[i], depth + 1); return }
    if (typeof node === 'object') for (const v of Object.values(node as Record<string, unknown>)) walk(v, depth + 1)
  }
  walk(body, 0)
}

function substituteUrlExpr(origin: string, pathAndQuery: string, activeIds: ReadonlyMap<string, string>): { expr: string; substituted: boolean } {
  if (activeIds.size === 0) return { expr: JSON.stringify(`${origin}${pathAndQuery}`), substituted: false }
  const qIdx = pathAndQuery.indexOf('?')
  const rawPath = qIdx >= 0 ? pathAndQuery.slice(0, qIdx) : pathAndQuery
  const rawQuery = qIdx >= 0 ? pathAndQuery.slice(qIdx + 1) : ''
  const parts: Array<{ lit?: string; expr?: string }> = [{ lit: origin }]
  let substituted = false
  const segs = rawPath.split('/')
  for (let i = 0; i < segs.length; i += 1) {
    if (i > 0) parts.push({ lit: '/' })
    const seg = segs[i]!
    if (!seg) continue
    let dec = seg
    try { dec = decodeURIComponent(seg) } catch { /* ignore */ }
    const varName = activeIds.get(dec) ?? activeIds.get(seg)
    if (varName) { parts.push({ expr: `encodeURIComponent(${varName})` }); substituted = true }
    else parts.push({ lit: seg })
  }
  if (rawQuery) {
    parts.push({ lit: '?' })
    const entries = [...new URLSearchParams(rawQuery).entries()]
    entries.forEach(([k, v], idx) => {
      if (idx > 0) parts.push({ lit: '&' })
      const varName = activeIds.get(v)
      if (varName) { parts.push({ lit: `${encodeURIComponent(k)}=` }, { expr: `encodeURIComponent(${varName})` }); substituted = true }
      else parts.push({ lit: `${encodeURIComponent(k)}=${encodeURIComponent(v)}` })
    })
  }
  if (!substituted) return { expr: JSON.stringify(`${origin}${pathAndQuery}`), substituted: false }
  const tpl = parts.map(p => (p.expr !== undefined ? `\${${p.expr}}` : (p.lit ?? '').split('\\').join('\\\\').split('`').join('\\`').split('${').join('\\${'))).join('')
  return { expr: `\`${tpl}\``, substituted: true }
}

const SAFE_JS_PROP_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/

function substituteJsonExpr(node: unknown, activeIds: ReadonlyMap<string, string>): { expr: string; substituted: boolean } {
  if (typeof node === 'string') {
    const varName = activeIds.get(node.trim())
    return varName ? { expr: varName, substituted: true } : { expr: JSON.stringify(node), substituted: false }
  }
  if (node === null || typeof node !== 'object') return { expr: JSON.stringify(node), substituted: false }
  if (Array.isArray(node)) {
    let substituted = false
    const items = node.map(item => { const r = substituteJsonExpr(item, activeIds); if (r.substituted) substituted = true; return r.expr })
    return { expr: `[${items.join(', ')}]`, substituted }
  }
  let substituted = false
  const pairs = Object.entries(node as Record<string, unknown>).map(([k, v]) => {
    const r = substituteJsonExpr(v, activeIds)
    if (r.substituted) substituted = true
    return `${SAFE_JS_PROP_RE.test(k) ? k : JSON.stringify(k)}: ${r.expr}`
  })
  return { expr: `{ ${pairs.join(', ')} }`, substituted }
}

/** Synthesize a sealed-handle-only `kovo_verify` JavaScript snippet for the compiled chain. */
export function buildSnippet(params: {
  capsByHandle: ReadonlyMap<string, EmitCapInfo>
  hops: readonly EmitHopModel[]
  hopIdByExchange: ReadonlyMap<string, string>
  control: ControlDescriptor
  readbacks: { preMutation?: ReadbackDescriptor; postMutation?: ReadbackDescriptor }
  title: string
  raceConcurrency?: number
  readbackResponseJson?: unknown
}): string {
  const { capsByHandle, hops, hopIdByExchange, control, readbacks, title, raceConcurrency = 0, readbackResponseJson } = params
  const handleRef = (cap: EmitCapInfo): string => {
    const minterHop = cap.minterExchangeId !== undefined ? hopIdByExchange.get(cap.minterExchangeId) : undefined
    return cap.derivation !== undefined && minterHop !== undefined ? `${minterHop}_derived.${cap.derivation.kind === 'hash' ? 'handle' : 'derivedHandle'}` : JSON.stringify(cap.handle)
  }
  const httpLine = (id: string, request: ReplayRequestDescriptor, role: string, activeIds: ReadonlyMap<string, string>): string => {
    const opts = [`method: ${JSON.stringify(request.method)}`, ...(request.personaId !== undefined ? [`as: ${JSON.stringify(request.personaId)}`] : []), `role: ${JSON.stringify(role)}`]
    const url = substituteUrlExpr(request.origin, pathAndQueryOf(request.path, request.query), activeIds)
    return `const ${id} = await ctx.http(${url.expr}, { ${opts.join(', ')} })`
  }

  // Pre-compute created resource IDs from prerequisite POST 200/201 hops that appear in downstream hops/readbacks.
  const freshIdsByHop = new Map<string, Array<{ varName: string; value: string; jsPath: string }>>()
  let freshSeq = 0
  const assignedValues = new Set<string>()
  for (let i = 0; i < hops.length; i += 1) {
    const hop = hops[i]!
    if (hop.exchange.method !== 'POST' || (hop.exchange.status !== 200 && hop.exchange.status !== 201) || !hop.exchange.responseJson) continue
    const downstream = new Set<string>()
    for (let j = i + 1; j < hops.length; j += 1) collectRequestLiteralTokens(hops[j]!.request.pathAndQuery, hops[j]!.request.body, downstream)
    if (readbacks.preMutation) collectRequestLiteralTokens(pathAndQueryOf(readbacks.preMutation.request.path, readbacks.preMutation.request.query), readbacks.preMutation.request.body, downstream)
    if (readbacks.postMutation) collectRequestLiteralTokens(pathAndQueryOf(readbacks.postMutation.request.path, readbacks.postMutation.request.query), readbacks.postMutation.request.body, downstream)
    const found = extractCreatedResourceIds(hop.exchange.responseJson, downstream)
    const entries: Array<{ varName: string; value: string; jsPath: string }> = []
    for (const cand of found) {
      if (assignedValues.has(cand.value)) continue
      assignedValues.add(cand.value)
      entries.push({ varName: `freshId_${++freshSeq}`, value: cand.value, jsPath: cand.jsPath })
    }
    if (entries.length > 0) freshIdsByHop.set(hop.hopId, entries)
  }

  const lines: string[] = ['// Auto-compiled causal replay draft (defensive differential verification; sealed cap:* handles only).']
  lines.push(httpLine('control', control.request, 'control', new Map()))

  // Place preMutation baseline readback BEFORE mutations (unless its URL depends on a dynamically created freshId, in which case right before the terminal hop).
  const allFreshValues = new Set<string>(assignedValues)
  const preRbUsesFreshId = Boolean(readbacks.preMutation && [...allFreshValues].some(v => pathAndQueryOf(readbacks.preMutation!.request.path, readbacks.preMutation!.request.query).includes(v)))
  let emittedPreRb = false
  if (readbacks.preMutation !== undefined && !preRbUsesFreshId) {
    lines.push(httpLine('readback_pre', readbacks.preMutation.request, 'readback', new Map()))
    emittedPreRb = true
  }

  const activeIds = new Map<string, string>()
  for (let i = 0; i < hops.length; i += 1) {
    const hop = hops[i]!
    const isTerminal = i === hops.length - 1
    if (isTerminal && readbacks.preMutation !== undefined && !emittedPreRb) {
      lines.push(httpLine('readback_pre', readbacks.preMutation.request, 'readback', activeIds))
      emittedPreRb = true
    }
    if (hop.derivations.length > 0) {
      for (const derivation of hop.derivations) {
        const inputHandle = derivation.inputHandles[0] !== undefined ? capsByHandle.get(derivation.inputHandles[0])?.handle ?? derivation.inputHandles[0] : derivation.outputHandle
        const consumer = hops.find(h => h !== hop && h.consumed.some(entry => entry.cap.handle === derivation.outputHandle))
        const payload = consumer?.request.body !== undefined && typeof consumer.request.body !== 'string' ? JSON.stringify(consumer.request.body) : 'null'
        const inputRef = handleRef(capsByHandle.get(inputHandle) ?? { handle: inputHandle })
        lines.push(derivation.kind === 'hash' ? `const ${hop.hopId}_derived = await ctx.hash({ inputHandle: ${inputRef}, alg: 'sha256', encoding: 'hex' })` : `const ${hop.hopId}_derived = await ctx.hmac_sign({ secretHandle: ${inputRef}, payload: ${payload}, alg: 'sha256', encoding: 'hex' })`)
      }
      continue
    }
    const opts: string[] = [`method: ${JSON.stringify(hop.exchange.method)}`]
    const headers = Object.fromEntries(Object.entries(hop.request.headers).filter(([name, value]) => !FORBIDDEN_HEADER_NAME_RE.test(name) && !value.includes('{{')))
    const refs = hop.consumed
      .filter(entry => entry.cap.bindingLocation !== 'signing_key')
      .map(entry => ({ entry, ref: handleRef(entry.cap) }))
    const primary = refs.find(({ entry }) => entry.cap.bindingLocation !== undefined && AUTHORIZATION_HEADER_RE.test(entry.cap.bindingLocation!))
      ?? refs.find(({ ref }) => !ref.startsWith('"'))
      ?? refs.find(({ entry }) => entry.cap.bindingLocation === undefined)
      ?? null
    let capabilityOpt: string | null = null
    if (primary !== null) {
      const location = primary.entry.cap.bindingLocation
      if (location === undefined) capabilityOpt = `capability: { handle: ${primary.ref} }`
      else if (AUTHORIZATION_HEADER_RE.test(location)) capabilityOpt = `capability: { handle: ${primary.ref}, target: 'bearer' }`
      else if (JSON_PATH_RE.test(location)) capabilityOpt = `capability: { handle: ${primary.ref}, target: 'json', bodyField: ${JSON.stringify(JSON_PATH_RE.exec(location)![1]!)} }`
      else { capabilityOpt = `capability: { handle: ${primary.ref}, target: 'header', headerName: ${JSON.stringify(location)} }`; delete headers[location] }
    }
    if (Object.keys(headers).length > 0) opts.push(`headers: ${JSON.stringify(headers)}`)
    if (hop.request.body !== undefined) {
      if (typeof hop.request.body === 'string') {
        opts.push(`textBody: ${JSON.stringify(hop.request.body)}`)
      } else {
        const bodyRes = substituteJsonExpr(hop.request.body, activeIds)
        opts.push(`json: ${bodyRes.expr}`)
      }
    }
    if (capabilityOpt !== null) opts.push(capabilityOpt)
    if (hop.request.personaId !== undefined) opts.push(`as: ${JSON.stringify(hop.request.personaId)}`)
    opts.push(`role: 'probe'`)
    const urlRes = substituteUrlExpr(hop.exchange.origin, hop.request.pathAndQuery, activeIds)
    const isRaceTerminal = isTerminal && (raceConcurrency >= 2 || hop.exchange.isRaceBurst === true)
    if (isRaceTerminal) {
      const count = Math.max(2, Math.min(10, raceConcurrency >= 2 ? raceConcurrency : 4))
      lines.push(`const ${hop.hopId} = await ctx.race({ request: { url: ${urlRes.expr}, ${opts.join(', ')} }, concurrency: ${count} })`)
    } else {
      lines.push(`const ${hop.hopId} = await ctx.http(${urlRes.expr}, { ${opts.join(', ')} })`)
    }
    for (const f of freshIdsByHop.get(hop.hopId) ?? []) {
      const acc = `${hop.hopId}.${f.jsPath}`
      lines.push(`const ${f.varName} = (typeof ${acc} === 'string' && ${acc}.length >= 4 ? ${acc} : ${JSON.stringify(f.value)})`)
      activeIds.set(f.value, f.varName)
    }
  }
  if (readbacks.postMutation !== undefined) lines.push(httpLine('readback_post', readbacks.postMutation.request, 'readback', activeIds))
  const isEconRace = (raceConcurrency >= 2 || hops[hops.length - 1]?.exchange.isRaceBurst === true) && readbacks.preMutation !== undefined && readbacks.postMutation !== undefined
  if (isEconRace) {
    const equation = inferEconomicEquationFromJson(readbackResponseJson)
    lines.push(`return ctx.result({ title: ${JSON.stringify(title)}, oracleFamily: 'economic_conservation', oracleInput: { equation: ${JSON.stringify(equation)}, baselineReadbackExchangeId: readback_pre.exchangeId, finalReadbackExchangeId: readback_post.exchangeId } })`)
  } else {
    lines.push(`return ctx.result({ title: ${JSON.stringify(title)} })`)
  }
  return lines.join('\n')
}
