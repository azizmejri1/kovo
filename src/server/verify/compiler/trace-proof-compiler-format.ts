/**
 * Trace-proof compiler script formatting: `ctx.http` option/target rendering, control-arm lines, race
 * requests, async-await polling, and hop recording.
 * Split verbatim out of `src/server/trace-proof-compiler.ts` (the public facade).
 */
import { matchesNormalizedCtrlPath } from '../../composite-autodag.ts'
import { isAnonReplayPersona } from '../../core/auth/replay-sentinel-header.ts'
import { canonicalNonAuthQuery } from '../../v8-oracle-hydrate.ts'
import type { UniqueFreshRegistry } from '../script/trace-proof-unique-fresh.ts'
import {
  AUTH_QUERY_KEYS,
  exchangeOperationKey,
  getHeaderCI,
  INVALID_CONTROL_SIGNATURE,
  normOrigin,
  SIGNATURE_QUERY_KEYS,
  stepClaimedDelta,
  tryParseJson,
  UNIQUE_FRESH_IDENT_RE,
} from './trace-proof-compiler-constants.ts'
import { sanitizeControlHeaders } from './trace-proof-compiler-host.ts'
import { sameControlAccount } from './trace-proof-compiler-persona.ts'
import {
  appendEncodedKv,
  buildTemplate,
  hasDuplicateJsonKey,
  renderJsonBindings,
} from './trace-proof-compiler-sources.ts'
import type {
  BindingState,
  CompiledEdge,
  PrimaryCapSpec,
  RecordedRequestExchange,
  SealSpec,
  StepPlan,
  VarSpec,
} from './trace-proof-compiler-types.ts'

export const stepJsAccess = (jsAccess: string | undefined, stepVar: string): string =>
  jsAccess ? jsAccess.replace(/^ex\./, `${stepVar}.`) : 'undefined'
export function formatSealCall(
  s: SealSpec,
  stepVar: string,
  opts?: { assignOnly?: boolean; hopId?: string },
): string {
  const jsExpr = stepJsAccess(s.source.jsAccess, stepVar)
  const decl = opts?.assignOnly ? `${s.varName} =` : `const ${s.varName} =`
  const hopField = opts?.hopId ? [`hopId: ${JSON.stringify(opts.hopId)}`] : []
  if (s.source.kind === 'jsonUrlQuery') {
    const paramLit = JSON.stringify(s.source.paramName!),
      rawVar = `_u_${s.varName}`,
      valVar = `_v_${s.varName}`
    const extract = s.source.fromHash
      ? `(() => { try { return new URLSearchParams(new URL(${rawVar}, "http://kovo-local.invalid").hash.slice(1)).get(${paramLit}) ?? "" } catch { return "" } })()`
      : `(() => { try { return new URL(${rawVar}, "http://kovo-local.invalid").searchParams.get(${paramLit}) ?? "" } catch { return "" } })()`
    const f = [
      `slot: ${JSON.stringify(s.slot)}`,
      `value: ${valVar}`,
      `kind: ${JSON.stringify(s.kind)}`,
      ...hopField,
    ]
    if (s.defaultHeaderName) f.push(`defaultHeaderName: ${JSON.stringify(s.defaultHeaderName)}`)
    if (s.defaultCookieName) f.push(`defaultCookieName: ${JSON.stringify(s.defaultCookieName)}`)
    return [
      `if (${stepVar}.status < 200 || ${stepVar}.status >= 300) throw new Error(${JSON.stringify(`Cannot seal ${s.source.selector}: ${stepVar} returned HTTP `)} + ${stepVar}.status)`,
      `  const ${rawVar} = typeof ${jsExpr} === "string" ? ${jsExpr}.trim() : ""`,
      `  const ${valVar} = ${rawVar} && !/^\\[redacted/i.test(${rawVar}) ? ${extract} : ""`,
      `  if (!${valVar} || ${valVar}.toLowerCase().includes("[redacted")) throw new Error(${JSON.stringify(`Cannot seal query param "${s.source.paramName!}" from ${s.source.selector}: missing or redacted`)})`,
      `  ${decl} await ch.seal(${stepVar}, { ${f.join(', ')} })`,
    ].join('\n')
  }
  const sel =
    s.source.kind === 'jsonPath'
      ? `jsonPath: ${JSON.stringify(s.source.selector)}`
      : s.source.kind === 'setCookie'
        ? `setCookie: ${JSON.stringify(s.source.cookieName!)}`
        : s.source.kind === 'locationQuery'
          ? `locationQuery: ${JSON.stringify(s.source.paramName!)}`
          : `header: ${JSON.stringify(s.source.headerName!)}`
  const f = [`slot: ${JSON.stringify(s.slot)}`, sel, `kind: ${JSON.stringify(s.kind)}`, ...hopField]
  if (s.defaultHeaderName) f.push(`defaultHeaderName: ${JSON.stringify(s.defaultHeaderName)}`)
  if (s.defaultCookieName && s.source.kind !== 'setCookie')
    f.push(`defaultCookieName: ${JSON.stringify(s.defaultCookieName)}`)
  return `${decl} await ch.seal(${stepVar}, { ${f.join(', ')} })`
}
export const formatTarget = (
  origin: string,
  pathExpr: string,
  runOrigin?: string,
  asPathObj = false,
): string =>
  origin.trim() && (!runOrigin || origin.trim() !== runOrigin.trim())
    ? `{ origin: ${JSON.stringify(origin.trim())}, path: ${pathExpr} }`
    : asPathObj
      ? `{ path: ${pathExpr} }`
      : pathExpr
export function formatHttpOpts(o: {
  hopId?: string | undefined
  method: string
  persona?: string | undefined
  headersExpr?: string | undefined
  bodyExpr?: string | undefined
  followRedirectsFalse?: boolean | undefined
  capability?: PrimaryCapSpec | undefined
  arm?: 'control' | undefined
  role?: 'control' | 'setup' | 'probe' | undefined
  session?: string | undefined
  entityIdExpr?: string | undefined
  claimedDelta?: string | undefined
}): string {
  const f: string[] = []
  if (o.hopId) f.push(`hopId: ${JSON.stringify(o.hopId)}`)
  f.push(`method: ${JSON.stringify(o.method.toUpperCase())}`)
  if (o.persona) f.push(`as: ${JSON.stringify(o.persona)}`)
  if (o.capability) {
    const c = [`handle: ${o.capability.capVar}`, `target: ${JSON.stringify(o.capability.target)}`]
    if (o.capability.headerName) c.push(`headerName: ${JSON.stringify(o.capability.headerName)}`)
    if (o.capability.cookieName) c.push(`cookieName: ${JSON.stringify(o.capability.cookieName)}`)
    if (o.capability.queryParam) c.push(`queryParam: ${JSON.stringify(o.capability.queryParam)}`)
    f.push(`capability: { ${c.join(', ')} }`)
  }
  if (o.headersExpr) f.push(`headers: ${o.headersExpr}`)
  if (o.bodyExpr) f.push(`body: ${o.bodyExpr}`)
  if (o.followRedirectsFalse) f.push('followRedirects: false')
  if (o.arm) f.push(`arm: ${JSON.stringify(o.arm)}`)
  if (o.role) f.push(`role: ${JSON.stringify(o.role)}`)
  if (o.session) f.push(`session: ${JSON.stringify(o.session)}`)
  if (o.entityIdExpr) f.push(`entityId: ${o.entityIdExpr}`)
  if (o.claimedDelta) f.push(`claimedDelta: ${JSON.stringify(o.claimedDelta)}`)
  return `{ ${f.join(', ')} }`
}
export function matchesControlTarget(
  ctrlEx: RecordedRequestExchange,
  refEx: RecordedRequestExchange,
  allowNormalizedPath = false,
): boolean {
  const co = normOrigin(ctrlEx.origin),
    ro = normOrigin(refEx.origin)
  if (co && ro && co !== ro) return false
  if (exchangeOperationKey(ctrlEx) !== exchangeOperationKey(refEx)) {
    if (
      !allowNormalizedPath ||
      exchangeOperationKey(ctrlEx, '/') !== exchangeOperationKey(refEx, '/') ||
      !matchesNormalizedCtrlPath(ctrlEx.pathAndQuery, refEx.pathAndQuery)
    )
      return false
  }
  return canonicalNonAuthQuery(ctrlEx.pathAndQuery) === canonicalNonAuthQuery(refEx.pathAndQuery)
}
export function sanitizeControlPath(rawPq: string): string {
  const pq = rawPq?.startsWith('/') ? rawPq : `/${rawPq ?? ''}`,
    qIdx = pq.indexOf('?')
  if (qIdx < 0) return pq
  const base = pq.slice(0, qIdx) || '/'
  const hashIdx = pq.indexOf('#', qIdx + 1)
  const rawQuery = hashIdx >= 0 ? pq.slice(qIdx + 1, hashIdx) : pq.slice(qIdx + 1)
  const kept: Array<[string, string]> = []
  for (const [k, v] of new URLSearchParams(rawQuery).entries()) {
    const lk = k.trim().toLowerCase()
    if (SIGNATURE_QUERY_KEYS.has(lk)) kept.push([k, INVALID_CONTROL_SIGNATURE])
    else if (!AUTH_QUERY_KEYS.has(lk)) kept.push([k, v])
  }
  return kept.length ? `${base}?${new URLSearchParams(kept).toString()}` : base
}
export function formatEdgeLine(e: CompiledEdge, plans: readonly StepPlan[]): string {
  const fromHopId = JSON.stringify(plans[e.fromStepIdx]!.hopId),
    toHopId = JSON.stringify(plans[e.toStepIdx]!.hopId)
  if (e.kind === 'state_transition_binding')
    return `  ch.stateTransition({ fromHopId: ${fromHopId}, toHopId: ${toHopId}, entityId: ${e.entityExpr}, ablationExchange: ctrl })`
  return e.capVar
    ? `  ch.edge({ kind: "value_binding", fromHopId: ${fromHopId}, toHopId: ${toHopId}, capabilityHandle: ${e.capVar} })`
    : `  ch.edge({ kind: "value_binding", fromHopId: ${fromHopId}, toHopId: ${toHopId}, valueDigest: await _sha256(${e.digestVar}) })`
}
export function formatRaceCall(
  p: StepPlan,
  concurrency: number,
  hasDynPreRb: boolean,
  runOrigin?: string,
  resolvedPersona?: string,
): string {
  const reqFields: string[] = [],
    orig = p.exchange.origin.trim()
  if (orig && (!runOrigin || orig !== runOrigin.trim()))
    reqFields.push(`origin: ${JSON.stringify(orig)}`)
  reqFields.push(
    `path: ${p.pathExpr}`,
    `method: ${JSON.stringify((p.exchange.method || 'POST').toUpperCase())}`,
  )
  const persona = !p.omitPersona ? (resolvedPersona ?? p.exchange.persona?.trim()) : undefined
  if (persona) reqFields.push(`as: ${JSON.stringify(persona)}`)
  if (p.primaryCapability) {
    const c = [
      `handle: ${p.primaryCapability.capVar}`,
      `target: ${JSON.stringify(p.primaryCapability.target)}`,
    ]
    if (p.primaryCapability.headerName)
      c.push(`headerName: ${JSON.stringify(p.primaryCapability.headerName)}`)
    if (p.primaryCapability.cookieName)
      c.push(`cookieName: ${JSON.stringify(p.primaryCapability.cookieName)}`)
    if (p.primaryCapability.queryParam)
      c.push(`queryParam: ${JSON.stringify(p.primaryCapability.queryParam)}`)
    reqFields.push(`capability: { ${c.join(', ')} }`)
  }
  if (p.headersExpr) reqFields.push(`headers: ${p.headersExpr}`)
  if (p.bodyExpr) reqFields.push(`body: ${p.bodyExpr}`)
  if (p.forceNoFollowRedirects) reqFields.push('followRedirects: false')
  const raceFields = [
    `hopId: ${JSON.stringify(p.hopId)}`,
    `request: { ${reqFields.join(', ')} }`,
    `concurrency: ${concurrency}`,
    ...(p.entityIdExpr ? [`entityId: ${p.entityIdExpr}`] : []),
    ...(hasDynPreRb ? ['baseline: preRb'] : []),
    `claimedDelta: ${JSON.stringify(stepClaimedDelta(p))}`,
  ]
  return `ch.race({ ${raceFields.join(', ')} })`
}
export function formatAsyncAwaitLine(
  stepVar: string,
  pollPlan: StepPlan,
  attackerPersona: string | undefined,
  runOrigin?: string,
): string {
  const pollReqFields: string[] = []
  const pollOrig = pollPlan.exchange.origin.trim()
  if (pollOrig && (!runOrigin || pollOrig !== runOrigin.trim()))
    pollReqFields.push(`origin: ${JSON.stringify(pollOrig)}`)
  pollReqFields.push(
    `path: ${pollPlan.pathExpr}`,
    `method: ${JSON.stringify((pollPlan.exchange.method || 'GET').toUpperCase())}`,
  )
  const pollPersona = !pollPlan.omitPersona
    ? pollPlan.exchange.persona?.trim() || attackerPersona
    : undefined
  if (pollPersona) pollReqFields.push(`as: ${JSON.stringify(pollPersona)}`)
  if (pollPlan.primaryCapability) {
    const c = [
      `handle: ${pollPlan.primaryCapability.capVar}`,
      `target: ${JSON.stringify(pollPlan.primaryCapability.target)}`,
    ]
    if (pollPlan.primaryCapability.headerName)
      c.push(`headerName: ${JSON.stringify(pollPlan.primaryCapability.headerName)}`)
    if (pollPlan.primaryCapability.cookieName)
      c.push(`cookieName: ${JSON.stringify(pollPlan.primaryCapability.cookieName)}`)
    if (pollPlan.primaryCapability.queryParam)
      c.push(`queryParam: ${JSON.stringify(pollPlan.primaryCapability.queryParam)}`)
    pollReqFields.push(`capability: { ${c.join(', ')} }`)
  }
  if (pollPlan.headersExpr) pollReqFields.push(`headers: ${pollPlan.headersExpr}`)
  pollReqFields.push('role: "setup"')
  const pollPredFields: string[] = [`status: ${pollPlan.exchange.status}`]
  const pollJson =
    pollPlan.exchange.responseJson !== undefined
      ? pollPlan.exchange.responseJson
      : tryParseJson(pollPlan.exchange.responseBody)
  if (pollJson && typeof pollJson === 'object' && !Array.isArray(pollJson)) {
    const rec = pollJson as Record<string, unknown>
    for (const field of ['status', 'state'] as const) {
      const v = rec[field]
      if (typeof v === 'string' && v.trim() && v.trim().length <= 32) {
        pollPredFields.push(
          `jsonPath: ${JSON.stringify(`$.${field}`)}`,
          `equals: ${JSON.stringify(v.trim())}`,
        )
        break
      }
    }
  }
  return `  if (${stepVar}.status === 202) await ctx.await_async({ pollRequest: { ${pollReqFields.join(', ')} }, matchPredicate: { ${pollPredFields.join(', ')} }, triggerExchangeId: ${stepVar}.exchangeId })`
}
export const formatFreshIdDecl = (f: VarSpec, stepVar: string, assignOnly = false): string => {
  const acc = stepJsAccess(f.source.jsAccess, stepVar),
    fb = JSON.stringify(f.source.value)
  return `  ${assignOnly ? `${f.varName} =` : `const ${f.varName} =`} (typeof ${acc} === "string" && ${acc}.trim().length > 0 ? ${acc}.trim() : typeof ${acc} === "number" && Number.isFinite(${acc}) ? String(${acc}) : ${fb})`
}
function substitutePathWithMap(
  rawPq: string,
  subMap: ReadonlyMap<string, string>,
): { expr: string; substituted: boolean } {
  if (subMap.size === 0) return { expr: JSON.stringify(rawPq), substituted: false }
  const qIdx = rawPq.indexOf('?'),
    rawPath = qIdx >= 0 ? rawPq.slice(0, qIdx) : rawPq,
    rawQuery = qIdx >= 0 ? rawPq.slice(qIdx + 1) : ''
  const parts: Array<{ lit?: string; expr?: string }> = []
  let substituted = false
  rawPath.split('/').forEach((seg, idx) => {
    if (idx > 0) parts.push({ lit: '/' })
    if (!seg) return
    let dec = seg
    try {
      dec = decodeURIComponent(seg)
    } catch {
      /* raw */
    }
    const v = subMap.get(dec) ?? subMap.get(seg)
    if (v) {
      parts.push({ expr: `encodeURIComponent(String(${v}))` })
      substituted = true
    } else parts.push({ lit: seg })
  })
  if (rawQuery) {
    const kept: Array<{ k: string; expr?: string; raw?: string }> = []
    for (const [k, val] of new URLSearchParams(rawQuery).entries()) {
      const v = subMap.get(val)
      if (v) {
        kept.push({ k, expr: `encodeURIComponent(String(${v}))` })
        substituted = true
      } else kept.push({ k, raw: val })
    }
    if (kept.length) {
      parts.push({ lit: '?' })
      appendEncodedKv(parts, kept)
    }
  }
  return substituted
    ? { expr: buildTemplate(parts), substituted: true }
    : { expr: JSON.stringify(rawPq), substituted: false }
}
export function formatControlLine(params: {
  effectiveControl: RecordedRequestExchange | undefined
  terminalEx: RecordedRequestExchange
  termPlan: StepPlan
  ctrlUsesDyn: boolean
  attackerPersona: string | undefined
  runOrigin: string | undefined
  collectionSubMap?: ReadonlyMap<string, string>
  uniqueFresh?: UniqueFreshRegistry
  assignOnly?: boolean
  indent?: string
  /** Audit #8 D1: an owner-setup chain keeps an observed ANON denied control anonymous (never re-bound to the attacker). */
  keepAnonDeniedControl?: boolean
}): string {
  const {
    effectiveControl,
    terminalEx,
    termPlan,
    ctrlUsesDyn,
    attackerPersona,
    runOrigin,
    collectionSubMap,
    uniqueFresh,
    assignOnly = false,
    indent = '  ',
    keepAnonDeniedControl = false,
  } = params
  const srcEx = effectiveControl ?? terminalEx
  const cHasDupJson = srcEx.requestJson === undefined && hasDuplicateJsonKey(srcEx.requestBody)
  const cBodyJson =
    srcEx.requestJson !== undefined
      ? srcEx.requestJson
      : cHasDupJson
        ? undefined
        : tryParseJson(srcEx.requestBody)
  const mergeMaps = (
    ...maps: Array<ReadonlyMap<string, string> | undefined>
  ): Map<string, string> | undefined => {
    const m = new Map<string, string>()
    for (const x of maps) for (const [k, v] of x ?? []) m.set(k, v)
    return m.size > 0 ? m : undefined
  }
  // C7-B: control path/query keep the terminal's fresh identifiers; control bodies get their own distinct fresh values.
  const subMap = mergeMaps(collectionSubMap, uniqueFresh?.substitutionMap()),
    bodyMap = mergeMaps(collectionSubMap, uniqueFresh?.substitutionMap(true))
  let cBody: string | undefined
  // Audit #8 D7: a control replaying the terminal's dynamic body still gets its own fresh unique identifiers (else the
  // control's create consumes the probe's fresh email/slug and the probe answers a duplicate 4xx).
  if (!effectiveControl && ctrlUsesDyn)
    cBody = swapToControlFreshVars(termPlan.bodyExpr, uniqueFresh)
  else if (cBodyJson !== undefined) {
    cBody = bodyMap
      ? renderJsonBindings(cBodyJson, '', leaf => bodyMap.get(leaf.trim()))
      : JSON.stringify(cBodyJson)
  } else if (
    srcEx.requestBody &&
    bodyMap &&
    (getHeaderCI(srcEx.requestHeaders, 'content-type') ?? '')
      .toLowerCase()
      .includes('application/x-www-form-urlencoded')
  ) {
    const fp: Array<{ lit?: string; expr?: string }> = []
    appendEncodedKv(
      fp,
      [...new URLSearchParams(srcEx.requestBody).entries()].map(([k, v]) => {
        const e = bodyMap.get(v.trim())
        return e ? { k, expr: `encodeURIComponent(${e})` } : { k, raw: v }
      }),
    )
    cBody = buildTemplate(fp)
  } else if (srcEx.requestBody) cBody = JSON.stringify(srcEx.requestBody)
  const rawCtrlPath = effectiveControl
    ? srcEx.pathAndQuery || '/'
    : sanitizeControlPath(srcEx.pathAndQuery || '/')
  const cPath =
    !effectiveControl && ctrlUsesDyn
      ? termPlan.pathExpr
      : subMap
        ? substitutePathWithMap(rawCtrlPath, subMap).expr
        : JSON.stringify(rawCtrlPath)
  const rawCtrlPersona = effectiveControl ? effectiveControl.persona?.trim() : undefined
  const anonDeniedCtrl =
    keepAnonDeniedControl &&
    (!effectiveControl ||
      (isAnonReplayPersona(rawCtrlPersona) && [401, 403, 404].includes(effectiveControl.status)))
  const ctrlPersona = anonDeniedCtrl
    ? undefined
    : rawCtrlPersona && sameControlAccount(rawCtrlPersona, attackerPersona)
      ? rawCtrlPersona
      : (attackerPersona ?? rawCtrlPersona)
  const lhs = assignOnly ? 'ctrl =' : 'const ctrl ='
  const target = formatTarget(srcEx.origin, cPath, runOrigin),
    headersExpr = sanitizeControlHeaders(srcEx.requestHeaders),
    method = srcEx.method || 'GET'
  // Audit #10 D1: an anonymous control must reach the wire credential-less. `ch.control(target, opts)` always binds a
  // session jar (SDK default `ctrl_<chainId>`), which the kernel reads as a credentialed control, so every 1-hop anon
  // differential was unconfirmable. Send the anon control unbound via `ctx.http_send` (control arm, no session, no
  // `as:`) and register the returned exchange by reference; persona controls keep their isolated `ctrl_clean` jar.
  if (isAnonReplayPersona(ctrlPersona)) {
    return `${indent}${lhs} await ctx.http_send(${target}, ${formatHttpOpts({ method, headersExpr, bodyExpr: cBody, arm: 'control', role: 'control' })}); ch.control(ctrl)`
  }
  return `${indent}${lhs} await ch.control(${target}, ${formatHttpOpts({ method, persona: ctrlPersona, headersExpr, bodyExpr: cBody, session: 'ctrl_clean' })})`
}
/** Rewrite probe-arm unique-fresh variable references (`uniq_N`) in a compiled expression to their control-arm twins. */
function swapToControlFreshVars(
  expr: string | undefined,
  uniqueFresh: UniqueFreshRegistry | undefined,
): string | undefined {
  if (!expr || !uniqueFresh?.size) return expr
  const ctrlMap = uniqueFresh.substitutionMap(true),
    probeToCtrl = new Map<string, string>()
  for (const [value, probeVar] of uniqueFresh.substitutionMap()) {
    const ctrlVar = ctrlMap.get(value)
    if (ctrlVar) probeToCtrl.set(probeVar, ctrlVar)
  }
  return expr.replace(UNIQUE_FRESH_IDENT_RE, ident => probeToCtrl.get(ident) ?? ident)
}
export function formatRaceReqObj(
  p: StepPlan,
  runOrigin?: string,
  resolvedPersona?: string,
): string {
  const reqFields: string[] = [],
    orig = p.exchange.origin.trim()
  if (orig && (!runOrigin || orig !== runOrigin.trim()))
    reqFields.push(`origin: ${JSON.stringify(orig)}`)
  reqFields.push(
    `path: ${p.pathExpr}`,
    `method: ${JSON.stringify((p.exchange.method || 'POST').toUpperCase())}`,
  )
  const persona = !p.omitPersona ? (resolvedPersona ?? p.exchange.persona?.trim()) : undefined
  if (persona) reqFields.push(`as: ${JSON.stringify(persona)}`)
  if (p.primaryCapability) {
    const c = [
      `handle: ${p.primaryCapability.capVar}`,
      `target: ${JSON.stringify(p.primaryCapability.target)}`,
    ]
    if (p.primaryCapability.headerName)
      c.push(`headerName: ${JSON.stringify(p.primaryCapability.headerName)}`)
    if (p.primaryCapability.cookieName)
      c.push(`cookieName: ${JSON.stringify(p.primaryCapability.cookieName)}`)
    if (p.primaryCapability.queryParam)
      c.push(`queryParam: ${JSON.stringify(p.primaryCapability.queryParam)}`)
    reqFields.push(`capability: { ${c.join(', ')} }`)
  }
  if (p.headersExpr) reqFields.push(`headers: ${p.headersExpr}`)
  if (p.bodyExpr) reqFields.push(`body: ${p.bodyExpr}`)
  if (p.forceNoFollowRedirects) reqFields.push('followRedirects: false')
  return `{ ${reqFields.join(', ')} }`
}
export function formatRecordHopLine(
  p: StepPlan,
  st: BindingState,
  stepIdx: number,
  isRaceStep: boolean,
): string {
  const stepVar = `step_${p.stepNumber}`
  const orig = p.exchange.origin.trim()
  const tgtFields = [
    ...(orig ? [`origin: ${JSON.stringify(orig)}`] : []),
    `method: ${JSON.stringify((p.exchange.method || 'GET').toUpperCase())}`,
    `pathAndQuery: ${p.pathExpr}`,
  ]
  const consumedCaps = [
    ...new Set([
      ...(p.primaryCapability ? [p.primaryCapability.capVar] : []),
      ...(p.signedUrlCapVar ? [p.signedUrlCapVar] : []),
      ...st.edges
        .filter(
          (e): e is Extract<CompiledEdge, { kind: 'value_binding' }> =>
            e.toStepIdx === stepIdx && e.kind === 'value_binding' && Boolean(e.capVar),
        )
        .map(e => e.capVar!),
    ]),
  ]
  const producedCaps = p.seals.map(s => s.varName)
  const fields = [
    `hopId: ${JSON.stringify(p.hopId)}`,
    `target: { ${tgtFields.join(', ')} }`,
    `exchangeIds: ${isRaceStep ? `(${stepVar}.results ?? []).map(r => r.exchangeId)` : `[${stepVar}.exchangeId]`}`,
    `claimedDelta: ${JSON.stringify(stepClaimedDelta(p))}`,
    ...(p.entityIdExpr ? [`entityId: ${p.entityIdExpr}`] : []),
    ...(consumedCaps.length ? [`consumedCapabilities: [${consumedCaps.join(', ')}]`] : []),
    ...(producedCaps.length ? [`producedCapabilities: [${producedCaps.join(', ')}]`] : []),
  ]
  return `  ch.recordHop({ ${fields.join(', ')} })`
}
export const formatPlanHttpOpts = (
  p: StepPlan,
  fallbackPersona?: string,
  stepMeta?: { hopId: string; claimedDelta: string },
  role?: 'control' | 'setup' | 'probe',
  explicitPersona?: string,
): string =>
  formatHttpOpts({
    ...(stepMeta ?? {}),
    method: p.exchange.method || 'GET',
    persona: p.omitPersona
      ? undefined
      : (explicitPersona ?? (p.exchange.persona?.trim() || fallbackPersona)),
    headersExpr: p.headersExpr,
    bodyExpr: p.bodyExpr,
    followRedirectsFalse: p.forceNoFollowRedirects,
    capability: p.primaryCapability,
    ...(role ? { role } : {}),
    entityIdExpr: p.entityIdExpr,
  })
