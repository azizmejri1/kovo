/**
 * Trace-proof compiler binding: seals, variables, fresh IDs, compiled edges, and the per-step template
 * binding pass (`bindStepPlan`).
 * Split verbatim out of `src/server/trace-proof-compiler.ts` (the public facade). Non-REST entity slots
 * nested inside structured carriers (tRPC `?input=` / GraphQL GET queries, GraphQL inline args,
 * multipart and raw GraphQL bodies) resolve through `resolveEntitySlots` + `compileVariant`.
 */
import { resolveEntitySlots } from '../../protocol/entity-slot.ts'
import {
  compileVariant,
  decodeTemplate,
  type WireOperationInput,
} from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { isCreateShapedExchange } from '../script/trace-proof-unique-fresh.ts'
import {
  EMAIL_VAL_RE,
  getHeaderCI,
  ID_KEY_RE,
  tryParseJson,
  UNIQUE_KEY_RE,
} from './trace-proof-compiler-constants.ts'
import { bindRequestHeaders, isOpaque } from './trace-proof-compiler-host.ts'
import {
  appendEncodedKv,
  buildTemplate,
  canSealSource,
  detectUniqueFields,
  hasDuplicateJsonKey,
  isPlainNonSecretSlug,
  isSignedUrlSource,
  isVerifiableBindingDigest,
  renderJsonBindings,
  requestEchoesValue,
} from './trace-proof-compiler-sources.ts'
import type {
  BindingState,
  CollectionFreshIdPlan,
  CompiledEdge,
  ExtractedSource,
  SealKind,
  SealSpec,
  StepPlan,
  VarSpec,
} from './trace-proof-compiler-types.ts'

export function getOrCreateSeal(
  st: BindingState,
  source: ExtractedSource,
  kind: SealKind,
  extra?: { defaultHeaderName?: string; defaultCookieName?: string },
): SealSpec {
  const key = `${source.stepIdx}|${source.kind}|${source.selector}|${kind}`,
    hit = st.sealMap.get(key)
  if (hit) return hit
  const s: SealSpec = {
    varName: `cap_${++st.sealN}`,
    slot: `cap_${st.sealN}`,
    source,
    kind,
    ...extra,
  }
  st.sealMap.set(key, s)
  st.plans[source.stepIdx]!.seals.push(s)
  if (!st.sealedValues.has(source.value)) st.sealedValues.set(source.value, source.stepIdx)
  if (source.kind === 'locationQuery') st.plans[source.stepIdx]!.forceNoFollowRedirects = true
  return s
}
function getOrCreateVar(st: BindingState, source: ExtractedSource): VarSpec {
  const key = `${source.stepIdx}|${source.kind}|${source.selector}`,
    hit = st.varMap.get(key)
  if (hit) return hit
  const v: VarSpec = { varName: `v_${++st.varN}`, source }
  st.varMap.set(key, v)
  st.plans[source.stepIdx]!.vars.push(v)
  return v
}
function getOrCreateFreshId(st: BindingState, source: ExtractedSource): VarSpec {
  const key = `${source.stepIdx}|${source.kind}|${source.selector}`,
    hit = st.freshIdMap.get(key)
  if (hit) return hit
  const v: VarSpec = { varName: `freshId_${++st.freshIdN}`, source }
  st.freshIdMap.set(key, v)
  st.plans[source.stepIdx]!.freshIds.push(v)
  return v
}
export function addCompiledEdge(st: BindingState, edge: CompiledEdge): void {
  if (
    edge.fromStepIdx < 0 ||
    edge.toStepIdx >= st.plans.length ||
    edge.fromStepIdx === edge.toStepIdx
  )
    return
  const key = `${edge.fromStepIdx}->${edge.toStepIdx}:${edge.kind}`,
    idx = st.edgeKeys.get(key)
  if (idx !== undefined) {
    const prev = st.edges[idx]!
    if (
      edge.kind === 'value_binding' &&
      edge.capVar &&
      prev.kind === 'value_binding' &&
      !prev.capVar
    )
      st.edges[idx] = edge
    return
  }
  st.edgeKeys.set(key, st.edges.length)
  st.edges.push(edge)
}
function bindFreshIdValue(
  st: BindingState,
  plan: StepPlan,
  src: ExtractedSource,
  toStepIdx: number,
  target: string,
  encode: boolean,
): string {
  const toStep = toStepIdx + 1
  plan.usesDynamicUrlOrBody = true
  plan.dynamicDepSteps.add(src.stepIdx)
  const f = getOrCreateFreshId(st, src)
  st.plans[src.stepIdx]!.boundVars.add(f.varName)
  plan.boundVars.add(f.varName)
  if (
    isVerifiableBindingDigest(src.value) &&
    !requestEchoesValue(st.plans[src.stepIdx]!.exchange, src.value)
  ) {
    st.needsSha256 = true
    addCompiledEdge(st, {
      kind: 'value_binding',
      fromStepIdx: src.stepIdx,
      toStepIdx,
      digestVar: f.varName,
    })
  }
  st.inferredBindings.push({
    fromStep: src.stepIdx + 1,
    toStep,
    kind: 'var',
    selector: src.selector,
    target,
  })
  return encode ? `encodeURIComponent(String(${f.varName}))` : f.varName
}
function bindCollectionFreshIdValue(
  st: BindingState,
  plan: StepPlan,
  cb: CollectionFreshIdPlan,
  toStepIdx: number,
  target: string,
  encode: boolean,
): string {
  const toStep = toStepIdx + 1
  cb.used = true
  plan.usesDynamicUrlOrBody = true
  plan.boundVars.add(cb.varName)
  plan.collectionFreshVars.add(cb.varName)
  plan.entityIdExpr ??= `String(${cb.varName})`
  if (cb.listStepIdx !== undefined && cb.listStepIdx < toStepIdx) {
    plan.dynamicDepSteps.add(cb.listStepIdx)
    st.plans[cb.listStepIdx]!.boundVars.add(cb.varName)
    if (
      isVerifiableBindingDigest(cb.origId) &&
      !requestEchoesValue(st.plans[cb.listStepIdx]!.exchange, cb.origId)
    ) {
      st.needsSha256 = true
      addCompiledEdge(st, {
        kind: 'value_binding',
        fromStepIdx: cb.listStepIdx,
        toStepIdx,
        digestVar: cb.varName,
      })
    }
  }
  const sel = cb.listMatch
    ? `${cb.listMatch.arrayJsPath}[*].${cb.listMatch.idKey}`
    : `collection:${cb.collectionPath}`
  st.inferredBindings.push({
    fromStep: Math.max(1, (cb.listStepIdx ?? cb.afterStepIdx) + 1),
    toStep,
    kind: 'var',
    selector: sel,
    target,
  })
  return encode ? `encodeURIComponent(String(${cb.varName}))` : cb.varName
}
function bindLeafValue(
  st: BindingState,
  plan: StepPlan,
  src: ExtractedSource,
  toStepIdx: number,
  target: string,
  encode: boolean,
): string | undefined {
  const toStep = toStepIdx + 1
  plan.usesDynamicUrlOrBody = true
  plan.dynamicDepSteps.add(src.stepIdx)
  if (canSealSource(src, st.blocked) && !isPlainNonSecretSlug(src)) {
    const signedUrl = isSignedUrlSource(src)
    const s = getOrCreateSeal(st, src, signedUrl ? 'signed_url' : 'generic_secret')
    addCompiledEdge(st, {
      kind: 'value_binding',
      fromStepIdx: src.stepIdx,
      toStepIdx,
      capVar: s.varName,
    })
    plan.hasSealedUrlOrBodyDep = true
    plan.boundVars.add(s.varName)
    st.inferredBindings.push({
      fromStep: src.stepIdx + 1,
      toStep,
      kind: 'seal',
      selector: src.selector,
      target,
    })
    return s.varName
  }
  if (src.kind === 'jsonPath') {
    const v = getOrCreateVar(st, src)
    plan.boundVars.add(v.varName)
    if (!requestEchoesValue(st.plans[src.stepIdx]!.exchange, src.value)) {
      st.needsSha256 = true
      addCompiledEdge(st, {
        kind: 'value_binding',
        fromStepIdx: src.stepIdx,
        toStepIdx,
        digestVar: v.varName,
      })
    }
    st.inferredBindings.push({
      fromStep: src.stepIdx + 1,
      toStep,
      kind: 'var',
      selector: src.selector,
      target,
    })
    return encode ? `encodeURIComponent(String(${v.varName}))` : v.varName
  }
  return undefined
}
/** C7-B: bind a client-chosen unique identifier to its fresh per-attempt variable (registered only on create-shaped steps). */
function bindUniqueFreshValue(
  st: BindingState,
  plan: StepPlan,
  value: string,
  key: string | undefined,
  registerOnCreate: boolean,
  encode: boolean,
): string | undefined {
  const t = value.trim()
  let uf = st.uniqueFresh.get(t)
  if (
    !uf &&
    registerOnCreate &&
    key !== undefined &&
    t.length >= 3 &&
    !st.blocked.has(t.toLowerCase()) &&
    (UNIQUE_KEY_RE.test(key) || EMAIL_VAL_RE.test(t))
  )
    uf = st.uniqueFresh.register(t)
  if (!uf) return undefined
  plan.boundVars.add(uf.varName)
  return encode ? `encodeURIComponent(${uf.varName})` : uf.varName
}
function makeStepLookups(
  st: BindingState,
  toStepIdx: number,
  maxProdIdx: number,
  skipCollectionFresh: boolean,
) {
  const lookup = (val: string, allowShort = false): ExtractedSource | undefined => {
    const t = val.trim(),
      h = st.valueIndex.get(t) ?? (allowShort ? st.shortValueIndex.get(t) : undefined)
    return h && h.stepIdx < maxProdIdx ? h : undefined
  }
  const lookupFresh = (val: string): ExtractedSource | undefined => {
    const h = st.freshIdIndex.get(val.trim())
    return h && h.stepIdx < maxProdIdx ? h : undefined
  }
  const lookupCollFresh = (val: string): CollectionFreshIdPlan | undefined => {
    if (skipCollectionFresh) return undefined
    const h = st.collectionFreshByOrigId.get(val.trim())
    return h && h.afterStepIdx < toStepIdx && toStepIdx >= h.firstConsumerStepIdx ? h : undefined
  }
  const resolvable = (val: string): boolean =>
    Boolean(lookupFresh(val) ?? lookupCollFresh(val) ?? lookup(val, true))
  return { lookup, lookupFresh, lookupCollFresh, resolvable }
}
type StepLookups = ReturnType<typeof makeStepLookups>
type TemplatePart = { lit?: string; expr?: string }

/** Escaping context of an envelope slot: URI-encoded JSON/GraphQL string, JSON/GraphQL string, raw. */
type EnvelopeSlotCtx = 'uri' | 'json' | 'raw'
interface EnvelopeSlotPick {
  readonly sentinel: string
  readonly value: string
  readonly slotPath: string
  readonly ctx: EnvelopeSlotCtx
}
const ENVELOPE_SENTINEL_PREFIX = 'kovoenvslot'
/** Per-context [literal escaper, generated-expression wrapper]. */
const ENVELOPE_ESCAPE: Record<EnvelopeSlotCtx, [(s: string) => string, (e: string) => string]> = {
  raw: [s => s, e => `String(${e})`],
  json: [s => JSON.stringify(s).slice(1, -1), e => `JSON.stringify(String(${e})).slice(1, -1)`],
  uri: [
    s => encodeURIComponent(JSON.stringify(s).slice(1, -1)),
    e => `encodeURIComponent(JSON.stringify(String(${e})).slice(1, -1))`,
  ],
}

/**
 * Compile `op` through the `RequestCompiler` with every string `EntitySlot` at `location` whose
 * recorded value resolves to an earlier step replaced by a unique sentinel (Invariant I1 enforced;
 * protocol-control nodes are never candidates). `null` when nothing resolves or the compile fails.
 */
function compileEnvelopeSentinels(
  op: WireOperationInput,
  location: 'query' | 'body',
  resolvable: (value: string) => boolean,
  inlineArgsOnly = false,
): {
  readonly request: { path: string; body?: string }
  readonly picks: EnvelopeSlotPick[]
} | null {
  const tpl = decodeTemplate(op)
  const isCandidate = (n: SlotNode | undefined): n is SlotNode & { value: string } =>
    n?.location === location &&
    typeof n.value === 'string' &&
    (!inlineArgsOnly || n.meta?.graphqlInlineArg === true)
  const ledgerValues = tpl.tree.leaves.flatMap(l =>
    isCandidate(l) && resolvable(l.value) ? [l.value] : [],
  )
  if (ledgerValues.length === 0) return null
  const picks = resolveEntitySlots(tpl.tree, { ledgerValues })
    .filter(s => s.source === 'ledger_value_match' && isCandidate(tpl.tree.nodes.get(s.slotPath)))
    .map((s, i): EnvelopeSlotPick => {
      const inline = tpl.tree.nodes.get(s.slotPath)?.meta?.graphqlInlineArg === true
      const ctx: EnvelopeSlotCtx =
        location === 'query' ? 'uri' : inline || tpl.format === 'graphql-raw' ? 'json' : 'raw'
      return {
        sentinel: `${ENVELOPE_SENTINEL_PREFIX}${i}z`,
        value: s.value,
        slotPath: s.slotPath,
        ctx,
      }
    })
  if (picks.length === 0) return null
  const r = compileVariant(
    tpl,
    picks.map(p => ({ slotPath: p.slotPath, value: p.sentinel })),
  )
  return r.ok ? { request: r.request, picks } : null
}

/**
 * Split sentinel-compiled `text` into template parts, binding each pick through `exprOf` in its
 * escaping context. `null` when no pick bound (callers keep their literal REST rendering).
 */
function envelopeTemplateParts(
  text: string,
  picks: readonly EnvelopeSlotPick[],
  exprOf: (pick: EnvelopeSlotPick) => string | undefined,
): TemplatePart[] | null {
  let parts: TemplatePart[] = [{ lit: text }]
  let bound = false
  for (const p of picks) {
    const e = exprOf(p)
    const [lit, wrap] = ENVELOPE_ESCAPE[p.ctx]
    const sub: TemplatePart = e === undefined ? { lit: lit(p.value) } : { expr: wrap(e) }
    if (e !== undefined) bound = true
    parts = parts.flatMap(part =>
      part.lit === undefined
        ? [part]
        : part.lit
            .split(p.sentinel)
            .flatMap((seg, i) => (i === 0 ? [{ lit: seg }] : [sub, { lit: seg }])),
    )
  }
  return bound ? parts : null
}

const concatExpr = (parts: readonly TemplatePart[]): string =>
  parts.map(p => p.expr ?? JSON.stringify(p.lit ?? '')).join(' + ')

function bindResolvedValue(
  st: BindingState,
  plan: StepPlan,
  lk: StepLookups,
  value: string,
  toStepIdx: number,
  target: string,
): string | undefined {
  const fresh = lk.lookupFresh(value)
  if (fresh) return bindFreshIdValue(st, plan, fresh, toStepIdx, target, false)
  const collFresh = lk.lookupCollFresh(value)
  if (collFresh) return bindCollectionFreshIdValue(st, plan, collFresh, toStepIdx, target, false)
  const src = lk.lookup(value, true)
  return src ? bindLeafValue(st, plan, src, toStepIdx, target, false) : undefined
}

/** Bind entity slots nested in one structured query value (tRPC `?input=`, GraphQL GET). */
function bindStructuredQueryValue(
  st: BindingState,
  plan: StepPlan,
  lk: StepLookups,
  toStepIdx: number,
  rawPath: string,
  k: string,
  v: string,
): string | undefined {
  const first = v.trimStart()[0]
  if (first !== '{' && first !== '[' && !v.includes('(')) return undefined
  const encK = encodeURIComponent(k)
  const env = compileEnvelopeSentinels(
    { method: plan.exchange.method, path: `${rawPath}?${encK}=${encodeURIComponent(v)}` },
    'query',
    lk.resolvable,
  )
  const path = env?.request.path ?? ''
  const q = path.slice(path.indexOf('?') + 1)
  const entry = q.split('&').find(e => e.startsWith(`${encK}=`))
  if (!env || entry === undefined) return undefined
  const parts = envelopeTemplateParts(entry.slice(encK.length + 1), env.picks, p =>
    bindResolvedValue(st, plan, lk, p.value, toStepIdx, `query:${k}:${p.slotPath}`),
  )
  return parts ? concatExpr(parts) : undefined
}

/** Bind a non-JSON, non-form request body (multipart, raw GraphQL) through its `SlotTree`. */
function bindEnvelopeTextBody(
  st: BindingState,
  plan: StepPlan,
  lk: StepLookups,
  toStepIdx: number,
  rawPq: string,
): string | undefined {
  const ex = plan.exchange
  const env = compileEnvelopeSentinels(
    {
      method: ex.method,
      path: rawPq,
      ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
      body: ex.requestBody ?? '',
    },
    'body',
    lk.resolvable,
  )
  if (env?.request.body === undefined) return undefined
  const parts = envelopeTemplateParts(env.request.body, env.picks, p =>
    bindResolvedValue(st, plan, lk, p.value, toStepIdx, `body:${p.slotPath}`),
  )
  // JSON-escaped concatenation: template literals would normalize multipart CRLF framing to LF.
  return parts ? concatExpr(parts) : undefined
}

/** GraphQL JSON bodies: inline-argument entity slots inside the `query` document string. */
function bindGraphqlInlineQuery(
  st: BindingState,
  plan: StepPlan,
  lk: StepLookups,
  toStepIdx: number,
  rawPq: string,
  bodyJson: unknown,
): (() => string | undefined) | undefined {
  if (typeof (bodyJson as { query?: unknown } | null)?.query !== 'string') return undefined
  const env = compileEnvelopeSentinels(
    { method: plan.exchange.method, path: rawPq, body: bodyJson },
    'body',
    lk.resolvable,
    true,
  )
  const doc = env?.request.body
    ? (tryParseJson(env.request.body) as Record<string, unknown> | undefined)?.query
    : undefined
  if (!env || typeof doc !== 'string') return undefined
  return () => {
    const parts = envelopeTemplateParts(doc, env.picks, p =>
      bindResolvedValue(st, plan, lk, p.value, toStepIdx, `body:${p.slotPath}`),
    )
    return parts ? concatExpr(parts) : undefined
  }
}

function bindQueryEntries(
  st: BindingState,
  plan: StepPlan,
  lk: StepLookups,
  toStepIdx: number,
  rawPath: string,
  rawQuery: string,
): Array<{ k: string; expr?: string; raw?: string }> {
  const toStep = toStepIdx + 1
  const qEntries = [...new URLSearchParams(rawQuery).entries()],
    counts = new Map<string, number>(),
    kept: Array<{ k: string; expr?: string; raw?: string }> = []
  for (const [k] of qEntries) counts.set(k, (counts.get(k) ?? 0) + 1)
  for (const [k, v] of qEntries) {
    const fresh = lk.lookupFresh(v)
    if (fresh) {
      kept.push({ k, expr: bindFreshIdValue(st, plan, fresh, toStepIdx, `query:${k}`, true) })
      continue
    }
    const collFresh = lk.lookupCollFresh(v)
    if (collFresh) {
      kept.push({
        k,
        expr: bindCollectionFreshIdValue(st, plan, collFresh, toStepIdx, `query:${k}`, true),
      })
      continue
    }
    const src = lk.lookup(v, true)
    if (!src) {
      const uq =
        bindStructuredQueryValue(st, plan, lk, toStepIdx, rawPath, k, v) ??
        bindUniqueFreshValue(st, plan, v, undefined, false, true)
      kept.push(uq ? { k, expr: uq } : { k, raw: v })
      continue
    }
    if (
      canSealSource(src, st.blocked) &&
      !isPlainNonSecretSlug(src) &&
      (isOpaque(src.value, src, st.blocked, k) ||
        src.kind === 'jsonUrlQuery' ||
        isSignedUrlSource(src))
    ) {
      plan.usesDynamicUrlOrBody = true
      plan.dynamicDepSteps.add(src.stepIdx)
      plan.hasSealedUrlOrBodyDep = true
      const s = getOrCreateSeal(st, src, isSignedUrlSource(src) ? 'signed_url' : 'generic_secret')
      addCompiledEdge(st, {
        kind: 'value_binding',
        fromStepIdx: src.stepIdx,
        toStepIdx,
        capVar: s.varName,
      })
      if (!plan.primaryCapability && counts.get(k) === 1)
        plan.primaryCapability = { capVar: s.varName, target: 'url', queryParam: k }
      else kept.push({ k, expr: s.varName })
      st.inferredBindings.push({
        fromStep: src.stepIdx + 1,
        toStep,
        kind: 'seal',
        selector: src.selector,
        target: `query:${k}`,
      })
    } else {
      const expr = bindLeafValue(st, plan, src, toStepIdx, `query:${k}`, true)
      kept.push(expr ? { k, expr } : { k, raw: v })
    }
  }
  return kept
}

function bindFormBody(
  st: BindingState,
  plan: StepPlan,
  lk: StepLookups,
  toStepIdx: number,
  rawPq: string,
): string {
  const ex = plan.exchange
  const fp: TemplatePart[] = [],
    createShaped = isCreateShapedExchange(ex.method, rawPq, ex.status)
  const pairs = [...new URLSearchParams(ex.requestBody).entries()].map(([k, v]) => {
    const fresh = lk.lookupFresh(v)
    const collFresh = fresh ? undefined : lk.lookupCollFresh(v)
    const uqFirst =
      !fresh && !collFresh && createShaped && (UNIQUE_KEY_RE.test(k) || EMAIL_VAL_RE.test(v.trim()))
        ? bindUniqueFreshValue(st, plan, v, k, true, true)
        : undefined
    if (uqFirst) return { k, expr: uqFirst }
    const src = fresh || collFresh ? undefined : lk.lookup(v, ID_KEY_RE.test(k))
    const expr = fresh
      ? bindFreshIdValue(st, plan, fresh, toStepIdx, `body:${k}`, true)
      : collFresh
        ? bindCollectionFreshIdValue(st, plan, collFresh, toStepIdx, `body:${k}`, true)
        : ((src ? bindLeafValue(st, plan, src, toStepIdx, `body:${k}`, true) : undefined) ??
          bindUniqueFreshValue(st, plan, v, k, createShaped, true))
    return expr ? { k, expr } : { k, raw: v }
  })
  appendEncodedKv(fp, pairs)
  return buildTemplate(fp)
}

export function bindStepPlan(
  st: BindingState,
  plan: StepPlan,
  toStepIdx: number,
  maxProdIdx: number,
  skipCollectionFresh = false,
): void {
  const ex = plan.exchange,
    toStep = toStepIdx + 1
  if (ex.persona && st.allowedSet && !st.allowedSet.has(ex.persona))
    st.warnings.push(
      `Step ${plan.hopId} references persona "${ex.persona}" outside allowedPersonas.`,
    )
  const lk = makeStepLookups(st, toStepIdx, maxProdIdx, skipCollectionFresh)
  const { lookup, lookupFresh, lookupCollFresh } = lk
  bindRequestHeaders(st, plan, toStepIdx, lookup)

  const rawPq = ex.pathAndQuery?.startsWith('/') ? ex.pathAndQuery : `/${ex.pathAndQuery ?? ''}`
  const qIdx = rawPq.indexOf('?'),
    rawPath = qIdx >= 0 ? rawPq.slice(0, qIdx) : rawPq,
    rawQuery = qIdx >= 0 ? rawPq.slice(qIdx + 1) : ''
  const fullUrl = ex.origin ? `${ex.origin.trim().replace(/\/+$/, '')}${rawPq}` : '',
    urlSrc = (fullUrl ? lookup(fullUrl) : undefined) ?? lookup(rawPq)
  let urlBound = false
  if (
    urlSrc &&
    canSealSource(urlSrc, st.blocked) &&
    (isSignedUrlSource(urlSrc) || urlSrc.value.startsWith('/'))
  ) {
    const s = getOrCreateSeal(st, urlSrc, 'signed_url')
    plan.signedUrlCapVar = s.varName
    plan.pathExpr = s.varName
    plan.deltaPath = rawPath || '/'
    plan.usesDynamicUrlOrBody = true
    plan.dynamicDepSteps.add(urlSrc.stepIdx)
    plan.hasSealedUrlOrBodyDep = true
    urlBound = true
    addCompiledEdge(st, {
      kind: 'value_binding',
      fromStepIdx: urlSrc.stepIdx,
      toStepIdx,
      capVar: s.varName,
    })
    st.inferredBindings.push({
      fromStep: urlSrc.stepIdx + 1,
      toStep,
      kind: 'seal',
      selector: urlSrc.selector,
      target: 'url',
    })
  }
  if (!urlBound) {
    const pathParts: Array<{ lit?: string; expr?: string }> = [],
      deltaSegs: string[] = []
    rawPath.split('/').forEach((seg, sIdx) => {
      if (sIdx > 0) pathParts.push({ lit: '/' })
      if (!seg) {
        deltaSegs.push('')
        return
      }
      let dec = seg
      try {
        dec = decodeURIComponent(seg)
      } catch {
        /* raw */
      }
      const fresh =
        sIdx >= 1 ? (lookupFresh(dec) ?? (dec !== seg ? lookupFresh(seg) : undefined)) : undefined
      const collFresh =
        !fresh && sIdx >= 1
          ? (lookupCollFresh(dec) ?? (dec !== seg ? lookupCollFresh(seg) : undefined))
          : undefined
      const src =
        fresh || collFresh
          ? undefined
          : (lookup(dec, sIdx > 1) ?? (dec !== seg ? lookup(seg, sIdx > 1) : undefined))
      const expr = fresh
        ? bindFreshIdValue(st, plan, fresh, toStepIdx, 'path', true)
        : collFresh
          ? bindCollectionFreshIdValue(st, plan, collFresh, toStepIdx, 'path', true)
          : src
            ? bindLeafValue(st, plan, src, toStepIdx, 'path', true)
            : bindUniqueFreshValue(st, plan, dec, undefined, false, true)
      if (expr) {
        pathParts.push({ expr })
        deltaSegs.push(':param')
      } else {
        pathParts.push({ lit: seg })
        deltaSegs.push(seg)
      }
    })
    plan.deltaPath = deltaSegs.join('/') || '/'
    if (rawQuery) {
      const kept = bindQueryEntries(st, plan, lk, toStepIdx, rawPath, rawQuery)
      if (kept.length) {
        pathParts.push({ lit: '?' })
        appendEncodedKv(pathParts, kept)
      }
    }
    plan.pathExpr = buildTemplate(pathParts)
  }

  const hasDupJson = ex.requestJson === undefined && hasDuplicateJsonKey(ex.requestBody)
  const bodyJson =
      ex.requestJson !== undefined
        ? ex.requestJson
        : hasDupJson
          ? undefined
          : tryParseJson(ex.requestBody),
    boundBody = new Set<string>()
  if (bodyJson !== undefined) {
    const createShaped = isCreateShapedExchange(ex.method, rawPq, ex.status)
    const gqlInline = bindGraphqlInlineQuery(st, plan, lk, toStepIdx, rawPq, bodyJson)
    plan.bodyExpr = renderJsonBindings(bodyJson, '', (leaf, fp, isString) => {
      const fresh = lookupFresh(leaf)
      if (fresh) {
        boundBody.add(fp)
        return bindFreshIdValue(st, plan, fresh, toStepIdx, `body:${fp}`, false)
      }
      const collFresh = lookupCollFresh(leaf)
      if (collFresh) {
        boundBody.add(fp)
        return bindCollectionFreshIdValue(st, plan, collFresh, toStepIdx, `body:${fp}`, false)
      }
      const leafKey = fp.split('.').pop() ?? ''
      // Audit #8 D8: a create's unique-key leaf gets its fresh nonce BEFORE value lookup (an earlier echo/listing of the same
      // identity must never rebind the replay to the already-registered value); an unresolvable binding also falls back to fresh.
      const uqFirst =
        createShaped && isString && (UNIQUE_KEY_RE.test(leafKey) || EMAIL_VAL_RE.test(leaf.trim()))
          ? bindUniqueFreshValue(st, plan, leaf, leafKey, true, false)
          : undefined
      if (uqFirst) {
        boundBody.add(fp)
        return uqFirst
      }
      const src = lookup(leaf, ID_KEY_RE.test(leafKey))
      if (!src) {
        const uq =
          (fp === 'query' && gqlInline ? gqlInline() : undefined) ??
          (isString
            ? bindUniqueFreshValue(st, plan, leaf, leafKey, createShaped, false)
            : undefined)
        if (uq) boundBody.add(fp)
        return uq
      }
      boundBody.add(fp)
      return (
        bindLeafValue(st, plan, src, toStepIdx, `body:${fp}`, false) ??
        (isString ? bindUniqueFreshValue(st, plan, leaf, leafKey, createShaped, false) : undefined)
      )
    })
    if (/^(?:POST|PUT|PATCH)$/i.test(ex.method)) {
      const uniq = detectUniqueFields(bodyJson, boundBody)
      if (uniq.length)
        st.warnings.push(
          `Step ${plan.hopId} ${ex.method.toUpperCase()} body has literal unique-creation field(s) [${uniq.join(', ')}]; replay may need fresh values.`,
        )
    }
  } else if (typeof ex.requestBody === 'string' && ex.requestBody.length > 0) {
    plan.bodyExpr = (getHeaderCI(ex.requestHeaders, 'content-type') ?? '')
      .toLowerCase()
      .includes('application/x-www-form-urlencoded')
      ? bindFormBody(st, plan, lk, toStepIdx, rawPq)
      : (bindEnvelopeTextBody(st, plan, lk, toStepIdx, rawPq) ?? JSON.stringify(ex.requestBody))
  }
}
