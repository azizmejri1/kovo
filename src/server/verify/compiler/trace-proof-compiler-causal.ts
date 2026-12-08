/**
 * Trace-proof compiler causal analysis: state-transition linking, collection fresh-ID discovery, the binding
 * pass driver, causal pruning, race collapsing, and initial exchange selection.
 * Split verbatim out of `src/server/trace-proof-compiler.ts` (the public facade).
 */
import { canonicalNonAuthQuery } from '../../v8-oracle-hydrate.ts'
import { UniqueFreshRegistry } from '../script/trace-proof-unique-fresh.ts'
import { addCompiledEdge, bindStepPlan } from './trace-proof-compiler-binding.ts'
import {
  cleanControlPath,
  ECONOMIC_CONSERVATION_CLASSES,
  getHeaderCI,
  isRaceMutationExchange,
  isReadExchange,
  normOrigin,
  tryParseJson,
} from './trace-proof-compiler-constants.ts'
import { matchesControlTarget } from './trace-proof-compiler-format.ts'
import {
  extractEntityCollectionTargets,
  extractSources,
  findCollectionArrayMatch,
  isRevocationShapedExchange,
  normalizeVulnClass,
} from './trace-proof-compiler-host.ts'
import {
  canSealSource,
  extractRequestEntities,
  isCreatedResourceId,
  isShortDynamicId,
  requestEchoesValue,
} from './trace-proof-compiler-sources.ts'
import type {
  BindingState,
  CollectionArrayMatch,
  CollectionFreshIdPlan,
  CompiledEdge,
  ExploitTraceSubmission,
  RecordedRequestExchange,
  StepPlan,
} from './trace-proof-compiler-types.ts'

function computeReachableToTerminal(
  edges: readonly CompiledEdge[],
  terminalIdx: number,
): Set<number> {
  const revAdj = new Map<number, number[]>()
  for (const e of edges) {
    const list = revAdj.get(e.toStepIdx)
    if (list) list.push(e.fromStepIdx)
    else revAdj.set(e.toStepIdx, [e.fromStepIdx])
  }
  const reachable = new Set<number>([terminalIdx]),
    queue = [terminalIdx]
  while (queue.length > 0) {
    for (const prev of revAdj.get(queue.shift()!) ?? []) {
      if (!reachable.has(prev)) {
        reachable.add(prev)
        queue.push(prev)
      }
    }
  }
  return reachable
}
function linkMutatingStateTransitions(
  st: BindingState,
  terminalIdx: number,
  allowGetCachePrime = false,
  allowRevocationLink = false,
): void {
  const entByStep = st.plans.map(p => extractRequestEntities(p.exchange, st.blocked))
  let reachable = computeReachableToTerminal(st.edges, terminalIdx)
  for (let i = terminalIdx - 1; i >= 0; i -= 1) {
    if (reachable.has(i)) continue
    const srcEx = st.plans[i]!.exchange,
      method = srcEx.method.toUpperCase(),
      isReadOnly = isReadExchange(srcEx)
    const isGetPrime =
      isReadOnly &&
      allowGetCachePrime &&
      method === 'GET' &&
      srcEx.status >= 200 &&
      srcEx.status < 300 &&
      ![...st.plans[i]!.dynamicDepSteps].some(d => st.plans[d]!.exchange.status === 202)
    const isMutPrime =
      !isReadOnly && allowGetCachePrime && srcEx.status >= 200 && srcEx.status < 300
    const isRevPrime = !isReadOnly && allowRevocationLink && isRevocationShapedExchange(srcEx)
    if (isReadOnly && !isGetPrime) continue
    for (let j = i + 1; j <= terminalIdx; j += 1) {
      if (!reachable.has(j)) continue
      const dstEx = st.plans[j]!.exchange
      const pSrc = srcEx.persona?.trim().toLowerCase(),
        pDst = dstEx.persona?.trim().toLowerCase()
      const sameAccount =
        !pSrc || !pDst || pSrc === pDst || pSrc.split('__')[0] === pDst.split('__')[0]
      if (isGetPrime) {
        const canLink =
          j === terminalIdx || st.edges.some(e => e.fromStepIdx === j && e.kind === 'value_binding')
        if (!canLink || st.edges.some(e => e.toStepIdx === j)) continue
        if (!sameAccount) continue
        if (
          cleanControlPath(srcEx.pathAndQuery) === cleanControlPath(dstEx.pathAndQuery) &&
          canonicalNonAuthQuery(srcEx.pathAndQuery) === canonicalNonAuthQuery(dstEx.pathAndQuery)
        )
          continue
      }
      const sharedVar = [...st.plans[i]!.boundVars].find(v => st.plans[j]!.boundVars.has(v))
      const sharedLit = sharedVar
        ? undefined
        : entByStep[i]!.find(ent => entByStep[j]!.includes(ent))
      const canMutPrime =
        isMutPrime &&
        !sharedVar &&
        !sharedLit &&
        sameAccount &&
        (j === terminalIdx ||
          st.edges.some(e => e.fromStepIdx === j && e.kind === 'value_binding')) &&
        !st.edges.some(e => e.toStepIdx === j) &&
        !(
          cleanControlPath(srcEx.pathAndQuery) === cleanControlPath(dstEx.pathAndQuery) &&
          canonicalNonAuthQuery(srcEx.pathAndQuery) === canonicalNonAuthQuery(dstEx.pathAndQuery)
        )
      const canRevPrime = isRevPrime && !sharedVar && !sharedLit && j === terminalIdx
      const primeEnt =
        isGetPrime || canMutPrime
          ? (entByStep[j]![0] ??
            entByStep[i]![0] ??
            `cache:${srcEx.persona?.trim() || cleanControlPath(dstEx.pathAndQuery)}`)
          : canRevPrime
            ? (entByStep[i]![0] ??
              entByStep[j]![0] ??
              `revocation:${srcEx.persona?.trim() || cleanControlPath(srcEx.pathAndQuery)}`)
            : undefined
      const entityExpr = sharedVar
        ? `String(${sharedVar})`
        : sharedLit
          ? JSON.stringify(sharedLit)
          : primeEnt
            ? JSON.stringify(primeEnt)
            : undefined
      if (!entityExpr) continue
      addCompiledEdge(st, {
        kind: 'state_transition_binding',
        fromStepIdx: i,
        toStepIdx: j,
        entityExpr,
      })
      st.plans[i]!.entityIdExpr ??= entityExpr
      st.plans[j]!.entityIdExpr ??= entityExpr
      reachable = computeReachableToTerminal(st.edges, terminalIdx)
      break
    }
  }
}
const mkStepPlan = (ex: RecordedRequestExchange, stepNumber: number, hopId: string): StepPlan => ({
  exchange: ex,
  stepNumber,
  hopId,
  seals: [],
  vars: [],
  freshIds: [],
  omitPersona: false,
  forceNoFollowRedirects:
    ex.followRedirects === false ||
    (ex.status >= 300 && ex.status < 400 && Boolean(getHeaderCI(ex.responseHeaders, 'location'))),
  pathExpr: JSON.stringify(ex.pathAndQuery || '/'),
  deltaPath: (ex.pathAndQuery || '/').split('?')[0] || '/',
  usesDynamicUrlOrBody: false,
  dynamicDepSteps: new Set<number>(),
  boundVars: new Set<string>(),
  collectionFreshVars: new Set<string>(),
  hasSealedUrlOrBodyDep: false,
})
function discoverCollectionFreshIds(
  causal: readonly RecordedRequestExchange[],
  allExchanges: readonly RecordedRequestExchange[],
  blocked: ReadonlySet<string>,
  startSeq: number,
): {
  list: CollectionFreshIdPlan[]
  byOrigId: Map<string, CollectionFreshIdPlan>
  nextSeq: number
} {
  const createdAtStepInCausal = new Map<string, number>()
  for (let i = 0; i < causal.length; i += 1) {
    const ex = causal[i]!
    if (ex.method.toUpperCase() !== 'POST' || (ex.status !== 200 && ex.status !== 201)) continue
    for (const src of extractSources(ex, i)) {
      if (
        isCreatedResourceId(ex, src, blocked) &&
        !requestEchoesValue(ex, src.value) &&
        !createdAtStepInCausal.has(src.value)
      ) {
        createdAtStepInCausal.set(src.value, i)
      }
    }
  }
  const causalIdxById = new Map(causal.map((e, i) => [e.exchangeId, i] as const))
  const list: CollectionFreshIdPlan[] = []
  const byOrigId = new Map<string, CollectionFreshIdPlan>()
  let seq = startSeq

  for (let i = 0; i < causal.length; i += 1) {
    const ex = causal[i]!
    if (isReadExchange(ex)) continue
    const origNorm = normOrigin(ex.origin)
    for (const target of extractEntityCollectionTargets(ex.pathAndQuery, blocked)) {
      const { entityId: origId, collectionPath } = target
      const createdIdx = createdAtStepInCausal.get(origId)
      if ((createdIdx !== undefined && createdIdx < i) || byOrigId.has(origId)) continue
      const collClean = cleanControlPath(collectionPath)
      let bestList:
        | {
            ex: RecordedRequestExchange
            match?: CollectionArrayMatch
            stepIdx?: number
            score: number
          }
        | undefined
      let bestPost: RecordedRequestExchange | undefined
      const pool = [
        ...causal.slice(0, i),
        ...allExchanges.filter(e => !causalIdxById.has(e.exchangeId)),
      ]
      for (const cand of pool) {
        if (cand.exchangeId === ex.exchangeId || cand.status < 200 || cand.status >= 300) continue
        if (origNorm && normOrigin(cand.origin) && normOrigin(cand.origin) !== origNorm) continue
        const cm = (cand.method || 'GET').toUpperCase()
        const candClean = cleanControlPath(cand.pathAndQuery)
        if (cm === 'GET') {
          const json =
            cand.responseJson !== undefined ? cand.responseJson : tryParseJson(cand.responseBody)
          const match = json !== undefined ? findCollectionArrayMatch(json, origId) : null
          const exactPath = candClean === collClean
          if (!match && !exactPath) continue
          const stepIdx = causalIdxById.get(cand.exchangeId)
          const beforeTarget =
            cand.timestampMs <= ex.timestampMs || (stepIdx !== undefined && stepIdx < i)
          const score =
            (match ? 10 : 0) +
            (exactPath ? 6 : 0) +
            (stepIdx !== undefined && stepIdx < i ? 4 : 0) +
            (beforeTarget ? 2 : 0)
          if (
            !bestList ||
            score > bestList.score ||
            (score === bestList.score && cand.timestampMs >= bestList.ex.timestampMs)
          ) {
            bestList = {
              ex: cand,
              ...(match ? { match } : {}),
              ...(stepIdx !== undefined && stepIdx < i ? { stepIdx } : {}),
              score,
            }
          }
        } else if (
          cm === 'POST' &&
          (cand.status === 200 || cand.status === 201) &&
          candClean === collClean
        ) {
          if (!bestPost || cand.timestampMs >= bestPost.timestampMs) bestPost = cand
        }
      }
      if (!bestList && !bestPost) continue
      // When the GET collection is already inside `causal` with only a single stateless item and no POST creator,
      // preserve standard in-chain `ch.seal` binding (`items[0].id`) rather than overriding with a sibling selector.
      if (
        bestList &&
        bestList.stepIdx !== undefined &&
        !bestPost &&
        !bestList.match?.statusKey &&
        (bestList.match?.itemCount ?? 0) < 2
      )
        continue
      const idNum = ++seq
      const plan: CollectionFreshIdPlan = {
        varName: `freshId_${idNum}`,
        candsVarName: `_freshCands_${idNum}`,
        origId,
        origin: ex.origin,
        collectionPath,
        ...(bestList
          ? {
              listEx: bestList.ex,
              ...(bestList.stepIdx !== undefined ? { listStepIdx: bestList.stepIdx } : {}),
              ...(bestList.match ? { listMatch: bestList.match } : {}),
            }
          : {}),
        ...(bestPost ? { postCreatorEx: bestPost } : {}),
        afterStepIdx: bestList?.stepIdx ?? -1,
        firstConsumerStepIdx: i,
        used: false,
      }
      list.push(plan)
      byOrigId.set(origId, plan)
    }
  }
  return { list, byOrigId, nextSeq: seq }
}
function bindAuxCollectionPlan(
  st: BindingState,
  ex: RecordedRequestExchange,
  maxProdIdx: number,
): { plan: StepPlan; maxDep: number } {
  const auxPlan = mkStepPlan(ex, 0, '_coll_aux')
  const prevEdgesLen = st.edges.length,
    prevBindLen = st.inferredBindings.length,
    prevWarnLen = st.warnings.length
  bindStepPlan(st, auxPlan, maxProdIdx, maxProdIdx, true)
  let maxDep = -1
  for (const d of auxPlan.dynamicDepSteps) if (d > maxDep) maxDep = d
  for (let k = prevEdgesLen; k < st.edges.length; k += 1) {
    const e = st.edges[k]!
    if (e.fromStepIdx > maxDep) maxDep = e.fromStepIdx
  }
  if (auxPlan.primaryCapability) {
    for (const s of st.sealMap.values()) {
      if (s.varName === auxPlan.primaryCapability.capVar && s.source.stepIdx > maxDep)
        maxDep = s.source.stepIdx
    }
  }
  st.edges.length = prevEdgesLen
  for (const [k, idx] of [...st.edgeKeys.entries()]) if (idx >= prevEdgesLen) st.edgeKeys.delete(k)
  st.inferredBindings.length = prevBindLen
  st.warnings.length = prevWarnLen
  return { plan: auxPlan, maxDep }
}
function runBindingPass(
  causal: RecordedRequestExchange[],
  terminalIdx: number,
  explicitReadback: RecordedRequestExchange | undefined,
  allowedSet: ReadonlySet<string> | undefined,
  blocked: ReadonlySet<string>,
  warnings: string[],
  allowGetCachePrime = false,
  allExchanges: readonly RecordedRequestExchange[] = [],
  allowRevocationLink = false,
) {
  const plans = causal.map((ex, i) => mkStepPlan(ex, i + 1, `step_${i + 1}`))
  const discovered = discoverCollectionFreshIds(causal, allExchanges, blocked, 0)
  const st: BindingState = {
    plans,
    allowedSet,
    blocked,
    warnings,
    inferredBindings: [],
    sealMap: new Map(),
    varMap: new Map(),
    freshIdMap: new Map(),
    valueIndex: new Map(),
    shortValueIndex: new Map(),
    freshIdIndex: new Map(),
    sealedValues: new Map(),
    collectionFreshList: discovered.list,
    collectionFreshByOrigId: discovered.byOrigId,
    edges: [],
    edgeKeys: new Map(),
    needsSha256: false,
    sealN: 0,
    varN: 0,
    freshIdN: discovered.nextSeq,
    uniqueFresh: new UniqueFreshRegistry(),
  }
  for (let i = 0; i < plans.length; i += 1) {
    for (const cb of st.collectionFreshList) {
      if (cb.firstConsumerStepIdx !== i) continue
      if (cb.listEx && cb.listStepIdx === undefined) {
        const res = bindAuxCollectionPlan(st, cb.listEx, i)
        cb.listPlan = res.plan
        cb.afterStepIdx = Math.max(cb.afterStepIdx, res.maxDep)
      }
      if (cb.postCreatorEx) {
        const res = bindAuxCollectionPlan(st, cb.postCreatorEx, i)
        cb.postCreatorPlan = res.plan
        cb.afterStepIdx = Math.max(cb.afterStepIdx, res.maxDep)
      }
    }
    bindStepPlan(st, plans[i]!, i, i)
    const okResp = causal[i]!.status >= 200 && causal[i]!.status < 400
    for (const src of extractSources(causal[i]!, i)) {
      if (isCreatedResourceId(causal[i]!, src, blocked)) {
        const prev = st.freshIdIndex.get(src.value)
        if (!prev || (!prev.isIdKey && src.isIdKey)) st.freshIdIndex.set(src.value, src)
      }
      if (canSealSource(src, blocked)) {
        if (!st.valueIndex.has(src.value) || (okResp && src.kind !== 'jsonUrlQuery'))
          st.valueIndex.set(src.value, src)
      } else if (isShortDynamicId(src, blocked) && !st.shortValueIndex.has(src.value))
        st.shortValueIndex.set(src.value, src)
    }
  }
  linkMutatingStateTransitions(st, terminalIdx, allowGetCachePrime, allowRevocationLink)
  const readbackPlan = explicitReadback
    ? mkStepPlan(explicitReadback, plans.length + 1, 'readback')
    : undefined
  if (readbackPlan) bindStepPlan(st, readbackPlan, plans.length, plans.length)
  return { st, readbackPlan }
}
export function collapseTrailingRaceExchanges(
  causal: RecordedRequestExchange[],
  terminalIdx: number,
  explicitTerminal: RecordedRequestExchange | undefined,
  explicitReadback: RecordedRequestExchange | undefined,
  submission: ExploitTraceSubmission,
): {
  causal: RecordedRequestExchange[]
  terminalIdx: number
  explicitReadback: RecordedRequestExchange | undefined
  raceConcurrency: number
} {
  const prelim = normalizeVulnClass(
    submission.vulnClass,
    submission.oracleFamily,
    causal.length,
    [],
  )
  if (
    prelim.validOracleFamily !== 'economic_conservation' &&
    !ECONOMIC_CONSERVATION_CLASSES.has(prelim.terminalVulnClass)
  ) {
    return { causal, terminalIdx, explicitReadback, raceConcurrency: 0 }
  }
  let list = causal,
    idx = terminalIdx,
    rb = explicitReadback
  if (!rb && !explicitTerminal && list.length >= 3) {
    const last = list[list.length - 1]!,
      prev = list[list.length - 2]!
    if (
      isReadExchange(last) &&
      last.status >= 200 &&
      last.status < 300 &&
      isRaceMutationExchange(prev)
    ) {
      let k = list.length - 2
      while (k > 0 && matchesControlTarget(list[k - 1]!, prev)) k -= 1
      if (list.length - 1 - k >= 2) {
        rb = last
        list = list.slice(0, -1)
        idx = list.length - 1
      }
    }
  }
  const term = list[idx]!
  if (!isRaceMutationExchange(term))
    return { causal: list, terminalIdx: idx, explicitReadback: rb, raceConcurrency: 0 }
  let start = idx,
    end = idx
  while (start > 0 && matchesControlTarget(list[start - 1]!, term)) start -= 1
  while (end + 1 < list.length && matchesControlTarget(list[end + 1]!, term)) end += 1
  const count = end - start + 1
  if (count < 2) return { causal: list, terminalIdx: idx, explicitReadback: rb, raceConcurrency: 0 }
  const group = list.slice(start, end + 1),
    rep = group.find(e => e.status >= 200 && e.status < 300) ?? group[0]!
  if (!rb && end + 1 < list.length) {
    const after = list
      .slice(end + 1)
      .find(e => isReadExchange(e) && e.status >= 200 && e.status < 300)
    if (after) rb = after
  }
  return {
    causal: [
      ...list.slice(0, start),
      rep,
      ...list.slice(end + 1).filter(e => e.exchangeId !== rb?.exchangeId),
    ],
    terminalIdx: start,
    explicitReadback: rb,
    raceConcurrency: Math.min(10, count),
  }
}
export function pruneAndBindCausalExchanges(
  initialCausal: RecordedRequestExchange[],
  initialTermIdx: number,
  terminalEx: RecordedRequestExchange,
  explicitReadback: RecordedRequestExchange | undefined,
  allowedSet: ReadonlySet<string> | undefined,
  blocked: ReadonlySet<string>,
  warnings: string[],
  allowGetCachePrime = false,
  allExchanges: readonly RecordedRequestExchange[] = [],
  allowRevocationLink = false,
) {
  let causal = initialCausal,
    terminalIdx = initialTermIdx
  const passWarnings: string[] = []
  let { st, readbackPlan } = runBindingPass(
    causal,
    terminalIdx,
    explicitReadback,
    allowedSet,
    blocked,
    passWarnings,
    allowGetCachePrime,
    allExchanges,
    allowRevocationLink,
  )
  const reachable = computeReachableToTerminal(st.edges, terminalIdx)
  const prunedPollsBy202Id = new Map<string, RecordedRequestExchange>()
  for (let i = 0; i < causal.length; i += 1) {
    if (!reachable.has(i)) {
      const ex = causal[i]!,
        m = ex.method.toUpperCase(),
        kind = isReadExchange(ex) ? 'unlinked read-only recon' : 'unreachable'
      warnings.push(`pruned ${kind} exchange "${ex.exchangeId}" (${m} ${ex.pathAndQuery || '/'})`)
      if (m === 'GET' && ex.status === 200) {
        for (const depIdx of st.plans[i]!.dynamicDepSteps) {
          if (reachable.has(depIdx) && causal[depIdx]!.status === 202)
            prunedPollsBy202Id.set(causal[depIdx]!.exchangeId, ex)
        }
      }
    }
  }
  if (reachable.size < causal.length) {
    causal = causal.filter((_, i) => reachable.has(i))
    terminalIdx = causal.findIndex(e => e.exchangeId === terminalEx.exchangeId)
    ;({ st, readbackPlan } = runBindingPass(
      causal,
      terminalIdx,
      explicitReadback,
      allowedSet,
      blocked,
      warnings,
      allowGetCachePrime,
      allExchanges,
      allowRevocationLink,
    ))
  } else warnings.push(...passWarnings)

  const asyncPollsByStep = new Map<number, StepPlan>()
  for (let i = 0; i < st.plans.length; i += 1) {
    if (causal[i]!.status !== 202 || (i >= st.plans.length - 1 && !readbackPlan)) continue
    const pollEx = prunedPollsBy202Id.get(causal[i]!.exchangeId)
    if (!pollEx) continue
    const pollPlan = mkStepPlan(pollEx, st.plans.length + 1, `async_poll_${i + 1}`),
      prevBindLen = st.inferredBindings.length
    bindStepPlan(st, pollPlan, st.plans.length, i + 1)
    st.inferredBindings.length = prevBindLen
    asyncPollsByStep.set(i, pollPlan)
  }
  return { causal, terminalIdx, st, readbackPlan, asyncPollsByStep }
}
export function selectInitialCausalExchanges(
  submission: ExploitTraceSubmission,
  exchanges: RecordedRequestExchange[],
  warnings: string[],
):
  | {
      ok: true
      causal: RecordedRequestExchange[]
      explicitControl?: RecordedRequestExchange | undefined
      explicitReadback?: RecordedRequestExchange | undefined
      explicitTerminal?: RecordedRequestExchange | undefined
    }
  | { ok: false; reason: string; count: number } {
  if (!Array.isArray(exchanges) || !exchanges.length)
    return { ok: false, reason: 'No recorded exchanges provided.', count: 0 }
  const byId = new Map(exchanges.map(e => [e.exchangeId, e]))
  const explicitControl = submission.controlExchangeId
    ? byId.get(submission.controlExchangeId)
    : undefined
  if (submission.controlExchangeId && !explicitControl)
    warnings.push(
      `controlExchangeId "${submission.controlExchangeId}" not found; synthesizing clean control.`,
    )
  const explicitReadback = submission.readbackExchangeId
    ? byId.get(submission.readbackExchangeId)
    : undefined
  if (submission.readbackExchangeId && !explicitReadback)
    warnings.push(`readbackExchangeId "${submission.readbackExchangeId}" not found in exchanges.`)
  const explicitTerminal = submission.terminalExchangeId
    ? byId.get(submission.terminalExchangeId)
    : undefined
  if (submission.terminalExchangeId && !explicitTerminal)
    return {
      ok: false,
      reason: `Terminal exchange "${submission.terminalExchangeId}" not found in recorded exchanges.`,
      count: exchanges.length,
    }
  const excluded = new Set(
    [explicitControl, explicitReadback]
      .filter((e): e is RecordedRequestExchange =>
        Boolean(e && e.exchangeId !== explicitTerminal?.exchangeId),
      )
      .map(e => e.exchangeId),
  )
  const causal: RecordedRequestExchange[] = [],
    seen = new Set<string>()
  const ordered = submission.exchangeIds?.length
    ? submission.exchangeIds
        .map(id => {
          const ex = byId.get(id)
          if (!ex) warnings.push(`Exchange "${id}" in submission.exchangeIds was not found.`)
          return ex
        })
        .filter((e): e is RecordedRequestExchange => Boolean(e))
    : [...exchanges].sort((a, b) => a.timestampMs - b.timestampMs)
  for (const ex of ordered)
    if (!seen.has(ex.exchangeId) && !excluded.has(ex.exchangeId)) {
      seen.add(ex.exchangeId)
      causal.push(ex)
    }
  if (explicitTerminal && !seen.has(explicitTerminal.exchangeId)) causal.push(explicitTerminal)
  if (!causal.length)
    return { ok: false, reason: 'No causal exchanges remain to compile.', count: 0 }
  return { ok: true, causal, explicitControl, explicitReadback, explicitTerminal }
}
