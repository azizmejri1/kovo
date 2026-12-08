/**
 * Trace-proof compiler collection fresh-ID choreography: selector lines and the retry block
 * that re-runs a collection read until a fresh entity ID is found.
 * Split verbatim out of `src/server/trace-proof-compiler.ts` (the public facade).
 */
import type { PersonaMetadataInput } from '../../persona-privilege.ts'
import { isReadExchange } from './trace-proof-compiler-constants.ts'
import {
  formatAsyncAwaitLine,
  formatEdgeLine,
  formatFreshIdDecl,
  formatHttpOpts,
  formatPlanHttpOpts,
  formatRaceReqObj,
  formatRecordHopLine,
  formatSealCall,
  formatTarget,
  stepJsAccess,
} from './trace-proof-compiler-format.ts'
import { resolveAuxPersona } from './trace-proof-compiler-host.ts'
import { resolveStepPersona } from './trace-proof-compiler-persona.ts'
import type {
  BindingState,
  CollectionFreshIdPlan,
  CrossOwnerCompileCtx,
  StepPlan,
} from './trace-proof-compiler-types.ts'

export function formatCollectionSelectorLines(params: {
  cb: CollectionFreshIdPlan
  isRetryTarget: boolean
  attackerPersona: string | undefined
  allowedSet: ReadonlySet<string> | undefined
  allowMultiTenant: boolean
  runOrigin: string | undefined
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput> | undefined
  crossOwner?: CrossOwnerCompileCtx | undefined
  indent?: string
  assignOnly?: boolean | undefined
}): string[] {
  const {
    cb,
    isRetryTarget,
    attackerPersona,
    allowedSet,
    allowMultiTenant,
    runOrigin,
    metaByHandle,
    crossOwner,
    indent = '  ',
    assignOnly = false,
  } = params
  const out: string[] = []
  const idxTag = cb.varName.replace(/^freshId_/, '')
  const idKeyLit = JSON.stringify(cb.listMatch?.idKey ?? 'id')
  const stKeyLit = JSON.stringify(cb.listMatch?.statusKey ?? 'status')
  if (cb.listStepIdx !== undefined) {
    const srcVar = `step_${cb.listStepIdx + 1}`
    const arrExpr = cb.listMatch
      ? `${cb.listMatch.arrayJsPath.replace(/^json/, `${srcVar}.json`)} ?? ${srcVar}.json`
      : `${srcVar}.json`
    out.push(
      `${indent}const ${cb.candsVarName} = _pickFreshIds(${arrExpr}, ${JSON.stringify(cb.origId)}, ${idKeyLit}, ${stKeyLit})`,
    )
  } else if (cb.listPlan) {
    const lp = cb.listPlan
    const lpPersona = resolveAuxPersona(
      lp,
      attackerPersona,
      allowedSet,
      allowMultiTenant,
      metaByHandle,
      crossOwner,
    )
    const lpOpts = formatHttpOpts({
      method: lp.exchange.method || 'GET',
      persona: lpPersona,
      headersExpr: lp.headersExpr,
      bodyExpr: lp.bodyExpr,
      followRedirectsFalse: lp.forceNoFollowRedirects,
      capability: lp.primaryCapability,
      role: 'setup',
    })
    const listVar = `_list_${idxTag}`
    out.push(
      `${indent}const ${listVar} = await ctx.http_send(${formatTarget(lp.exchange.origin, lp.pathExpr, runOrigin, Boolean(lp.signedUrlCapVar))}, ${lpOpts})`,
    )
    const arrExpr = cb.listMatch
      ? `${cb.listMatch.arrayJsPath.replace(/^json/, `${listVar}.json`)} ?? ${listVar}.json`
      : `${listVar}.json`
    out.push(
      `${indent}const ${cb.candsVarName} = _pickFreshIds(${arrExpr}, ${JSON.stringify(cb.origId)}, ${idKeyLit}, ${stKeyLit})`,
    )
  } else {
    out.push(`${indent}const ${cb.candsVarName} = []`)
  }
  if (cb.postCreatorPlan) {
    const cp = cb.postCreatorPlan
    const cpPersona = resolveAuxPersona(
      cp,
      attackerPersona,
      allowedSet,
      allowMultiTenant,
      metaByHandle,
      crossOwner,
    )
    const cpOpts = formatHttpOpts({
      method: cp.exchange.method || 'POST',
      persona: cpPersona,
      headersExpr: cp.headersExpr,
      bodyExpr: cp.bodyExpr,
      followRedirectsFalse: cp.forceNoFollowRedirects,
      capability: cp.primaryCapability,
      role: 'setup',
    })
    const createVar = `_create_${idxTag}`,
      createdIdVar = `_createdId_${idxTag}`
    out.push(
      `${indent}if (${cb.candsVarName}.length === 0) {`,
      `${indent}  const ${createVar} = await ctx.http_send(${formatTarget(cp.exchange.origin, cp.pathExpr, runOrigin, Boolean(cp.signedUrlCapVar))}, ${cpOpts})`,
      `${indent}  const ${createdIdVar} = _pickCreatedId(${createVar}.json)`,
      `${indent}  if (${createdIdVar}) ${cb.candsVarName}.push(${createdIdVar})`,
      `${indent}}`,
    )
  }
  out.push(
    `${indent}if (${cb.candsVarName}.length === 0) ${cb.candsVarName}.push(${JSON.stringify(cb.origId)})`,
  )
  if (!isRetryTarget)
    out.push(
      `${indent}${assignOnly ? `${cb.varName} =` : `const ${cb.varName} =`} ${cb.candsVarName}[0]`,
    )
  return out
}
export function formatCollectionRetryBlockLines(params: {
  retryCb: CollectionFreshIdPlan
  retryStartIdx: number
  st: BindingState
  terminalIdx: number
  raceConcurrency: number
  dynPreRb: boolean
  readbackPlan: StepPlan | undefined
  asyncPollsByStep: ReadonlyMap<number, StepPlan>
  ctrlUsesRetryCb: boolean
  ctrlInRetryAfterIdx: number
  ctrlLine: string
  extraSelectorsByStep: ReadonlyMap<number, readonly CollectionFreshIdPlan[]>
  attackerPersona: string | undefined
  allowedSet: ReadonlySet<string> | undefined
  ownerSetupIdx: ReadonlySet<number>
  allowMultiTenantPersona: boolean
  warnings: string[]
  runOrigin: string | undefined
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>
  crossOwner?: CrossOwnerCompileCtx
}): string[] {
  const {
    retryCb,
    retryStartIdx,
    st,
    terminalIdx,
    raceConcurrency,
    dynPreRb,
    readbackPlan,
    asyncPollsByStep,
    ctrlUsesRetryCb,
    ctrlInRetryAfterIdx,
    ctrlLine,
    extraSelectorsByStep,
    attackerPersona,
    allowedSet,
    allowMultiTenantPersona,
    warnings,
    runOrigin,
    metaByHandle,
    crossOwner,
    ownerSetupIdx,
  } = params
  const { plans } = st
  const declaresCtrlInBlock = ctrlUsesRetryCb || ctrlInRetryAfterIdx >= 0
  const out: string[] = [`  ${retryCb.varName} = ${retryCb.candsVarName}[0]`]
  if (declaresCtrlInBlock) out.push('  let ctrl')
  if (dynPreRb && readbackPlan && terminalIdx >= retryStartIdx) out.push('  let preRb')
  for (const rp of plans.slice(retryStartIdx)) {
    out.push(`  let step_${rp.stepNumber}`)
    for (const s of rp.seals) out.push(`  let ${s.varName}`)
    for (const v of rp.vars) out.push(`  let ${v.varName}`)
  }
  out.push(
    `  for (let _ci = 0; _ci < ${retryCb.candsVarName}.length; _ci++) {`,
    `    ${retryCb.varName} = ${retryCb.candsVarName}[_ci]`,
  )
  if (ctrlUsesRetryCb) out.push(ctrlLine)
  for (let j = retryStartIdx; j < plans.length; j += 1) {
    const rp = plans[j]!,
      rStepVar = `step_${rp.stepNumber}`,
      rIsRace = j === terminalIdx && raceConcurrency >= 2
    const rIsRoot = j === 0 || !st.edges.some(e => e.toStepIdx === j)
    const rPersona = ownerSetupIdx.has(j)
      ? rp.exchange.persona!.trim()
      : resolveStepPersona(
          rp,
          rIsRoot,
          attackerPersona,
          allowedSet,
          allowMultiTenantPersona,
          warnings,
          metaByHandle,
          crossOwner,
        )
    if (j === terminalIdx && dynPreRb && readbackPlan) {
      out.push(
        `    preRb = await ctx.http_send(${formatTarget(readbackPlan.exchange.origin, readbackPlan.pathExpr, runOrigin, Boolean(readbackPlan.signedUrlCapVar))}, ${formatPlanHttpOpts(readbackPlan, attackerPersona, undefined, 'control')})`,
      )
    }
    if (rIsRace) {
      const raceReq = formatRaceReqObj(rp, runOrigin, rPersona),
        raceOpts = rp.entityIdExpr ? `{ entityId: ${rp.entityIdExpr} }` : '{}'
      out.push(
        `    ${rStepVar} = await ctx.race_burst(Array.from({ length: ${raceConcurrency} }, () => (${raceReq})), ${raceOpts})`,
        `    if ((${rStepVar}.results ?? []).every(r => r.status === 409) && _ci + 1 < ${retryCb.candsVarName}.length) continue`,
      )
    } else {
      out.push(
        `    ${rStepVar} = await ctx.http_send(${formatTarget(rp.exchange.origin, rp.pathExpr, runOrigin, Boolean(rp.signedUrlCapVar))}, ${formatPlanHttpOpts(rp, undefined, undefined, ownerSetupIdx.has(j) ? 'setup' : 'probe', rPersona)})`,
      )
      if (!isReadExchange(rp.exchange))
        out.push(
          `    if (${rStepVar}.status === 409 && _ci + 1 < ${retryCb.candsVarName}.length) continue`,
        )
    }
    for (const s of rp.seals)
      out.push(`    ${formatSealCall(s, rStepVar, { assignOnly: true, hopId: rp.hopId })}`)
    for (const f of rp.freshIds) out.push(`  ${formatFreshIdDecl(f, rStepVar, true)}`)
    for (const v of rp.vars)
      out.push(`    ${v.varName} = ${stepJsAccess(v.source.jsAccess, rStepVar)}`)
    if (!rIsRace && rp.exchange.status === 202 && (j < plans.length - 1 || Boolean(readbackPlan))) {
      const pollPlan = asyncPollsByStep.get(j)
      if (pollPlan)
        out.push(`  ${formatAsyncAwaitLine(rStepVar, pollPlan, attackerPersona, runOrigin)}`)
    }
    for (const extraCb of extraSelectorsByStep.get(j) ?? []) {
      out.push(
        ...formatCollectionSelectorLines({
          cb: extraCb,
          isRetryTarget: false,
          attackerPersona,
          allowedSet,
          allowMultiTenant: allowMultiTenantPersona,
          runOrigin,
          metaByHandle,
          crossOwner,
          indent: '    ',
          assignOnly: true,
        }),
      )
    }
    if (!ctrlUsesRetryCb && ctrlInRetryAfterIdx === j) out.push(ctrlLine)
  }
  out.push('    break', '  }')
  for (let j = retryStartIdx; j < plans.length; j += 1) {
    const rp = plans[j]!,
      rIsRace = j === terminalIdx && raceConcurrency >= 2
    out.push(formatRecordHopLine(rp, st, j, rIsRace))
    for (const e of st.edges.filter(ed => ed.toStepIdx === j)) out.push(formatEdgeLine(e, plans))
  }
  return out
}
