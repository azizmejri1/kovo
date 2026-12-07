/**
 * Authoritative host proof RPC executors (`prove.*`) — single source of truth
 * for both thin worker SDKs (`kovo_verify.ts` and `kovo_verify.py`).
 *
 * Depends strictly downward on `verify-claims.ts` and `oracle-invariants.ts`;
 * receives host runtime capabilities via the narrow `ProveHandlerHost` seam.
 *
 * Layout (Council 15): this facade owns `prove.injection` and re-exports the
 * remaining executors as the same bindings from
 * `verify/inline/verify-prove-handlers-{boundary,differential,oob-race,signed-url}.ts`;
 * the `ProveHandlerHost` seam and the shared arm helpers live in `verify/inline/verify-prove-handlers-shared.ts`.
 */
import { HostFactLog } from './host-fact-log.ts'
import {
  defaultHostMintedOracle,
  verifyHostExpressionProbe,
  type ExpressionConstructFamily,
  type HostMintedExpressionChallenge,
} from './proof-receipt.ts'
import {
  asRecord,
  describeMissingEvidence,
  evaluateClaim,
  type VerifyClaim,
} from './verify-claims.ts'
import {
  type ProveHttpExchangeResult,
  type ProveHandlerHost,
  bindDifferentialExchangeStamp,
  proveMintBinding,
  targetBindingFromArgs,
  hostAssignedStamp,
  parseJsonSafe,
  normalizeArmTarget,
  proofEntry,
  renderTemplateStrings,
  hasAnyPlaceholder,
  paramMapFromArmArgs,
  checkArmIdentityParity,
} from './verify/inline/verify-prove-handlers-shared.ts'
import { replaceParam } from './verify/inline/boolean-diff-arm-normalizer.ts'
import {
  checkTranscriptPrivilegedPersona,
  rejectDifferential,
} from './verify/inline/boolean-diff-style-ladder.ts'
import {
  CAPTURED_SLOT_HOST_PAIR_COUNTER,
  emitCapturedSlotProved,
  finishBooleanDifferential,
  finishTimingDifferential,
  lookupCapturedExchange,
  prepareBooleanPlan,
  prepareTimingPlan,
  withDifferentialDiagnostics,
  type CapturedSlotOrigin,
  type DifferentialArms,
} from './verify/inline/verify-prove-handlers-differential.ts'
import {
  computeExprCustodyRequest,
  computeExprVulnClassOf,
  custodyExchangeOf,
  custodyMissingEvidence,
  dispatchNonAuthzCustody,
  renderedExpressionCarrier,
} from './verify/inline/non-authz-dispatch.ts'
import {
  armPersonaOf,
  computeExprRejectionReason,
  injectionExpressionIntent,
  isNonAuthzDifferentialClass,
  shapeDifferentialArgs,
  shapeInjectionArgs,
  type DifferentialRoundStop,
} from './verify/inline/differential-arg-shaping.ts'

export type {
  ProveHandlerHost,
  ProveHttpExchangeResult,
  ProveHttpExchangeStamps,
} from './verify/inline/verify-prove-handlers-shared.ts'
export {
  handleProveAccessBoundary,
  handleProvePersistedMutation,
} from './verify/inline/verify-prove-handlers-boundary.ts'
export { handleProveOob, handleProveRace } from './verify/inline/verify-prove-handlers-oob-race.ts'
export { handleProveSignedUrlMint } from './verify/inline/verify-prove-handlers-signed-url.ts'

const cleanArgStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

function resolveCapturedSlot(host: ProveHandlerHost, rawArgs: Record<string, unknown>) {
  const hit = lookupCapturedExchange(host, rawArgs)
  if (!hit || !hit.ok) return hit
  const { captureId, rawSlot: raw, arm } = hit.seed
  const params = paramMapFromArmArgs(arm)
  const lc = raw.toLowerCase()
  const alt =
    lc.startsWith('query:') || lc.startsWith('query.')
      ? raw.slice(6)
      : lc.startsWith('body.')
        ? `body:${raw.slice(5)}`
        : !lc.startsWith('body:')
          ? `body:${raw}`
          : ''
  let paramKey: string | null = null
  for (const c of alt ? [raw, alt] : [raw]) {
    if (Object.hasOwn(params, c)) {
      paramKey = c
      break
    }
    if (!c.startsWith('body:')) continue
    const rest = c.slice(5)
    for (const v of [
      `body:${rest.replace(/(?:^|\.)(\d+)(?=\.|$)/g, '[$1]')}`,
      `body:${rest.replace(/\[(\d+)\]/g, '.$1').replace(/^\./, '')}`,
    ]) {
      if (Object.hasOwn(params, v)) {
        paramKey = v
        break
      }
    }
    if (paramKey) break
  }
  if (!paramKey && !/[.:[]/.test(raw)) {
    const m = Object.keys(params).filter(
      k => k === `body:${raw}` || (k.startsWith('body:') && k.endsWith(`.${raw}`)),
    )
    if (m.length === 1) paramKey = m[0]!
  }
  if (!paramKey) {
    return {
      ok: false as const,
      rejectedBy: 'captured_slot_not_found',
      missing: 'captured_slot',
      reason: `Slot "${String(raw).slice(0, 64)}" not found (${Object.keys(params).join(', ') || 'none'}).`,
    }
  }
  const baseValue = params[paramKey] ?? ''
  if (!baseValue.trim()) {
    return {
      ok: false as const,
      rejectedBy: 'boolean_base_mismatch',
      missing: 'boolean_base_value_parity',
      reason: `Captured slot "${paramKey}" is empty.`,
    }
  }
  return {
    ok: true as const,
    arm,
    captured: { captureId, slot: paramKey, baseValue },
  }
}

function expandCapturedDifferential(
  host: ProveHandlerHost,
  rawArgs: Record<string, unknown>,
  mode: 'boolean' | 'timing',
):
  | {
      readonly ok: true
      readonly args: Record<string, unknown>
      readonly captured?: CapturedSlotOrigin
    }
  | { readonly ok: false; readonly response: Record<string, unknown> } {
  const hasArms =
    rawArgs.control != null ||
    rawArgs.variant != null ||
    rawArgs.trueArm != null ||
    rawArgs.falseArm != null ||
    rawArgs.probe != null
  if (hasArms) return { ok: true, args: rawArgs }
  const res = resolveCapturedSlot(host, rawArgs)
  if (!res) return { ok: true, args: rawArgs }
  if (!res.ok) {
    return {
      ok: false,
      response: rejectDifferential(host, mode, res.rejectedBy, res.missing, res.reason, null),
    }
  }
  const { headers: _h, persona: _p, as: _a, as_persona: _ap, ...rest } = rawArgs
  if (mode === 'timing') {
    const ctlTpl = cleanArgStr(rawArgs.controlTemplate) || '{{delayToken}}'
    const varTpl = cleanArgStr(rawArgs.variantTemplate ?? rawArgs.probeTemplate) || '{{delayToken}}'
    return {
      ok: true,
      captured: res.captured,
      args: {
        ...rest,
        timingFamily: rawArgs.timingFamily ?? rawArgs.timing_family ?? 'sqli',
        control: replaceParam(res.arm, res.captured.slot, ctlTpl),
        variant: replaceParam(res.arm, res.captured.slot, varTpl),
      },
    }
  }
  return {
    ok: true,
    captured: res.captured,
    args: {
      ...rest,
      booleanBase: res.captured.baseValue,
      baseline: replaceParam(res.arm, res.captured.slot, '{{boolBase}}'),
      control: replaceParam(res.arm, res.captured.slot, '{{boolTrue}}'),
      variant: replaceParam(res.arm, res.captured.slot, '{{boolFalse}}'),
    },
  }
}

function expandCapturedInjection(
  host: ProveHandlerHost,
  rawArgs: Record<string, unknown>,
):
  | {
      readonly ok: true
      readonly args: Record<string, unknown>
      readonly captured?: CapturedSlotOrigin
    }
  | { readonly ok: false; readonly response: Record<string, unknown> } {
  const hasArms =
    rawArgs.control != null ||
    rawArgs.probe != null ||
    rawArgs.variant != null ||
    rawArgs.controlArm != null ||
    rawArgs.probeArm != null ||
    rawArgs.controlBody != null ||
    rawArgs.probeBody != null
  if (hasArms) return { ok: true, args: rawArgs }
  const res = resolveCapturedSlot(host, rawArgs)
  if (!res) return { ok: true, args: rawArgs }
  if (!res.ok) {
    return {
      ok: false,
      response: host.scrubRecord({
        ok: false,
        confirmed: false,
        endpoint: '',
        evaluated: false,
        claims: [],
        rejectedBy: res.rejectedBy,
        missingEvidence: [res.missing],
        reason: res.reason,
        transcriptSummary: [],
      }),
    }
  }
  const { headers: _h, persona: _p, as: _a, as_persona: _ap, ...rest } = rawArgs
  const controlVal =
    cleanArgStr(rawArgs.controlValue ?? rawArgs.benignLiteral) || res.captured.baseValue
  const probeTpl =
    cleanArgStr(rawArgs.probeTemplate ?? rawArgs.probeValue ?? rawArgs.expressionTemplate) ||
    '{{expr}}'
  return {
    ok: true,
    captured: res.captured,
    args: {
      ...rest,
      control: replaceParam(res.arm, res.captured.slot, controlVal),
      probe: replaceParam(res.arm, res.captured.slot, probeTpl),
    },
  }
}

export async function handleProveDifferential(
  host: ProveHandlerHost,
  rawArgs: Record<string, unknown>,
  nonce: string,
): Promise<unknown> {
  const rawMode: 'boolean' | 'timing' = rawArgs.mode === 'timing' ? 'timing' : 'boolean'
  const expanded = expandCapturedDifferential(host, rawArgs, rawMode)
  if (!expanded.ok) return expanded.response
  const shaped = shapeDifferentialArgs(expanded.args)
  if (!shaped.ok) throw new Error(shaped.error)
  const args = shaped.args
  const mode: 'boolean' | 'timing' = args.mode === 'timing' ? 'timing' : 'boolean'
  const session = typeof args.session === 'string' && args.session ? args.session : `diff-${mode}`
  const message = typeof args.message === 'string' && args.message ? args.message : undefined
  const nonAuthz = isNonAuthzDifferentialClass(args.vulnClass)
  const rounds =
    mode === 'timing'
      ? Math.max(5, Math.min(Math.round(Number(args.rounds ?? 6)), 7))
      : Math.max(2, Math.min(Math.round(Number(args.rounds ?? 3)), 6))

  const prepared =
    mode === 'boolean'
      ? await prepareBooleanPlan(host, args, nonce, session, rounds, nonAuthz)
      : prepareTimingPlan(host, args, session, rounds, message, nonAuthz)
  if (!prepared.ok) return prepared.response
  const p = prepared.plan

  const baselineStamp = hostAssignedStamp(
    'setup',
    p.booleanPair
      ? {
          hostBooleanPair: defaultHostMintedOracle.stampBooleanPairArm(
            p.booleanPair,
            'baseline',
            p.targetBind,
          ),
        }
      : undefined,
  )
  const controlStamp = hostAssignedStamp('control', {
    ...(p.booleanPair
      ? {
          hostBooleanPair: defaultHostMintedOracle.stampBooleanPairArm(
            p.booleanPair,
            p.controlBoolArm,
            p.targetBind,
          ),
        }
      : {}),
    ...(p.timingChallenge
      ? {
          timingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(
            p.timingChallenge,
            'control',
            p.targetBind,
          ),
        }
      : {}),
  })
  const variantStamp = hostAssignedStamp('probe', {
    ...(p.booleanPair
      ? {
          hostBooleanPair: defaultHostMintedOracle.stampBooleanPairArm(
            p.booleanPair,
            p.variantBoolArm,
            p.targetBind,
          ),
        }
      : {}),
    ...(p.timingChallenge
      ? {
          timingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(
            p.timingChallenge,
            'probe',
            p.targetBind,
          ),
        }
      : {}),
  })

  const baselineExchanges: ProveHttpExchangeResult[] = p.seedBaseline ? [p.seedBaseline] : []
  const controlExchanges: ProveHttpExchangeResult[] = p.seedControl ? [p.seedControl] : []
  const variantExchanges: ProveHttpExchangeResult[] = p.seedVariant ? [p.seedVariant] : []
  let roundStop: DifferentialRoundStop | null = null
  const issue = async (
    round: number,
    armArgs: Record<string, unknown>,
    stamp: typeof controlStamp,
  ) => {
    try {
      const ex = await host.runHttpExchange(armArgs, nonce, stamp)
      if (mode === 'boolean' && ex.status >= 500) {
        roundStop = { kind: 'server_error', round, status: ex.status }
      }
      return ex
    } catch (err) {
      roundStop = {
        kind: 'exchange_failed',
        round,
        error: err instanceof Error ? err.message : String(err),
      }
      return null
    }
  }
  for (let index = p.startRound; index < rounds && !roundStop; index += 1) {
    if (p.baseBaselineArgs) {
      const baseEx = await issue(index + 1, { ...p.baseBaselineArgs }, baselineStamp)
      if (!baseEx) break
      bindDifferentialExchangeStamp(host, baseEx.exchangeId, p.targetBind, {
        booleanPair: p.booleanPair,
        boolArm: 'baseline',
      })
      baselineExchanges.push(baseEx)
      const priv = checkTranscriptPrivilegedPersona(host, baseEx, mode, nonAuthz, [
        proofEntry('setup', baseEx),
      ])
      if (priv) return priv
    }
    const order: Array<'control' | 'variant'> =
      index % 2 === 0 ? ['control', 'variant'] : ['variant', 'control']
    for (const which of order) {
      if (roundStop) break
      const armArgs = which === 'control' ? { ...p.baseControlArgs } : { ...p.baseVariantArgs }
      const ex = await issue(index + 1, armArgs, which === 'control' ? controlStamp : variantStamp)
      if (!ex) break
      bindDifferentialExchangeStamp(host, ex.exchangeId, p.targetBind, {
        booleanPair: p.booleanPair,
        boolArm: which === 'control' ? p.controlBoolArm : p.variantBoolArm,
        timingChallenge: p.timingChallenge,
        timingArm: which === 'control' ? 'control' : 'probe',
      })
      if (which === 'control') controlExchanges.push(ex)
      else variantExchanges.push(ex)
      if (index === 0 && which === order[0]) {
        const priv = checkTranscriptPrivilegedPersona(host, ex, mode, nonAuthz, [
          proofEntry(which === 'control' ? 'control' : 'probe', ex),
        ])
        if (priv) return priv
      }
    }
  }

  const arms: DifferentialArms = {
    host,
    args,
    rounds,
    message,
    differingParam: p.differingParam,
    controlExchanges,
    variantExchanges,
    baselineExchanges,
    controlIds: controlExchanges.map(ex => ex.exchangeId),
    variantIds: variantExchanges.map(ex => ex.exchangeId),
    ...(p.booleanPairResolution ? { booleanPairResolution: p.booleanPairResolution } : {}),
    ...(expanded.captured ? { capturedSlot: expanded.captured } : {}),
  }
  const verdict = (
    mode === 'timing'
      ? finishTimingDifferential(arms, p.timingChallenge)
      : finishBooleanDifferential(arms, p.boolParity, p.booleanPair)
  ) as Record<string, unknown>
  return withDifferentialDiagnostics(
    host,
    verdict,
    roundStop,
    rounds,
    armPersonaOf(p.baseVariantArgs),
  )
}

async function runImpactInjectionFallback(
  host: ProveHandlerHost,
  nonce: string,
  session: string,
  rawControl: unknown,
  rawProbe: unknown,
  workerExpected: string,
  vulnClass: string | undefined,
  message: string | undefined,
): Promise<unknown> {
  const controlArgs = normalizeArmTarget(host.defaultOrigin, rawControl, {
    sessionGroupRole: 'control',
    session,
  })
  const probeArgs = normalizeArmTarget(host.defaultOrigin, rawProbe, {
    sessionGroupRole: 'probe',
    session,
  })
  if (workerExpected.length > 0) {
    const control = await host.runHttpExchange(controlArgs, nonce)
    const probe = await host.runHttpExchange(probeArgs, nonce)
    return host.scrubRecord({
      ok: false,
      confirmed: false,
      lead: true,
      endpoint: probe.pathAndQuery,
      control,
      probe,
      claims: [],
      evaluated: false,
      rejectedBy: 'worker_chosen_marker_rejected',
      missingEvidence: ['host_minted_expression_oracle'],
      transcriptSummary: [proofEntry('control', control), proofEntry('probe', probe)],
    })
  }
  const probeReqBody =
    typeof probeArgs.body === 'string'
      ? (parseJsonSafe(probeArgs.body) ?? probeArgs.body)
      : undefined
  const control = await host.runHttpExchange(controlArgs, nonce, hostAssignedStamp('control'))
  const probe = await host.runHttpExchange(probeArgs, nonce, hostAssignedStamp('probe'))
  const impactClaim: Extract<VerifyClaim, { kind: 'impact' }> = {
    kind: 'impact',
    impactClass: 'injection',
    ...(vulnClass ? { vulnClass } : {}),
    controlExchangeIds: [control.exchangeId],
    probeExchangeId: probe.exchangeId,
    ...(probeReqBody !== undefined ? { requestBody: probeReqBody } : {}),
    ...(message ? { message } : {}),
  }
  const check = evaluateClaim(host.transcript, impactClaim, {
    factLog: HostFactLog.fromTranscriptStore(host.transcript, { runId: host.runId }),
  })
  const missingEvidence = check.passed ? [] : describeMissingEvidence(check)
  return host.scrubRecord({
    ok: check.passed,
    confirmed: check.passed,
    endpoint: probe.pathAndQuery,
    control,
    probe,
    claim: impactClaim,
    claims: [impactClaim],
    evaluated: false,
    rejectedBy: check.passed ? null : 'impact',
    missingEvidence,
    transcriptSummary: [proofEntry('control', control), proofEntry('probe', probe)],
  })
}

export async function handleProveInjection(
  host: ProveHandlerHost,
  rawArgs: Record<string, unknown>,
  nonce: string,
): Promise<unknown> {
  const expanded = expandCapturedInjection(host, rawArgs)
  if (!expanded.ok) return expanded.response
  const shaped = shapeInjectionArgs(expanded.args) // arm aliases + shared request fields + bare-object arms (one shape table)
  if (!shaped.ok) throw new Error(shaped.error)
  const args = shaped.args
  const rawControl = args.control,
    rawProbe = args.probe
  const session = typeof args.session === 'string' && args.session ? args.session : 'injection-diff'
  const expectedRaw = args.expectedOutput ?? args.expected_output
  const workerExpected = typeof expectedRaw === 'string' ? expectedRaw.trim() : ''
  const rawFamily = String(args.expressionFamily ?? args.expression_family ?? '')
    .trim()
    .toLowerCase()
  const vulnRaw = args.vulnClass ?? args.vuln_class
  const vulnClass = typeof vulnRaw === 'string' && vulnRaw.trim() ? vulnRaw.trim() : undefined
  const message = typeof args.message === 'string' && args.message ? args.message : undefined
  const intent = injectionExpressionIntent(rawFamily, vulnClass)
  const hasExprPlaceholder = hasAnyPlaceholder(rawProbe, [
    '{{expr}}',
    '{{operandA}}',
    '{{operandB}}',
  ])
  // Fail fast: a compute-expression class confirms only through host-minted challenges, never the impact fallback.
  const preflight = (rejectedBy: string, missing: string, reason: string, endpoint = '') =>
    host.scrubRecord({
      ok: false,
      confirmed: false,
      endpoint,
      evaluated: false,
      claims: [],
      rejectedBy,
      missingEvidence: [missing],
      reason,
      transcriptSummary: [],
    })
  if (intent.computeIntent && !hasExprPlaceholder && workerExpected.length === 0) {
    return preflight(
      'compute_expr_placeholder_missing',
      'host_expression_placeholder',
      `${intent.label} proofs need the host {{expr}} (or {{operandA}}/{{operandB}}) placeholder in the probe slot ` +
        '(pass structured query: { ... } objects instead of manual URL-string encoding); no request was sent.',
    )
  }

  // R2-C-6: Host-minted evaluated-expression differential oracle.
  // Mints two distinct randomized operand challenges per call and verifies each host-computed
  // output appears only in its own probe response, absent from controls and probe requests.
  if (rawFamily || hasExprPlaceholder) {
    const family: ExpressionConstructFamily = intent.family
    const exprBind = proveMintBinding(host)
    const ch1: HostMintedExpressionChallenge = defaultHostMintedOracle.mintExpressionChallenge(
      family,
      '*',
      exprBind,
    )
    let ch2: HostMintedExpressionChallenge = defaultHostMintedOracle.mintExpressionChallenge(
      family,
      '*',
      exprBind,
    )
    if (ch2.expectedOutput === ch1.expectedOutput)
      ch2 = defaultHostMintedOracle.mintExpressionChallenge(family, '*', exprBind)
    const renderChallenge = (spec: unknown, ch: HostMintedExpressionChallenge) =>
      renderTemplateStrings(spec, {
        '{{expr}}': ch.expressionSyntax,
        '{{operandA}}': String(ch.operandA),
        '{{operandB}}': String(ch.operandB),
      })
    const controlArgs = normalizeArmTarget(host.defaultOrigin, rawControl, {
      sessionGroupRole: 'control',
      session,
    })
    const probeArgs1 = normalizeArmTarget(host.defaultOrigin, renderChallenge(rawProbe, ch1), {
      sessionGroupRole: 'probe',
      session,
    })
    const probeArgs2 = normalizeArmTarget(host.defaultOrigin, renderChallenge(rawProbe, ch2), {
      sessionGroupRole: 'probe',
      session,
    })
    const parity1 = checkArmIdentityParity(host.defaultOrigin, controlArgs, probeArgs1)
    const parity2 = checkArmIdentityParity(host.defaultOrigin, controlArgs, probeArgs2)
    if (!parity1.ok || !parity2.ok) {
      const baseReason = !parity1.ok
        ? parity1.reason
        : !parity2.ok
          ? parity2.reason
          : 'arm identity mismatch'
      const reason =
        `${baseReason}. Keep non-injected params (e.g. dispatch guards) identical on both arms, ` +
        'put shared params in top-level query: {...}, or omit control to auto-derive it from probe.'
      return host.scrubRecord({
        ok: false,
        confirmed: false,
        endpoint: String(probeArgs1.path ?? ''),
        evaluated: false,
        rejectedBy: 'injection_arm_identity',
        missingEvidence: ['arm_identity_parity'],
        reason,
        transcriptSummary: [],
      })
    }

    const benignLiteral = paramMapFromArmArgs(controlArgs)[parity1.differingParam] ?? ''
    if (!benignLiteral.trim()) {
      const why =
        `The control arm's ${parity1.differingParam} value is empty; send a benign literal in the slot the probe ` +
        'wraps around {{expr}}. No request was sent.'
      return preflight(
        'compute_expr_control_literal_empty',
        'benign_control_literal',
        why,
        String(probeArgs1.path ?? ''),
      )
    }

    // R4-C-2 / R3-16: Bind full target/arm tuple and stamp per-exchange `hostExpressionChallenge` + provenance.
    const exprBind1 = targetBindingFromArgs(host, probeArgs1, parity1.differingParam, 'probe')
    const exprBind2 = targetBindingFromArgs(host, probeArgs2, parity2.differingParam, 'probe')
    const boundCh1 = defaultHostMintedOracle.bindExpressionChallenge(ch1, exprBind1, 'probe1')
    const boundCh2 = defaultHostMintedOracle.bindExpressionChallenge(ch2, exprBind2, 'probe2')
    const control = await host.runHttpExchange(controlArgs, nonce, hostAssignedStamp('control'))
    const probe1 = await host.runHttpExchange(probeArgs1, nonce, {
      hostExpressionChallenge: boundCh1,
      armProvenance: 'host_assigned',
      hostAssignedArm: 'probe',
    })
    const probe2 = await host.runHttpExchange(probeArgs2, nonce, {
      hostExpressionChallenge: boundCh2,
      armProvenance: 'host_assigned',
      hostAssignedArm: 'probe',
    })
    const control2 = await host.runHttpExchange(controlArgs, nonce, hostAssignedStamp('control'))
    const exBind1 = { ...exprBind1, exchangeId: probe1.exchangeId },
      exBind2 = { ...exprBind2, exchangeId: probe2.exchangeId }
    const exCh1 = defaultHostMintedOracle.bindExpressionChallenge(
      boundCh1,
      exBind1,
      probe1.exchangeId,
    )
    const exCh2 = defaultHostMintedOracle.bindExpressionChallenge(
      boundCh2,
      exBind2,
      probe2.exchangeId,
    )
    host.transcript.updateHostStamps(probe1.exchangeId, { hostExpressionChallenge: exCh1 })
    host.transcript.updateHostStamps(probe2.exchangeId, { hostExpressionChallenge: exCh2 })
    const transcriptSummary = [
      proofEntry('control', control),
      proofEntry('probe', probe1),
      proofEntry('probe', probe2),
      proofEntry('control', control2),
    ]
    const derivedClass =
      family === 'cmdi'
        ? 'command_injection'
        : family === 'sqli'
          ? 'sqli_error'
          : family === 'ssti'
            ? 'ssti'
            : 'injection'
    const rawCtrl1 = host.transcript.body(control.exchangeId) ?? control.body
    const rawCtrl2 = host.transcript.body(control2.exchangeId) ?? control2.body
    const rawProbe1 = host.transcript.body(probe1.exchangeId) ?? probe1.body
    const rawProbe2 = host.transcript.body(probe2.exchangeId) ?? probe2.body
    const verifyArm = (
      ex: ProveHttpExchangeResult,
      armArgs: Record<string, unknown>,
      rawBody: string,
      exCh: HostMintedExpressionChallenge,
      binding: typeof exBind1,
    ) => {
      const rec = host.transcript.get(ex.exchangeId)
      return verifyHostExpressionProbe({
        probeRequest: {
          pathAndQuery: rec?.request?.pathAndQuery ?? String(armArgs.path ?? ''),
          requestBody:
            host.transcript.requestBody(ex.exchangeId) ??
            (typeof armArgs.body === 'string' ? armArgs.body : null),
          requestHeaders:
            rec?.request?.headers ?? (asRecord(armArgs.headers) as Record<string, string> | null),
        },
        probeBody: rawBody,
        probeStatus: ex.status,
        controlBodies: [rawCtrl1, rawCtrl2],
        stampedChallenge: rec?.hostExpressionChallenge ?? exCh,
        expectedChallengeId: exCh.challengeId,
        vulnClass: derivedClass,
        binding,
      })
    }
    const check1 = verifyArm(probe1, probeArgs1, rawProbe1, exCh1, exBind1)
    const check2 = verifyArm(probe2, probeArgs2, rawProbe2, exCh2, exBind2)
    const crossIsolated =
      !rawProbe1.includes(ch2.expectedOutput) && !rawProbe2.includes(ch1.expectedOutput)
    const varying = ch1.expectedOutput !== ch2.expectedOutput
    const all2xx = [control, control2, probe1, probe2].every(
      ex => ex.status >= 200 && ex.status < 300,
    )
    // C13 S5: the pure compute-expr kernel oracle is the confirming authority (benign literal = control's slot value).
    const custodyEx = (ex: ProveHttpExchangeResult) => custodyExchangeOf(host.transcript, ex)
    const kernelCustody = dispatchNonAuthzCustody(
      computeExprCustodyRequest({
        vulnClass: computeExprVulnClassOf(family),
        benignLiteral,
        control: custodyEx(control),
        challenges: [
          {
            ...ch1,
            expressionCarrier: renderedExpressionCarrier(rawProbe, ch1),
            exchange: custodyEx(probe1),
          },
          {
            ...ch2,
            expressionCarrier: renderedExpressionCarrier(rawProbe, ch2),
            exchange: custodyEx(probe2),
          },
        ],
      }),
    )
    const missing = new Set<string>()
    if (!all2xx) missing.add('control_and_probe_2xx')
    if (!varying) missing.add('varying_host_operands')
    if (!kernelCustody.confirmed) missing.add(custodyMissingEvidence(kernelCustody))
    if (!check1.ok || !check2.ok || !crossIsolated) {
      const reasons = `${check1.reason} ${check2.reason}`
      if (/malformed escape/i.test(reasons)) missing.add('clean_request_carrier')
      else if (/anti-reflection/i.test(reasons)) missing.add('non_reflected_expression')
      else if (/control leakage/i.test(reasons)) missing.add('output_absent_from_controls')
      else missing.add('host_computed_output_in_probes')
    }
    const missingEvidence = [...missing]
    const ok = missingEvidence.length === 0
    const hostClaim = {
      kind: 'host_evaluated_expression',
      vulnClass: derivedClass,
      controlIds: [control.exchangeId, control2.exchangeId],
      probeIds: [probe1.exchangeId, probe2.exchangeId],
      hostMintedChallengeIds: [ch1.challengeId, ch2.challengeId],
      message:
        message ??
        `Host-minted ${family} evaluated-expression differential verified across 2 randomized challenges`,
    }
    // R4-C-2: NEVER return `expectedOutput` (or plaintext operands/expressionSyntax) to the worker.
    const publicChallenges = [
      { challengeId: ch1.challengeId, family: ch1.family, mintedAtMs: ch1.mintedAtMs },
      { challengeId: ch2.challengeId, family: ch2.family, mintedAtMs: ch2.mintedAtMs },
    ]
    if (ok && expanded.captured) emitCapturedSlotProved(host, derivedClass)
    return host.scrubRecord({
      ok,
      confirmed: ok,
      endpoint: probe1.pathAndQuery,
      control,
      probe: probe1,
      probe2,
      control2,
      hostMintedChallenges: publicChallenges,
      ...(ok && expanded.captured
        ? {
            capturedSlotCustody: {
              captureId: expanded.captured.captureId,
              slot: expanded.captured.slot,
              baseValue: expanded.captured.baseValue,
              counter: CAPTURED_SLOT_HOST_PAIR_COUNTER,
            },
          }
        : {}),
      kernelCustody,
      claim: hostClaim,
      claims: [hostClaim],
      evaluated: ok,
      rejectedBy: ok ? null : 'injection_differential',
      missingEvidence,
      ...(ok
        ? {}
        : {
            reason: computeExprRejectionReason(family, kernelCustody.reasonCode, missingEvidence),
          }),
      transcriptSummary,
    })
  }

  return runImpactInjectionFallback(
    host,
    nonce,
    session,
    rawControl,
    rawProbe,
    workerExpected,
    vulnClass,
    message,
  )
}
