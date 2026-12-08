/**
 * Bounded 3-style candidate ladder and preflight helpers for `prove.boolean_or_timing_diff`
 * (`ctx.prove.booleanDiff` / `ctx.prove.timingDiff`).
 */
import booleanDiffStylesJson from './boolean-diff-styles.data.json' with { type: 'json' }
import { mintHostBooleanPair, type BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import {
  normalizeStructuralTokens,
  structuralDiffNormalized,
} from '../../kernel/support/structural-diff.ts'
import type { RunScope } from '../../core/fx/run-scope.ts'
import {
  defaultHostMintedOracle,
  type HostMintedBooleanPairChallenge,
  type HostMintedTimingChallenge,
} from '../../proof-receipt.ts'
import { deferRunCleanup, liveRunScope } from '../../run-disposers.ts'
import {
  booleanParityDefectHint,
  checkBooleanArmBaseParity,
  type BooleanArmParityResult,
  type BooleanParityDefect,
} from './boolean-diff-arm-normalizer.ts'
import { checkBaselineArmIdentityParity } from './boolean-diff-placeholder-shaping.ts'
import {
  booleanDifferentialStyleDiagnostics,
  booleanDifferentialStyleLadderForContext,
  booleanDifferentialStyleVariants,
  booleanStyleSinkAlias,
  type BooleanStyleSinkAlias,
} from './boolean-diff-sql-variants.ts'
import {
  armPersonaOf,
  booleanStyleLadderForEmbedding,
  isPrivilegedDifferentialPersona,
  locatePlaceholderLeaf,
  parseExplicitBooleanStyle,
  privilegedPersonaRejectionResponse,
  VALID_BOOLEAN_STYLES,
  unresolvedBooleanStyleVerdict,
  type BooleanPairCandidateEntry,
  type BooleanPairCandidateOutcome,
  type BooleanPairResolution,
  type DifferentialRoundStop,
} from './differential-arg-shaping.ts'
import {
  custodyExchangeOf,
  dispatchNonAuthzCustody,
  queryDiffCustodyRequest,
  queryDiffVulnClassOf,
} from './non-authz-dispatch.ts'
import {
  bindDifferentialExchangeStamp,
  checkArmIdentityParity,
  hostAssignedStamp,
  normalizeArmTarget,
  paramMapFromArmArgs,
  proofEntry,
  proveMintBinding,
  renderTemplateStrings,
  targetBindingFromArgs,
  type ProveHandlerHost,
  type ProveHttpExchangeResult,
} from './verify-prove-handlers-shared.ts'

const CATALOG_SCHEMA = 'kovo-boolean-diff-styles/v1'
const PAIR_FIELDS = ['baseValue', 'trueValue', 'falseValue', 'trueSuffix', 'falseSuffix'] as const

function bad(where: string, problem: string): never {
  throw new Error(`Invalid boolean-diff style catalog: ${where} ${problem}`)
}
const isOneOf = <T extends string>(allowed: readonly T[], v: unknown): v is T =>
  typeof v === 'string' && (allowed as readonly string[]).includes(v)

/** Object with exactly `keys` (unknown or missing keys fail closed). */
function exactRecord(v: unknown, where: string, keys: readonly string[]) {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) bad(where, 'must be an object')
  for (const k of Object.keys(v)) if (!keys.includes(k)) bad(where, `has unknown key "${k}"`)
  for (const k of keys) if (!Object.hasOwn(v, k)) bad(where, `is missing key "${k}"`)
  return v as Record<string, unknown>
}

/** Non-empty array of exact records keyed by unique non-empty string `id`s. */
function idEntries(v: unknown, at: string, keys: readonly string[]) {
  if (!Array.isArray(v) || v.length === 0) bad(at, 'must be a non-empty array')
  const seen = new Set<string>()
  return v.map((entry: unknown, i) => {
    const where = `${at}[${i}]`
    const rec = exactRecord(entry, where, keys)
    const id = rec.id
    if (typeof id !== 'string' || id === '') bad(where, 'id must be a non-empty string')
    if (seen.has(id)) bad(where, `duplicates id "${id}"`)
    seen.add(id)
    return { rec, id, where }
  })
}

/** Fail-closed validator for `boolean-diff-styles.data.json`; throws a descriptive Error on any violation. */
export function parseBooleanDiffStyleCatalog(raw: unknown) {
  const root = exactRecord(raw, 'root', ['schema', 'styles', 'templatePlaceholders', 'invalidHint'])
  if (root.schema !== CATALOG_SCHEMA) bad('schema', `must be "${CATALOG_SCHEMA}"`)
  const synonyms: Record<string, BooleanPairStyle> = {}
  const styles = idEntries(root.styles, 'styles', ['id', 'synonyms'])
  for (const { rec, id, where } of styles) {
    if (!isOneOf(VALID_BOOLEAN_STYLES, id)) bad(where, `id "${id}" is not a boolean pair style`)
    if (!Array.isArray(rec.synonyms)) bad(where, 'synonyms must be an array')
    for (const syn of rec.synonyms as unknown[]) {
      if (typeof syn !== 'string' || !/^[a-z][a-z0-9_]*$/.test(syn)) bad(where, 'bad synonym')
      if (Object.hasOwn(synonyms, syn) || isOneOf(VALID_BOOLEAN_STYLES, syn)) {
        bad(where, `repeats synonym "${syn}"`)
      }
      synonyms[syn] = id
    }
  }
  const phs = idEntries(root.templatePlaceholders, 'templatePlaceholders', [
    'id',
    'token',
    'pairField',
  ])
  const templatePlaceholders = phs.map(({ rec: { token, pairField }, id, where }) => {
    if (typeof token !== 'string' || token === id || !token.includes(id)) {
      bad(where, `token must wrap the variable "${id}"`)
    }
    if (!isOneOf(PAIR_FIELDS, pairField)) bad(where, 'pairField is not a boolean pair field')
    return { token, pairField }
  })
  for (const f of PAIR_FIELDS) {
    const n = templatePlaceholders.filter(p => p.pairField === f).length
    if (n !== 1) bad('templatePlaceholders', `must bind pairField "${f}" exactly once (got ${n})`)
  }
  const hint = root.invalidHint
  if (typeof hint !== 'string' || hint.trim() === '') bad('invalidHint', 'must be non-empty')
  for (const { id } of styles) if (!hint.includes(`'${id}'`)) bad('invalidHint', `omits '${id}'`)
  return { synonyms, templatePlaceholders, invalidHint: hint }
}

const BOOLEAN_DIFF_STYLE_CATALOG = parseBooleanDiffStyleCatalog(booleanDiffStylesJson)

export const BOOLEAN_STYLE_INVALID_HINT = BOOLEAN_DIFF_STYLE_CATALOG.invalidHint

/** `style: null` + `sinkAlias` = run the bounded 3-style ladder in the alias's preferred order. */
export type BooleanStyleArgParse =
  | {
      readonly ok: true
      readonly style: BooleanPairStyle | null
      readonly sinkAlias?: BooleanStyleSinkAlias
    }
  | { readonly ok: false; readonly reason: string }

/**
 * Single caller-facing `booleanStyle` / `boolean_style` normalizer: trims, lowercases, folds `-` / spaces
 * to `_`, maps obvious synonyms (`string` -> `single_quote`, `number` -> `numeric`, ...) and then defers to
 * the strict {@link parseExplicitBooleanStyle}. Sink kinds (`order_by`, `jsonb_key_path`, ...) and quoted leaf
 * embeddings (`json_string`, `quoted`, ...) are not styles: they coerce to `style: null` + a `sinkAlias` that only
 * orders the bounded ladder. Unrecognized values and non-strings still fail closed, with the actionable
 * {@link BOOLEAN_STYLE_INVALID_HINT} appended.
 */
export function normalizeBooleanStyleArg(raw: unknown): BooleanStyleArgParse {
  let candidate = raw
  if (typeof raw === 'string') {
    const folded = raw
      .trim()
      .toLowerCase()
      .replace(/[\s-]+/g, '_')
    const sinkAlias = booleanStyleSinkAlias(folded)
    if (sinkAlias) return { ok: true, style: null, sinkAlias }
    const { synonyms } = BOOLEAN_DIFF_STYLE_CATALOG
    candidate = Object.hasOwn(synonyms, folded) ? synonyms[folded] : folded
  }
  const parsed = parseExplicitBooleanStyle(candidate)
  if (parsed.ok) return parsed
  return {
    ok: false,
    reason: `Invalid booleanStyle (${typeof raw}). ${BOOLEAN_STYLE_INVALID_HINT}`,
  }
}

export interface PreparedDifferentialPlan {
  readonly mode: 'boolean' | 'timing'
  readonly booleanPair: HostMintedBooleanPairChallenge | null
  readonly timingChallenge: HostMintedTimingChallenge | null
  readonly boolParity: BooleanArmParityResult | null
  readonly baseControlArgs: Record<string, unknown>
  readonly baseVariantArgs: Record<string, unknown>
  readonly baseBaselineArgs: Record<string, unknown> | null
  readonly differingParam: string
  readonly controlBoolArm: 'true' | 'false'
  readonly variantBoolArm: 'true' | 'false'
  readonly targetBind: ReturnType<typeof targetBindingFromArgs>
  readonly booleanPairResolution?: BooleanPairResolution
  readonly seedBaseline?: ProveHttpExchangeResult | null
  readonly seedControl?: ProveHttpExchangeResult
  readonly seedVariant?: ProveHttpExchangeResult
  readonly startRound: number
}

export interface BooleanDiffPreflightRejection {
  readonly rejectedBy: string
  readonly reason: string
  readonly missingEvidence: readonly string[]
  readonly parityDefect?: BooleanParityDefect
  readonly hint?: string
  readonly transcriptExchangeIds: readonly string[]
  readonly recordedAtMs: number
}

const PREFLIGHT_TTL_MS = 10 * 60_000
const ZERO_EXCHANGE_PREFLIGHT_TTL_MS = 60_000
const scopePreflightRejections = new WeakMap<RunScope, BooleanDiffPreflightRejection[]>()

const isPreflightEntryFresh = (entry: BooleanDiffPreflightRejection, now: number): boolean => {
  const ttl =
    entry.transcriptExchangeIds.length === 0 ? ZERO_EXCHANGE_PREFLIGHT_TTL_MS : PREFLIGHT_TTL_MS
  return now - entry.recordedAtMs <= ttl
}

/** Record a host `ctx.prove.booleanDiff` preflight rejection on the run's `RunScope` so Mode D preserves it. */
function recordBooleanDiffPreflightRejection(
  runId: string,
  rejection: Omit<BooleanDiffPreflightRejection, 'recordedAtMs'>,
): void {
  const scope = liveRunScope(runId)
  if (!scope) return
  const now = Date.now()
  const active = (scopePreflightRejections.get(scope) ?? []).filter(r =>
    isPreflightEntryFresh(r, now),
  )
  active.push({ ...rejection, recordedAtMs: now })
  scopePreflightRejections.set(scope, active)
  deferRunCleanup(runId, 'boolean-diff-preflight-rejections', () => {
    scopePreflightRejections.delete(scope)
  })
}

/**
 * Drain the latest zero-exchange preflight rejection for `runId` after the script verdict already
 * reported it directly, preventing a later unstamped `ctx.http` script from inheriting a stale error.
 */
export function drainZeroExchangeBooleanDiffPreflight(runId: string): void {
  const scope = liveRunScope(runId)
  const list = scope ? scopePreflightRejections.get(scope) : undefined
  if (!scope || !list || list.length === 0) return
  for (let i = list.length - 1; i >= 0; i -= 1) {
    if (list[i]!.transcriptExchangeIds.length === 0) {
      list.splice(i, 1)
      break
    }
  }
  if (list.length === 0) scopePreflightRejections.delete(scope)
}

/** Match and consume the latest preflight rejection for an unstamped `query_differential` transcript. */
export function consumeBooleanDiffPreflightRejection(
  runId: string,
  transcriptExchangeIds: readonly string[],
): BooleanDiffPreflightRejection | null {
  const scope = liveRunScope(runId)
  const list = scope ? scopePreflightRejections.get(scope) : undefined
  if (!scope || !list || list.length === 0) return null
  const now = Date.now()
  for (let i = list.length - 1; i >= 0; i -= 1) {
    if (!isPreflightEntryFresh(list[i]!, now)) list.splice(i, 1)
  }
  if (list.length === 0) {
    scopePreflightRejections.delete(scope)
    return null
  }
  const idSet = new Set(transcriptExchangeIds)
  for (let i = list.length - 1; i >= 0; i -= 1) {
    const entry = list[i]!
    if (
      entry.transcriptExchangeIds.length > 0 &&
      entry.transcriptExchangeIds.every(id => idSet.has(id))
    ) {
      list.splice(i, 1)
      if (list.length === 0) scopePreflightRejections.delete(scope)
      return entry
    }
  }
  for (let i = list.length - 1; i >= 0; i -= 1) {
    if (list[i]!.transcriptExchangeIds.length === 0) {
      const [entry] = list.splice(i, 1)
      if (list.length === 0) scopePreflightRejections.delete(scope)
      return entry!
    }
  }
  return null
}

function recordBooleanRejection(
  host: ProveHandlerHost,
  verdict: Record<string, unknown>,
  parityDefect?: BooleanParityDefect,
): void {
  const rejectedBy = typeof verdict.rejectedBy === 'string' ? verdict.rejectedBy : ''
  if (!rejectedBy) return
  const stats =
    verdict.stats && typeof verdict.stats === 'object'
      ? (verdict.stats as Record<string, unknown>)
      : {}
  const reason = typeof stats.reason === 'string' ? stats.reason : rejectedBy
  const missingEvidence = Array.isArray(verdict.missingEvidence)
    ? verdict.missingEvidence.filter((m): m is string => typeof m === 'string')
    : []
  const hint = typeof verdict.hint === 'string' ? verdict.hint : undefined
  recordBooleanDiffPreflightRejection(host.runId, {
    rejectedBy,
    reason,
    missingEvidence,
    ...(parityDefect ? { parityDefect } : {}),
    ...(hint ? { hint } : {}),
    transcriptExchangeIds: host.transcript.list().map(r => r.exchangeId),
  })
}

export function rejectDifferential(
  host: ProveHandlerHost,
  mode: 'boolean' | 'timing',
  rejectedBy: string,
  missing: string,
  reason: string,
  endpoint: string | null = null,
  extraStats?: Record<string, unknown>,
  opts?: { readonly parityDefect?: BooleanParityDefect; readonly hint?: string },
): Record<string, unknown> {
  const defectTag = opts?.parityDefect ? `[${opts.parityDefect}]` : ''
  const taggedReason =
    defectTag && !reason.startsWith(defectTag) ? `${defectTag} ${reason}` : reason
  const topReason = opts?.parityDefect
    ? `${taggedReason}${opts.hint && opts.hint !== reason ? ` Fix: ${opts.hint}` : ''}`
    : reason
  const verdict = host.scrubRecord({
    ok: false,
    confirmed: false,
    mode,
    endpoint,
    controlIds: [],
    variantIds: [],
    claims: [],
    reason: topReason,
    stats: {
      reason,
      ...(opts?.parityDefect ? { parityDefect: opts.parityDefect } : {}),
      ...(extraStats ?? {}),
    },
    exchanges: { control: [], variant: [] },
    rejectedBy,
    ...(opts?.parityDefect ? { parityDefect: opts.parityDefect } : {}),
    ...(opts?.hint ? { hint: opts.hint } : {}),
    missingEvidence: [missing],
    transcriptSummary: [],
  })
  if (mode === 'boolean') recordBooleanRejection(host, verdict, opts?.parityDefect)
  return verdict
}

export function checkDifferentialArmParity(
  host: ProveHandlerHost,
  mode: 'boolean' | 'timing',
  ctl: Record<string, unknown>,
  variant: Record<string, unknown>,
  baseline: Record<string, unknown> | null,
): { ok: true; differingParam: string } | { ok: false; response: Record<string, unknown> } {
  const endpoint = String(variant.path ?? '')
  const parity = checkArmIdentityParity(host.defaultOrigin, ctl, variant)
  if (!parity.ok) {
    return {
      ok: false,
      response: rejectDifferential(
        host,
        mode,
        mode === 'timing' ? 'timing' : 'structural_diff',
        'arm_identity_parity',
        `Differential arm identity rejected: ${parity.reason}`,
        endpoint,
        undefined,
        mode === 'boolean'
          ? {
              parityDefect: 'arm_identity_parity',
              hint: booleanParityDefectHint('arm_identity_parity'),
            }
          : undefined,
      ),
    }
  }
  if (baseline) {
    const bp = checkBaselineArmIdentityParity(
      host.defaultOrigin,
      baseline,
      ctl,
      variant,
      parity.differingParam,
    )
    if (!bp.ok) {
      return {
        ok: false,
        response: rejectDifferential(
          host,
          mode,
          mode === 'timing' ? 'timing' : 'boolean_base_mismatch',
          'arm_identity_parity',
          `Differential baseline arm identity rejected: ${bp.reason}`,
          endpoint,
          { differingParam: parity.differingParam },
          mode === 'boolean'
            ? {
                parityDefect: 'baseline_arm_identity_mismatch',
                hint: booleanParityDefectHint(
                  'baseline_arm_identity_mismatch',
                  parity.differingParam,
                ),
              }
            : undefined,
        ),
      }
    }
  }
  return { ok: true, differingParam: parity.differingParam }
}

export function preflightPrivilegedPersona(
  host: ProveHandlerHost,
  mode: 'boolean' | 'timing',
  nonAuthz: boolean,
  variantArgs: Record<string, unknown>,
): Record<string, unknown> | null {
  const persona = armPersonaOf(variantArgs)
  if (!nonAuthz || !persona || !isPrivilegedDifferentialPersona(persona)) return null
  const response = host.scrubRecord(
    privilegedPersonaRejectionResponse({
      mode,
      endpoint: String(variantArgs.path ?? ''),
      persona,
    }),
  )
  if (mode === 'boolean') recordBooleanRejection(host, response)
  return response
}

export function checkTranscriptPrivilegedPersona(
  host: ProveHandlerHost,
  ex: ProveHttpExchangeResult,
  mode: 'boolean' | 'timing',
  nonAuthz: boolean,
  summary: readonly Record<string, unknown>[],
): Record<string, unknown> | null {
  if (!nonAuthz) return null
  const txReq = host.transcript.get(ex.exchangeId)?.request
  const persona = txReq?.personaHandle ?? ex.personaHandle
  if (
    !persona ||
    !isPrivilegedDifferentialPersona(persona, txReq?.actorRoleLabel, txReq?.actorPrivilege)
  ) {
    return null
  }
  const response = host.scrubRecord(
    privilegedPersonaRejectionResponse({
      mode,
      endpoint: ex.pathAndQuery,
      persona,
      transcriptSummary: summary,
    }),
  )
  if (mode === 'boolean') recordBooleanRejection(host, response)
  return response
}

export function prepareBooleanCandidate(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  session: string,
  baseVal: string,
  style: BooleanPairStyle,
):
  | { ok: true; plan: PreparedDifferentialPlan; style: BooleanPairStyle }
  | { ok: false; response: Record<string, unknown> } {
  const mintBinding = proveMintBinding(host)
  const booleanPair = mintHostBooleanPair(baseVal, {
    style,
    oracle: {
      mintBooleanPair: (b, o) =>
        defaultHostMintedOracle.mintBooleanPair(b, { ...o, binding: mintBinding }),
    },
  })
  const repl: Record<string, string> = Object.fromEntries(
    BOOLEAN_DIFF_STYLE_CATALOG.templatePlaceholders.map(p => [p.token, booleanPair[p.pairField]]),
  )
  const baseControlArgs = normalizeArmTarget(
    host.defaultOrigin,
    renderTemplateStrings(args.control, repl),
    { sessionGroupRole: 'control', session },
  )
  const baseVariantArgs = normalizeArmTarget(
    host.defaultOrigin,
    renderTemplateStrings(args.variant, repl),
    { sessionGroupRole: 'probe', session },
  )
  const baseBaselineArgs =
    args.baseline !== undefined && args.baseline !== null
      ? normalizeArmTarget(host.defaultOrigin, renderTemplateStrings(args.baseline, repl), {
          sessionGroupRole: 'setup',
          session,
        })
      : null
  const parity = checkDifferentialArmParity(
    host,
    'boolean',
    baseControlArgs,
    baseVariantArgs,
    baseBaselineArgs,
  )
  if (!parity.ok) return parity
  const ctlP = paramMapFromArmArgs(baseControlArgs)
  const varP = paramMapFromArmArgs(baseVariantArgs)
  const baseP = baseBaselineArgs ? paramMapFromArmArgs(baseBaselineArgs) : null
  const boolParity = checkBooleanArmBaseParity({
    controlValue: ctlP[parity.differingParam] ?? '',
    variantValue: varP[parity.differingParam] ?? '',
    ...(baseP ? { baselineValue: baseP[parity.differingParam] ?? '' } : {}),
    hostPair: booleanPair,
  })
  if (!boolParity.ok) {
    const defect = boolParity.parityDefect
    return {
      ok: false,
      response: rejectDifferential(
        host,
        'boolean',
        'boolean_base_mismatch',
        'boolean_base_value_parity',
        `Boolean base-value parity rejected: ${boolParity.reason}`,
        String(baseVariantArgs.path ?? ''),
        { differingParam: parity.differingParam },
        {
          parityDefect: defect,
          hint: booleanParityDefectHint(defect, parity.differingParam),
        },
      ),
    }
  }
  const controlBoolArm: 'true' | 'false' = boolParity.controlTruth === false ? 'false' : 'true'
  return {
    ok: true,
    style,
    plan: {
      mode: 'boolean',
      booleanPair,
      timingChallenge: null,
      boolParity,
      baseControlArgs,
      baseVariantArgs,
      baseBaselineArgs,
      differingParam: parity.differingParam,
      controlBoolArm,
      variantBoolArm: controlBoolArm === 'true' ? 'false' : 'true',
      targetBind: targetBindingFromArgs(host, baseVariantArgs, parity.differingParam),
      startRound: 0,
    },
  }
}

function candidateRow(
  style: BooleanPairStyle,
  outcome: BooleanPairCandidateOutcome,
  baselineStatus: number | null,
  trueStatus: number | null,
  falseStatus: number | null,
  trueMatchesBaseline: boolean | null = null,
  falseDiffersFromTrue: boolean | null = null,
): BooleanPairCandidateEntry {
  return {
    style,
    outcome,
    baselineStatus,
    trueStatus,
    falseStatus,
    trueMatchesBaseline,
    falseDiffersFromTrue,
  }
}

export async function probeBooleanStyleLadder(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  nonce: string,
  session: string,
  baseVal: string,
  rounds: number,
  nonAuthz: boolean,
  preferredStyle: BooleanPairStyle | null = null,
): Promise<
  { ok: true; plan: PreparedDifferentialPlan } | { ok: false; response: Record<string, unknown> }
> {
  const leaf = locatePlaceholderLeaf(args.control, args.variant, args.baseline)
  const baseLadder = booleanStyleLadderForEmbedding(leaf?.embedding)
  const contextVariants = booleanDifferentialStyleVariants({
    arms: [args.control, args.variant, args.baseline],
    sqlContext: typeof args.sqlContext === 'string' ? args.sqlContext : null,
  })
  const contextualLadder = booleanDifferentialStyleLadderForContext(
    baseLadder,
    contextVariants.map(v => v.kind),
  )
  const ladder: readonly BooleanPairStyle[] = preferredStyle
    ? [preferredStyle, ...contextualLadder.filter(s => s !== preferredStyle)]
    : contextualLadder
  const candidateMatrix: BooleanPairCandidateEntry[] = []
  const ladderSummary: Array<Record<string, unknown>> = []
  const twoXx: Array<{
    baseEx: ProveHttpExchangeResult | null
    trueEx: ProveHttpExchangeResult
    falseEx: ProveHttpExchangeResult
  }> = []
  let ladderStop: DifferentialRoundStop | null = null
  let lastEndpoint: string | null = null
  let lastDiffParam: string | null = null
  let resolvedPersona: string | null = null

  const sendProbe = async (
    armArgs: Record<string, unknown>,
    role: 'setup' | 'control' | 'probe',
  ) => {
    try {
      return {
        ok: true as const,
        ex: await host.runHttpExchange(armArgs, nonce, hostAssignedStamp(role)),
      }
    } catch (err) {
      return { ok: false as const, error: err instanceof Error ? err.message : String(err) }
    }
  }

  for (const style of ladder) {
    const prep = prepareBooleanCandidate(host, args, session, baseVal, style)
    if (!prep.ok) return prep
    const cand = prep.plan
    lastEndpoint = String(cand.baseVariantArgs.path ?? '')
    lastDiffParam = cand.differingParam
    resolvedPersona = armPersonaOf(cand.baseVariantArgs)
    const privPre = preflightPrivilegedPersona(host, 'boolean', nonAuthz, cand.baseVariantArgs)
    if (privPre) return { ok: false, response: privPre }

    let baseEx: ProveHttpExchangeResult | null = null
    if (cand.baseBaselineArgs) {
      const r = await sendProbe({ ...cand.baseBaselineArgs }, 'setup')
      if (!r.ok) {
        ladderStop = { kind: 'exchange_failed', round: 1, error: r.error }
        candidateMatrix.push(candidateRow(style, 'exchange_failed', null, null, null))
        break
      }
      baseEx = r.ex
      ladderSummary.push(proofEntry('setup', baseEx, `boolean_style_probe:${style}`))
      const priv = checkTranscriptPrivilegedPersona(
        host,
        baseEx,
        'boolean',
        nonAuthz,
        ladderSummary,
      )
      if (priv) return { ok: false, response: priv }
      if (baseEx.status >= 400) {
        candidateMatrix.push(
          candidateRow(
            style,
            baseEx.status >= 500 ? 'server_error' : 'client_error',
            baseEx.status,
            null,
            null,
          ),
        )
        break
      }
    }

    const ctlR = await sendProbe({ ...cand.baseControlArgs }, 'control')
    if (!ctlR.ok) {
      ladderStop = { kind: 'exchange_failed', round: 1, error: ctlR.error }
      candidateMatrix.push(
        candidateRow(style, 'exchange_failed', baseEx?.status ?? null, null, null),
      )
      break
    }
    const ctlEx = ctlR.ex
    ladderSummary.push(proofEntry('control', ctlEx, `boolean_style_probe:${style}`))
    const ctlPriv = checkTranscriptPrivilegedPersona(
      host,
      ctlEx,
      'boolean',
      nonAuthz,
      ladderSummary,
    )
    if (ctlPriv) return { ok: false, response: ctlPriv }
    const ctlIsTrue = cand.controlBoolArm === 'true'
    if (ctlEx.status >= 400) {
      candidateMatrix.push(
        candidateRow(
          style,
          ctlEx.status >= 500 ? 'server_error' : 'client_error',
          baseEx?.status ?? null,
          ctlIsTrue ? ctlEx.status : null,
          ctlIsTrue ? null : ctlEx.status,
        ),
      )
      continue
    }

    const varR = await sendProbe({ ...cand.baseVariantArgs }, 'probe')
    if (!varR.ok) {
      ladderStop = { kind: 'exchange_failed', round: 1, error: varR.error }
      candidateMatrix.push(
        candidateRow(
          style,
          'exchange_failed',
          baseEx?.status ?? null,
          ctlIsTrue ? ctlEx.status : null,
          ctlIsTrue ? null : ctlEx.status,
        ),
      )
      break
    }
    const varEx = varR.ex
    ladderSummary.push(proofEntry('probe', varEx, `boolean_style_probe:${style}`))
    const trueEx = ctlIsTrue ? ctlEx : varEx
    const falseEx = ctlIsTrue ? varEx : ctlEx
    if (varEx.status >= 400) {
      candidateMatrix.push(
        candidateRow(
          style,
          varEx.status >= 500 ? 'server_error' : 'client_error',
          baseEx?.status ?? null,
          trueEx.status,
          falseEx.status,
        ),
      )
      continue
    }

    const normTrue = normalizeStructuralTokens(trueEx.body)
    const normFalse = normalizeStructuralTokens(falseEx.body)
    const trueMatchesBaseline = baseEx
      ? structuralDiffNormalized(normalizeStructuralTokens(baseEx.body), normTrue).normalizedEqual
      : null
    const falseDiffersFromTrue = !structuralDiffNormalized(normTrue, normFalse).normalizedEqual
    const matched = trueMatchesBaseline !== false && falseDiffersFromTrue
    candidateMatrix.push(
      candidateRow(
        style,
        matched ? 'resolved' : 'no_separation',
        baseEx?.status ?? null,
        trueEx.status,
        falseEx.status,
        trueMatchesBaseline,
        falseDiffersFromTrue,
      ),
    )
    if (!matched) {
      twoXx.push({ baseEx, trueEx, falseEx })
      continue
    }
    if (baseEx) {
      bindDifferentialExchangeStamp(host, baseEx.exchangeId, cand.targetBind, {
        booleanPair: cand.booleanPair,
        boolArm: 'baseline',
      })
    }
    bindDifferentialExchangeStamp(host, ctlEx.exchangeId, cand.targetBind, {
      booleanPair: cand.booleanPair,
      boolArm: cand.controlBoolArm,
    })
    bindDifferentialExchangeStamp(host, varEx.exchangeId, cand.targetBind, {
      booleanPair: cand.booleanPair,
      boolArm: cand.variantBoolArm,
    })
    return {
      ok: true,
      plan: {
        ...cand,
        booleanPairResolution: {
          style,
          persona: resolvedPersona,
          candidateMatrix,
        },
        seedBaseline: baseEx,
        seedControl: ctlEx,
        seedVariant: varEx,
        startRound: 1,
      },
    }
  }

  const cx = (ex: ProveHttpExchangeResult) => custodyExchangeOf(host.transcript, ex)
  const fallbackReq =
    twoXx.length >= 2 && twoXx[0]!.baseEx
      ? queryDiffCustodyRequest({
          vulnClass: queryDiffVulnClassOf(
            typeof args.vulnClass === 'string' ? args.vulnClass : undefined,
          ),
          baseline: cx(twoXx[0]!.baseEx),
          trueArms: [cx(twoXx[0]!.trueEx), cx(twoXx[1]!.trueEx)],
          falseArms: [cx(twoXx[0]!.falseEx), cx(twoXx[1]!.falseEx)],
        })
      : null
  const baseUnresolved = unresolvedBooleanStyleVerdict({
    endpoint: lastEndpoint,
    rounds,
    differingParam: lastDiffParam,
    persona: resolvedPersona,
    leaf,
    candidateMatrix,
    stop: ladderStop,
    kernelCustody: fallbackReq ? dispatchNonAuthzCustody(fallbackReq) : undefined,
    transcriptSummary: ladderSummary,
  })
  // The unresolved rejection names the sink-appropriate differential shapes so the next attempt is not a repeat.
  const unresolved = host.scrubRecord({
    ...baseUnresolved,
    stats: {
      ...(typeof baseUnresolved.stats === 'object' && baseUnresolved.stats
        ? baseUnresolved.stats
        : {}),
      ladderContextVariants: booleanDifferentialStyleDiagnostics(contextVariants),
    },
  })
  recordBooleanRejection(host, unresolved)
  return { ok: false, response: unresolved }
}
