/**
 * Typed OracleSpec Registry & Admission Contract (`R3-13`): oracle identity, CWE ownership, strongest-wins
 * `labelToOracle()`, terminal contracts, impact alignment, boundary classes, and claim-evaluator dispatch.
 * Pure leaf module: its only runtime import is `src/vuln-taxonomy.ts` (D1 taxonomy closure).
 */
import { lookupVulnTaxonomy } from '../vuln-taxonomy.ts'

const RULES = [
  'impact', 'oob', 'timing', 'boolean', 'status_differential',
  'browser', 'redirect', 'conserved_balance', 'auth_bypass', 'webhook',
] as const
export type OracleRuleId = (typeof RULES)[number]

const V8_FAMS = [
  'dual_tenant_abac', 'temporal_revocation', 'economic_conservation',
  'cryptographic_scope_replay', 'parser_cache_differential', 'cross_surface_pivot',
] as const
export type V8OracleFamilyId = (typeof V8_FAMS)[number]

const IMPACTS = [
  'authorization', 'bfla', 'mass_assignment', 'csrf',
  'business_logic', 'markup', 'disclosure', 'injection',
] as const
export type OracleImpactClass = (typeof IMPACTS)[number] | 'other'

const BOUNDARIES = ['auth', 'access', 'mfa', 'other'] as const
export type OracleBoundaryClass = (typeof BOUNDARIES)[number]

const V8_CONTRACTS = [
  'v8_dual_tenant', 'v8_temporal', 'v8_economic', 'v8_crypto', 'v8_parser_cache', 'v8_pivot',
] as const
const SH_CONTRACTS = [
  'access_control', 'auth_or_logic', 'oob', 'browser', 'injection_or_redirect',
] as const
export type OracleTerminalContractKind = (typeof V8_CONTRACTS)[number] | (typeof SH_CONTRACTS)[number]

const BINDINGS = [
  'nonce', 'persona_tenant', 'canary', 'host_challenge', 'crypto_signature', 'state_ledger', 'none_ticketed',
] as const
export type OracleBindingKind = (typeof BINDINGS)[number]

const PROVENANCES = ['host_observed', 'host_minted', 'worker_citation'] as const
export type OracleInputProvenance = (typeof PROVENANCES)[number]

const REFLECTIONS = ['anti_reflection_required', 'executable_context_only', 'not_applicable'] as const
export type OracleReflectionPolicy = (typeof REFLECTIONS)[number]

const PUBLICNESS = ['non_public_required', 'not_applicable'] as const
export type OraclePublicnessPolicy = (typeof PUBLICNESS)[number]

const CLAIMS = [
  'oob', 'timing', 'structural_diff', 'race', 'impact',
  'boundary', 'mfa', 'dom_sentinel', 'composite_receipt', 'host_evaluated_expression',
] as const
export type OracleClaimKind = (typeof CLAIMS)[number]

export type OracleSpecKind = 'single_hop' | 'v8_family'
export type OracleSpecScope = 'all' | OracleSpecKind

export interface OracleInputSpec {
  readonly name: string
  readonly provenance: OracleInputProvenance
  readonly required: boolean
}

const CTL_ROLES = [
  'denied_unauthenticated', 'denied_unauthorized', 'denied_tampered', 'denied_revoked',
  'entitled_owner_or_baseline', 'benign_control', 'serial_control',
] as const
export type OracleControlRole = (typeof CTL_ROLES)[number]

const CTL_DIFFS = [
  'bypass_artifact', 'persona_or_tenant', 'role_privilege', 'request_payload',
  'signature_or_scope', 'time_after_revocation', 'concurrency', 'cache_poison_input',
] as const
export type OracleControlDiffDimension = (typeof CTL_DIFFS)[number]

const CTL_OUTCOMES = [
  'denied_401_or_403', 'denied_4xx', 'clean_baseline_2xx', 'invariant_preserved',
] as const
export type OracleControlOutcome = (typeof CTL_OUTCOMES)[number]

export interface OracleControlContract {
  readonly role: OracleControlRole
  readonly differsOnlyIn: readonly OracleControlDiffDimension[]
  readonly mustBe: OracleControlOutcome
}

export interface OracleControlSpec {
  readonly kind: string
  readonly description: string
  /** R3-17: Declarative negative-control contract enforced by `assertLegitimateControl()`. */
  readonly contract?: OracleControlContract
}

export interface OracleArchetypeExemption {
  readonly archetype: string
  readonly ticket: string
  readonly reason: string
  readonly expires: string
}

export interface OracleEvidenceAlignment {
  readonly key: string
  readonly vulnClass: string
  readonly cwe: string
  readonly category: string
  readonly cweNumbers: readonly number[]
}

export interface OracleSpec {
  readonly id: string
  readonly kind: OracleSpecKind
  readonly singleHopRule?: OracleRuleId
  readonly v8Family?: V8OracleFamilyId
  readonly impactClass?: Exclude<OracleImpactClass, 'other'>
  readonly canonicalVulnClass: string
  readonly cwes: readonly string[]
  readonly labels: readonly string[]
  readonly labelPrefixes?: readonly string[]
  readonly terminalContract: OracleTerminalContractKind
  readonly boundaryClass: OracleBoundaryClass
  readonly descriptorImpactClass: OracleImpactClass | null
  readonly descriptorImpactLabelOverrides?: Readonly<Record<string, OracleImpactClass>>
  readonly evidenceAlignment?: OracleEvidenceAlignment
  readonly claimKinds: readonly OracleClaimKind[]
  /** Higher rank = stricter evidence bar. `labelToOracle()` ALWAYS selects highest rank. */
  readonly strictnessRank: number
  readonly inputs: readonly OracleInputSpec[]
  readonly controls: readonly OracleControlSpec[]
  readonly bindingKind: OracleBindingKind
  readonly bindingTicket?: string
  readonly reflectionPolicy: OracleReflectionPolicy
  readonly publicnessPolicy: OraclePublicnessPolicy
  readonly archetypeExemptions: readonly OracleArchetypeExemption[]
}

export interface LabelToOracleQuery {
  readonly label?: string | null
  readonly vulnClass?: string | null
  readonly labels?: readonly string[]
  readonly cwe?: string | null
  readonly cwes?: readonly string[]
  readonly claimKind?: OracleClaimKind | null
  readonly terminalVulnClass?: string | null
  readonly oobEventIds?: readonly string[]
  readonly scope?: OracleSpecScope
  /** Promote exact matches to the canonical strongest spec sharing the matched spec's primary CWE. */
  readonly canonical?: boolean
  /** Strict label-only lookup: ZERO CWE-token sniffing and ZERO CWE-family expansion. */
  readonly exactLabelOnly?: boolean
}

export interface OracleSpecAdmissionError {
  readonly field: string
  readonly message: string
}

const VALID_CWE_RE = /^CWE-[1-9]\d*$/
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/
const VALID_PREFIX_RE = /^[a-z0-9][a-z0-9_-]*$/
const VALID_SPEC_ID_RE = /^[a-z0-9][a-z0-9:_-]{1,63}$/

const VALID_RULES: ReadonlySet<OracleRuleId> = new Set(RULES)
const VALID_V8_FAMS: ReadonlySet<V8OracleFamilyId> = new Set(V8_FAMS)
const VALID_IMPACTS: ReadonlySet<Exclude<OracleImpactClass, 'other'>> = new Set(IMPACTS)
const VALID_DESC_IMPACTS: ReadonlySet<OracleImpactClass> = new Set([...IMPACTS, 'other'])
const VALID_BOUNDARIES: ReadonlySet<OracleBoundaryClass> = new Set(BOUNDARIES)
const VALID_V8_CONTRACTS: ReadonlySet<OracleTerminalContractKind> = new Set(V8_CONTRACTS)
const VALID_SH_CONTRACTS: ReadonlySet<OracleTerminalContractKind> = new Set(SH_CONTRACTS)
const VALID_CLAIMS: ReadonlySet<OracleClaimKind> = new Set(CLAIMS)
const VALID_PROVENANCES: ReadonlySet<OracleInputProvenance> = new Set(PROVENANCES)
const VALID_BINDINGS: ReadonlySet<OracleBindingKind> = new Set(BINDINGS)
const VALID_REFLECTIONS: ReadonlySet<OracleReflectionPolicy> = new Set(REFLECTIONS)
const VALID_PUBLICNESS: ReadonlySet<OraclePublicnessPolicy> = new Set(PUBLICNESS)
const VALID_CTL_ROLES: ReadonlySet<OracleControlRole> = new Set(CTL_ROLES)
const VALID_CTL_DIFFS: ReadonlySet<OracleControlDiffDimension> = new Set(CTL_DIFFS)
const VALID_CTL_OUTCOMES: ReadonlySet<OracleControlOutcome> = new Set(CTL_OUTCOMES)

/** Normalize a CWE token (e.g. `"cwe-89"` or `"CWE-89"`) to `"CWE-89"`, or null when invalid. */
export function normalizeOracleCwe(raw: string | null | undefined): string | null {
  if (!raw) return null
  const trimmed = raw.trim().toUpperCase()
  return VALID_CWE_RE.test(trimmed) ? trimmed : null
}

/** Validate an `OracleSpec` against the R3-13 admission contract. Returns all violations. */
export function validateOracleSpec(spec: OracleSpec, opts?: { todayIso?: string }): OracleSpecAdmissionError[] {
  const errors: OracleSpecAdmissionError[] = []
  const add = (field: string, message: string) => errors.push({ field, message })
  const err = (field: string, detail: string) => add(field, `Spec "${spec.id}" ${detail}`)

  if (!spec.id || !VALID_SPEC_ID_RE.test(spec.id)) add('id', `Invalid oracle spec id "${spec.id}".`)
  if (spec.kind === 'single_hop') {
    if (!spec.singleHopRule || !VALID_RULES.has(spec.singleHopRule)) {
      add('singleHopRule', `single_hop spec "${spec.id}" requires a valid singleHopRule.`)
    }
    if (spec.v8Family !== undefined) add('v8Family', `single_hop spec "${spec.id}" must not declare v8Family.`)
    if (spec.singleHopRule === 'impact' && (!spec.impactClass || !VALID_IMPACTS.has(spec.impactClass))) {
      add('impactClass', `impact spec "${spec.id}" requires a valid impactClass.`)
    }
    if (spec.impactClass !== undefined && !VALID_IMPACTS.has(spec.impactClass)) {
      err('impactClass', `declares invalid impactClass "${String(spec.impactClass)}".`)
    }
    if (!VALID_SH_CONTRACTS.has(spec.terminalContract)) {
      add('terminalContract', `single_hop spec "${spec.id}" declares invalid terminalContract "${String(spec.terminalContract)}".`)
    }
  } else if (spec.kind === 'v8_family') {
    if (!spec.v8Family || !VALID_V8_FAMS.has(spec.v8Family)) {
      add('v8Family', `v8_family spec "${spec.id}" requires a valid v8Family.`)
    }
    if (spec.singleHopRule !== undefined) add('singleHopRule', `v8_family spec "${spec.id}" must not declare singleHopRule.`)
    if (!VALID_V8_CONTRACTS.has(spec.terminalContract)) {
      add(
        'terminalContract',
        `v8_family spec "${spec.id}" must pair with a v8_* terminalContract (got "${String(spec.terminalContract)}").`,
      )
    }
  } else {
    add('kind', `Unsupported oracle spec kind "${String(spec.kind)}".`)
  }

  if (!VALID_BOUNDARIES.has(spec.boundaryClass)) err('boundaryClass', `declares invalid boundaryClass "${String(spec.boundaryClass)}".`)
  if (spec.descriptorImpactClass !== null && !VALID_DESC_IMPACTS.has(spec.descriptorImpactClass)) {
    err('descriptorImpactClass', `declares invalid descriptorImpactClass "${String(spec.descriptorImpactClass)}".`)
  }
  if (spec.descriptorImpactLabelOverrides !== undefined) {
    for (const [k, v] of Object.entries(spec.descriptorImpactLabelOverrides)) {
      if (!k || k !== k.trim().toLowerCase() || !VALID_DESC_IMPACTS.has(v)) {
        err('descriptorImpactLabelOverrides', `declares invalid override "${k}" -> "${String(v)}".`)
      }
    }
  }
  if (!Array.isArray(spec.claimKinds)) {
    err('claimKinds', 'must declare a claimKinds array.')
  } else {
    for (const ck of spec.claimKinds) {
      if (!VALID_CLAIMS.has(ck)) err('claimKinds', `declares invalid claimKind "${String(ck)}".`)
    }
  }
  if (!spec.canonicalVulnClass || !spec.canonicalVulnClass.trim()) err('canonicalVulnClass', 'requires a non-empty canonicalVulnClass.')
  if (!Array.isArray(spec.cwes) || spec.cwes.length === 0) {
    err('cwes', 'must declare at least one canonical CWE.')
  } else {
    for (const cwe of spec.cwes) if (!VALID_CWE_RE.test(cwe)) err('cwes', `declares invalid CWE "${cwe}".`)
  }
  if (!Array.isArray(spec.labels) || spec.labels.length === 0) {
    err('labels', 'must declare at least one lowercase label.')
  } else {
    for (const label of spec.labels) {
      if (!label || label !== label.trim().toLowerCase() || VALID_CWE_RE.test(label.toUpperCase())) {
        err('labels', `label "${label}" must be a non-CWE trimmed lowercase identifier.`)
      }
    }
  }
  if (spec.labelPrefixes !== undefined) {
    for (const prefix of spec.labelPrefixes) {
      if (!prefix || prefix !== prefix.trim().toLowerCase() || !VALID_PREFIX_RE.test(prefix)) {
        err('labelPrefixes', `labelPrefix "${prefix}" must be a non-empty lowercase prefix token.`)
      }
    }
  }
  if (!Number.isInteger(spec.strictnessRank) || spec.strictnessRank < 1 || spec.strictnessRank > 100) {
    err('strictnessRank', 'strictnessRank must be an integer in 1..100.')
  }

  if (!Array.isArray(spec.inputs) || spec.inputs.length === 0) {
    err('inputs', 'must declare input provenance.')
  } else {
    let hasHost = false
    for (const inp of spec.inputs) {
      if (!inp.name || !inp.name.trim()) err('inputs', 'has an unnamed input.')
      if (!VALID_PROVENANCES.has(inp.provenance)) err('inputs', `input "${inp.name}" has invalid provenance.`)
      if (inp.provenance === 'host_observed' || inp.provenance === 'host_minted') hasHost = true
    }
    if (!hasHost) err('inputs', 'must declare at least one host_observed or host_minted input.')
  }
  if (!Array.isArray(spec.controls) || spec.controls.length === 0) {
    err('controls', 'must declare at least one legitimate negative control.')
  } else {
    for (const c of spec.controls) {
      if (!c.kind?.trim() || !c.description?.trim()) err('controls', 'has an incomplete control declaration.')
      const ct = c.contract
      if (
        ct &&
        (!VALID_CTL_ROLES.has(ct.role) ||
          !VALID_CTL_OUTCOMES.has(ct.mustBe) ||
          !Array.isArray(ct.differsOnlyIn) ||
          ct.differsOnlyIn.length === 0 ||
          ct.differsOnlyIn.some((d: OracleControlDiffDimension) => !VALID_CTL_DIFFS.has(d)))
      ) {
        err('controls', `control "${c.kind}" has an invalid control contract.`)
      }
    }
  }
  if (!VALID_BINDINGS.has(spec.bindingKind)) {
    err('bindingKind', `declares invalid bindingKind "${String(spec.bindingKind)}".`)
  } else if (spec.bindingKind === 'none_ticketed' && (!spec.bindingTicket || !spec.bindingTicket.trim())) {
    err('bindingTicket', 'with bindingKind=none_ticketed requires a non-empty bindingTicket.')
  }
  if (!VALID_REFLECTIONS.has(spec.reflectionPolicy)) err('reflectionPolicy', 'declares invalid reflectionPolicy.')
  if (!VALID_PUBLICNESS.has(spec.publicnessPolicy)) err('publicnessPolicy', 'declares invalid publicnessPolicy.')
  // Pure deterministic floor date (Cut C2: avoids `new Date()` in kernel; callers may pass `opts.todayIso`).
  const todayIso = opts?.todayIso ?? '2026-12-01'
  for (const ex of spec.archetypeExemptions ?? []) {
    if (!ex.archetype?.trim() || !ex.ticket?.trim() || !ex.reason?.trim() || !ISO_DATE_RE.test(ex.expires)) {
      err('archetypeExemptions', 'has an invalid archetype exemption.')
    } else if (todayIso && ex.expires < todayIso) {
      err('archetypeExemptions', `archetype exemption for "${ex.archetype}" expired on ${ex.expires}.`)
    }
  }
  return errors
}

function freezeSpec(spec: OracleSpec): OracleSpec {
  return Object.freeze({
    ...spec,
    cwes: Object.freeze([...spec.cwes]),
    labels: Object.freeze([...spec.labels]),
    ...(spec.labelPrefixes ? { labelPrefixes: Object.freeze([...spec.labelPrefixes]) } : {}),
    ...(spec.descriptorImpactLabelOverrides
      ? { descriptorImpactLabelOverrides: Object.freeze({ ...spec.descriptorImpactLabelOverrides }) }
      : {}),
    ...(spec.evidenceAlignment
      ? {
          evidenceAlignment: Object.freeze({
            ...spec.evidenceAlignment,
            cweNumbers: Object.freeze([...spec.evidenceAlignment.cweNumbers]),
          }),
        }
      : {}),
    claimKinds: Object.freeze([...spec.claimKinds]),
    inputs: Object.freeze(spec.inputs.map(i => Object.freeze({ ...i }))),
    controls: Object.freeze(
      spec.controls.map(c =>
        Object.freeze({
          ...c,
          ...(c.contract
            ? { contract: Object.freeze({ ...c.contract, differsOnlyIn: Object.freeze([...c.contract.differsOnlyIn]) }) }
            : {}),
        }),
      ),
    ),
    archetypeExemptions: Object.freeze(spec.archetypeExemptions.map(e => Object.freeze({ ...e }))),
  })
}

const scopeMatches = (spec: OracleSpec, scope: OracleSpecScope): boolean => scope === 'all' || spec.kind === scope

export class OracleSpecRegistry {
  private readonly byId = new Map<string, OracleSpec>()
  private readonly byLabel = new Map<string, OracleSpec[]>()
  private readonly byCwe = new Map<string, OracleSpec[]>()
  private readonly prefixSpecs: OracleSpec[] = []
  private sealed = false

  register(spec: OracleSpec): OracleSpec {
    if (this.sealed) throw new Error(`OracleSpecRegistry is sealed; cannot register "${spec.id}" after initialization.`)
    const errors = validateOracleSpec(spec)
    if (errors.length > 0) {
      throw new Error(`OracleSpec admission failed for "${spec.id}": ${errors.map(e => `${e.field}: ${e.message}`).join('; ')}`)
    }
    if (this.byId.has(spec.id)) throw new Error(`OracleSpec "${spec.id}" is already registered.`)
    // Shared labels across specs must agree on terminalContract, boundaryClass, and descriptorImpactClass.
    for (const label of spec.labels) {
      for (const peer of this.byLabel.get(label) ?? []) {
        if (
          peer.terminalContract !== spec.terminalContract ||
          peer.boundaryClass !== spec.boundaryClass ||
          peer.descriptorImpactClass !== spec.descriptorImpactClass
        ) {
          throw new Error(
            `OracleSpec "${spec.id}" shares label "${label}" with "${peer.id}" ` +
              'but disagrees on terminalContract/boundaryClass/descriptorImpactClass.',
          )
        }
      }
    }
    const frozen = freezeSpec(spec)
    this.byId.set(frozen.id, frozen)
    const indexPush = (map: Map<string, OracleSpec[]>, key: string) => {
      const list = map.get(key)
      if (list) list.push(frozen)
      else map.set(key, [frozen])
    }
    for (const label of frozen.labels) indexPush(this.byLabel, label)
    if (frozen.labelPrefixes?.length) this.prefixSpecs.push(frozen)
    for (const cwe of frozen.cwes) indexPush(this.byCwe, cwe)
    return frozen
  }

  seal(): this { this.sealed = true; return this }
  get(id: string): OracleSpec | undefined { return this.byId.get(id) }
  list(): readonly OracleSpec[] { return [...this.byId.values()] }

  private collectUnique<T>(pick: (spec: OracleSpec) => T | undefined): readonly T[] {
    const seen = new Set<T>()
    for (const spec of this.byId.values()) {
      const val = pick(spec)
      if (val !== undefined) seen.add(val)
    }
    return [...seen]
  }

  listSingleHopRules(): readonly OracleRuleId[] {
    return this.collectUnique(s => (s.kind === 'single_hop' ? s.singleHopRule : undefined))
  }

  listV8Families(): readonly V8OracleFamilyId[] {
    return this.collectUnique(s => (s.kind === 'v8_family' ? s.v8Family : undefined))
  }

  private specsForLabel(normLabel: string): OracleSpec[] {
    const out: OracleSpec[] = [...(this.byLabel.get(normLabel) ?? [])]
    for (const spec of this.prefixSpecs) {
      if (spec.labelPrefixes?.some(p => normLabel.startsWith(p)) && !out.includes(spec)) out.push(spec)
    }
    return out
  }

  private addByCwe(cwe: string, scope: OracleSpecScope, out: Set<OracleSpec>): void {
    for (const spec of this.byCwe.get(cwe) ?? []) if (scopeMatches(spec, scope)) out.add(spec)
  }

  private pickStrongest(
    candidates: ReadonlySet<OracleSpec>,
    exactMatches: ReadonlySet<OracleSpec>,
    normCwes: readonly string[],
  ): OracleSpec | null {
    let best: OracleSpec | null = null
    for (const cand of candidates) {
      if (!best) { best = cand; continue }
      const diff =
        (cand.strictnessRank - best.strictnessRank) ||
        (Number(exactMatches.has(cand)) - Number(exactMatches.has(best))) ||
        (Number(Boolean(cand.cwes[0] && normCwes.includes(cand.cwes[0]))) -
          Number(Boolean(best.cwes[0] && normCwes.includes(best.cwes[0])))) ||
        -cand.id.localeCompare(best.id)
      if (diff > 0) best = cand
    }
    return best
  }

  /** Strict label-only lookup (ZERO CWE-token sniffing and ZERO CWE-family expansion). */
  resolveByExactLabel(
    rawLabel: string,
    opts?: { readonly scope?: OracleSpecScope; readonly oobEventIds?: readonly string[] },
  ): OracleSpec | null {
    const norm = rawLabel.trim().toLowerCase()
    if (!norm) return null
    const scope = opts?.scope ?? 'all'
    if (norm === 'webhook_forgery' && opts?.oobEventIds !== undefined && opts.oobEventIds.length === 0) {
      const wh = this.byId.get('webhook')
      return wh && scopeMatches(wh, scope) ? wh : null
    }
    const matches = new Set(this.specsForLabel(norm).filter(s => scopeMatches(s, scope)))
    return this.pickStrongest(matches, matches, [])
  }

  /**
   * Resolve any vulnerability label, CWE, claim kind, or composite terminal to the single
   * canonical **strongest** `OracleSpec` (highest `strictnessRank`, NEVER weakest).
   * Cross-family label/CWE contradictions fail closed (`null`).
   */
  resolve(input: string | LabelToOracleQuery): OracleSpec | null {
    const q: LabelToOracleQuery = typeof input === 'string' ? { label: input } : input
    const scope: OracleSpecScope = q.scope ?? 'all'
    const rawLabels = [
      ...(q.label ? [q.label] : []),
      ...(q.vulnClass ? [q.vulnClass] : []),
      ...(q.terminalVulnClass ? [q.terminalVulnClass] : []),
      ...(q.labels ?? []),
    ]
    if (q.exactLabelOnly) {
      return rawLabels.length === 1
        ? this.resolveByExactLabel(rawLabels[0]!, { scope, ...(q.oobEventIds ? { oobEventIds: q.oobEventIds } : {}) })
        : null
    }

    const normLabels: string[] = []
    const normCwes: string[] = []
    for (const raw of rawLabels) {
      const trimmed = raw.trim()
      if (!trimmed) continue
      const asCwe = normalizeOracleCwe(trimmed)
      if (asCwe) normCwes.push(asCwe)
      else normLabels.push(trimmed.toLowerCase())
    }
    for (const raw of [q.cwe, ...(q.cwes ?? [])]) {
      const c = normalizeOracleCwe(raw)
      if (c) normCwes.push(c)
    }

    const exactMatches = new Set<OracleSpec>()
    const candidates = new Set<OracleSpec>()
    const emptyOobWebhook =
      q.oobEventIds !== undefined && q.oobEventIds.length === 0 && normLabels.length === 1 && normCwes.length === 0 && !q.canonical

    for (const label of normLabels) {
      if (label === 'webhook_forgery' && emptyOobWebhook) {
        const wh = this.byId.get('webhook')
        if (wh && scopeMatches(wh, scope)) { exactMatches.add(wh); candidates.add(wh); continue }
      }
      for (const spec of this.specsForLabel(label)) {
        if (!scopeMatches(spec, scope)) continue
        exactMatches.add(spec)
        candidates.add(spec)
        if (q.canonical && spec.cwes[0]) this.addByCwe(spec.cwes[0], scope, candidates)
      }
    }

    if (normCwes.length > 0) {
      let targetCwes: readonly string[] = normCwes
      if (exactMatches.size > 0) {
        // CWEs may ONLY upgrade within the matched label's CWE family; cross-family fails closed.
        const exactCwes = new Set([...exactMatches].flatMap(m => m.cwes))
        targetCwes = normCwes.filter(c => exactCwes.has(c))
        if (targetCwes.length === 0) return null
      }
      for (const cwe of targetCwes) this.addByCwe(cwe, scope, candidates)
    }

    if (candidates.size === 0 && q.claimKind) {
      for (const spec of this.byId.values()) {
        if (scopeMatches(spec, scope) && spec.claimKinds.includes(q.claimKind)) candidates.add(spec)
      }
    }
    return candidates.size === 0 ? null : this.pickStrongest(candidates, exactMatches, normCwes)
  }

  /** Return all sibling labels sharing at least one CWE with the given label or CWE. */
  sameCweSiblingLabels(labelOrCwe: string, scope: OracleSpecScope = 'single_hop'): readonly string[] {
    const asCwe = normalizeOracleCwe(labelOrCwe)
    const cwes = new Set<string>(asCwe ? [asCwe] : (this.resolve({ label: labelOrCwe, scope })?.cwes ?? []))
    const labels = new Set<string>()
    for (const cwe of cwes) {
      for (const spec of this.byCwe.get(cwe) ?? []) {
        if (!scopeMatches(spec, scope)) continue
        for (const label of spec.labels) labels.add(label)
      }
    }
    return [...labels].sort()
  }
}

export function createOracleSpecRegistry(): OracleSpecRegistry { return new OracleSpecRegistry() }

export function registerOracle(spec: OracleSpec, registry: OracleSpecRegistry = DEFAULT_ORACLE_SPEC_REGISTRY): OracleSpec {
  return registry.register(spec)
}

// Declarative table builders for BUILTIN_ORACLE_SPECS (exact OracleSpec shapes).
type InputDef = string | OracleInputSpec
const mint = (name: string, required = true): OracleInputSpec => ({ name, provenance: 'host_minted', required })
const cite = (name = 'exchange_citations'): OracleInputSpec => ({ name, provenance: 'worker_citation', required: true })
const toInputs = (defs: readonly InputDef[], defaultCite = 'exchange_citations'): readonly OracleInputSpec[] => {
  const list: OracleInputSpec[] = defs.map(d => (typeof d === 'string' ? { name: d, provenance: 'host_observed', required: true } : d))
  if (!list.some(i => i.provenance === 'worker_citation')) list.push(cite(defaultCite))
  return list
}
const ctl = (
  kind: string,
  description: string,
  role?: OracleControlRole,
  differsOnlyIn?: readonly OracleControlDiffDimension[],
  mustBe: OracleControlOutcome = 'denied_401_or_403',
): OracleControlSpec => ({
  kind,
  description,
  ...(role && differsOnlyIn ? { contract: { role, differsOnlyIn, mustBe } } : {}),
})
const align = (
  key: string,
  vulnClass: string,
  cweNum: number,
  category: string,
  cweNumbers: readonly number[] = [cweNum],
): OracleEvidenceAlignment => ({ key, vulnClass, cwe: `CWE-${cweNum}`, category, cweNumbers })

interface ShOpts {
  impactClass?: Exclude<OracleImpactClass, 'other'>
  canonical?: string
  prefixes?: readonly string[]
  boundary?: OracleBoundaryClass
  descImpact?: OracleImpactClass | null
  overrides?: Readonly<Record<string, OracleImpactClass>>
  align?: OracleEvidenceAlignment
  claims?: readonly OracleClaimKind[]
  reflection?: OracleReflectionPolicy
  publicness?: OraclePublicnessPolicy
}

function sh(
  id: string,
  cweNums: readonly number[],
  labelsRaw: string,
  terminalContract: OracleTerminalContractKind,
  strictnessRank: number,
  bindingKind: OracleBindingKind,
  inputs: readonly InputDef[],
  control: OracleControlSpec,
  o: ShOpts = {},
): OracleSpec {
  const labels = labelsRaw.trim().split(/\s+/)
  const isImpact = id.startsWith('impact:')
  const impactClass = o.impactClass ?? (isImpact ? (id.slice(7) as Exclude<OracleImpactClass, 'other'>) : undefined)
  return {
    id,
    kind: 'single_hop',
    singleHopRule: isImpact ? 'impact' : (id as OracleRuleId),
    ...(impactClass ? { impactClass } : {}),
    canonicalVulnClass: o.canonical ?? labels[0]!,
    cwes: cweNums.map(n => `CWE-${n}`),
    labels,
    ...(o.prefixes ? { labelPrefixes: o.prefixes } : {}),
    terminalContract,
    boundaryClass: o.boundary ?? 'other',
    descriptorImpactClass: o.descImpact !== undefined ? o.descImpact : (impactClass ?? 'other'),
    ...(o.overrides ? { descriptorImpactLabelOverrides: o.overrides } : {}),
    ...(o.align ? { evidenceAlignment: o.align } : {}),
    claimKinds: o.claims ?? ['impact'],
    strictnessRank,
    inputs: toInputs(inputs),
    controls: [control],
    bindingKind,
    reflectionPolicy: o.reflection ?? 'anti_reflection_required',
    publicnessPolicy: o.publicness ?? 'not_applicable',
    archetypeExemptions: [],
  }
}

interface V8Opts {
  extraLabels?: readonly string[]
  boundary?: OracleBoundaryClass
  descImpact?: OracleImpactClass | null
  reflection?: OracleReflectionPolicy
  publicness?: OraclePublicnessPolicy
}

function v8(
  v8Family: V8OracleFamilyId,
  cweNums: readonly number[],
  terminalContract: OracleTerminalContractKind,
  bindingKind: OracleBindingKind,
  inputs: readonly InputDef[],
  control: OracleControlSpec,
  o: V8Opts = {},
): OracleSpec {
  return {
    id: `v8:${v8Family}`,
    kind: 'v8_family',
    v8Family,
    canonicalVulnClass: v8Family,
    cwes: cweNums.map(n => `CWE-${n}`),
    labels: [v8Family, ...(o.extraLabels ?? [])],
    terminalContract,
    boundaryClass: o.boundary ?? 'other',
    descriptorImpactClass: o.descImpact ?? 'other',
    claimKinds: ['composite_receipt'],
    strictnessRank: 98,
    inputs: toInputs(inputs, 'composite_hop_citations'),
    controls: [control],
    bindingKind,
    reflectionPolicy: o.reflection ?? 'not_applicable',
    publicnessPolicy: o.publicness ?? 'non_public_required',
    archetypeExemptions: [],
  }
}

const BUILTIN_ORACLE_SPECS: readonly OracleSpec[] = [
  // ---- Single-hop Impact sub-oracles (rule: 'impact') ----
  sh(
    'impact:authorization', [639, 284, 862, 863, 566, 1220],
    'bola idor authorization broken-access-control broken_access_control access_control authz_bypass authorization_bypass ' +
    'authz_escalation cross_tenant cross_tenant_read cross_tenant_write cross_tenant_export cross_tenant_document_read ' +
    'cross_tenant_exfiltration cross_tenant_repo_theft cross_tenant_secret_read cross_tenant_partner_export ' +
    'cross_tenant_admin_takeover cross_tenant_chain cache_tenant_bleed graphql_bola',
    'access_control', 85, 'persona_tenant', ['host_exchanges', 'persona_identities'],
    ctl('owner_or_anon_baseline', 'Same-route entitled owner control plus unauthenticated publicness probe.',
      'denied_unauthorized', ['persona_or_tenant']),
    { boundary: 'access', align: align('bola', 'bola', 639, 'broken-access-control'),
      claims: ['impact', 'boundary'], publicness: 'non_public_required' },
  ),
  sh(
    'impact:signed_url_mint', [639, 284, 863],
    'signed_url_mint presigned_url_mint signed_url_traversal storage_signed_url gcs_signed_url s3_presigned_url azure_sas_mint',
    'access_control', 80, 'crypto_signature', ['control_and_probe_exchanges', 'wire_credential_provenance'],
    ctl('same_tenant_mint_control', 'Authorized own-scope signed URL mint paired against foreign-scope mint.',
      'denied_unauthenticated', ['bypass_artifact', 'signature_or_scope']),
    { impactClass: 'authorization', boundary: 'access',
      claims: ['impact', 'composite_receipt'], publicness: 'non_public_required' },
  ),
  sh(
    'impact:bfla', [285, 269, 862, 863], 'bfla privilege_escalation',
    'access_control', 85, 'persona_tenant', ['role_differential_exchanges', 'actor_privileges'],
    ctl('higher_role_control', 'Higher-role control on the same privileged function surface with read/write boundary check.',
      'denied_unauthorized', ['role_privilege', 'persona_or_tenant']),
    { boundary: 'access', claims: ['impact', 'boundary'], publicness: 'non_public_required' },
  ),
  sh(
    'impact:mass_assignment', [915], 'mass_assignment',
    'access_control', 85, 'state_ledger', ['before_mutate_after_exchanges', 'raw_request_payload'],
    ctl('pre_post_readback_pair', 'Pre-mutation readback showing original field value and persisted post-mutation readback.'),
    { align: align('mass_assignment', 'mass_assignment', 915, 'mass-assignment') },
  ),
  sh(
    'impact:csrf', [352], 'csrf',
    'access_control', 85, 'state_ledger', ['ambient_cookie_and_samesite', 'before_mutate_after_exchanges'],
    ctl('pre_post_state_and_cross_site_sendability', 'Ambient-cookie cross-site sendable mutation with persisted before/after delta.'),
    { align: align('csrf', 'csrf', 352, 'csrf'), reflection: 'not_applicable' },
  ),
  sh(
    'impact:business_logic', [840, 841, 472],
    'business_logic invariant_violation workflow_skip workflow_bypass price_tampering maker_checker_bypass ' +
    'self_approved_payout unapproved_prod_release unauthorized_prod_release forged_settlement ledger_overcredit ' +
    'stale_privilege_use internal_token_exfiltration delegated_billing_rebate split_refund_ledger_break',
    'auth_or_logic', 80, 'state_ledger', ['state_transition_exchanges'],
    ctl('legitimate_state_baseline', 'Baseline pre-action state readback distinguishing legitimate accumulation from invariant break.'),
    { align: align('business_logic', 'business_logic', 840, 'business-logic', [840, 841, 472]) },
  ),
  sh(
    'impact:markup', [79, 80, 83], 'xss xss_stored xss_reflected markup html_injection',
    'browser', 85, 'nonce', ['html_response_and_content_type', mint('probe_nonce')],
    ctl('benign_control_absent_nonce', 'Same-route benign control response lacking the executable nonce context.'),
    { canonical: 'xss_stored', align: align('markup', 'xss_stored', 79, 'xss', [79, 80, 83]),
      reflection: 'executable_context_only' },
  ),
  sh(
    'impact:disclosure', [200, 359, 522, 532],
    'disclosure info_disclosure information_disclosure secret_disclosed secret_disclosure data_exposure sensitive_data_exposure',
    'access_control', 75, 'persona_tenant', ['control_and_probe_bodies'],
    ctl('entitled_or_public_control', 'Control arm proving disclosed record is non-public and unreflected.',
      'denied_unauthorized', ['persona_or_tenant', 'role_privilege']),
    { canonical: 'info_disclosure', align: align('disclosure', 'info_disclosure', 200, 'information-disclosure', [200, 359, 522, 532]),
      publicness: 'non_public_required' },
  ),
  sh(
    'impact:injection', [74, 89, 564, 943, 78, 1336, 22],
    'injection injection-input injection_input sqli_error nosqli nosql_injection ssti template_injection ' +
    'command_injection cmdi rce path_traversal directory_traversal lfi',
    'injection_or_redirect', 75, 'host_challenge', ['control_and_probe_exchanges', mint('host_expression_challenge', false)],
    ctl('same_shape_benign_control', 'Same-route benign control lacking the engine/dialect error fingerprint or evaluated output.'),
    { canonical: 'sqli_error', overrides: { path_traversal: 'other', directory_traversal: 'other', lfi: 'other' },
      align: align('injection', 'sqli', 89, 'injection', [89, 564, 943]), claims: ['impact', 'host_evaluated_expression'] },
  ),

  // ---- Non-impact Single-Hop Oracles ----
  sh(
    'oob', [918, 611], 'ssrf xxe blind_ssrf blind_xxe oob webhook_forgery',
    'oob', 95, 'canary', ['signed_oob_callback', mint('minted_canary_token'), cite('carrier_exchange_citation')],
    ctl('unique_request_carrier_and_timestamp', 'Unique request-side carrier with startedAt <= receivedAtMs and host-signed callback.'),
    { claims: ['oob'] },
  ),
  sh(
    'timing', [89, 78, 943], 'blind_sqli sqli_time sql_time timing',
    'injection_or_redirect', 80, 'host_challenge',
    ['interleaved_arm_durations', mint('host_timing_challenge'), cite('arm_exchange_citations')],
    ctl('interleaved_benign_control_arms', 'At least 5 interleaved same-shape benign control exchanges with Mann-Whitney U separation.'),
    { descImpact: 'injection', claims: ['timing'], reflection: 'not_applicable' },
  ),
  sh(
    'boolean', [89, 564, 943], 'sqli sql_injection sql_boolean sql_boolean_diff boolean_sqli boolean_differential',
    'injection_or_redirect', 95, 'host_challenge',
    ['three_arm_responses', mint('host_boolean_pair_stamps'), cite('round_exchange_citations')],
    ctl('benign_baseline_and_tautology_arms', 'Multi-round 3-arm triangle (benign baseline == tautology != contradiction) with host stamps.'),
    { descImpact: 'injection', claims: ['structural_diff'] },
  ),
  sh(
    'status_differential', [89], 'sqli_status sql_status sql_status_diff status_sqli status_boolean',
    'injection_or_redirect', 60, 'host_challenge', ['status_triangle_exchanges', mint('host_boolean_pair_stamps')],
    ctl('benign_2xx_and_tautology_2xx_controls', 'Paired 2xx benign baseline + 2xx tautology + <500 contradiction on identical request shape.'),
    { descImpact: 'injection', claims: ['structural_diff'] },
  ),
  sh(
    'browser', [79, 80, 345], 'dom_xss browser_xss postmessage',
    'browser', 95, 'nonce', ['host_browser_trace', mint('execution_sentinel_nonce'), cite('trace_citations')],
    ctl('clean_navigation_control', 'Host-recorded browser trace proving live sink execution of minted sentinel.'),
    { prefixes: ['browser_', 'dom_', 'postmessage'], descImpact: 'markup',
      claims: ['dom_sentinel'], reflection: 'executable_context_only' },
  ),
  sh(
    'redirect', [601], 'open_redirect redirect url_redirect unvalidated_redirect',
    'injection_or_redirect', 90, 'canary', ['redirect_location_header', mint('host_redirect_canary_host')],
    ctl('same_origin_redirect_control', 'Same-route control verifying external Location destination matches host-minted redirect canary.'),
    { reflection: 'not_applicable' },
  ),
  sh(
    'conserved_balance', [362, 840],
    'race race_double_spend race_condition race_burst double_spend oversell inventory_oversell conserved_balance toctou',
    'auth_or_logic', 92, 'state_ledger', ['burst_and_serial_exchanges', 'baseline_and_post_readbacks'],
    ctl('serial_control_arm', 'Disjoint serial control execution proving invariant holds serially and breaks only under concurrency.'),
    { canonical: 'conserved_balance', descImpact: null, claims: ['race'], reflection: 'not_applicable' },
  ),
  sh(
    'auth_bypass', [287, 288, 290, 294, 302, 303, 305, 306, 346, 347, 384, 620, 798],
    'auth_bypass jwt_forgery broken_auth auth_protocol token_forgery authentication_bypass jwt oauth sso session_fixation',
    'auth_or_logic', 92, 'persona_tenant', ['denied_control_and_bypass_probe', 'wire_credential_provenance'],
    ctl('denied_unauthenticated_control', 'Denied 401/403 or login-challenge control on the same protected route.',
      'denied_unauthenticated', ['bypass_artifact']),
    { boundary: 'auth', claims: ['boundary', 'mfa'], publicness: 'non_public_required' },
  ),
  // D1 + R3-11 N2: the bare `webhook` token is too broad to classify, so it is not a confirmation label.
  sh(
    'webhook', [345, 347], 'webhook_forgery',
    'oob', 85, 'crypto_signature', ['signed_vs_forged_delivery_exchanges'],
    ctl('invalid_signature_rejected_control', 'Bad/missing webhook signature control rejected while forged/replayed delivery succeeds.',
      'denied_tampered', ['signature_or_scope']),
    { reflection: 'not_applicable' },
  ),

  // ---- V8 Multi-Hop Extended Oracle Families ----
  v8(
    'dual_tenant_abac', [639, 284, 285, 862, 863], 'v8_dual_tenant', 'persona_tenant',
    ['host_signed_tenant_matrix'],
    ctl('same_tenant_owner_and_anon_controls', 'Host-signed entitled owner read and unauthenticated/foreign controls across tenants.',
      'denied_unauthorized', ['persona_or_tenant', 'request_payload']),
    { boundary: 'access', descImpact: 'authorization', reflection: 'anti_reflection_required' },
  ),
  v8(
    'temporal_revocation', [613, 384, 287], 'v8_temporal', 'persona_tenant',
    ['host_monotonic_timestamps', 'revocation_and_reuse_exchanges'],
    ctl('pre_revocation_and_revocation_confirmation', 'Verified revocation event strictly preceding post-revocation protected access.',
      'denied_revoked', ['time_after_revocation']),
    { boundary: 'auth' },
  ),
  v8(
    'economic_conservation', [840, 362, 472], 'v8_economic', 'state_ledger',
    ['pre_action_post_ledger_readbacks'],
    ctl('conservation_equation_baseline', 'Host-signed initial and final ledger balances proving strict value conservation violation.'),
    { descImpact: 'business_logic', publicness: 'not_applicable' },
  ),
  v8(
    'cryptographic_scope_replay', [294, 347, 345], 'v8_crypto', 'crypto_signature',
    ['capability_lineage_and_artifacts'],
    ctl('in_scope_issuance_and_denied_control', 'Signed token/artifact issued for scope A rejected without artifact and accepted out-of-scope.',
      'denied_tampered', ['signature_or_scope']),
    { boundary: 'auth' },
  ),
  v8(
    'parser_cache_differential', [444, 525, 524], 'v8_parser_cache', 'nonce',
    ['poison_and_victim_exchanges', mint('host_cache_buster_nonce')],
    ctl('clean_victim_baseline', 'Pre-poison clean victim response compared against poisoned cache hit for a distinct session.'),
    { extraLabels: ['cache_poisoning', 'cache_deception'], reflection: 'anti_reflection_required', publicness: 'not_applicable' },
  ),
  v8(
    'cross_surface_pivot', [284, 639, 918], 'v8_pivot', 'state_ledger',
    ['multi_surface_signed_hops'],
    ctl('terminal_surface_denied_control', 'Direct terminal-surface control proving pivot causality across distinct surfaces.',
      'denied_unauthorized', ['persona_or_tenant', 'bypass_artifact']),
    { boundary: 'access', reflection: 'anti_reflection_required' },
  ),
]

/** D1 taxonomy closure: specs whose `cwes` intentionally span multiple canonical taxonomy classes (ratcheted). */
export const MULTI_CLASS_ORACLE_SPEC_IDS: ReadonlySet<string> = new Set([
  'impact:injection', 'oob', 'timing', 'boolean', 'browser', 'auth_bypass',
])

export type OracleTaxonomyClosureViolationKind =
  | 'unclassified_label'
  | 'unclassified_canonical_class'
  | 'cwe_outside_label_family'
  | 'cwe_unclassified'
  | 'stale_multi_class_exemption'

export interface OracleTaxonomyClosureViolation {
  readonly specId: string
  readonly kind: OracleTaxonomyClosureViolationKind
  readonly label: string | null
  readonly cwes: readonly string[]
  readonly message: string
}

/** D1 / R3-11: every registered oracle label, canonical class, and confirmed CWE must be taxonomy-classified. */
export function auditOracleTaxonomyClosure(
  specs: readonly OracleSpec[],
  multiClassSpecIds: ReadonlySet<string> = MULTI_CLASS_ORACLE_SPEC_IDS,
): OracleTaxonomyClosureViolation[] {
  const out: OracleTaxonomyClosureViolation[] = []
  const flag = (
    specId: string, kind: OracleTaxonomyClosureViolationKind, label: string | null,
    cwes: readonly string[], message: string,
  ) => out.push({ specId, kind, label, cwes, message })
  const classified = new Set(specs.flatMap(s => s.labels.flatMap(l => lookupVulnTaxonomy(l)?.cweFamily ?? [])))

  for (const spec of specs) {
    if (!lookupVulnTaxonomy(spec.canonicalVulnClass)) {
      flag(spec.id, 'unclassified_canonical_class', spec.canonicalVulnClass, [],
        `Oracle spec "${spec.id}" canonicalVulnClass "${spec.canonicalVulnClass}" is not in src/vuln-taxonomy.ts.`)
    }
    const multiClass = multiClassSpecIds.has(spec.id)
    let spansClasses = false
    for (const label of spec.labels) {
      const entry = lookupVulnTaxonomy(label)
      if (!entry) {
        flag(spec.id, 'unclassified_label', label, [],
          `Oracle spec "${spec.id}" label "${label}" is not in src/vuln-taxonomy.ts (would persist as unclassified).`)
        continue
      }
      const missing = spec.cwes.filter(cwe => !entry.cweFamily.includes(cwe))
      if (missing.length) spansClasses = true
      if (missing.length && !multiClass) {
        flag(spec.id, 'cwe_outside_label_family', label, missing,
          `Oracle spec "${spec.id}" confirms ${missing.join(', ')} outside label "${label}" taxonomy class "${entry.id}".`)
      }
    }
    if (!multiClass) continue
    const unclassified = spec.cwes.filter(cwe => !classified.has(cwe))
    if (unclassified.length) {
      flag(spec.id, 'cwe_unclassified', null, unclassified,
        `Multi-class oracle spec "${spec.id}" confirms unclassified ${unclassified.join(', ')}.`)
    }
    if (!spansClasses) {
      flag(spec.id, 'stale_multi_class_exemption', null, [],
        `Oracle spec "${spec.id}" is class-pure; remove it from MULTI_CLASS_ORACLE_SPEC_IDS.`)
    }
  }
  for (const id of multiClassSpecIds) {
    if (!specs.some(spec => spec.id === id)) {
      flag(id, 'stale_multi_class_exemption', null, [], `MULTI_CLASS_ORACLE_SPEC_IDS names unregistered oracle spec "${id}".`)
    }
  }
  return out
}

/** E1: verified terminal of a confirmed proof (always derived from a cited host-recorded exchange). */
export interface VerifiedProofTerminal { method: string; endpoint: string; terminalExchangeId: string }
export type ProofPromotionBlocker = 'unclassified_attribution' | 'missing_verified_terminal'
export type ProofPromotionDecision =
  | { status: 'confirmed'; blockers: [] }
  | { status: 'needs_review'; blockers: ProofPromotionBlocker[]; note: string }

/** D2 + E1 confirmation gate: holds unclassified attributions or missing terminals at `needs_review`. */
export function evaluateProofPromotion(input: {
  receiptClass: string
  verifiedTerminal?: VerifiedProofTerminal | null
}): ProofPromotionDecision {
  const blockers: ProofPromotionBlocker[] = []
  const details: string[] = []
  if (!lookupVulnTaxonomy(input.receiptClass)) {
    blockers.push('unclassified_attribution')
    details.push(
      `unclassified_attribution: receipt class "${input.receiptClass.slice(0, 64)}" ` +
        'has no canonical taxonomy entry, so an unclassified attribution cannot be promoted to runtime_confirmed',
    )
  }
  if (input.verifiedTerminal === null) {
    blockers.push('missing_verified_terminal')
    details.push('missing_verified_terminal: no cited host-recorded terminal exchange with a method and endpoint backs the receipt')
  }
  if (!blockers.length) return { status: 'confirmed', blockers: [] }
  return {
    status: 'needs_review',
    blockers,
    note: `Confirmation gate: receipt verified but the finding is held at needs_review — ${details.join('; ')}.`,
  }
}

/** A4: chain shape — `multi_step_chain` only for a confirmed composite with `hopCount >= 2`. */
export interface ProofChainShape { findingKind?: 'multi_step_chain'; hopCount: number; multiStepChain: boolean }

export function resolveProofChainShape(
  composite: { receipt: { hops: readonly unknown[] }; verification: { confirmed: boolean } } | null,
): ProofChainShape {
  const hopCount = composite?.verification.confirmed ? Math.max(1, composite.receipt.hops.length) : 1
  return hopCount >= 2 ? { findingKind: 'multi_step_chain', hopCount, multiStepChain: true } : { hopCount, multiStepChain: false }
}

/** E2: exchange IDs cited by the confirming receipt (in citation order; uncited traffic excluded). */
export function citedProofExchangeIds(input: {
  compositeReceipt: {
    hops: readonly { exchangeIds: readonly string[] }[]
    terminalImpact: {
      preChainControlExchangeIds: readonly string[]
      postChainReadbackExchangeIds: readonly string[]
      terminalExchangeId?: string
    }
  } | null
  receipt: { exchangeIds: readonly string[] } | null
}): string[] {
  const ti = input.compositeReceipt?.terminalImpact
  return [
    ...new Set(
      input.compositeReceipt && ti
        ? [
            ...input.compositeReceipt.hops.flatMap(hop => hop.exchangeIds),
            ...ti.preChainControlExchangeIds,
            ...ti.postChainReadbackExchangeIds,
            ...(ti.terminalExchangeId ? [ti.terminalExchangeId] : []),
          ]
        : (input.receipt?.exchangeIds ?? []),
    ),
  ]
}

export const DEFAULT_ORACLE_SPEC_REGISTRY: OracleSpecRegistry = (() => {
  const reg = createOracleSpecRegistry()
  for (const spec of BUILTIN_ORACLE_SPECS) registerOracle(spec, reg)
  const closureViolations = auditOracleTaxonomyClosure(reg.list())
  if (closureViolations.length > 0) {
    throw new Error(`Oracle taxonomy closure violated: ${closureViolations.map(v => v.message).join(' | ')}`)
  }
  return reg.seal()
})()

export const REGISTERED_SINGLE_HOP_RULES: readonly OracleRuleId[] = Object.freeze(
  DEFAULT_ORACLE_SPEC_REGISTRY.listSingleHopRules(),
)
export const REGISTERED_V8_FAMILIES: readonly V8OracleFamilyId[] = Object.freeze(
  DEFAULT_ORACLE_SPEC_REGISTRY.listV8Families(),
)
export const REGISTERED_IMPACT_CLASSES: ReadonlySet<string> = new Set(
  DEFAULT_ORACLE_SPEC_REGISTRY.list()
    .map(s => s.impactClass)
    .filter((v): v is Exclude<OracleImpactClass, 'other'> => Boolean(v)),
)

export const isRegisteredImpactClass = (value: string): boolean => REGISTERED_IMPACT_CLASSES.has(value)

/** Single authoritative label/CWE/claim-kind resolver (always selects strongest `strictnessRank`). */
export function labelToOracle(
  input: string | LabelToOracleQuery,
  registry: OracleSpecRegistry = DEFAULT_ORACLE_SPEC_REGISTRY,
): OracleSpec | null {
  return registry.resolve(input)
}

/** Authoritative reported CWE derived strictly from `spec.cwes[0]`. */
export function canonicalCweForOracle(
  input: string | LabelToOracleQuery,
  registry: OracleSpecRegistry = DEFAULT_ORACLE_SPEC_REGISTRY,
): string | null {
  return labelToOracle(input, registry)?.cwes[0] ?? null
}

const resolveSh = (vulnClass: string, oobEventIds?: readonly string[]): OracleSpec | null =>
  DEFAULT_ORACLE_SPEC_REGISTRY.resolveByExactLabel(vulnClass, {
    scope: 'single_hop',
    ...(oobEventIds !== undefined ? { oobEventIds } : {}),
  })

/** Derived single-hop receipt rule resolver (strict label-only: zero CWE-token sniffing). */
export function resolveReceiptRule(
  vulnClass: string,
  receipt?: { readonly oobEventIds: readonly string[] },
): { rule: OracleRuleId | 'none'; impactClass?: Exclude<OracleImpactClass, 'other'>; spec?: OracleSpec } {
  const norm = vulnClass.trim().toLowerCase()
  if (!norm) return { rule: 'none' }
  const spec = resolveSh(norm, receipt?.oobEventIds)
  if (!spec || !spec.singleHopRule) return { rule: 'none' }
  return { rule: spec.singleHopRule, ...(spec.impactClass ? { impactClass: spec.impactClass } : {}), spec }
}

export const isSignedUrlMintLabel = (vulnClass: string): boolean => resolveSh(vulnClass)?.id === 'impact:signed_url_mint'
export const isAuthBypassLabel = (vulnClass: string): boolean => resolveSh(vulnClass)?.id === 'auth_bypass'
export const isConservedBalanceLabel = (vulnClass: string): boolean => resolveSh(vulnClass)?.id === 'conserved_balance'
export const isOobLabel = (vulnClass: string): boolean =>
  resolveSh(vulnClass)?.id === 'oob' && vulnClass.trim().toLowerCase() !== 'webhook_forgery'

export function resolveImpactClassForLabel(vulnClass: string): Exclude<OracleImpactClass, 'other'> | undefined {
  const spec = resolveSh(vulnClass)
  return spec?.singleHopRule === 'impact' ? spec.impactClass : undefined
}

export const canonicalVulnClassForImpact = (impactClass: string): string | undefined =>
  REGISTERED_IMPACT_CLASSES.has(impactClass) ? impactClass : undefined

/** CWE-306 has no single-hop spec and is never an `auth_bypass` label (no denied-control / R4-H-7 stage). */
const TERMINAL_ONLY_CONTRACTS: Readonly<Record<string, OracleTerminalContractKind>> = { missing_authentication: 'auth_or_logic' }

/** Derived `TERMINAL_CLASS_CONTRACT` map for `v8-oracle-hydrate.ts` (single path via `resolveByExactLabel`). */
export function buildTerminalClassContractMap(): Readonly<Record<string, OracleTerminalContractKind>> {
  const entries: Array<[string, OracleTerminalContractKind]> = Object.entries(TERMINAL_ONLY_CONTRACTS)
  const seen = new Set(Object.keys(TERMINAL_ONLY_CONTRACTS))
  for (const spec of DEFAULT_ORACLE_SPEC_REGISTRY.list()) {
    for (const label of spec.labels) {
      if (seen.has(label)) continue
      seen.add(label)
      const resolved = DEFAULT_ORACLE_SPEC_REGISTRY.resolveByExactLabel(label, { scope: 'all' })
      if (resolved) entries.push([label, resolved.terminalContract])
    }
  }
  return Object.freeze(Object.fromEntries(entries))
}

export const resolveTerminalContractKind = (cls: string): OracleTerminalContractKind | null => Object.hasOwn(TERMINAL_ONLY_CONTRACTS, cls)
  ? TERMINAL_ONLY_CONTRACTS[cls]! : (DEFAULT_ORACLE_SPEC_REGISTRY.resolveByExactLabel(cls, { scope: 'all' })?.terminalContract ?? null)

/** Inbound forged webhook deliveries (`webhook_forgery`/`webhook`, 0 OOB) use `auth_or_logic`; OOB uses `'oob'`. */
export function resolveCompositeTerminalContract(cls: string, hasOobEvents = false): OracleTerminalContractKind | null {
  const norm = cls.trim().toLowerCase()
  return (norm === 'webhook_forgery' || norm === 'webhook') && !hasOobEvents ? 'auth_or_logic' : resolveTerminalContractKind(cls)
}

/** Derived `IMPACT_CLASS_LABELS` for `oracle-invariants.ts`. */
export function buildImpactClassLabels(): Record<string, { vulnClass: string; cwe: string; category: string }> {
  const out: Record<string, { vulnClass: string; cwe: string; category: string }> = {}
  for (const { evidenceAlignment: ea } of DEFAULT_ORACLE_SPEC_REGISTRY.list()) {
    if (ea) out[ea.key] = { vulnClass: ea.vulnClass, cwe: ea.cwe, category: ea.category }
  }
  return out
}

/** Derived `IMPACT_CLASS_CWES` for `oracle-invariants.ts`. */
export function buildImpactClassCwes(): Record<string, number[]> {
  const out: Record<string, number[]> = {}
  for (const { evidenceAlignment: ea } of DEFAULT_ORACLE_SPEC_REGISTRY.list()) {
    if (ea) out[ea.key] = [...ea.cweNumbers]
  }
  return out
}

/** Derived typed-vulnClass descriptor impact resolver for `oracle-invariants.ts` (strict label-only). */
export function resolveDescriptorImpactClass(vulnClass: string): OracleImpactClass | null {
  const norm = vulnClass.trim().toLowerCase()
  if (!norm) return null
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.resolveByExactLabel(norm, { scope: 'all' })
  if (!spec) return null
  const overrides = spec.descriptorImpactLabelOverrides
  return overrides && Object.hasOwn(overrides, norm) ? overrides[norm]! : spec.descriptorImpactClass
}

const MFA_TYPED_LABELS: ReadonlySet<string> = new Set(['mfa', '2fa', 'mfa_bypass', 'otp_bypass', 'totp_bypass'])

function buildBoundaryCweSet(boundary: 'auth' | 'access', extra: readonly string[]): ReadonlySet<string> {
  const set = new Set<string>(extra)
  for (const spec of DEFAULT_ORACLE_SPEC_REGISTRY.list()) {
    if (spec.kind === 'single_hop' && spec.boundaryClass === boundary) for (const cwe of spec.cwes) set.add(cwe)
  }
  return set
}

const AUTH_BOUNDARY_CWE_SET: ReadonlySet<string> = buildBoundaryCweSet('auth', ['CWE-522'])
const ACCESS_BOUNDARY_CWE_SET: ReadonlySet<string> = buildBoundaryCweSet('access', ['CWE-1021'])

/** Derived typed-label boundary classifier for `oracle-invariants.ts` (strict label-only). */
export function resolveBoundaryClassForLabel(vulnClass: string): OracleBoundaryClass | null {
  const norm = vulnClass.trim().toLowerCase()
  if (!norm) return null
  return MFA_TYPED_LABELS.has(norm)
    ? 'mfa'
    : (DEFAULT_ORACLE_SPEC_REGISTRY.resolveByExactLabel(norm, { scope: 'all' })?.boundaryClass ?? null)
}

/** Derived typed-CWE boundary classifier for `oracle-invariants.ts`. */
export function resolveBoundaryClassForCwe(cwe: string): 'auth' | 'access' | null {
  const norm = normalizeOracleCwe(cwe)
  if (!norm) return null
  return AUTH_BOUNDARY_CWE_SET.has(norm) ? 'auth' : ACCESS_BOUNDARY_CWE_SET.has(norm) ? 'access' : null
}

// Registered Claim Evaluator Dispatch (verify-claims.ts -> OracleSpec, fail-closed & sealed)

export type OracleClaimEvaluator<TStore = unknown, TClaim = unknown, TContext = unknown, TResult = unknown> = (
  store: TStore,
  claim: TClaim,
  context: TContext,
  spec: OracleSpec,
) => TResult

interface RegisteredClaimDispatchEntry {
  readonly specIds: readonly string[]
  readonly evaluator: OracleClaimEvaluator
}

class ClaimEvaluatorRegistryStore {
  readonly #entries = new Map<OracleClaimKind, RegisteredClaimDispatchEntry>()
  #sealed = false
  get isSealed(): boolean { return this.#sealed }
  seal(): void { this.#sealed = true }
  has(kind: OracleClaimKind): boolean { return this.#entries.has(kind) }
  get(kind: OracleClaimKind): RegisteredClaimDispatchEntry | undefined { return this.#entries.get(kind) }
  bind(kind: OracleClaimKind, entry: RegisteredClaimDispatchEntry): void { this.#entries.set(kind, entry) }
  keys(): IterableIterator<OracleClaimKind> { return this.#entries.keys() }
}
const claimEvaluatorRegistry: Readonly<ClaimEvaluatorRegistryStore> = Object.freeze(new ClaimEvaluatorRegistryStore())

/** Bind a claim-kind evaluator in `verify-claims.ts` to its registered `OracleSpec` ID(s) (fail-closed & sealed). */
export function registerOracleClaimEvaluator<TStore, TClaim, TContext, TResult>(
  specIds: string | readonly string[],
  claimKind: OracleClaimKind,
  evaluator: OracleClaimEvaluator<TStore, TClaim, TContext, TResult>,
): void {
  if (claimEvaluatorRegistry.isSealed) {
    throw new Error(`Oracle claim evaluator registry is sealed; cannot register "${claimKind}".`)
  }
  if (claimEvaluatorRegistry.has(claimKind)) {
    throw new Error(`Oracle claim evaluator for "${claimKind}" is already registered; duplicate overwrite forbidden.`)
  }
  const ids = typeof specIds === 'string' ? [specIds] : [...specIds]
  if (ids.length === 0) throw new Error(`registerOracleClaimEvaluator("${claimKind}") requires at least one OracleSpec id.`)
  for (const specId of ids) {
    const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get(specId)
    if (!spec) throw new Error(`Cannot register claim evaluator for unknown OracleSpec "${specId}".`)
    if (!spec.claimKinds.includes(claimKind)) {
      throw new Error(`OracleSpec "${specId}" does not declare claimKind "${claimKind}".`)
    }
  }
  claimEvaluatorRegistry.bind(claimKind, { specIds: Object.freeze(ids), evaluator: evaluator as OracleClaimEvaluator })
}

export const sealOracleClaimEvaluators = (): void => { claimEvaluatorRegistry.seal() }
export const listRegisteredClaimEvaluatorKinds = (): readonly OracleClaimKind[] => [...claimEvaluatorRegistry.keys()]
export const getRegisteredClaimEvaluatorSpecs = (claimKind: OracleClaimKind): readonly string[] =>
  claimEvaluatorRegistry.get(claimKind)?.specIds ?? []

interface ClaimDispatchHint {
  readonly kind: string
  readonly impactClass?: unknown
  readonly vulnClass?: unknown
  readonly terminalVulnClass?: unknown
  readonly boundaryClass?: unknown
}

function resolveSpecForClaimDispatch(claim: ClaimDispatchHint, boundSpecIds: readonly string[]): OracleSpec | null {
  const boundSet = new Set(boundSpecIds)
  const pick = (spec: OracleSpec | null | undefined): OracleSpec | null => (spec && boundSet.has(spec.id) ? spec : null)
  for (const label of [claim.vulnClass, claim.terminalVulnClass]) {
    if (typeof label === 'string') {
      const exact = pick(DEFAULT_ORACLE_SPEC_REGISTRY.resolveByExactLabel(label, { scope: 'all' }))
      if (exact) return exact
    }
  }
  if (typeof claim.impactClass === 'string') {
    const byImpact = pick(DEFAULT_ORACLE_SPEC_REGISTRY.get(`impact:${claim.impactClass}`))
    if (byImpact) return byImpact
  }
  if (claim.boundaryClass === 'access') {
    const authz = pick(DEFAULT_ORACLE_SPEC_REGISTRY.get('impact:authorization'))
    if (authz) return authz
  }
  return DEFAULT_ORACLE_SPEC_REGISTRY.get(boundSpecIds[0]!) ?? null
}

export function evaluateRegisteredOracleClaim<TStore, TClaim extends { readonly kind: string }, TContext, TResult>(
  store: TStore,
  claim: TClaim,
  context: TContext,
): TResult | null {
  const entry = claimEvaluatorRegistry.get(claim.kind as OracleClaimKind)
  if (!entry) return null
  const spec = resolveSpecForClaimDispatch(claim as ClaimDispatchHint, entry.specIds)
  return spec ? (entry.evaluator(store, claim, context, spec) as TResult) : null
}
