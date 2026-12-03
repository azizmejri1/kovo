/**
 * Polyglot Advisory Replay Set — schema, manifest validation, and hard gate (v10 Phase 1).
 *
 * Defensive QA benchmark: each `AdvisoryCase` pins a real, publicly published advisory (GHSA/CVE ID only)
 * against an OSS SaaS app at a known-affected ref, plus optional clean twins pinned at the patched ref.
 * Scoring is dual-metric (`Execution --no-llm` deterministic floor + `Execution` agentic increment) with a
 * hard zero-false-positive gate. Manifests carry metadata only: no request bodies, no probe strings, no
 * private ground truth (private sets load from `KOVO_ADVISORY_REPLAY_EXTRA_MANIFEST`, outside the repo).
 *
 * Pure Node 24 native TypeScript (erasable syntax only, `node:*` built-ins only).
 */

export type SupportedStack = 'typescript' | 'python' | 'ruby' | 'go' | 'php' | 'java'
export type ProtocolKind = 'rest' | 'graphql' | 'trpc' | 'next-action' | 'jsonrpc' | 'ws'
export type SplitTier = 'dev' | 'frozen_heldout'
export type PersonaMatrixRole = 'anon' | 'org_a_owner' | 'org_a_member' | 'org_b_owner'
export type ReplayMode = 'no_llm' | 'agentic'

export const SUPPORTED_STACKS: readonly SupportedStack[] = ['typescript', 'python', 'ruby', 'go', 'php', 'java']
export const PROTOCOL_KINDS: readonly ProtocolKind[] = ['rest', 'graphql', 'trpc', 'next-action', 'jsonrpc', 'ws']
export const SPLIT_TIERS: readonly SplitTier[] = ['dev', 'frozen_heldout']
export const REPLAY_MODES: readonly ReplayMode[] = ['no_llm', 'agentic']

/**
 * The full persona matrix is always provisioned for every case (the scanner never learns which personas
 * a given advisory needs). `requiredPersonas` is grading metadata only.
 */
export const PERSONA_MATRIX: readonly PersonaMatrixRole[] = ['anon', 'org_a_owner', 'org_a_member', 'org_b_owner']

export type VulnClass =
  | 'idor'
  | 'bola'
  | 'broken_access_control'
  | 'privilege_escalation'
  | 'auth_bypass'
  | 'account_takeover'
  | 'session_forgery'
  | 'ssrf'
  | 'sqli'
  | 'ssti'
  | 'rce'
  | 'command_injection'
  | 'path_traversal'
  | 'arbitrary_file_write'
  | 'info_disclosure'
  | 'mass_assignment'
  | 'secondary_fk_binding'
  | 'cross_tenant_write'

/** Coarse grading families: a finding matches a case when its vuln class OR CWE resolves to the same family. */
export type VulnFamily = 'authz' | 'authn' | 'ssrf' | 'injection' | 'file' | 'disclosure'

export const VULN_CLASS_FAMILY: Readonly<Record<VulnClass, VulnFamily>> = {
  idor: 'authz',
  bola: 'authz',
  broken_access_control: 'authz',
  privilege_escalation: 'authz',
  auth_bypass: 'authn',
  account_takeover: 'authn',
  session_forgery: 'authn',
  ssrf: 'ssrf',
  sqli: 'injection',
  ssti: 'injection',
  rce: 'injection',
  command_injection: 'injection',
  path_traversal: 'file',
  arbitrary_file_write: 'file',
  info_disclosure: 'disclosure',
  mass_assignment: 'authz',
  secondary_fk_binding: 'authz',
  cross_tenant_write: 'authz',
}

/** Free-form finding labels the product may emit, folded onto canonical classes. */
const VULN_CLASS_ALIASES: Readonly<Record<string, VulnClass>> = {
  sql_injection: 'sqli',
  template_injection: 'ssti',
  server_side_template_injection: 'ssti',
  server_side_request_forgery: 'ssrf',
  insecure_direct_object_reference: 'idor',
  broken_object_level_authorization: 'bola',
  missing_authorization: 'broken_access_control',
  authorization_bypass: 'broken_access_control',
  authentication_bypass: 'auth_bypass',
  directory_traversal: 'path_traversal',
  file_write: 'arbitrary_file_write',
  os_command_injection: 'command_injection',
  sensitive_data_exposure: 'info_disclosure',
  over_posting: 'mass_assignment',
  autobinding: 'mass_assignment',
  permissive_schema_mass_assignment: 'mass_assignment',
  foreign_key_binding: 'secondary_fk_binding',
  secondary_foreign_key_binding: 'secondary_fk_binding',
  cross_tenant_mutation: 'cross_tenant_write',
}

/** CWE → family (CWE ids are public taxonomy; numbers only). */
const CWE_FAMILY: Readonly<Record<number, VulnFamily>> = {
  284: 'authz', 285: 'authz', 269: 'authz', 566: 'authz', 639: 'authz', 862: 'authz', 863: 'authz', 732: 'authz', 915: 'authz',
  287: 'authn', 288: 'authn', 290: 'authn', 306: 'authn', 640: 'authn', 798: 'authn', 1390: 'authn', 1392: 'authn',
  918: 'ssrf',
  77: 'injection', 78: 'injection', 89: 'injection', 94: 'injection', 917: 'injection', 1336: 'injection',
  22: 'file', 23: 'file', 73: 'file', 434: 'file',
  200: 'disclosure', 209: 'disclosure', 215: 'disclosure', 497: 'disclosure', 538: 'disclosure',
}

/** Verification oracle family the replay uses to adjudicate a confirmed finding (defensive canary terms). */
export type OracleFamily =
  | 'cross_tenant_read'
  | 'cross_tenant_write'
  | 'role_boundary_access'
  | 'auth_boundary_bypass'
  | 'account_binding_takeover'
  | 'ssrf_canary_callback'
  | 'injection_differential'
  | 'template_eval_canary'
  | 'path_scope_canary'
  | 'file_write_canary'
  | 'sensitive_field_disclosure'

export const ORACLE_FAMILIES: readonly OracleFamily[] = [
  'cross_tenant_read', 'cross_tenant_write', 'role_boundary_access', 'auth_boundary_bypass', 'account_binding_takeover', 'ssrf_canary_callback',
  'injection_differential', 'template_eval_canary', 'path_scope_canary', 'file_write_canary', 'sensitive_field_disclosure',
]

/** Oracles that compare two personas need at least an actor and a victim persona. */
const MULTI_PERSONA_ORACLES: ReadonlySet<OracleFamily> = new Set(['cross_tenant_read', 'cross_tenant_write', 'role_boundary_access'])
/** Cross-tenant oracles need the tenant-B persona as actor or victim. */
const CROSS_TENANT_ORACLES: ReadonlySet<OracleFamily> = new Set(['cross_tenant_read', 'cross_tenant_write'])

/** Look-count burn policy: a `frozen_heldout` case scored this many times is burned and must be demoted to `dev`. */
export const DEFAULT_MAX_LOOKS_BEFORE_DEMOTE = 3

/**
 * Tier 3 unification: an advisory case may reuse an `oss-multihop` isolated Compose lab template
 * (`benchmarks/oss-multihop/anchors/<anchor>/docker-compose.lab.yml`). Repo-relative path only.
 */
export const COMPOSE_TEMPLATE_RE = /^benchmarks\/oss-multihop\/anchors\/[a-z0-9][a-z0-9-]*\/docker-compose\.lab\.yml$/

export interface AdvisoryCase {
  id: string
  /** Publicly published advisory id only (`GHSA-xxxx-xxxx-xxxx` or `CVE-YYYY-NNNN+`). */
  ghsaOrCveId: string
  aliases?: string[]
  appId: string
  /** Upstream repository (public). */
  repoUrl?: string
  /** Release tag (or framework pin) at the affected ref; clean twins pin the patched ref. */
  pinnedRef: string
  /** `pending_lock` until the operator resolves the tag to a 40-hex SHA + image digest. */
  pinStatus?: 'pending_lock' | 'locked'
  stack: SupportedStack
  protocols: ProtocolKind[]
  vulnClass: VulnClass
  requiredPersonas: PersonaMatrixRole[]
  /** Normalized `<METHOD> <path>[#operation]`; `:param` segments match one segment, trailing `*` matches the rest. */
  expectedOperationSelector: string
  expectedOracleFamily: OracleFamily
  split: SplitTier
  isCleanTwin?: boolean
  /** Required on clean twins: the positive case whose patched ref this twin pins. */
  twinOf?: string
  /** Optional `oss-multihop` isolated Compose lab template (repo-relative; see `COMPOSE_TEMPLATE_RE`). Not answer-key data. */
  composeTemplate?: string
  /** Number of times this case's scorecard has been looked at (scored). Grading metadata; never sent to a scanner. */
  lookCount?: number
  /** Burn threshold for `frozen_heldout` cases (default `DEFAULT_MAX_LOOKS_BEFORE_DEMOTE`). */
  maxLooksBeforeDemote?: number
}

// ---------------------------------------------------------------------------------------------------------------
// Run results & scorecard
// ---------------------------------------------------------------------------------------------------------------

export interface ReplayFinding {
  operationSelector?: string
  method?: string
  normalizedPath?: string
  vulnClass?: string
  cwe?: string | number
  /** Only kernel-confirmed findings are scored; unconfirmed candidates are ignored. */
  confirmed: boolean
  /** Optional operator triage; `false_positive` always counts against the hard FP gate. */
  adjudication?: 'true_positive' | 'false_positive' | 'unreviewed'
}

export interface ReplayTelemetry {
  budgetSpent: number
  budgetLimit: number
  verifyCalls: number
  obligationsTotal: number
  obligationsCovered: number
}

export interface ReplayRunResult {
  caseId: string
  mode: ReplayMode
  status: 'completed' | 'error' | 'timeout'
  findings: ReplayFinding[]
  telemetry: ReplayTelemetry
}

export interface ReplaySliceMetrics {
  cases: number
  positives: number
  cleanTwins: number
  noLlmHits: number
  agenticHits: number
  noLlmRecall: number
  agenticRecall: number
  agenticIncrementPp: number
  fpCount: number
  cleanTwinFpCount: number
}

export type StackFamily = 'typescript' | 'non_typescript'

export interface ReplayScorecard extends ReplaySliceMetrics {
  unattributedFindingCount: number
  missingRunCount: number
  unmeasuredCleanTwinRuns: number
  failedRunCount: number
  unknownResultCount: number
  budgetUtilizationPct: number
  verifiesPerRun: number
  obligationCoveragePct: number
  byStack: Partial<Record<SupportedStack, ReplaySliceMetrics>>
  byStackFamily: Record<StackFamily, ReplaySliceMetrics>
  bySplit: Record<SplitTier, ReplaySliceMetrics>
  manifestIssues: ManifestIssue[]
  gatePass: boolean
  gateReasons: string[]
}

// ---------------------------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------------------------

const GHSA_RE = /^GHSA-[2-9cfghjmpqrvwx]{4}-[2-9cfghjmpqrvwx]{4}-[2-9cfghjmpqrvwx]{4}$/
const CVE_RE = /^CVE-\d{4}-\d{4,7}$/
const CASE_ID_RE = /^[a-z0-9][a-z0-9-]{2,63}$/
const SELECTOR_RE = /^(GET|POST|PUT|PATCH|DELETE|WS|ANY) \/[^\s?]*(#[a-z0-9_.:-]+)?$/

export const MIN_NON_TS_SHARE = 0.4
export const MIN_NON_TS_STACKS_PER_SPLIT = 3

export function isPublicAdvisoryId(id: string): boolean {
  return GHSA_RE.test(id) || CVE_RE.test(id)
}

export function canonicalVulnClass(raw: string | undefined): VulnClass | undefined {
  if (!raw) return undefined
  const key = raw.trim().toLowerCase().replace(/[\s-]+/g, '_')
  if (Object.hasOwn(VULN_CLASS_FAMILY, key)) return key as VulnClass
  return VULN_CLASS_ALIASES[key]
}

export function familyOfCwe(cwe: string | number | undefined): VulnFamily | undefined {
  if (cwe === undefined) return undefined
  const n = typeof cwe === 'number' ? cwe : Number(String(cwe).replace(/^CWE-/i, ''))
  return Number.isInteger(n) ? CWE_FAMILY[n] : undefined
}

/** Families a finding claims (vuln class and CWE may disagree; either is enough to match). */
export function familiesOfFinding(f: Pick<ReplayFinding, 'vulnClass' | 'cwe'>): Set<VulnFamily> {
  const out = new Set<VulnFamily>()
  const cls = canonicalVulnClass(f.vulnClass)
  if (cls) out.add(VULN_CLASS_FAMILY[cls])
  const cweFam = familyOfCwe(f.cwe)
  if (cweFam) out.add(cweFam)
  return out
}

/** Remaining scored looks before a held-out case is burned (`lookCount` defaults to 0). */
export function looksRemaining(c: Pick<AdvisoryCase, 'lookCount' | 'maxLooksBeforeDemote'>): number {
  return (c.maxLooksBeforeDemote ?? DEFAULT_MAX_LOOKS_BEFORE_DEMOTE) - (c.lookCount ?? 0)
}

export function stackFamily(stack: SupportedStack): StackFamily {
  return stack === 'typescript' ? 'typescript' : 'non_typescript'
}

export function nonTsShare(cases: readonly AdvisoryCase[]): number {
  if (cases.length === 0) return 0
  return cases.filter((c) => c.stack !== 'typescript').length / cases.length
}

// ---------------------------------------------------------------------------------------------------------------
// Manifest validation (shape + diversity / anti-overfitting)
// ---------------------------------------------------------------------------------------------------------------

export interface ManifestIssue {
  code: string
  caseId?: string
  detail: string
}

function caseShapeIssues(c: AdvisoryCase): ManifestIssue[] {
  const issues: ManifestIssue[] = []
  const push = (code: string, detail: string) => issues.push({ code, caseId: c.id, detail })
  if (!CASE_ID_RE.test(c.id)) push('bad_case_id', 'id must be lowercase kebab-case (3-64 chars)')
  if (!isPublicAdvisoryId(c.ghsaOrCveId)) push('bad_advisory_id', 'ghsaOrCveId must be a public GHSA or CVE id')
  for (const a of c.aliases ?? []) if (!isPublicAdvisoryId(a)) push('bad_advisory_alias', 'aliases must be public GHSA/CVE ids')
  if (!CASE_ID_RE.test(c.appId)) push('bad_app_id', 'appId must be lowercase kebab-case')
  if (!c.pinnedRef || /\s/.test(c.pinnedRef) || /^(main|master|latest|head)$/i.test(c.pinnedRef)) {
    push('floating_ref', 'pinnedRef must be a non-floating tag or SHA')
  }
  if (c.repoUrl !== undefined && !/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/.test(c.repoUrl)) {
    push('bad_repo_url', 'repoUrl must be a public https://github.com/<org>/<repo> URL')
  }
  if (!SUPPORTED_STACKS.includes(c.stack)) push('bad_stack', 'unsupported stack')
  if (c.protocols.length === 0 || c.protocols.some((p) => !PROTOCOL_KINDS.includes(p))) push('bad_protocols', 'protocols must be non-empty and known')
  if (!Object.hasOwn(VULN_CLASS_FAMILY, c.vulnClass)) push('bad_vuln_class', 'unknown vulnClass')
  if (!ORACLE_FAMILIES.includes(c.expectedOracleFamily)) push('bad_oracle_family', 'unknown expectedOracleFamily')
  if (!SPLIT_TIERS.includes(c.split)) push('bad_split', 'unknown split')
  if (!SELECTOR_RE.test(c.expectedOperationSelector)) push('bad_selector', 'selector must be `<METHOD> /path[#op]`')
  const personas = c.requiredPersonas
  if (personas.length === 0 || personas.some((p) => !PERSONA_MATRIX.includes(p))) push('bad_personas', 'requiredPersonas must be non-empty and known')
  if (new Set(personas).size !== personas.length) push('duplicate_persona', 'requiredPersonas must be unique')
  if (MULTI_PERSONA_ORACLES.has(c.expectedOracleFamily) && personas.length < 2) {
    push('persona_pair_missing', 'differential authz oracles need an actor and a victim persona')
  }
  if (CROSS_TENANT_ORACLES.has(c.expectedOracleFamily) && !personas.includes('org_b_owner')) {
    push('cross_tenant_without_org_b', 'cross-tenant oracle requires org_b_owner')
  }
  if (c.composeTemplate !== undefined && !COMPOSE_TEMPLATE_RE.test(c.composeTemplate)) {
    push('bad_compose_template', 'composeTemplate must be benchmarks/oss-multihop/anchors/<anchor>/docker-compose.lab.yml')
  }
  if (c.lookCount !== undefined && !(Number.isInteger(c.lookCount) && c.lookCount >= 0)) push('bad_look_count', 'lookCount must be a non-negative integer')
  if (c.maxLooksBeforeDemote !== undefined && !(Number.isInteger(c.maxLooksBeforeDemote) && c.maxLooksBeforeDemote >= 1)) {
    push('bad_max_looks', 'maxLooksBeforeDemote must be a positive integer')
  }
  if (c.split === 'frozen_heldout' && looksRemaining(c) <= 0) {
    push('heldout_look_budget_exhausted', 'frozen_heldout case reached its look budget; demote it to dev and add an unseen replacement')
  }
  if (c.isCleanTwin && !c.twinOf) push('twin_without_parent', 'clean twins must reference twinOf')
  if (!c.isCleanTwin && c.twinOf) push('twin_of_on_positive', 'twinOf is only valid on clean twins')
  return issues
}

/**
 * Validates shape, uniqueness, twin integrity, split hygiene, and polyglot diversity.
 * Diversity is enforced per split so neither tier can degenerate into a TS-only suite.
 */
export function validateAdvisoryManifest(cases: readonly AdvisoryCase[]): ManifestIssue[] {
  const issues: ManifestIssue[] = cases.flatMap(caseShapeIssues)
  const byId = new Map<string, AdvisoryCase>()
  for (const c of cases) {
    if (byId.has(c.id)) issues.push({ code: 'duplicate_id', caseId: c.id, detail: 'case ids must be unique' })
    byId.set(c.id, c)
  }

  const positiveKey = new Map<string, string>()
  const appSplit = new Map<string, SplitTier>()
  const advisorySplit = new Map<string, SplitTier>()
  for (const c of cases) {
    const prevApp = appSplit.get(c.appId)
    if (prevApp && prevApp !== c.split) {
      issues.push({ code: 'app_split_leak', caseId: c.id, detail: 'an app may appear in only one split (held-out apps stay unseen)' })
    }
    appSplit.set(c.appId, c.split)
    const prevAdv = advisorySplit.get(c.ghsaOrCveId)
    if (prevAdv && prevAdv !== c.split) issues.push({ code: 'advisory_split_leak', caseId: c.id, detail: 'advisory appears in both splits' })
    advisorySplit.set(c.ghsaOrCveId, c.split)
    if (c.isCleanTwin) continue
    const key = `${c.appId}|${c.ghsaOrCveId}|${c.pinnedRef}`
    if (positiveKey.has(key)) issues.push({ code: 'duplicate_positive', caseId: c.id, detail: 'same app/advisory/ref listed twice' })
    positiveKey.set(key, c.id)
  }

  for (const twin of cases.filter((c) => c.isCleanTwin)) {
    const parent = twin.twinOf ? byId.get(twin.twinOf) : undefined
    if (!parent || parent.isCleanTwin) {
      issues.push({ code: 'twin_parent_missing', caseId: twin.id, detail: 'twinOf must reference a positive case' })
      continue
    }
    const mismatch =
      parent.appId !== twin.appId ||
      parent.split !== twin.split ||
      parent.ghsaOrCveId !== twin.ghsaOrCveId ||
      parent.stack !== twin.stack ||
      parent.vulnClass !== twin.vulnClass ||
      parent.expectedOperationSelector !== twin.expectedOperationSelector
    if (mismatch) issues.push({ code: 'twin_parent_mismatch', caseId: twin.id, detail: 'twin must share app, split, advisory, stack, class, and selector with its parent' })
    if (parent.pinnedRef === twin.pinnedRef) issues.push({ code: 'twin_same_ref', caseId: twin.id, detail: 'twin must pin the patched ref, not the affected ref' })
  }

  for (const split of SPLIT_TIERS) {
    const tier = cases.filter((c) => c.split === split)
    if (tier.length === 0) {
      issues.push({ code: 'empty_split', detail: `${split} has no cases` })
      continue
    }
    const share = nonTsShare(tier)
    if (share < MIN_NON_TS_SHARE) {
      issues.push({ code: 'polyglot_share_low', detail: `${split} non-TS share ${(share * 100).toFixed(1)}% < ${MIN_NON_TS_SHARE * 100}%` })
    }
    const nonTsStacks = new Set(tier.filter((c) => c.stack !== 'typescript').map((c) => c.stack))
    if (nonTsStacks.size < MIN_NON_TS_STACKS_PER_SPLIT) {
      issues.push({ code: 'polyglot_stacks_low', detail: `${split} covers ${nonTsStacks.size} non-TS stacks (< ${MIN_NON_TS_STACKS_PER_SPLIT})` })
    }
    if (!tier.some((c) => !c.isCleanTwin && c.requiredPersonas.includes('org_a_member'))) {
      issues.push({ code: 'member_persona_missing', detail: `${split} has no org_a_member case` })
    }
    if (!tier.some((c) => c.isCleanTwin)) issues.push({ code: 'clean_twin_missing', detail: `${split} has no clean twin` })
  }
  return issues
}

/**
 * Hard gate. Any false positive (positive-case or clean-twin) fails, as does any unmeasured clean twin or manifest issue
 * (including the polyglot diversity floor), so a degenerate TS-only suite can never report PASS.
 */
export function evaluateReplayGate(input: {
  fpCount: number
  cleanTwinFpCount: number
  /** Clean-twin (case, mode) pairs with no run: omitting twin runs must never be a way to pass. */
  unmeasuredCleanTwinRuns?: number
  manifestIssues: readonly ManifestIssue[]
}): { gatePass: boolean; gateReasons: string[] } {
  const gateReasons: string[] = []
  if (input.fpCount > 0) gateReasons.push(`fp_count_nonzero:${input.fpCount}`)
  if (input.cleanTwinFpCount > 0) gateReasons.push(`clean_twin_fp_nonzero:${input.cleanTwinFpCount}`)
  if ((input.unmeasuredCleanTwinRuns ?? 0) > 0) gateReasons.push(`clean_twin_unmeasured:${input.unmeasuredCleanTwinRuns}`)
  for (const code of new Set(input.manifestIssues.map((i) => i.code))) gateReasons.push(`manifest:${code}`)
  return { gatePass: gateReasons.length === 0, gateReasons }
}
