/**
 * V10 Phase 2 — Tier-2 Stuck-Lead Escalation (`ProofSynthesizer`).
 *
 * When a Tier-1 investigator accumulates `>= 2` confirmation-kernel rejections with `missingEvidence`
 * or hits a multi-step setup wall on a high-confidence lead, this module escalates the lead + failed
 * trace summary + handler code slice to the `'reasoning'` model pool to synthesize a clean
 * `ctx.chain` / `runAgentScriptProof` TypeScript verification plan strictly evaluated fail-closed
 * by the R3-05 confirmation kernel (via `submit_verify_script`).
 */
import type { CrownJewelAsset } from './asset-triage.ts'
import type { ContextMessage } from './context-fork.ts'
import { LEAD_ESCALATION_REJECT_THRESHOLD, type ExecutableLead } from './lead-market.ts'
import type { InvestigatorAction, Option7TurnDriver } from './option7-coordinator.ts'
import type { SpendController } from './spend-controller.ts'

export const MAX_SYNTHESIZED_SCRIPT_BYTES = 32_768

export interface FailedTraceEntry {
  readonly exchangeId: string
  readonly method: string
  readonly origin: string
  readonly path: string
  readonly status: number
  readonly principalId?: string
}

export interface ProofSynthesisInput {
  readonly lead: ExecutableLead
  readonly asset: CrownJewelAsset
  readonly failedTrace: readonly FailedTraceEntry[]
  readonly handlerSlice?: string
  readonly turnDriver: Option7TurnDriver
  readonly submitVerifyScript: (req: {
    readonly script: string
    readonly title: string
    readonly vulnClass: string
    readonly leadId: string
  }) => Promise<{ readonly confirmed: boolean; readonly reason: string; readonly findingId?: string }>
  readonly spendController?: SpendController | null
  readonly signal?: AbortSignal
}

export interface ProofSynthesisOutcome {
  readonly escalated: boolean
  readonly submitted: boolean
  readonly confirmed: boolean
  readonly reason: string
  readonly script?: string
  readonly findingId?: string
}

export interface ScriptValidationResult {
  readonly ok: boolean
  readonly reason?: string
}

const PROOF_SYNTHESIZER_SYSTEM_PROMPT = [
  'You are Kovo Tier-2 ProofSynthesizer running on the reasoning model pool (defensive verification).',
  'A Tier-1 investigator was rejected by the R3-05 confirmation kernel or hit a multi-step setup wall on a high-confidence lead.',
  'Synthesize ONE minimal, self-contained TypeScript `kovo_verify` proof script (`export default async function (ctx) { ... }`) using `ctx.chain(...)`, `ch.control(...)`, `ch.step(...)`, `ctx.oob.mint(...)` / `ctx.browser(...)` as appropriate, and `ch.prove(...)`, then submit it via `submit_verify_script`.',
  'Requirements:',
  '- Satisfy every missingEvidence / kernel rejection reason explicitly (e.g. clean denied control BEFORE mutating state, real cross-persona differential, terminal impact hop, or OOB/browser execution witness).',
  '- For cross-tenant primary-ID or secondary-FK ownership bugs, Tier-1/Tier-2 investigators can also confirm directly via `verify_chain` with REQUIRED `terminalExchangeId` (authenticated attacker 2xx `ex_N`, never `anon`), `oracle: "tenancy_canary"` (`mode: "read" | "write"`, plus `ownerExchangeId` and `controlExchangeId` when available); for intra-tenant role boundaries (`org_a_owner` vs `org_a_member`), use `verify_chain` with REQUIRED `terminalExchangeId` (authenticated member 2xx `ex_N`, never `anon`), `oracle: "intra_tenant_rbac_bfla"` (plus `ownerExchangeId` and `controlExchangeId` when available). Use `code_graph` (`route_handler`, `callers`, `middleware_chain`) for zero-shell route-to-sink tracing before probing.',
  '- Never fabricate responses or bypass broker/kernel APIs; the host executes your script fail-closed through HostFactLog and TerminalOracleRegistry.',
  '- If the lead is genuinely not reproducible, call `complete` with a concise refutation summary.',
].join('\n')

/** Predicate for Tier-2 stuck-lead escalation: >=1 kernel reject on high-confidence leads (>=0.7), >=2 otherwise, or a high-confidence setup wall. */
export function isLeadEligibleForEscalation(
  lead: Pick<ExecutableLead, 'escalated' | 'kernelRejects' | 'missingEvidenceHistory' | 'evidenceStrength'>,
  opts: { readonly hitSetupWall?: boolean } = {},
): boolean {
  if (lead.escalated) return false
  const threshold = lead.evidenceStrength >= 0.7 ? 1 : LEAD_ESCALATION_REJECT_THRESHOLD
  if (lead.kernelRejects >= threshold && lead.missingEvidenceHistory.length > 0) return true
  return opts.hitSetupWall === true && lead.evidenceStrength >= 0.7
}

/** Fail-closed structural pre-check before submitting a synthesized script to `runAgentScriptProof`. */
export function validateSynthesizedVerifyScript(rawScript: unknown): ScriptValidationResult {
  if (typeof rawScript !== 'string') return { ok: false, reason: 'script must be a non-empty TypeScript string' }
  const script = rawScript.trim()
  if (script.length === 0) return { ok: false, reason: 'script is empty' }
  if (Buffer.byteLength(script, 'utf8') > MAX_SYNTHESIZED_SCRIPT_BYTES) {
    return { ok: false, reason: `script exceeds ${MAX_SYNTHESIZED_SCRIPT_BYTES} byte safety ceiling` }
  }
  if (!script.includes('export default') || !script.includes('function')) {
    return { ok: false, reason: 'script must declare `export default async function (ctx) { ... }`' }
  }
  if (!script.includes('ctx.')) {
    return { ok: false, reason: 'script must invoke Kovo verification SDK methods on `ctx`' }
  }
  return { ok: true }
}

/** Build the focused user brief carrying the stuck lead, failed trace summary, kernel rejects, and handler slice. */
export function buildProofSynthesisUserBrief(input: {
  readonly lead: ExecutableLead
  readonly failedTrace: readonly FailedTraceEntry[]
  readonly handlerSlice?: string
}): string {
  const { lead, failedTrace, handlerSlice } = input
  const lines = [
    `Stuck lead escalation for \`${lead.id}\`:`,
    `- Operation: ${lead.operationKey}${lead.origin ? ` (${lead.origin})` : ''}`,
    `- Vuln class: ${lead.vulnClass} | Target oracle: ${lead.targetOracle}`,
    `- Required personas: ${lead.requiredPersonas.length > 0 ? lead.requiredPersonas.join(', ') : 'anon'}`,
    ...(lead.handlerFileLine ? [`- Handler location: ${lead.handlerFileLine}`] : []),
    ...(lead.missingCheck ? [`- Missing check: ${lead.missingCheck}`] : []),
    `- Kernel rejections (${lead.kernelRejects}):`,
    ...(lead.missingEvidenceHistory.length > 0
      ? lead.missingEvidenceHistory.slice(-4).map(r => `  - ${r}`)
      : ['  - (multi-step setup wall encountered)']),
  ]
  if (failedTrace.length > 0) {
    lines.push('Failed Tier-1 trace summary (most recent exchanges):')
    for (const ex of failedTrace.slice(-10)) {
      lines.push(`- ${ex.exchangeId}: [${ex.principalId ?? 'anon'}] ${ex.method} ${ex.origin}${ex.path} -> ${ex.status}`)
    }
  }
  if (typeof handlerSlice === 'string' && handlerSlice.trim().length > 0) {
    lines.push('Relevant handler source slice:', '```', handlerSlice.trim().slice(0, 4000), '```')
  }
  if (lead.targetOracle === 'authz') {
    lines.push('Oracle guidance: cross-tenant primary-ID / secondary-FK leads support `verify_chain` with REQUIRED `terminalExchangeId` (authenticated attacker 2xx `ex_N`, never `anon`), `oracle: "tenancy_canary"` (`mode: "read" | "write"`, plus `ownerExchangeId` and `controlExchangeId` when available); intra-tenant RBAC leads (`org_a_owner` vs `org_a_member`) support `verify_chain` with REQUIRED `terminalExchangeId` (authenticated member 2xx `ex_N`, never `anon`), `oracle: "intra_tenant_rbac_bfla"` (plus `ownerExchangeId` and `controlExchangeId` when available). Use `code_graph` for route-to-sink tracing.')
  }
  lines.push('Synthesize the TypeScript `ctx.chain` proof script and call `submit_verify_script` (or `complete` if refuted).')
  return lines.join('\n')
}

function findSubmittedScriptAction(
  actions: readonly InvestigatorAction[],
): Extract<InvestigatorAction, { tool: 'submit_verify_script' }> | null {
  for (const action of actions) {
    if (action.tool === 'submit_verify_script') return action
  }
  return null
}

/**
 * Escalate a stuck Tier-1 lead to the `'reasoning'` pool to synthesize and fail-closed evaluate
 * a `ctx.chain` / `runAgentScriptProof` verification script.
 */
export async function escalateStuckLead(input: ProofSynthesisInput): Promise<ProofSynthesisOutcome> {
  if (input.signal?.aborted) {
    return { escalated: false, submitted: false, confirmed: false, reason: 'run aborted before Tier-2 escalation' }
  }
  if (input.spendController && !input.spendController.canSpendFromPool('reasoning', 0.02)) {
    return { escalated: false, submitted: false, confirmed: false, reason: 'reasoning spend pool exhausted' }
  }

  const messages: ContextMessage[] = [
    { role: 'system', content: PROOF_SYNTHESIZER_SYSTEM_PROMPT },
    { role: 'user', content: buildProofSynthesisUserBrief({ lead: input.lead, failedTrace: input.failedTrace, ...(input.handlerSlice ? { handlerSlice: input.handlerSlice } : {}) }) },
  ]

  const actions = await input.turnDriver({
    asset: input.asset,
    branchId: `tier2_synth_${input.lead.id}`,
    turn: 1,
    messages,
    toolNames: ['submit_verify_script', 'complete'],
    role: 'reasoning',
  })

  const submitAction = findSubmittedScriptAction(actions)
  if (!submitAction) {
    const completeAction = actions.find((a): a is Extract<InvestigatorAction, { tool: 'complete' }> => a.tool === 'complete')
    return {
      escalated: true,
      submitted: false,
      confirmed: false,
      reason: completeAction?.summary?.trim() || 'reasoning synthesizer declined to submit a verification script',
    }
  }

  const check = validateSynthesizedVerifyScript(submitAction.script)
  if (!check.ok) {
    return {
      escalated: true,
      submitted: false,
      confirmed: false,
      reason: `synthesized script rejected pre-kernel: ${check.reason}`,
    }
  }

  const script = submitAction.script.trim()
  const title = (typeof submitAction.title === 'string' && submitAction.title.trim())
    ? submitAction.title.trim().slice(0, 160)
    : `v10 Tier-2 ${input.lead.vulnClass} on ${input.lead.operationKey}`
  const vulnClass = (typeof submitAction.vulnClass === 'string' && submitAction.vulnClass.trim())
    ? submitAction.vulnClass.trim()
    : input.lead.vulnClass

  const verdict = await input.submitVerifyScript({
    script,
    title,
    vulnClass,
    leadId: input.lead.id,
  })
  return {
    escalated: true,
    submitted: true,
    confirmed: verdict.confirmed,
    reason: verdict.reason,
    script,
    ...(verdict.findingId ? { findingId: verdict.findingId } : {}),
  }
}
