/**
 * V10 Phase 2/4 — Tier-2 Stuck-Lead Escalation (`ProofSynthesizer`).
 *
 * When a Tier-1 investigator accumulates kernel rejections with `missingEvidence` or hits a
 * multi-step setup wall on a high-confidence lead, this module escalates the lead + failed trace
 * summary + available personas + bounded handler slice to the `'reasoning'` model pool to
 * synthesize a self-contained `kovo_verify` TypeScript proof script evaluated fail-closed by the
 * R3-05 confirmation kernel (via `submit_verify_script`), with 1 bounded repair turn (`maxTurns=2`).
 */
import type { CrownJewelAsset } from './asset-triage.ts'
import type { ContextMessage } from './context-fork.ts'
import { LEAD_ESCALATION_REJECT_THRESHOLD, type ExecutableLead } from './lead-market.ts'
import type { InvestigatorAction, Option7TurnDriver } from './option7-coordinator.ts'
import type { Option7SurfaceTurnRequest } from './live-turn-driver.ts'
import { isProveHypothesisOffered } from './option7-prove-hypothesis.ts'
import type { SpendController } from './spend-controller.ts'

export const MAX_SYNTHESIZED_SCRIPT_BYTES = 32_768
export const MAX_PROOF_SYNTHESIS_TURNS = 2
/** The closed Tier-2 tool set: offered verbatim (`expand: false`), never widened by the proof-host companion expansion. */
export const TIER2_SYNTHESIS_TOOL_NAMES: readonly string[] = ['submit_verify_script', 'complete']

export interface FailedTraceEntry {
  readonly exchangeId: string
  readonly method: string
  readonly origin: string
  readonly path: string
  readonly status: number
  readonly principalId?: string
}

export interface ProofSynthesisPersonaInfo {
  readonly id: string
  readonly role?: string
  readonly tenantId?: string
  readonly privilegeTier?: string
}

export interface ProofSynthesisSubmitVerdict {
  readonly confirmed: boolean
  readonly reason: string
  readonly findingId?: string
  readonly errorCode?: string
  readonly failedStage?: string
  readonly rejectedBy?: string
  readonly stderrPreview?: string
  readonly usageHint?: string
  /** Typed evidence slots the HostTranscriptAdjudicator still needs (transcript-adjudicated rejections). */
  readonly missingFacts?: readonly string[]
  readonly recoveryHint?: string
}

export interface ProofSynthesisInput {
  readonly lead: ExecutableLead
  readonly asset: CrownJewelAsset
  readonly failedTrace: readonly FailedTraceEntry[]
  readonly targetOrigin?: string
  readonly availablePersonas?: readonly (string | ProofSynthesisPersonaInfo)[]
  readonly handlerSlice?: string
  readonly turnDriver: Option7TurnDriver
  readonly submitVerifyScript: (req: {
    readonly script: string
    readonly title: string
    readonly vulnClass: string
    readonly leadId: string
  }) => Promise<ProofSynthesisSubmitVerdict>
  readonly spendController?: SpendController | null
  readonly shouldStop?: () => string | null
  readonly signal?: AbortSignal
  /** Bounded turn ceiling for synthesis + repair (default & hard ceiling: 2). */
  readonly maxTurns?: number
  /** Env override for feature flags (defaults to `process.env`). */
  readonly env?: Readonly<Record<string, string | undefined>>
}

export interface ProofSynthesisOutcome {
  readonly escalated: boolean
  readonly submitted: boolean
  readonly confirmed: boolean
  readonly reason: string
  readonly turnsUsed?: number
  readonly script?: string
  readonly findingId?: string
  /** Typed hand-off: the lead belongs to the declarative `prove_hypothesis` compiler, not script synthesis. */
  readonly redirect?: 'use_prove_hypothesis'
}

export interface ScriptValidationResult {
  readonly ok: boolean
  readonly reason?: string
}

export const PROOF_SYNTHESIZER_SYSTEM_PROMPT = [
  'You are Kovo Tier-2 ProofSynthesizer running on the reasoning model pool (defensive verification).',
  'A Tier-1 investigator was rejected by the R3-05 confirmation kernel or hit a multi-step setup wall on a high-confidence lead.',
  'Available tools ONLY: `submit_verify_script` and `complete`. Do not call any other tool.',
  '',
  '## 5-Primitive Plain Brokered Reproducer (`worker/kovo_verify/reproducer.ts`) — ZERO Claim DSL Required',
  'The host `HostTranscriptAdjudicator` reads the HMAC-signed `HostFactLog` and adjudicates your transcript directly through the pure confirmation kernel — do NOT waste turns on claim-SDK ceremony (`ctx.chain`, `ctx.prove_*`, `ctx.expect.*`, `claims[]`).',
  '- Entrypoint: `export default async function (ctx) { ... return { title, severity, vulnClass } }` — no imports; `ctx` is injected. Do not throw on an unexpected status: just send the arms and return.',
  '- Context fields: `ctx.targetOrigin` (primary origin string), `ctx.targetOrigins` (approved origins array).',
  '- `await ctx.http(url, { method, as, headers, body, json, arm, credential })` — brokered HTTP/GraphQL/tRPC/Next-Action/JSON-RPC/form exchange.',
  '- `await ctx.browser(url, { as, waitForSelector })` — brokered headless browser witness for DOM/Stored XSS.',
  '- `await ctx.canary.mint({ label })` / `await ctx.canary.check(token)` — host-minted canary tokens.',
  '- `await ctx.race(url, { method, as, count, headers, body })` — brokered synchronized concurrency burst.',
  '- `await ctx.oast.mint({ label })` / `await ctx.oast.wait(handle)` — host-signed OOB callback witness for SSRF/XXE.',
  '- `const cred = await ctx.deriveCredential(exchange, \'$.apiKey\', { headerName: \'x-api-key\' })` — provenance-tracked derived credential (`parentPersona -> mintedApiKey/signingToken`) usable via `{ credential: cred }` in `ctx.http`/`ctx.race`.',
  '',
  '## Example 1 — Cross-Tenant / RBAC Differential (REST, GraphQL, tRPC, or Next.js Server Action)',
  '```ts',
  'export default async function (ctx) {',
  '  await ctx.http(`${ctx.targetOrigin}/api/items/victim-id`, { method: \'GET\', as: \'org_a_owner\', arm: \'control\' })',
  '  await ctx.http(`${ctx.targetOrigin}/api/items/victim-id`, { method: \'GET\', as: \'org_b_owner\', arm: \'probe\' })',
  '  await ctx.http(`${ctx.targetOrigin}/api/items/victim-id`, { method: \'GET\', arm: \'control\' })',
  '  return { title: \'Cross-tenant access on GET /api/items/:id\', severity: \'high\', vulnClass: \'cross_tenant_data_access\' }',
  '}',
  '```',
  '',
  '## Example 2 — OAST / SSRF or Stored/DOM XSS Plain Reproducer',
  '```ts',
  'export default async function (ctx) {',
  '  const cb = await ctx.oast.mint({ label: \'webhook-ssrf\' })',
  '  await ctx.http(`${ctx.targetOrigin}/api/webhooks/test`, { method: \'POST\', as: \'org_a_member\', json: { url: cb.url } })',
  '  await ctx.oast.wait(cb, { timeoutMs: 5000 })',
  '  return { title: \'Outbound SSRF via webhook test endpoint\', severity: \'high\', vulnClass: \'ssrf\' }',
  '}',
  '```',
  '',
  '## Rules',
  '- Satisfy every missingEvidence / kernel rejection reason explicitly (clean denied control before mutation, real authenticated cross-persona differential, persisted readback, or OOB/browser witness).',
  '- A rejection lists typed `missingFacts` (e.g. `privileged_control`, `anon_denied_control`, `before_after_readback`) plus a `recoveryHint`: add exactly those arms and resubmit.',
  '- Never fabricate responses or bypass broker/kernel APIs; the host executes your reproducer fail-closed through HostFactLog and HostTranscriptAdjudicator.',
  '- Submit your reproducer via `submit_verify_script`, or call `complete` with a concise refutation summary if the lead is genuinely not reproducible.',
].join('\n')

const CTX_CHAIN_CALL_RE = /\bctx\.chain\s*\(/g
const EMPTY_STRING_LITERAL_RE = /^(?:''|""|``)$/
const DEFAULT_SCRIPT_USAGE_HINT = 'Export `export default async function (ctx) { ... }` using the 5 plain brokered primitives (`ctx.http`, `ctx.browser`, `ctx.canary`, `ctx.race`, `ctx.oast`, or `ctx.deriveCredential`); the host adjudicates your transcript directly from HostFactLog (no claim DSL required).'

/** Strip JS/TS single-line and block comments while preserving string/template literals. */
function stripJsComments(src: string): string {
  let out = ''
  let i = 0
  while (i < src.length) {
    const ch = src[i]!
    const next = src[i + 1]
    if (ch === '\'' || ch === '"' || ch === '`') {
      const quote = ch
      out += ch
      i += 1
      while (i < src.length) {
        const c = src[i]!
        out += c
        i += 1
        if (c === '\\' && i < src.length) { out += src[i]!; i += 1; continue }
        if (c === quote) break
      }
      continue
    }
    if (ch === '/' && next === '/') {
      i += 2
      while (i < src.length && src[i] !== '\n') i += 1
      continue
    }
    if (ch === '/' && next === '*') {
      i += 2
      while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) i += 1
      i += 2
      out += ' '
      continue
    }
    out += ch
    i += 1
  }
  return out
}

/** Split top-level arguments inside a `ctx.chain(...)` call starting at the index right after `(`. */
function extractCallArgs(code: string, openParenEnd: number): string[] | null {
  const args: string[] = []
  let depthParen = 1
  let depthBrace = 0
  let depthBracket = 0
  let start = openParenEnd
  let i = openParenEnd
  while (i < code.length) {
    const ch = code[i]!
    if (ch === '\'' || ch === '"' || ch === '`') {
      const quote = ch
      i += 1
      while (i < code.length) {
        const c = code[i]!
        i += 1
        if (c === '\\' && i < code.length) { i += 1; continue }
        if (c === quote) break
      }
      continue
    }
    if (ch === '(') depthParen += 1
    else if (ch === '{') depthBrace += 1
    else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1)
    else if (ch === '[') depthBracket += 1
    else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1)
    else if (ch === ')') {
      depthParen -= 1
      if (depthParen === 0) {
        const last = code.slice(start, i).trim()
        if (last.length > 0 || args.length > 0) args.push(last)
        return args.filter(a => a.length > 0)
      }
    } else if (ch === ',' && depthParen === 1 && depthBrace === 0 && depthBracket === 0) {
      args.push(code.slice(start, i).trim())
      start = i + 1
    }
    i += 1
  }
  return null
}

function findInvalidCtxChainCall(code: string): string | null {
  CTX_CHAIN_CALL_RE.lastIndex = 0
  let match: RegExpExecArray | null
  while ((match = CTX_CHAIN_CALL_RE.exec(code)) !== null) {
    const args = extractCallArgs(code, match.index + match[0].length)
    if (!args) return 'unclosed `ctx.chain(...)` call — pass BOTH `chainId` and `terminalVulnClass`: `ctx.chain(\'chain-id\', \'<vuln_class>\')`'
    if (args.length === 0) {
      return '`ctx.chain()` requires TWO arguments: `ctx.chain(\'chain-id\', \'<terminal_vuln_class>\')` (1-arg string throws at runtime)'
    }
    if (args.length === 1) {
      const only = args[0]!
      if (only.startsWith('{')) {
        if (!/\bchainId\b/.test(only) || !/\bterminalVulnClass\b/.test(only)) {
          return '`ctx.chain({ ... })` options object must specify both `chainId` and `terminalVulnClass`'
        }
        continue
      }
      return `\`ctx.chain(${only.slice(0, 48)})\` is missing the required 2nd argument \`terminalVulnClass\` — call \`ctx.chain('chain-id', '<vuln_class>')\` (1 argument throws at runtime)`
    }
    if (EMPTY_STRING_LITERAL_RE.test(args[0]!) || EMPTY_STRING_LITERAL_RE.test(args[1]!)) {
      return '`ctx.chain(chainId, terminalVulnClass)` requires non-empty `chainId` and `terminalVulnClass` strings'
    }
  }
  return null
}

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

/** Fail-closed structural pre-check before submitting a synthesized reproducer/script (NO claim-SDK regex ban). */
export function validateSynthesizedVerifyScript(rawScript: unknown): ScriptValidationResult {
  if (typeof rawScript !== 'string') return { ok: false, reason: 'script must be a non-empty TypeScript string' }
  const script = rawScript.trim()
  if (script.length === 0) return { ok: false, reason: 'script is empty' }
  if (Buffer.byteLength(script, 'utf8') > MAX_SYNTHESIZED_SCRIPT_BYTES) {
    return { ok: false, reason: `script exceeds ${MAX_SYNTHESIZED_SCRIPT_BYTES} byte safety ceiling` }
  }
  const hasEntrypoint = script.includes('export default') && (script.includes('function') || script.includes('=>'))
  if (!hasEntrypoint) {
    return { ok: false, reason: 'script must declare `export default async function (ctx) { ... }` (or `export default async (ctx) => { ... }`)' }
  }
  const code = stripJsComments(script)
  if (!code.includes('ctx.')) {
    return { ok: false, reason: 'script must invoke at least one brokered primitive on `ctx` (`ctx.http`, `ctx.browser`, `ctx.canary`, `ctx.race`, `ctx.oast`)' }
  }
  const badChain = findInvalidCtxChainCall(code)
  if (badChain) return { ok: false, reason: badChain }
  return { ok: true }
}

function formatAvailablePersonas(
  availablePersonas: readonly (string | ProofSynthesisPersonaInfo)[] | undefined,
  fallbackIds: readonly string[],
): string {
  if (availablePersonas && availablePersonas.length > 0) {
    return availablePersonas.map(p => {
      if (typeof p === 'string') return p
      const meta = [p.role ? `role=${p.role}` : '', p.tenantId ? `tenant=${p.tenantId}` : '', p.privilegeTier ? `tier=${p.privilegeTier}` : ''].filter(Boolean)
      return meta.length > 0 ? `${p.id} (${meta.join(', ')})` : p.id
    }).join(', ')
  }
  return fallbackIds.length > 0 ? fallbackIds.join(', ') : 'anon'
}

/** Build the focused user brief carrying the stuck lead, targetOrigin, availablePersonas, failed trace, and handler slice. */
export function buildProofSynthesisUserBrief(input: {
  readonly lead: ExecutableLead
  readonly failedTrace: readonly FailedTraceEntry[]
  readonly targetOrigin?: string
  readonly availablePersonas?: readonly (string | ProofSynthesisPersonaInfo)[]
  readonly handlerSlice?: string
}): string {
  const { lead, failedTrace, handlerSlice } = input
  const targetOrigin = (input.targetOrigin ?? lead.origin ?? failedTrace[0]?.origin ?? '').trim()
  const lines = [
    `Stuck lead escalation for \`${lead.id}\`:`,
    `- Target origin: ${targetOrigin || '(use ctx.targetOrigin)'}`,
    `- Operation: ${lead.operationKey}${lead.origin ? ` (${lead.origin})` : ''}`,
    `- Vuln class: ${lead.vulnClass} | Target oracle: ${lead.targetOracle}`,
    `- Available personas: ${formatAvailablePersonas(input.availablePersonas, lead.requiredPersonas)}`,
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
    lines.push(
      'Authz reproducer guidance: execute the clean baseline/control (`ctx.http(..., { arm: \'control\' })`), the probe (`ctx.http(..., { as: \'<persona>\', arm: \'probe\' })` from Available personas), and any before/after state readbacks — the host adjudicates your transcript automatically with zero claim-DSL calls.',
    )
  }
  lines.push('Synthesize ONE minimal plain 5-primitive TypeScript reproducer (`ctx.http`, `ctx.browser`, `ctx.canary`, `ctx.race`, `ctx.oast`), then submit it via `submit_verify_script` (or call `complete` if refuted).')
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

const NON_REPAIRABLE_ERROR_CODES: ReadonlySet<string> = new Set([
  'VERIFY_BACKEND_UNAVAILABLE',
  'IDENTICAL_SCRIPT_LOOP',
])

const REPAIRABLE_STAGES: ReadonlySet<string> = new Set([
  'script_validation_failed',
  'script_execution_error',
  'claims_missing',
  'script_failed',
  'script_error',
  'invalid_result',
  'preflight',
  'sdk_preflight',
  'syntax_error',
  'receipt_unbuildable',
  'composite_stage_rejected',
  'transcript_adjudication_rejected',
])

const REPAIRABLE_REJECTORS: ReadonlySet<string> = new Set([
  'host_preflight',
  'sdk_preflight',
  'script_runtime',
  'kernel_execution',
  'preflight',
  'receipt',
  'composite_receipt',
  'host_transcript_adjudicator',
])

function isRepairableScriptRejection(verdict: ProofSynthesisSubmitVerdict): boolean {
  if (verdict.errorCode && NON_REPAIRABLE_ERROR_CODES.has(verdict.errorCode)) return false
  if (verdict.errorCode === 'INVALID_VERIFY_SCRIPT' || verdict.errorCode === 'VERIFY_SCRIPT_ERROR') return true
  if (verdict.failedStage && (REPAIRABLE_STAGES.has(verdict.failedStage) || verdict.failedStage.startsWith('script_') || verdict.failedStage.startsWith('preflight'))) return true
  if (verdict.rejectedBy && REPAIRABLE_REJECTORS.has(verdict.rejectedBy)) return true
  if (verdict.stderrPreview || verdict.usageHint || (verdict.missingFacts?.length ?? 0) > 0) return true
  return /claims_missing|sdk_preflight|syntax|typeerror|referenceerror|chainbuilder|non-empty|missing|control|readback|receipt/i.test(verdict.reason)
}

function buildRepairFeedbackMessage(feedback: {
  readonly turn: number
  readonly reason: string
  readonly failedStage?: string
  readonly rejectedBy?: string
  readonly stderrPreview?: string
  readonly usageHint?: string
  readonly missingFacts?: readonly string[]
}): string {
  const lines = [
    `Turn ${feedback.turn} \`submit_verify_script\` failed; fix the script in this final repair turn.`,
    `- Reason: ${feedback.reason}`,
  ]
  if (feedback.failedStage || feedback.rejectedBy) {
    lines.push(`- Stage/Rejector: ${feedback.failedStage ?? 'unknown'} / ${feedback.rejectedBy ?? 'unknown'}`)
  }
  if (feedback.stderrPreview && feedback.stderrPreview.trim().length > 0) {
    lines.push('- Redacted stderrPreview:', '```', feedback.stderrPreview.trim().slice(0, 400), '```')
  }
  if (feedback.missingFacts && feedback.missingFacts.length > 0) {
    lines.push(`- Adjudicator missingFacts: ${feedback.missingFacts.slice(0, 4).join(', ')}`)
  }
  if (feedback.usageHint && feedback.usageHint.trim().length > 0) {
    lines.push(`- SDK usageHint: ${feedback.usageHint.trim().slice(0, 320)}`)
  }
  lines.push('Submit the corrected plain 5-primitive TypeScript reproducer via `submit_verify_script` (`ctx.http`, `ctx.browser`, `ctx.canary`, `ctx.race`, `ctx.oast`), or call `complete` if refuted.')
  return lines.join('\n')
}

/**
 * Escalate a stuck Tier-1 lead to the `'reasoning'` pool to synthesize and fail-closed evaluate
 * a `kovo_verify` TypeScript verification script, with at most 1 bounded repair turn (`maxTurns=2`).
 */
export async function escalateStuckLead(input: ProofSynthesisInput): Promise<ProofSynthesisOutcome> {
  if (input.signal?.aborted) {
    return { escalated: false, submitted: false, confirmed: false, reason: 'run aborted before Tier-2 escalation' }
  }
  const initialStop = input.shouldStop?.() ?? null
  if (initialStop !== null) {
    return { escalated: false, submitted: false, confirmed: false, reason: `stopped before Tier-2 escalation: ${initialStop}` }
  }
  if (input.spendController && !input.spendController.canSpendFromPool('reasoning', 0.02)) {
    return { escalated: false, submitted: false, confirmed: false, reason: 'reasoning spend pool exhausted' }
  }
  // C11 (KOVO_PROVE_HYPOTHESIS_V1): authz leads are compiled by `prove_hypothesis` (host-minted entities + kernel); never
  // spend a reasoning turn stitching an authz control/probe/readback transcript into a script.
  if (input.lead.targetOracle === 'authz' && isProveHypothesisOffered(input.env ?? process.env)) {
    return { escalated: false, submitted: false, confirmed: false, redirect: 'use_prove_hypothesis', reason: 'use_prove_hypothesis: authz leads are proven by the declarative prove_hypothesis compiler' }
  }

  const maxTurns = Math.max(1, Math.min(MAX_PROOF_SYNTHESIS_TURNS, Math.floor(input.maxTurns ?? MAX_PROOF_SYNTHESIS_TURNS)))
  const targetOrigin = input.targetOrigin ?? input.lead.origin ?? input.asset.origins[0]
  const availablePersonas = input.availablePersonas ?? input.asset.principals
  const messages: ContextMessage[] = [
    { role: 'system', content: PROOF_SYNTHESIZER_SYSTEM_PROMPT },
    {
      role: 'user',
      content: buildProofSynthesisUserBrief({
        lead: input.lead,
        failedTrace: input.failedTrace,
        ...(targetOrigin ? { targetOrigin } : {}),
        ...(availablePersonas.length > 0 ? { availablePersonas } : {}),
        ...(input.handlerSlice ? { handlerSlice: input.handlerSlice } : {}),
      }),
    },
  ]

  let turnsUsed = 0
  let anySubmitted = false
  let lastScript: string | undefined
  let lastReason = 'reasoning synthesizer did not produce a confirmed verification script'

  for (let turn = 1; turn <= maxTurns; turn += 1) {
    if (turn > 1) {
      if (input.signal?.aborted) break
      if ((input.shouldStop?.() ?? null) !== null) break
      if (input.spendController && !input.spendController.canSpendFromPool('reasoning', 0.02)) break
    }

    // expand: false => the reasoning model sees EXACTLY the two tools this loop executes (never the proof-host companions
    // `prove_boundary` / `run_experiment` / `prove_hypothesis`, whose calls this synthesizer would silently drop).
    const turnRequest: Option7SurfaceTurnRequest = {
      asset: input.asset,
      branchId: `tier2_synth_${input.lead.id}`,
      turn,
      messages,
      toolNames: TIER2_SYNTHESIS_TOOL_NAMES,
      role: 'reasoning',
      expand: false,
    }
    const actions = await input.turnDriver(turnRequest)
    turnsUsed = turn

    const submitAction = findSubmittedScriptAction(actions)
    if (!submitAction) {
      const completeAction = actions.find((a): a is Extract<InvestigatorAction, { tool: 'complete' }> => a.tool === 'complete')
      return {
        escalated: true,
        submitted: anySubmitted,
        confirmed: false,
        turnsUsed,
        reason: completeAction?.summary?.trim() || (anySubmitted ? lastReason : 'reasoning synthesizer declined to submit a verification script'),
        ...(lastScript ? { script: lastScript } : {}),
      }
    }

    const check = validateSynthesizedVerifyScript(submitAction.script)
    if (!check.ok) {
      lastReason = `synthesized script rejected pre-kernel: ${check.reason}`
      if (turn < maxTurns) {
        messages.push(
          { role: 'assistant', content: `Submitted candidate verification script on turn ${turn} (failed pre-kernel validation).` },
          { role: 'user', content: buildRepairFeedbackMessage({ turn, reason: lastReason, failedStage: 'script_validation_failed', rejectedBy: 'host_preflight', usageHint: DEFAULT_SCRIPT_USAGE_HINT }) },
        )
        continue
      }
      return { escalated: true, submitted: anySubmitted, confirmed: false, turnsUsed, reason: lastReason, ...(lastScript ? { script: lastScript } : {}) }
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
    anySubmitted = true
    lastScript = script
    lastReason = verdict.reason

    if (verdict.confirmed) {
      return {
        escalated: true,
        submitted: true,
        confirmed: Boolean(verdict.confirmed),
        turnsUsed,
        reason: verdict.reason,
        script,
        ...(verdict.findingId ? { findingId: verdict.findingId } : {}),
      }
    }

    if (turn < maxTurns && isRepairableScriptRejection(verdict)) {
      messages.push(
        { role: 'assistant', content: `Submitted candidate verification script on turn ${turn} (${script.slice(0, 1200)}).` },
        {
          role: 'user',
          content: buildRepairFeedbackMessage({
            turn,
            reason: verdict.reason,
            ...(verdict.failedStage ? { failedStage: verdict.failedStage } : {}),
            ...(verdict.rejectedBy ? { rejectedBy: verdict.rejectedBy } : {}),
            ...(verdict.stderrPreview ? { stderrPreview: verdict.stderrPreview } : {}),
            ...(verdict.usageHint ? { usageHint: verdict.usageHint } : {}),
            ...(verdict.missingFacts?.length ? { missingFacts: verdict.missingFacts } : {}),
          }),
        },
      )
      continue
    }

    return { escalated: true, submitted: true, confirmed: false, turnsUsed, reason: verdict.reason, script }
  }

  return {
    escalated: true,
    submitted: anySubmitted,
    confirmed: false,
    turnsUsed,
    reason: lastReason,
    ...(lastScript ? { script: lastScript } : {}),
  }
}
