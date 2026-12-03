/**
 * V10 Phase 2 — Multi-Oracle Tool Handlers (`mint_canary`, `check_canary`, `browser_verify`, `submit_verify_script`).
 *
 * Kept outside `live-adapters.ts` (792/800 LOC) and `option7-coordinator.ts` (798/800 LOC).
 * Wires Kovo's existing host security oracles directly into the Option 7 investigator loop:
 *   - `mint_canary` / `check_canary`: host `CanaryBroker` -> OOB SSRF / webhook / PDF fetch verification
 *   - `browser_verify`: host `resolveScopedBrowserDriverForVerify` -> DOM execution (XSS/CSRF) & redirect oracles
 *   - `submit_verify_script`: bounded escape hatch for Tier-2 `ProofSynthesizer` `ctx.chain` scripts,
 *     strictly evaluated fail-closed through `runAgentScriptProof` (`HostFactLog` + `TerminalOracleRegistry`)
 *   - `code_graph`: run-scoped, zero-shell `CodeGraphPort` queries over the jailed repo root (`code-graph-tool.ts`)
 */
import type { Grant } from '../boundary/transport/broker.ts'
import { getOrCreatePrincipalCustodyStore } from '../boundary/custody/principal.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { BudgetExceededError } from '../runtime/llm/provider.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import type { Assignment, Run } from '../store.ts'
import { buildCompositeVerifyOptionsFromGrant, runAgentScriptProof } from '../verify/script/agent-script-proof.ts'
import { resolveScopedBrowserDriverForVerify } from '../verify/script/verify-support.ts'
import type { CrownJewelAsset } from './asset-triage.ts'
import { createCodeGraphToolSession, type CodeGraphToolAction, type CodeGraphToolSession } from './code-graph-tool.ts'
import type { V9LiveMetrics, V9LiveSeamHost } from './live-adapters.ts'
import type { InvestigatorAction, Option7ConfirmedFinding } from './option7-coordinator.ts'
import { validateSynthesizedVerifyScript } from './proof-synthesizer.ts'
import { classifyV9VerifyRejection, type V9VerifyRejectCodes } from './verify-reject-telemetry.ts'
import { v9PersonaAdmitsOrigin, v9PersonaOriginScopesFromGrant } from './verify-persona-scope.ts'

export const MAX_VERIFY_SCRIPT_SUBMISSIONS_PER_RUN = 16

export interface MintCanaryArgs {
  readonly label?: string
  readonly purpose?: string
  readonly origin?: string
}

export interface MintCanaryOutcome {
  readonly token: string
  readonly httpUrl: string
  readonly url: string
  readonly dnsHost: string
  readonly listenerActive: boolean
  readonly dnsListenerActive: boolean
  readonly synthetic: boolean
}

export interface CheckCanaryArgs {
  readonly token: string
}

export interface CheckCanaryOutcome {
  readonly token: string
  readonly found: boolean
  readonly hit: boolean
  readonly triggered: boolean
  readonly hitCount: number
  readonly hits: ReadonlyArray<{
    readonly protocol: 'http' | 'dns'
    readonly method: string
    readonly path: string
    readonly remoteIp: string
    readonly receivedAt: string
  }>
  readonly detail: Record<string, unknown> | null
}

export interface BrowserVerifyArgs {
  readonly url?: string
  readonly origin?: string
  readonly path?: string
  readonly principalId?: string
  readonly waitForSelector?: string
  readonly expectedSentinel?: string
  readonly timeoutMs?: number
}

export interface BrowserVerifyOutcome {
  readonly ok: boolean
  readonly wireSent: boolean
  readonly url?: string
  readonly finalUrl?: string
  readonly status?: number
  readonly title?: string
  readonly executedSentinels?: readonly string[]
  readonly expectedSentinelMatched?: boolean
  readonly redirectedOffOrigin?: boolean
  readonly domPreview?: string
  readonly errorCode?: string
  readonly message?: string
}

export interface SubmitVerifyScriptArgs {
  readonly script: string
  readonly title?: string
  readonly vulnClass?: string
  readonly leadId?: string
  readonly timeoutMs?: number
}

export interface SubmitVerifyScriptOutcome {
  readonly confirmed: boolean
  readonly reason: string
  readonly composite?: boolean
  readonly findingId?: string
  readonly errorCode?: string
  /** Enum-safe rejection stage (same leak-free contract as `v9.option7.verify_result`); absent when confirmed. */
  readonly failedStage?: string
  /** Enum-safe rejecting component; absent when confirmed. */
  readonly rejectedBy?: string
}

/** Host-preflight rejections that never reach the kernel (fixed codes, never derived from script or reason text). */
const SUBMIT_PREFLIGHT_REJECT_CODES = {
  INVALID_VERIFY_SCRIPT: { failedStage: 'script_validation_failed', rejectedBy: 'host_preflight' },
  VERIFY_SCRIPT_CAP_REACHED: { failedStage: 'script_submission_cap_reached', rejectedBy: 'host_budget' },
} as const satisfies Record<string, V9VerifyRejectCodes>

export interface Option7OracleHandlers {
  readonly mintCanary?: (args: MintCanaryArgs) => Promise<MintCanaryOutcome>
  readonly checkCanary?: (args: CheckCanaryArgs) => Promise<CheckCanaryOutcome>
  readonly browserVerify?: (args: BrowserVerifyArgs) => Promise<BrowserVerifyOutcome>
  readonly submitVerifyScript?: (args: SubmitVerifyScriptArgs) => Promise<SubmitVerifyScriptOutcome>
  /** Run-scoped `code_graph` session (bound to the run's repo root; `dispose()` releases its cached index). */
  readonly codeGraph?: CodeGraphToolSession
}

export type OracleToolAction =
  | Extract<InvestigatorAction, { tool: 'mint_canary' | 'check_canary' | 'browser_verify' | 'submit_verify_script' }>
  | CodeGraphToolAction

export interface OracleToolDispatchContext {
  readonly allowedOrigins: readonly string[]
  readonly oracleHandlers?: Option7OracleHandlers | null
  readonly confirmed: Option7ConfirmedFinding[]
  readonly notes: string[]
  readonly onWireProgress?: () => void
}

const ORACLE_TOOLS: ReadonlySet<string> = new Set([
  'mint_canary',
  'check_canary',
  'browser_verify',
  'submit_verify_script',
  'code_graph',
])

export function isOracleToolAction(action: { readonly tool: string }): action is OracleToolAction {
  return typeof action === 'object' && action !== null && ORACLE_TOOLS.has(action.tool)
}

function normalizeTargetUrl(
  args: Pick<BrowserVerifyArgs, 'url' | 'origin' | 'path'>,
  allowedOrigins: readonly string[],
): { ok: true; url: string; origin: string } | { ok: false; errorCode: string; message: string } {
  const rawUrl = typeof args.url === 'string' ? args.url.trim() : ''
  const rawOrigin = typeof args.origin === 'string' ? args.origin.trim() : ''
  const rawPath = typeof args.path === 'string' ? args.path.trim() : '/'
  let candidate = rawUrl
  if (!candidate && rawOrigin) {
    const cleanPath = rawPath.startsWith('/') ? rawPath : `/${rawPath}`
    candidate = `${rawOrigin.replace(/\/+$/, '')}${cleanPath}`
  }
  if (!candidate) return { ok: false, errorCode: 'INVALID_TOOL_ARGS', message: 'browser_verify requires `url` or `origin` + `path`.' }
  let parsed: URL
  try { parsed = new URL(candidate) } catch {
    return { ok: false, errorCode: 'MALFORMED_URL', message: `browser_verify target URL is not parseable: ${candidate.slice(0, 120)}` }
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, errorCode: 'MALFORMED_ORIGIN', message: `browser_verify only permits http(s) origins (got ${parsed.protocol}).` }
  }
  const origin = parsed.origin.toLowerCase()
  if (allowedOrigins.length > 0 && !allowedOrigins.includes(origin)) {
    return { ok: false, errorCode: 'ORIGIN_NOT_ALLOWED', message: `Origin '${origin}' is not in the approved live origins for this run.` }
  }
  return { ok: true, url: parsed.toString(), origin }
}

/** Build the live host-backed oracle tool handlers wired to `host.canaryBroker`, scoped browser, and `runAgentScriptProof`. */
export function createV9LiveOracleHandlers(deps: {
  readonly host: V9LiveSeamHost
  readonly run: Run
  readonly assignment: Assignment
  readonly grant: Grant
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9LiveMetrics
  readonly approvedOrigins: readonly string[]
  readonly verifyBackend: WorkerBackend | null
  /** Jailed white-box repo root for `code_graph`; absent/null makes `code_graph` fail closed with `REPO_ROOT_UNAVAILABLE`. */
  readonly repoRoot?: string | null
}): Option7OracleHandlers {
  const { host, run, assignment, grant, secrets, metrics, approvedOrigins, verifyBackend } = deps
  const compositeOpts = buildCompositeVerifyOptionsFromGrant(grant)
  const personaOriginScopes = v9PersonaOriginScopesFromGrant(grant)
  let scriptSubmissions = 0

  return {
    codeGraph: createCodeGraphToolSession({ repoRoot: deps.repoRoot ?? null }),

    async mintCanary(args) {
      const label = (args.label ?? args.purpose ?? 'v10-oob-ssrf').trim().slice(0, 120) || 'v10-oob-ssrf'
      const origin = typeof args.origin === 'string' && args.origin.trim() ? args.origin.trim().toLowerCase() : approvedOrigins[0]
      const minted = host.canaryBroker.mintCanary(run.id, label, origin, { storage: host.storage, assignmentId: assignment.id })
      return {
        token: minted.token,
        httpUrl: minted.httpUrl,
        url: minted.url,
        dnsHost: minted.dnsHost,
        listenerActive: minted.listenerActive,
        dnsListenerActive: minted.dnsListenerActive,
        synthetic: minted.synthetic,
      }
    },

    async checkCanary(args) {
      const token = (args.token ?? '').trim()
      const res = host.canaryBroker.checkCanary(token, { storage: host.storage, runId: run.id })
      if (res.hit) {
        try {
          host.storage.event(run.id, 'v9.option7.oob_canary_hit', `OOB canary callback observed (${res.hits.length} hit(s)).`, {
            assignmentId: assignment.id, hitCount: res.hits.length, protocol: res.hits[0]?.protocol ?? 'http',
          })
        } catch { /* ignore if closed */ }
      }
      return {
        token,
        found: res.found,
        hit: res.hit,
        triggered: res.triggered,
        hitCount: res.hits.length,
        hits: res.hits.slice(-10).map(h => ({
          protocol: h.protocol,
          method: h.method,
          path: redact(h.path, secrets).slice(0, 200),
          remoteIp: h.remoteIp,
          receivedAt: h.receivedAt,
        })),
        detail: res.detail ? { hitCount: res.hits.length, protocol: res.hits[0]?.protocol ?? 'http' } : null,
      }
    },

    async browserVerify(args) {
      const resolved = normalizeTargetUrl(args, approvedOrigins)
      if (!resolved.ok) return { ok: false, wireSent: false, errorCode: resolved.errorCode, message: resolved.message }
      const rawPrincipal = typeof args.principalId === 'string' ? args.principalId.trim() : ''
      const personaHandle = rawPrincipal && rawPrincipal.toLowerCase() !== 'anon' && rawPrincipal.toLowerCase() !== 'anonymous'
        ? rawPrincipal
        : null
      if (personaHandle && !v9PersonaAdmitsOrigin(personaOriginScopes, personaHandle, resolved.origin)) {
        return {
          ok: false,
          wireSent: false,
          errorCode: 'ORIGIN_NOT_IN_PERSONA_ALLOWLIST',
          message: `Persona '${personaHandle}' is not allowed on origin '${resolved.origin}'.`,
        }
      }
      const driver = resolveScopedBrowserDriverForVerify({ grant, runId: run.id, assignmentId: assignment.id })
      if (!driver) {
        return {
          ok: false,
          wireSent: false,
          errorCode: 'BROWSER_DRIVER_UNAVAILABLE',
          message: 'No scoped browser verification driver is registered for this run (Tier >= 1 ScopedBrowser required).',
        }
      }
      const timeoutMs = typeof args.timeoutMs === 'number' && Number.isFinite(args.timeoutMs)
        ? Math.max(2_000, Math.min(30_000, Math.floor(args.timeoutMs)))
        : 15_000
      const visit = await driver.open({
        url: resolved.url,
        origin: resolved.origin,
        personaHandle,
        headers: {},
        ...(typeof args.waitForSelector === 'string' && args.waitForSelector.trim() ? { waitForSelector: args.waitForSelector.trim() } : {}),
        timeoutMs,
      }, host.signal)
      metrics.probesSent += 1
      let finalOrigin = resolved.origin
      try { finalOrigin = new URL(visit.url).origin.toLowerCase() } catch { /* ignore */ }
      const executedSentinels = [...(visit.executedSentinels ?? [])]
      const expected = typeof args.expectedSentinel === 'string' ? args.expectedSentinel.trim() : ''
      const expectedSentinelMatched = expected.length > 0
        ? (executedSentinels.some(s => s.includes(expected)) || visit.html.includes(expected))
        : executedSentinels.length > 0
      return {
        ok: true,
        wireSent: true,
        url: resolved.url,
        finalUrl: visit.url,
        status: visit.status,
        ...(visit.title ? { title: redact(visit.title, secrets).slice(0, 160) } : {}),
        executedSentinels,
        expectedSentinelMatched,
        redirectedOffOrigin: finalOrigin !== resolved.origin,
        domPreview: redact(visit.html, secrets).slice(0, 600),
      }
    },

    async submitVerifyScript(args) {
      // Every rejection carries enum-only `failedStage` / `rejectedBy` codes; reason text stays redacted and is never a code source.
      const emit = (confirmed: boolean, reason: string, composite: boolean, codes: V9VerifyRejectCodes | null, errorCode: string | null = null): void => {
        try {
          host.storage.event(run.id, 'v9.option7.submit_verify_script', `submit_verify_script ${confirmed ? 'confirmed' : 'rejected'}: ${reason}`, {
            assignmentId: assignment.id, leadId: args.leadId ?? null, vulnClass: args.vulnClass ?? null, confirmed, composite, reason, ...(codes ?? {}), ...(errorCode ? { errorCode } : {}),
          })
        } catch { /* ignore if closed */ }
      }
      const reject = (errorCode: string | null, rawReason: string, codes: V9VerifyRejectCodes): SubmitVerifyScriptOutcome => {
        const reason = redact(rawReason, secrets).slice(0, 240)
        emit(false, reason, false, codes, errorCode)
        return { confirmed: false, reason, ...(errorCode ? { errorCode } : {}), ...codes }
      }
      const check = validateSynthesizedVerifyScript(args.script)
      if (!check.ok) return reject('INVALID_VERIFY_SCRIPT', check.reason ?? 'invalid script', SUBMIT_PREFLIGHT_REJECT_CODES.INVALID_VERIFY_SCRIPT)
      if (scriptSubmissions >= MAX_VERIFY_SCRIPT_SUBMISSIONS_PER_RUN) {
        return reject('VERIFY_SCRIPT_CAP_REACHED', `Per-run submit_verify_script cap (${MAX_VERIFY_SCRIPT_SUBMISSIONS_PER_RUN}) reached.`, SUBMIT_PREFLIGHT_REJECT_CODES.VERIFY_SCRIPT_CAP_REACHED)
      }
      if (!verifyBackend) {
        return reject('VERIFY_BACKEND_UNAVAILABLE', 'Confirmation kernel worker backend is unavailable for script execution.', classifyV9VerifyRejection({ gap: 'v9_no_verify_backend' }))
      }
      scriptSubmissions += 1
      const title = (args.title ?? 'v10 synthesized verification script').trim().slice(0, 160)
      try {
        const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory })
        const proof = await runAgentScriptProof({
          script: args.script.trim(),
          runtime: 'ts',
          title,
          broker: host.broker,
          grant,
          backend: verifyBackend,
          runId: run.id,
          assignmentId: assignment.id,
          targetOrigins: approvedOrigins,
          signal: host.signal,
          canaryBroker: host.canaryBroker,
          capabilityVault: custody.vault,
          ...(compositeOpts ? { compositeVerifyOptions: compositeOpts } : {}),
        })
        const comp = proof.compositeReceipt?.verification.confirmed === true ? proof.compositeReceipt : null
        const single = proof.receipt?.verification.confirmed === true ? proof.receipt : null
        const confirmed = Boolean(proof.verdict.confirmed && (comp || single))
        const rawReason = comp?.verification.reason ?? single?.verification.reason ?? proof.verdict.detail ?? proof.verdict.reason ?? 'kernel rejected script'
        if (!confirmed) {
          return reject(null, rawReason, classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: proof.verdict.reason, kernelRejectedBy: proof.verdict.rejectedBy }))
        }
        const reason = redact(rawReason, secrets).slice(0, 240)
        metrics.confirmedPersisted += 1
        emit(true, reason, Boolean(comp), null)
        return { confirmed, reason, composite: Boolean(comp) }
      } catch (err) {
        if (err instanceof BudgetExceededError || host.signal.aborted) throw err
        return reject('VERIFY_SCRIPT_ERROR', err instanceof Error ? err.message : String(err), classifyV9VerifyRejection({ gap: 'v9_kernel_script_error' }))
      }
    },
  }
}

/** Execute one of the multi-oracle tool actions (incl. `code_graph`) inside the Option 7 coordinator loop. */
export async function executeOracleToolAction(
  ctx: OracleToolDispatchContext,
  asset: CrownJewelAsset,
  action: OracleToolAction,
): Promise<string> {
  const handlers = ctx.oracleHandlers
  switch (action.tool) {
    case 'code_graph': {
      if (!handlers?.codeGraph) {
        const message = 'code_graph is not configured for this run.'
        return JSON.stringify({ ok: false, tool: 'code_graph', errorCode: 'CODE_GRAPH_UNAVAILABLE', wireSent: false, message })
      }
      const { tool: _tool, callId: _callId, ...args } = action
      return JSON.stringify(handlers.codeGraph.query(args))
    }
    case 'mint_canary': {
      if (!handlers?.mintCanary) {
        return JSON.stringify({ ok: false, tool: 'mint_canary', errorCode: 'CANARY_BROKER_UNAVAILABLE', wireSent: false, message: 'OOB canary broker is not configured for this run.' })
      }
      const res = await handlers.mintCanary({
        ...(action.label ? { label: action.label } : {}),
        ...(action.purpose ? { purpose: action.purpose } : {}),
        ...(action.origin ? { origin: action.origin } : {}),
      })
      return JSON.stringify({
        ok: true,
        tool: 'mint_canary',
        wireSent: false,
        ...res,
        hint: 'Inject `httpUrl` (or `dnsHost`) into the outbound webhook/URL/PDF sink via http_send, then call check_canary({"token":"..."}).',
      })
    }
    case 'check_canary': {
      if (!handlers?.checkCanary) {
        return JSON.stringify({ ok: false, tool: 'check_canary', errorCode: 'CANARY_BROKER_UNAVAILABLE', wireSent: false, message: 'OOB canary broker is not configured for this run.' })
      }
      const token = typeof action.token === 'string' ? action.token.trim() : ''
      if (!token) {
        return JSON.stringify({ ok: false, tool: 'check_canary', errorCode: 'INVALID_TOOL_ARGS', wireSent: false, message: 'check_canary requires a non-empty token returned by mint_canary.' })
      }
      const res = await handlers.checkCanary({ token })
      if (res.hit) ctx.onWireProgress?.()
      return JSON.stringify({ ok: true, tool: 'check_canary', wireSent: res.hit, ...res })
    }
    case 'browser_verify': {
      if (!handlers?.browserVerify) {
        return JSON.stringify({ ok: false, tool: 'browser_verify', errorCode: 'BROWSER_DRIVER_UNAVAILABLE', wireSent: false, message: 'Browser verification oracle is not configured for this run.' })
      }
      const checkUrl = normalizeTargetUrl(action, ctx.allowedOrigins)
      if (!checkUrl.ok) {
        return JSON.stringify({ ok: false, tool: 'browser_verify', errorCode: checkUrl.errorCode, wireSent: false, message: checkUrl.message })
      }
      const res = await handlers.browserVerify({
        url: checkUrl.url,
        origin: checkUrl.origin,
        ...(action.principalId ? { principalId: action.principalId } : {}),
        ...(action.waitForSelector ? { waitForSelector: action.waitForSelector } : {}),
        ...(action.expectedSentinel ? { expectedSentinel: action.expectedSentinel } : {}),
        ...(action.timeoutMs !== undefined ? { timeoutMs: action.timeoutMs } : {}),
      })
      if (res.wireSent) ctx.onWireProgress?.()
      return JSON.stringify({ tool: 'browser_verify', ...res })
    }
    case 'submit_verify_script': {
      if (!handlers?.submitVerifyScript) {
        return JSON.stringify({ ok: false, tool: 'submit_verify_script', confirmed: false, errorCode: 'VERIFY_BACKEND_UNAVAILABLE', ...classifyV9VerifyRejection({ gap: 'v9_no_verify_backend' }), wireSent: false, message: 'Script verification oracle is not configured for this run.' })
      }
      const check = validateSynthesizedVerifyScript(action.script)
      if (!check.ok) {
        return JSON.stringify({ ok: false, tool: 'submit_verify_script', confirmed: false, errorCode: 'INVALID_VERIFY_SCRIPT', ...SUBMIT_PREFLIGHT_REJECT_CODES.INVALID_VERIFY_SCRIPT, wireSent: false, message: check.reason })
      }
      const res = await handlers.submitVerifyScript({
        script: action.script,
        ...(action.title ? { title: action.title } : {}),
        ...(action.vulnClass ? { vulnClass: action.vulnClass } : {}),
        ...(action.leadId ? { leadId: action.leadId } : {}),
        ...(action.timeoutMs !== undefined ? { timeoutMs: action.timeoutMs } : {}),
      })
      ctx.onWireProgress?.()
      if (res.confirmed) {
        const findingId = res.findingId ?? `v10_script_${ctx.confirmed.length + 1}`
        ctx.confirmed.push({
          findingId,
          assetId: asset.assetId,
          invariantKind: asset.invariants[0]?.kind ?? 'input_execution_safety',
          principalId: 'script',
          draftId: action.leadId ?? findingId,
          summary: `Kernel-confirmed verification script on ${asset.assetId}: ${res.reason}`,
          terminal: {
            origin: asset.origins[0] ?? ctx.allowedOrigins[0] ?? 'http://127.0.0.1',
            method: asset.routes[0]?.method ?? 'POST',
            path: asset.routes[0]?.pathTemplate ?? '/',
            impactTier: 'verified_script_proof',
          },
          verifierReason: res.reason,
        })
      }
      return JSON.stringify({ ok: true, tool: 'submit_verify_script', wireSent: true, ...res })
    }
  }
}
