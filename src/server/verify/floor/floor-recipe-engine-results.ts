/**
 * Floor recipe engine — recipe plans, the browser-session host seam, and the receipt-derived
 * verification/retest result projection. Split out of `floor-recipe-engine.ts`, which re-exports
 * the public surface.
 */
import { createHash } from 'node:crypto'
import type { Severity } from '../../floor-heuristics.ts'
import { ScopedBrowser } from '../../boundary/browser/scoped-browser.ts'
import type { BrowserSessionStep } from '../../boundary/browser/scoped-browser.ts'
import type { FloorRecipeDeps, FloorRecipeExecution } from './floor-recipes.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import { resolveUniversalPrimitive } from '../../v8-oracle-families.ts'
import type { ReplayVerificationResult } from '../replay/replay-verifier.ts'
import { floorRecipeVerdictDecision } from '../../kernel/floor/engine-verdicts.ts'
import type { BrokerExchangeResult, Grant } from '../../boundary/transport/broker.ts'
import type {
  PersistedFloorRecipeArgs,
  PersistedFloorRecipeId,
} from './floor-recipe-engine-tier1.ts'

export interface FloorRecipePlan {
  recipeId: PersistedFloorRecipeId
  /** Legacy spec kind this plan replaces (used for attribution and the no-fallback assertion). */
  specKind: string
  vulnClass: string
  endpoint: string
  args: PersistedFloorRecipeArgs
  /** Injection location of the parameter the recipe drives (record-spec metadata). */
  paramLocation?: string
  /** Machine-readable reason the plan could not be expressed, when `args` is absent. */
  skipReason?: string
}

const ANONYMOUS_HANDLE = 'anon'

// ---------------------------------------------------------------------------------------------
// Recipe execution through the broker
// ---------------------------------------------------------------------------------------------

/**
 * Host seam for browser recipes: run an ordered navigate/fill/click session through `ScopedBrowser`;
 * `traces` holds only visits whose canary executed (citable). A 2xx visit with no execution effect is
 * a `cleanTraces` entry (`sinks: []`, disjoint `browser-clean-*` ids, never cited) proving the host
 * drove the page for retest health. The recipe still owns the confirmation rule; this records evidence.
 */
export function browserSessionSeam(input: {
  browser: ScopedBrowser
  grant: Grant
  signal: AbortSignal
  origin: string
  runId?: string
  assignmentId?: string
  recordExchange?: (exchange: BrokerExchangeResult) => string | void
}): NonNullable<FloorRecipeDeps['browserSession']> {
  let sessionSeq = 0
  return async session => {
    if (typeof input.browser.runBrowserSession !== 'function') return null
    const defaultPersona =
      session.actor?.handle &&
      session.actor.handle !== 'anonymous' &&
      session.actor.handle !== ANONYMOUS_HANDLE
        ? session.actor.handle
        : undefined
    const sessionSteps: BrowserSessionStep[] = session.steps.map((step, index) => {
      const persona = step.persona ?? defaultPersona
      return {
        id: `b${index + 1}`,
        role: step.role,
        origin: input.origin,
        ...(step.pathAndQuery !== undefined ? { pathAndQuery: step.pathAndQuery } : {}),
        ...(step.reusePage ? { reusePage: true } : {}),
        ...(persona ? { persona } : {}),
        action: step.action,
        ...(step.selector !== undefined ? { selector: step.selector } : {}),
        ...(step.value !== undefined ? { value: step.value } : {}),
        ...(step.waitAfterLoadMs !== undefined ? { waitAfterLoadMs: step.waitAfterLoadMs } : {}),
        canaryToken: session.canaryToken,
        checkKind: 'dom_xss' as const,
        enableSinkHook: true,
        ...(input.runId ? { runId: input.runId } : {}),
        ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
        ...(input.recordExchange ? { onExchange: input.recordExchange } : {}),
      }
    })
    const visits = await input.browser.runBrowserSession(sessionSteps, input.grant, input.signal)
    const traces: Array<{ id: string; origin: string; sinks: string[] }> = [],
      cleanTraces: typeof traces = [],
      seq = ++sessionSeq
    let sinkHit = false
    visits.forEach((visit, index) => {
      if (!visit) return
      const hits = visit.domSinkTraces.filter(trace => trace.containsCanary)
      // A sink trace proves only that a canary-bearing value reached a setter; the value itself may
      // be inert. Likewise, the driver's generic canary flag also fires for a surviving marker
      // attribute. Require an execution effect: the verifier-owned window flag, or a title change
      // that was not already rendered by the server. Else a 2xx visit is only a clean, uncited load.
      const globalFlag =
        visit.canaryCheck.triggered === true &&
        visit.canaryCheck.token === session.canaryToken &&
        visit.canaryCheck.detail === 'DOM execution canary flag observed on window.'
      const serverRenderedTitle = (visit.exchanges ?? []).some(exchange =>
        [...String(exchange.body ?? '').matchAll(/<title\b[^>]*>([\s\S]*?)<\/title>/gi)].some(
          match => match[1]!.trim() === session.canaryToken,
        ),
      )
      const titleHit = visit.title === session.canaryToken && !serverRenderedTitle
      if (!globalFlag && !titleHit) {
        if (typeof visit.status === 'number' && visit.status >= 200 && visit.status < 300)
          cleanTraces.push({
            id: `browser-clean-${seq}-${index + 1}`,
            origin: input.origin,
            sinks: [],
          })
        return
      }
      sinkHit = true
      const sinks = [
        ...new Set(hits.map(trace => `dom_xss:${trace.sink}`)),
        ...(titleHit ? ['canary:title'] : []),
        ...(globalFlag ? ['canary:executed'] : []),
      ]
      traces.push({ id: `browser-${index + 1}`, origin: input.origin, sinks })
    })
    return { traces, sinkHit, cleanTraces }
  }
}

// ---------------------------------------------------------------------------------------------
// Persisted record spec + verification result
// ---------------------------------------------------------------------------------------------

export const SEVERITY_BY_CLASS: Readonly<Record<string, Severity>> = {
  bola: 'high',
  idor: 'high',
  bfla: 'high',
  cross_tenant_read: 'high',
  cross_tenant_write: 'critical',
  mass_assignment: 'high',
  workflow_bypass: 'high',
  business_logic: 'high',
  price_tampering: 'high',
  csrf: 'high',
  info_disclosure: 'high',
  secret_disclosure: 'high',
  xxe: 'high',
  ssrf: 'high',
  webhook_forgery: 'high',
  sqli: 'high',
  race_double_spend: 'critical',
  open_redirect: 'medium',
  url_redirect: 'medium',
  dom_xss: 'high',
  xss: 'high',
  xss_reflected: 'high',
  xss_stored: 'high',
  injection: 'high',
}

function recordSteps(
  origin: string,
  execution: FloorRecipeExecution,
): Array<{
  id: string
  role: 'setup' | 'control' | 'probe' | 'cleanup'
  description: string
  request: Record<string, unknown>
}> {
  const entries = execution.result.transcript.entries ?? []
  return entries.map((entry, index) => {
    const step: ImpactStep = entry.step
    const persona =
      step.actor.handle && step.actor.handle !== ANONYMOUS_HANDLE ? step.actor.handle : null
    return {
      id: `s${index + 1}`,
      role: step.arm,
      description: execution.result.steps[index]?.role ?? step.arm,
      request: {
        origin,
        method: step.method,
        pathAndQuery: step.pathAndQuery ?? step.route ?? '/',
        ...(persona ? { persona } : {}),
        ...(step.requestJson !== undefined ? { jsonBody: step.requestJson } : {}),
        ...(step.requestHeaders ? { headers: step.requestHeaders } : {}),
        followRedirects: false,
      },
    }
  })
}

/** Retest projection: `reproduced` keeps the confirmation shape, a rejected receipt is `dismissed`. */
export function recipeRetestResult(
  plan: FloorRecipePlan,
  execution: FloorRecipeExecution,
  exchangeIds: readonly string[],
): ReplayVerificationResult {
  return recipeResult(plan, execution, exchangeIds)
}

function recipeResult(
  plan: FloorRecipePlan,
  execution: FloorRecipeExecution,
  exchangeIds: readonly string[],
): ReplayVerificationResult {
  const verification = execution.result.verification
  // Kernel verdict: never trust a caller-forced boolean; derive confirmation fail-closed from settlement + receipt + primitive.
  const decision = floorRecipeVerdictDecision({
    confirmed: execution.result.confirmed,
    verification,
    failure: execution.failure,
    primitive: execution.primitive,
  })
  const steps = recordSteps(plan.args.origin, execution)
  const burstResults =
    plan.specKind === 'race_burst'
      ? execution.result.steps
          .filter(step => step.role.startsWith('burst_'))
          .map(step => ({
            status: step.status,
            method: step.method,
            pathAndQuery: step.pathAndQuery,
            durationMs: step.durationMs,
          }))
      : null
  const evidencePayload: Record<string, unknown> = {
    kind: plan.specKind,
    origin: plan.args.origin,
    replayedAt: null,
    confirmation: 'proof_receipt',
    recipe: plan.recipeId,
    tier1Primitive: execution.primitive
      ? {
          primitive: execution.primitive.primitive,
          subRule: execution.primitive.subRule,
          satisfied: execution.primitive.satisfied,
          reason: execution.primitive.reason,
        }
      : {
          primitive: resolveUniversalPrimitive(plan.vulnClass),
          satisfied: decision.confirmed,
          rule: verification.rule,
        },
    receipt: execution.receipt,
    verification,
    ...(burstResults && burstResults.length > 0 ? { burst: { results: burstResults } } : {}),
    steps: Object.fromEntries(
      steps.map((step, index) => [
        step.id,
        {
          role: step.role,
          status: execution.result.steps[index]?.status ?? null,
          method: step.request.method,
          pathAndQuery: step.request.pathAndQuery,
        },
      ]),
    ),
    exchangeIds: [...execution.result.exchangeIds],
  }
  const evidenceSha256 = createHash('sha256').update(JSON.stringify(evidencePayload)).digest('hex')
  return {
    verdict: decision.verdict,
    ...(decision.verificationTier ? { verificationTier: decision.verificationTier } : {}),
    outcome: decision.outcome,
    exchangeIds: [...exchangeIds],
    exchanges: [],
    evidencePayload,
    evidenceSha256,
    receipt: { receipt: execution.receipt, verification, mode: 'strict' },
  }
}
