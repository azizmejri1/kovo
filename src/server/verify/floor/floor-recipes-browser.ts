/**
 * Floor recipes — browser-sink and injection-fingerprint recipes. Split out of
 * `floor-recipes.ts` (the facade owns the definition tables).
 */
import { createHash } from 'node:crypto'
import { buildProofReceipt } from '../../proof-receipt.ts'
import {
  injectionFamilyFromTyped,
  matchStrippedInjectionFingerprint,
} from '../../oracle-invariants.ts'
import type { InjectionFamily } from '../../oracle-invariants.ts'
import type {
  BrowserSinkArgs,
  FloorRecipeContext,
  InjectionFingerprintArgs,
} from './floor-recipes-types.ts'
import { defineRecipe, targetOf } from './floor-recipes-core.ts'

function requireExpectedSinks(
  ctx: FloorRecipeContext,
  sinks: readonly string[],
  expectSinks?: readonly string[],
): void {
  if (!expectSinks || expectSinks.length === 0) return
  ctx.require(
    expectSinks.some(sink => sinks.includes(sink)),
    'browser_sink',
    `The trace recorded ${sinks.join(', ') || 'no sinks'}; expected one of ${expectSinks.join(', ')}.`,
    'probe',
  )
}

/** `browser_chain` / DOM sink → receipt `browser` rule over a host-recorded trace. */
export const browserSink = defineRecipe<BrowserSinkArgs>('browser_sink', async (args, ctx) => {
  const browserClass = /^(?:browser_|dom_|postmessage|xss(?:_(?:reflected|stored))?$)/i.test(
    args.vulnClass,
  )
  ctx.require(
    browserClass,
    'receipt_class',
    `browser_sink needs a browser-class label (dom_*/browser_*/postmessage*/xss*); ${args.vulnClass} maps to a different receipt rule.`,
    'harness',
  )
  const canaryToken =
    args.canaryToken ??
    `kovo-dom-${createHash('sha256').update(`${args.origin}|${args.pathAndQuery}|${args.vulnClass}`).digest('hex').slice(0, 10)}`
  const interpolate = (value: string | undefined): string | undefined =>
    value?.replaceAll('{{canary_token}}', canaryToken)
  const receiptVulnClass = /^(?:xss|xss_reflected|xss_stored|dom_xss)$/i.test(args.vulnClass)
    ? 'dom_xss'
    : args.vulnClass

  if (!args.steps || args.steps.length === 0) {
    const url = args.url ?? `${args.origin.replace(/\/+$/, '')}${args.pathAndQuery}`
    const trace = await ctx.browser({
      origin: args.origin,
      url,
      actor: args.actor,
      ...(args.marker ? { marker: args.marker } : {}),
    })
    ctx.require(
      trace !== null,
      'browser_trace',
      'No host-recorded browser trace was produced for this origin.',
      'harness',
    )
    const sinks = trace?.sinks ?? []
    ctx.require(
      sinks.length > 0,
      'browser_sink',
      'The browser trace recorded no sink execution (DOM XSS, postMessage, storage write).',
      'probe',
    )
    requireExpectedSinks(ctx, sinks, args.expectSinks)
    return buildProofReceipt({
      vulnClass: receiptVulnClass,
      target: targetOf(args),
      exchangeIds: [],
      browserTraceIds: trace ? [trace.id] : [],
      claimedDelta: `The recorded browser trace executed ${sinks.join(', ') || 'no sink'} on ${url}.`,
    })
  }

  const normalized = args.steps.map(step => ({
    ...step,
    ...(step.pathAndQuery !== undefined ? { pathAndQuery: interpolate(step.pathAndQuery) } : {}),
    ...(step.value !== undefined ? { value: interpolate(step.value) } : {}),
  }))
  const controlSteps = normalized.filter(step => step.role === 'control')
  const probeSteps = normalized.filter(step => step.role !== 'control')
  if (controlSteps.length > 0) {
    const control = await ctx.browserSession({
      origin: args.origin,
      steps: controlSteps,
      canaryToken,
      actor: args.actor,
    })
    ctx.require(
      control !== null,
      'browser_control',
      'The control browser session produced no trace.',
      'control',
    )
    ctx.require(
      control?.sinkHit !== true,
      'browser_control',
      'The control session recorded the canary in an executable sink, so the payload is not the cause.',
      'control',
    )
  }
  const result = await ctx.browserSession({
    origin: args.origin,
    steps: probeSteps,
    canaryToken,
    actor: args.actor,
  })
  ctx.require(
    result !== null && (result.sinkHit || (result.cleanTraces?.length ?? 0) > 0),
    'browser_trace',
    'No host-recorded browser session trace (sink hit or clean page load) was produced for this origin.',
    'harness',
  )
  ctx.require(
    result?.sinkHit === true,
    'browser_sink',
    'The probe session did not record the canary reaching an executable DOM sink.',
    'probe',
  )
  const sinks = [...new Set((result?.traces ?? []).flatMap(trace => trace.sinks ?? []))]
  requireExpectedSinks(ctx, sinks, args.expectSinks)
  return buildProofReceipt({
    vulnClass: receiptVulnClass,
    target: targetOf(args),
    exchangeIds: [],
    browserTraceIds: (result?.traces ?? []).map(trace => trace.id),
    claimedDelta: `The probe browser session recorded ${sinks.join(', ') || 'the canary'} reaching an executable sink after ${probeSteps.length} step(s).`,
  })
})

/** Fingerprinted SQL error / traversal / command injection → receipt `impact` rule (never status). */
export const injectionFingerprint = defineRecipe<InjectionFingerprintArgs>(
  'injection_fingerprint',
  async (args, ctx) => {
    const controlValue = args.controlValue ?? 'kovo-benign'
    // The recipe owns the arm shapes: a query-located parameter is substituted in the query string,
    // a JSON-located one in the body. An unmovable carrier fails closed rather than sending the same
    // value twice (which would make a control/fingerprint comparison meaningless).
    const armFor = (
      value: string,
    ): { pathAndQuery: string; jsonBody?: Record<string, unknown> } | null => {
      if (args.jsonBody !== undefined) {
        const base =
          args.jsonBody !== null &&
          typeof args.jsonBody === 'object' &&
          !Array.isArray(args.jsonBody)
            ? { ...(args.jsonBody as Record<string, unknown>) }
            : {}
        if (args.param) base[args.param] = value
        return { pathAndQuery: args.pathAndQuery, jsonBody: base }
      }
      if (!args.param) return null
      try {
        const url = new URL(args.pathAndQuery, 'http://kovo.invalid')
        if (!url.searchParams.has(args.param)) return null
        url.searchParams.set(args.param, value)
        return { pathAndQuery: `${url.pathname}${url.search}` }
      } catch {
        return null
      }
    }
    const controlArm = armFor(controlValue)
    const probeArm = armFor(args.payload)
    ctx.require(
      controlArm !== null && probeArm !== null,
      'injection_probe',
      'The injected parameter could not be moved (a query key or JSON body field is required).',
      'harness',
    )
    const control = await ctx.send({
      arm: 'control',
      role: 'benign_control',
      method: args.method,
      pathAndQuery: controlArm?.pathAndQuery ?? args.pathAndQuery,
      actor: args.actor,
      ...(controlArm?.jsonBody ? { jsonBody: controlArm.jsonBody } : {}),
      ...(args.headers ? { headers: args.headers } : {}),
    })
    const probe = await ctx.send({
      arm: 'probe',
      role: 'injection_probe',
      method: args.method,
      pathAndQuery: probeArm?.pathAndQuery ?? args.pathAndQuery,
      actor: args.actor,
      ...(probeArm?.jsonBody ? { jsonBody: probeArm.jsonBody } : {}),
      ...(args.headers ? { headers: args.headers } : {}),
    })
    const boundFamily: InjectionFamily | undefined =
      args.family ??
      (() => {
        const vc = args.vulnClass.trim().toLowerCase()
        if (/sqli|sql_injection/.test(vc)) return 'sqli'
        if (/nosql/.test(vc)) return 'nosqli'
        if (/cmdi|command_injection/.test(vc)) return 'cmdi'
        if (/ssti|template/.test(vc)) return 'ssti'
        if (/xxe/.test(vc)) return 'xxe'
        return undefined
      })()
    // C27 W2: file-content fingerprints never confirm a file-boundary escape. Path traversal / LFI settles ONLY through
    // `ctx.prove.fileBoundary` (host-planted lab FS sentinel -> kernel `evaluateFileBoundaryOracle`).
    const traversalClass =
      boundFamily === 'traversal' ||
      injectionFamilyFromTyped({ vulnClass: args.vulnClass }) === 'traversal'
    ctx.require(
      !traversalClass,
      'injection_probe',
      'Path traversal / LFI is proven only by the host-planted lab FS sentinel (ctx.prove.fileBoundary), ' +
        'never a file-content fingerprint.',
      'harness',
    )
    const matched = traversalClass
      ? null
      : matchStrippedInjectionFingerprint(probe.step, boundFamily)
    const fingerprint = matched?.family === 'traversal' ? null : matched
    ctx.require(
      fingerprint !== null,
      'injection_probe',
      'The probe response carried no non-echoed engine/parser error fingerprint; a status change or reflected payload alone is not injection.',
      'probe',
    )
    ctx.require(
      fingerprint === null || !matchStrippedInjectionFingerprint(control.step, fingerprint.family),
      'benign_control',
      'The benign control produced the same engine error, so the fingerprint is infrastructure noise, not injection.',
      'control',
    )
    if (fingerprint === null) {
      return buildProofReceipt({
        vulnClass: args.vulnClass,
        target: targetOf(args),
        exchangeIds: [control.exchangeId, probe.exchangeId],
        browserTraceIds: [],
        claimedDelta:
          'The injection probe produced no engine/parser fingerprint, so no semantic oracle exists.',
      })
    }
    return buildProofReceipt({
      vulnClass: args.vulnClass,
      target: targetOf(args),
      exchangeIds: [control.exchangeId, probe.exchangeId],
      browserTraceIds: [],
      claimedDelta: `The ${args.family ?? 'injection'} payload produced a ${fingerprint.family}/${fingerprint.label} fingerprint (${fingerprint.text}) that the benign control did not.`,
    })
  },
)

export const SIMPLE_BROWSER_ACTIONS = new Set(['navigate', 'fill', 'click', 'dom_xss_sink_hook'])

/**
 * True when a browser spec carries a protocol proof (postMessage origin check, credentialed
 * cross-origin fetch, built-in DOM/storage assertion). Those stay on the framework verifier; only
 * navigate/fill/click DOM-sink proofs map onto the `browser_sink` recipe.
 */
export function isProtocolBrowserSpec(
  steps: ReadonlyArray<Record<string, unknown>> | undefined,
): boolean {
  if (!steps || steps.length === 0) return false
  return steps.some(step => {
    const action = typeof step.action === 'string' ? step.action : 'navigate'
    if (!SIMPLE_BROWSER_ACTIONS.has(action)) return true
    return (
      step.builtinCheck !== undefined ||
      step.fetchTarget !== undefined ||
      step.postMessagePayload !== undefined ||
      step.postMessageOrigin !== undefined
    )
  })
}
