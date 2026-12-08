/**
 * Multi-step isolated {@link ScopedBrowser.runBrowserSession} (split from `scoped-browser.ts`): one dedicated Chromium
 * behind one session loopback proxy, with a fresh BrowserContext per contiguous step group (persona / origin /
 * control-vs-probe boundary or explicit reset) and a fresh host-minted C-8 attestor per step.
 */
import { randomBytes } from 'node:crypto'
import { BrokerDenied } from '../transport/broker.ts'
import type { BrokerExchangeResult, Grant } from '../transport/broker.ts'
import type { SecondOrderStore } from '../transport/canary-broker-types.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import { personaSecrets } from '../custody/vault.ts'
import { grantAllowsLocalLab } from '../../core/config/index.ts'
import type { NamedSecret } from '../../redact.ts'
import { installWireTap, isXhrRecord } from './wire-tap.ts'
import { buildDomSinkHookScript, launchChromium } from './scoped-browser-launch-guards.ts'
import { BrowserWirePlaceholderVault } from './scoped-browser-wire-vault.ts'
import { wireTapDeps } from './scoped-browser-request-policy.ts'
import { runInteractiveActions } from './scoped-browser-interactive.ts'
import { assembleProbeVisitResult, captureProbeSnapshot } from './scoped-browser-probe-snapshot.ts'
import {
  assertBrowserTierEnabled,
  maxBrowserTimeoutMs,
  validateSessionSteps,
} from './scoped-browser-visit-validation.ts'
import type { ValidatedSessionStep } from './scoped-browser-visit-validation.ts'
import {
  captureConsoleMessages,
  installIsolatedContextGuards,
  scopedContextOptions,
} from './scoped-browser-isolated-visit.ts'
import type { IsolatedBrowserHost } from './scoped-browser-isolated-visit.ts'
import type {
  BrowserSessionStep,
  BrowserVisitResult,
  BrowserXhrRecord,
  HostExecutionAttestor,
  PlaywrightBrowserLike,
  PlaywrightContext,
  PlaywrightPage,
} from './scoped-browser-types.ts'

/** Session-wide handles plus the mutable per-step collectors read by the active context's route/page listeners. */
interface SessionRunState {
  readonly host: IsolatedBrowserHost
  readonly grant: Grant
  readonly tier: number
  readonly allowLocalLab: boolean
  readonly deadline: AbortSignal
  readonly validatedSteps: readonly ValidatedSessionStep[]
  readonly secondOrderStorage: SecondOrderStore | undefined
  readonly sessionWireVault: BrowserWirePlaceholderVault
  readonly loopbackProxy: EgressLoopbackProxy
  readonly browser: PlaywrightBrowserLike
  readonly results: BrowserVisitResult[]
  readonly xhrWaiters: Array<(rec: BrowserXhrRecord) => void>
  getStepBlockedOrigins(): Set<string>
  setStepBlockedOrigins(origins: Set<string>): void
  getActiveStepAttestor(): HostExecutionAttestor | null
  setActiveStepAttestor(attestor: HostExecutionAttestor | null): void
  context: PlaywrightContext | undefined
  page: PlaywrightPage | undefined
  activeControlProbeRole: 'control' | 'probe' | null
  lastPersona: string | undefined
  lastOrigin: string | undefined
  sessionId: string
  sinkHookInstalled: boolean
  currentPathAndQuery: string
  lastNavStatus: number | null
  activeStep: ValidatedSessionStep
  stepExchanges: BrokerExchangeResult[]
  stepExchangeIds: string[]
  stepXhrRequests: BrowserXhrRecord[]
  stepAllRequests: BrowserXhrRecord[]
  stepXhrBodyBudget: { chars: number }
  stepConsoleMessages: Array<{ type: 'error' | 'warning'; text: string }>
}

/** Bounds-checked step lookup: an out-of-range index is a host invariant violation, never a silent skip. */
function stepAt(steps: readonly ValidatedSessionStep[], idx: number): ValidatedSessionStep {
  const entry = steps[idx]
  if (entry === undefined) throw new Error(`Browser session step index ${idx} is out of range.`)
  return entry
}

function willResetAt(s: SessionRunState, idx: number): boolean {
  if (idx === 0) return true
  const entry = stepAt(s.validatedSteps, idx)
  const cur = entry.step
  if (cur.resetContext === true || cur.reusePage === false) return true
  if (
    (cur.role === 'control' && s.activeControlProbeRole === 'probe') ||
    (cur.role === 'probe' && s.activeControlProbeRole === 'control') ||
    (cur.role === 'setup' && s.activeControlProbeRole !== null)
  )
    return true
  if ((cur.persona ?? undefined) !== s.lastPersona) return true
  if (entry.origin !== s.lastOrigin) return true
  return false
}

function stepWantsSinkHook(
  step: BrowserSessionStep,
  actions: ValidatedSessionStep['actions'],
): boolean {
  return Boolean(
    step.enableSinkHook ||
    step.checkKind === 'dom_xss' ||
    step.action === 'dom_xss_sink_hook' ||
    actions.some(a => a.type === 'dom_xss_sink_hook'),
  )
}

/** Look ahead across the contiguous group to check if any step needs the DOM sink hook init script. */
function groupSinkHookPlan(validatedSteps: readonly ValidatedSessionStep[], i: number) {
  const { step, origin: stepOrigin, actions } = stepAt(validatedSteps, i)
  let groupNeedsSinkHook = stepWantsSinkHook(step, actions)
  let groupCanaryToken: string | null = step.canaryToken ?? null
  let lookRole: 'control' | 'probe' | null =
    step.role === 'control' ? 'control' : step.role === 'probe' ? 'probe' : null
  for (const nxt of validatedSteps.slice(i + 1)) {
    if (nxt.step.resetContext === true || nxt.step.reusePage === false) break
    if (
      (nxt.step.role === 'control' && lookRole === 'probe') ||
      (nxt.step.role === 'probe' && lookRole === 'control') ||
      (nxt.step.role === 'setup' && lookRole !== null)
    )
      break
    if ((nxt.step.persona ?? undefined) !== (step.persona ?? undefined)) break
    if (nxt.origin !== stepOrigin) break
    if (nxt.step.role === 'control' || nxt.step.role === 'probe') lookRole = nxt.step.role
    if (stepWantsSinkHook(nxt.step, nxt.actions)) {
      groupNeedsSinkHook = true
    }
    groupCanaryToken ??= nxt.step.canaryToken ?? null
  }
  return { groupNeedsSinkHook, groupCanaryToken }
}

/** Replace the session context + page at a group boundary (`stepSecrets` = the opening step's jar secrets). */
async function openSessionContext(
  s: SessionRunState,
  i: number,
  stepSecrets: NamedSecret[],
): Promise<void> {
  const { host, grant, tier, allowLocalLab, deadline } = s
  const { step } = stepAt(s.validatedSteps, i)
  if (!step.pathAndQuery) {
    throw new BrokerDenied(
      `Browser session step "${step.id}" requires pathAndQuery after context reset.`,
    )
  }
  s.setActiveStepAttestor(null)
  s.sessionWireVault.clear()
  await s.page?.close().catch(() => undefined)
  await s.context?.close().catch(() => undefined)
  s.page = undefined
  s.context = undefined
  s.sinkHookInstalled = false
  s.lastNavStatus = null
  s.sessionId = step.session ?? `bs_${randomBytes(4).toString('hex')}`

  const { groupNeedsSinkHook, groupCanaryToken } = groupSinkHookPlan(s.validatedSteps, i)

  s.context = await s.browser.newContext(
    scopedContextOptions(s.loopbackProxy.proxyConfig, 'Kovo/4 scoped headless session inspector'),
  )
  const context = s.context
  await installIsolatedContextGuards(context, {
    grant,
    allowLocalLab,
    assetScope: () => host.assetScopeFor({}),
    webRtcGuardScript: host.helpers.webRtcGuardScript,
  })
  if (groupNeedsSinkHook) {
    await context.addInitScript(buildDomSinkHookScript(groupCanaryToken))
    s.sinkHookInstalled = true
  }

  const currentStepSecrets = (): NamedSecret[] => [
    ...(grant.personas ? personaSecrets(grant.personas) : []),
    ...(grant.secrets ?? []),
    ...(s.activeStep?.step.secrets ?? []),
    ...host.broker.getRegisteredSecrets(),
  ]
  await installWireTap(context, wireTapDeps, () => {
    const cur = s.activeStep
    return {
      broker: host.broker,
      grant,
      tier,
      allowLocalLab,
      assetScope: host.assetScopeFor({}),
      pageOrigin: cur.origin,
      persona: cur.step.persona,
      validatedFetch: cur.validatedFetch,
      brokerScope: {
        session: cur.step.session ?? s.sessionId,
        sessionGroupRole: cur.step.role,
        csrfBind: cur.step.csrfBind,
        runId: cur.step.runId,
        assignmentId: cur.step.assignmentId,
        traceId: cur.step.traceId,
      },
      secrets: currentStepSecrets(),
      jarSecrets: stepSecrets,
      timeoutMs: maxBrowserTimeoutMs,
      signal: deadline,
      xhrBodyBudget: s.stepXhrBodyBudget,
      onDenied: origin => {
        s.getStepBlockedOrigins().add(origin)
      },
      onRecord: (rec, ev) => {
        if (ev.exchange) {
          s.stepExchanges.push(ev.exchange)
          const recordedId = cur.step.onExchange?.(ev.exchange)
          if (typeof recordedId === 'string' && recordedId) s.stepExchangeIds.push(recordedId)
        }
        if (s.stepAllRequests.length < 150) s.stepAllRequests.push(rec)
        if (isXhrRecord(rec)) {
          s.stepXhrRequests.push(rec)
          for (const notify of [...s.xhrWaiters]) notify(rec)
        }
      },
    }
  })

  s.page = await context.newPage()
  const page = s.page
  // C-8: Register isolated host callback binding once per session page, delegating to each step's fresh attestor.
  if (typeof page.exposeBinding === 'function') {
    await page.exposeBinding(
      host.helpers.executionAttestationBinding,
      (source, rawNonce, rawSink) => {
        const activeStepAttestor = s.getActiveStepAttestor()
        if (!activeStepAttestor) return { attested: false }
        return activeStepAttestor.handleBindingCall(source, rawNonce, rawSink)
      },
    )
  }
  captureConsoleMessages(page, () => s.stepConsoleMessages, currentStepSecrets)
}

/** Late in-page innerHTML/outerHTML sink hook for a step joining a context opened without the init-script hook. */
async function installLateSinkHook(
  page: PlaywrightPage,
  canaryToken: string | null,
): Promise<void> {
  await page.evaluate(tok => {
    const probe = (window as unknown as { __kovoBrowserProbe?: Record<string, unknown> })
      .__kovoBrowserProbe
    if (!probe || probe.__sinkHookInstalled) return
    probe.__sinkHookInstalled = true
    const sinkTraces = Array.isArray(probe.sinkTraces)
      ? (probe.sinkTraces as Array<Record<string, unknown>>)
      : []
    probe.sinkTraces = sinkTraces
    const recordSink = (sink: string, raw: unknown) => {
      try {
        const text = typeof raw === 'string' ? raw : JSON.stringify(raw ?? '')
        const preview = String(text).slice(0, 400)
        const containsCanary = Boolean(tok && String(text).includes(tok))
        // canary-first retention
        const evictAt =
          containsCanary && sinkTraces.length >= 80
            ? sinkTraces.findIndex(t => !t.containsCanary)
            : -1
        if (evictAt >= 0) sinkTraces.splice(evictAt, 1)
        if (sinkTraces.length < 80)
          sinkTraces.push({ sink, preview, containsCanary, timestamp: Date.now() })
        if (containsCanary) probe.domCanaryTriggered = true
      } catch {
        /* ignore */
      }
    }
    const wrapSetter = (proto: object, prop: string, sinkName: string) => {
      try {
        const d = Object.getOwnPropertyDescriptor(proto, prop)
        if (d && d.set && d.configurable) {
          Object.defineProperty(proto, prop, {
            configurable: true,
            ...(d.enumerable !== undefined ? { enumerable: d.enumerable } : {}),
            get() {
              return d.get ? d.get.call(this) : ''
            },
            set(val) {
              recordSink(sinkName, val)
              return d.set!.call(this, val)
            },
          })
        }
      } catch {
        /* ignore */
      }
    }
    wrapSetter(Element.prototype, 'innerHTML', 'innerHTML')
    wrapSetter(Element.prototype, 'outerHTML', 'outerHTML')
  }, canaryToken)
}

/** One session step: (re)open the context if needed, navigate, act, snapshot, and append the sanitized result. */
async function runSessionStep(s: SessionRunState, i: number): Promise<void> {
  const { host, grant, deadline } = s
  s.deadline.throwIfAborted()
  const entry = stepAt(s.validatedSteps, i)
  const { step, origin: stepOrigin, actions, validatedFetch } = entry
  const stepStarted = Date.now()
  const stepSecrets: NamedSecret[] = [
    ...(grant.personas ? personaSecrets(grant.personas) : []),
    ...(grant.secrets ?? []),
    ...(step.secrets ?? []),
    ...host.broker.getRegisteredSecrets(),
  ]

  const shouldReset = willResetAt(s, i)
  if (step.resetContext === true || (shouldReset && step.role === 'setup'))
    s.activeControlProbeRole = null

  // Reset per-step arrays while preserving xhrWaiters/page when continuing a context
  s.activeStep = entry
  s.stepExchanges = []
  s.stepExchangeIds = []
  s.stepXhrRequests = []
  s.stepAllRequests = []
  s.stepXhrBodyBudget = { chars: 0 }
  s.setStepBlockedOrigins(new Set<string>())
  s.stepConsoleMessages = []

  if (shouldReset) await openSessionContext(s, i, stepSecrets)

  const page = s.page
  if (!page) {
    throw new BrokerDenied('Browser session page initialization failed.')
  }
  // C-8: Mint a fresh per-step host nonce so control/probe steps cannot share or forge attestation.
  const stepAttestor = host.helpers.createHostExecutionAttestor({
    nonce: step.attestationNonce,
    expectedOrigin: stepOrigin,
  })
  s.setActiveStepAttestor(stepAttestor)

  const navigated = step.pathAndQuery !== undefined
  if (step.pathAndQuery !== undefined) {
    s.currentPathAndQuery = step.pathAndQuery
    const navUrl = new URL(step.pathAndQuery, stepOrigin)
    const navResp = await page.goto(navUrl.href, {
      waitUntil: 'domcontentloaded',
      timeout: maxBrowserTimeoutMs,
    })
    s.lastNavStatus = navResp ? navResp.status() : (s.stepExchanges[0]?.status ?? s.lastNavStatus)
    deadline.throwIfAborted()
  }

  if (stepWantsSinkHook(step, actions) && !s.sinkHookInstalled) {
    await installLateSinkHook(page, step.canaryToken ?? null)
    s.sinkHookInstalled = true
  }

  const actionOutcome = await runInteractiveActions(page, actions, {
    deadline,
    budgetMs: maxBrowserTimeoutMs,
    startedAt: stepStarted,
    xhrRequests: s.stepXhrRequests,
    xhrWaiters: s.xhrWaiters,
    secrets: stepSecrets,
    canaryToken: step.canaryToken ?? null,
  })

  const settleMs =
    step.waitAfterLoadMs !== undefined
      ? Math.min(step.waitAfterLoadMs, 5000)
      : navigated
        ? 250
        : 120
  if (settleMs > 0) await page.waitForTimeout(settleMs)
  deadline.throwIfAborted()

  const resolvedCheckKind =
    step.checkKind ??
    (step.action === 'postmessage_probe'
      ? 'postmessage'
      : step.action === 'dom_check' || step.action === 'dom_xss_sink_hook'
        ? 'dom_xss'
        : undefined)

  const canaryToken = step.canaryToken ?? null
  const snapshot = await captureProbeSnapshot(page, {
    checkKind: resolvedCheckKind,
    canaryToken,
    selector: step.selector ?? null,
    postMessageOrigin:
      step.action === 'postmessage_probe'
        ? (step.postMessageOrigin ?? 'https://untrusted-origin.invalid')
        : (step.postMessageOrigin ?? null),
    postMessagePayload: step.postMessagePayload,
    hasCustomPostMessage:
      step.postMessageOrigin !== undefined || step.postMessagePayload !== undefined,
    sameSiteFetch: validatedFetch,
  })

  const stepExchanges = s.stepExchanges
  const currentPathAndQuery = s.currentPathAndQuery
  s.results.push(
    await assembleProbeVisitResult({
      page,
      snapshot,
      runtimeSecrets: [...stepSecrets, ...host.broker.getRegisteredSecrets()],
      origin: stepOrigin,
      initialHref: new URL(currentPathAndQuery, stepOrigin).href,
      endpoint: currentPathAndQuery,
      identity: { runId: step.runId, assignmentId: step.assignmentId, persona: step.persona },
      secondOrderStorage: s.secondOrderStorage,
      canaryToken,
      status: () => stepExchanges[0]?.status ?? s.lastNavStatus,
      takeAttestation: () => {
        const stepAttestation = stepAttestor.snapshot()
        s.setActiveStepAttestor(null)
        return stepAttestation
      },
      verifyTraceSinks: host.helpers.buildVerifiedTraceSinks,
      exchanges: stepExchanges,
      exchangeIds: s.stepExchangeIds,
      xhrRequests: s.stepXhrRequests,
      allRequests: s.stepAllRequests,
      blockedOrigins: s.getStepBlockedOrigins(),
      consoleMessages: s.stepConsoleMessages,
      actions: actionOutcome,
      startedAt: stepStarted,
    }),
  )

  if (step.role === 'control' || step.role === 'probe') {
    s.activeControlProbeRole = step.role
  }
  s.lastPersona = step.persona ?? undefined
  s.lastOrigin = stepOrigin
}

export async function runIsolatedSession(
  host: IsolatedBrowserHost,
  steps: readonly BrowserSessionStep[],
  grant: Grant,
  signal: AbortSignal,
): Promise<BrowserVisitResult[]> {
  const tier = assertBrowserTierEnabled(grant)
  if (!Array.isArray(steps) || steps.length === 0) return []

  // Pre-validate every step before launching Playwright
  const validatedSteps = validateSessionSteps(steps, grant, host.helpers.hasDestructiveInput)
  const firstStep = validatedSteps[0]
  if (firstStep === undefined) return []

  const sessionTimeoutMs = Math.max(10_000, Math.min(steps.length * maxBrowserTimeoutMs, 120_000))
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(sessionTimeoutMs)])
  deadline.throwIfAborted()

  const allowLocalLab = grantAllowsLocalLab(grant)
  const secondOrderStorage = host.options.storage ?? grant.storage ?? host.broker.getStorage()
  let stepBlockedOrigins = new Set<string>()
  const sessionWireVault = new BrowserWirePlaceholderVault()
  let activeStepAttestor: HostExecutionAttestor | null = null
  const loopbackProxy = await host.createVisitLoopbackProxy({
    grant,
    tier,
    allowLocalLab,
    wireVault: sessionWireVault,
    getBlockedOrigins: () => stepBlockedOrigins,
  })
  const browser = await (host.options.launchBrowser
    ? host.options.launchBrowser()
    : launchChromium())

  let closed = false
  const s: SessionRunState = {
    host,
    grant,
    tier,
    allowLocalLab,
    deadline,
    validatedSteps,
    secondOrderStorage,
    sessionWireVault,
    loopbackProxy,
    browser,
    results: [],
    xhrWaiters: [],
    getStepBlockedOrigins: () => stepBlockedOrigins,
    setStepBlockedOrigins: origins => {
      stepBlockedOrigins = origins
    },
    getActiveStepAttestor: () => activeStepAttestor,
    setActiveStepAttestor: attestor => {
      activeStepAttestor = attestor
    },
    context: undefined,
    page: undefined,
    activeControlProbeRole: null,
    lastPersona: undefined,
    lastOrigin: undefined,
    sessionId: '',
    sinkHookInstalled: false,
    currentPathAndQuery: '/',
    lastNavStatus: null,
    // Mutable per-step collectors attached to the active context's route/page listeners
    activeStep: firstStep,
    stepExchanges: [],
    stepExchangeIds: [],
    stepXhrRequests: [],
    stepAllRequests: [],
    stepXhrBodyBudget: { chars: 0 },
    stepConsoleMessages: [],
  }

  const forceClose = async () => {
    if (closed) return
    closed = true
    activeStepAttestor = null
    sessionWireVault.clear()
    await s.page?.close().catch(() => undefined)
    await s.context?.close().catch(() => undefined)
    await browser.close().catch(() => undefined)
    await loopbackProxy.close().catch(() => undefined)
  }

  const onAbort = () => {
    void forceClose()
  }
  deadline.addEventListener('abort', onAbort, { once: true })

  try {
    s.sessionId = `bs_${randomBytes(4).toString('hex')}`
    for (let i = 0; i < validatedSteps.length; i += 1) {
      await runSessionStep(s, i)
    }
    return s.results
  } finally {
    deadline.removeEventListener('abort', onAbort)
    await forceClose()
  }
}
