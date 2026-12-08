/**
 * Fail-closed pre-flight validation shared by every {@link ScopedBrowser} entry point (pooled visits, isolated visits,
 * and multi-step sessions): Tier-0 refusal, visit path / scope checks, interactive action and same-site fetch
 * screening. Everything here runs BEFORE Playwright launches; the destructive-payload predicate stays owned by the
 * `scoped-browser.ts` facade and is passed in.
 */
import { BrokerDenied } from '../transport/broker.ts'
import type { Grant } from '../transport/broker.ts'
import { validateSafeSelector } from './scoped-browser-request-policy.ts'
import type {
  BrowserInteractiveAction,
  BrowserSameSiteFetchRequest,
  BrowserSessionStep,
  BrowserVisitRequest,
} from './scoped-browser-types.ts'

/** Destructive-payload predicate owned by the `scoped-browser.ts` facade. */
export type DestructiveInputCheck = (text: string) => boolean

export const maxBrowserTimeoutMs = 30_000
export const maxInteractiveActions = 20
const safeReadOnlyFetchMethods = new Set(['GET', 'HEAD', 'OPTIONS'])

export interface ValidatedSameSiteFetch {
  url: string
  origin: string
  method: 'GET' | 'HEAD' | 'OPTIONS'
  credentials: 'include' | 'same-origin' | 'omit'
}

export interface ValidatedSessionStep {
  step: BrowserSessionStep
  origin: string
  actions: BrowserInteractiveAction[]
  validatedFetch: ValidatedSameSiteFetch | null
}

/** Tier 0 (offline prepared mode) never drives a browser; returns the effective tier otherwise. */
export function assertBrowserTierEnabled(grant: Grant): number {
  const tier = grant.tier ?? 1
  if (tier === 0)
    throw new BrokerDenied(
      'Scoped browser inspection is disabled in Tier 0 (offline prepared mode).',
    )
  return tier
}

function isMalformedVisitPath(pathAndQuery: string): boolean {
  return (
    !pathAndQuery.startsWith('/') || pathAndQuery.startsWith('//') || /[\r\n\0]/.test(pathAndQuery)
  )
}

/** Clamp a per-visit timeout into `[2s, maxBrowserTimeoutMs]`. */
export function resolveVisitTimeoutMs(req: Pick<BrowserVisitRequest, 'timeoutMs'>): number {
  return Math.max(2_000, Math.min(req.timeoutMs ?? maxBrowserTimeoutMs, maxBrowserTimeoutMs))
}

/** The first `maxInteractiveActions` requested actions (validated separately). */
export function boundedVisitActions(
  actions: readonly BrowserInteractiveAction[] | undefined,
): BrowserInteractiveAction[] {
  return (actions ?? []).slice(0, maxInteractiveActions)
}

/** Validate a visit's origin/path pair and its scope; returns the normalized origin and absolute target URL. */
export function validateVisitTarget(
  req: Pick<BrowserVisitRequest, 'origin' | 'pathAndQuery'>,
  grant: Grant,
  hasDestructiveInput: DestructiveInputCheck,
): { initialOrigin: string; targetUrl: URL } {
  const initialOrigin = new URL(req.origin).origin
  if (isMalformedVisitPath(req.pathAndQuery)) {
    grant.audit('denied', initialOrigin)
    throw new BrokerDenied('Invalid browser visit path.')
  }
  if (hasDestructiveInput(req.pathAndQuery)) {
    grant.audit('denied', initialOrigin)
    throw new BrokerDenied('Browser visit blocked by destructive-payload denylist.')
  }
  const targetUrl = new URL(req.pathAndQuery, initialOrigin)
  if (targetUrl.origin !== initialOrigin || !grant.canRead(initialOrigin)) {
    grant.audit('denied', initialOrigin)
    throw new BrokerDenied('Browser destination is outside the current assignment scope.')
  }
  return { initialOrigin, targetUrl }
}

/** Safe-selector + destructive-value screening for every interactive action. */
export function validateVisitActions(
  actions: readonly BrowserInteractiveAction[],
  origin: string,
  grant: Grant,
  hasDestructiveInput: DestructiveInputCheck,
): void {
  for (const action of actions) {
    if (action.type === 'fill' || action.type === 'select_option') {
      validateSafeSelector(action.selector, origin, grant)
      if (action.value.length > 2048 || hasDestructiveInput(action.value)) {
        grant.audit('denied', origin)
        throw new BrokerDenied(
          `Browser ${action.type} value blocked by destructive-payload denylist or length limit.`,
        )
      }
    } else if (action.type === 'click' || action.type === 'wait_for_selector') {
      validateSafeSelector(action.selector, origin, grant)
    }
  }
}

/** Read-only (GET/HEAD/OPTIONS), in-scope, same-origin `window.fetch` target validation. */
export function validateSameSiteFetch(
  target: BrowserSameSiteFetchRequest,
  grant: Grant,
  hasDestructiveInput: DestructiveInputCheck,
): ValidatedSameSiteFetch {
  const fetchOrigin = new URL(target.origin).origin
  const fetchPath = target.pathAndQuery
  const fetchMethod = (target.method ?? 'GET').toUpperCase() as 'GET' | 'HEAD' | 'OPTIONS'
  if (!safeReadOnlyFetchMethods.has(fetchMethod)) {
    grant.audit('denied', fetchOrigin)
    throw new BrokerDenied('Browser sameSiteFetch only permits read-only GET/HEAD/OPTIONS methods.')
  }
  if (isMalformedVisitPath(fetchPath) || hasDestructiveInput(fetchPath)) {
    grant.audit('denied', fetchOrigin)
    throw new BrokerDenied('Invalid or blocked browser sameSiteFetch path.')
  }
  const fetchUrl = new URL(fetchPath, fetchOrigin)
  if (fetchUrl.origin !== fetchOrigin || !grant.canRead(fetchOrigin)) {
    grant.audit('denied', fetchOrigin)
    throw new BrokerDenied('Browser sameSiteFetch target is outside approved scope.')
  }
  return {
    url: fetchUrl.href,
    origin: fetchOrigin,
    method: fetchMethod,
    credentials: target.credentials ?? 'include',
  }
}

/** Explicit `actions`, else the legacy single `action` shorthand, plus an implied `builtinCheck` evaluation. */
function sessionStepActions(step: BrowserSessionStep): BrowserInteractiveAction[] {
  const actions: BrowserInteractiveAction[] = [...(step.actions ?? [])]
  if (actions.length === 0 && step.action) {
    if (step.action === 'fill' && step.selector) {
      actions.push({ type: 'fill', selector: step.selector, value: step.value ?? '' })
    } else if (step.action === 'click' && step.selector) {
      actions.push({ type: 'click', selector: step.selector })
    } else if (step.action === 'select_option' && step.selector) {
      actions.push({ type: 'select_option', selector: step.selector, value: step.value ?? '' })
    } else if (step.action === 'wait_for_selector' && step.selector) {
      actions.push({
        type: 'wait_for_selector',
        selector: step.selector,
        ...(step.waitAfterLoadMs !== undefined ? { timeoutMs: step.waitAfterLoadMs } : {}),
      })
    } else if (step.action === 'wait_for_xhr') {
      actions.push({
        type: 'wait_for_xhr',
        ...(step.urlPattern !== undefined ? { urlPattern: step.urlPattern } : {}),
        ...(step.waitAfterLoadMs !== undefined ? { timeoutMs: step.waitAfterLoadMs } : {}),
      })
    } else if (step.action === 'evaluate_builtin' && step.builtinCheck) {
      actions.push({ type: 'evaluate_builtin', builtinCheck: step.builtinCheck })
    } else if (step.action === 'dom_xss_sink_hook') {
      actions.push({ type: 'dom_xss_sink_hook' })
    }
  }
  if (
    step.builtinCheck &&
    !actions.some(a => a.type === 'evaluate_builtin' && a.builtinCheck === step.builtinCheck)
  ) {
    actions.push({ type: 'evaluate_builtin', builtinCheck: step.builtinCheck })
  }
  return actions
}

/** Pre-validate every session step before launching Playwright. */
export function validateSessionSteps(
  steps: readonly BrowserSessionStep[],
  grant: Grant,
  hasDestructiveInput: DestructiveInputCheck,
): ValidatedSessionStep[] {
  return steps.map((step, idx) => {
    const origin = new URL(step.origin).origin
    if (!grant.canRead(origin)) {
      grant.audit('denied', origin)
      throw new BrokerDenied('Browser destination is outside the current assignment scope.')
    }
    if (idx === 0 && !step.pathAndQuery) {
      throw new BrokerDenied('First browser session step must specify pathAndQuery.')
    }
    if (step.pathAndQuery !== undefined) {
      if (isMalformedVisitPath(step.pathAndQuery)) {
        grant.audit('denied', origin)
        throw new BrokerDenied('Invalid browser visit path.')
      }
      if (hasDestructiveInput(step.pathAndQuery)) {
        grant.audit('denied', origin)
        throw new BrokerDenied('Browser visit blocked by destructive-payload denylist.')
      }
      const targetUrl = new URL(step.pathAndQuery, origin)
      if (targetUrl.origin !== origin) {
        grant.audit('denied', origin)
        throw new BrokerDenied('Browser destination escaped approved origin.')
      }
    }
    if (step.selector !== undefined) validateSafeSelector(step.selector, origin, grant)
    if (step.value !== undefined && (step.value.length > 2048 || hasDestructiveInput(step.value))) {
      grant.audit('denied', origin)
      throw new BrokerDenied(
        'Browser step value blocked by destructive-payload denylist or length limit.',
      )
    }
    if (
      step.postMessagePayload !== undefined &&
      hasDestructiveInput(JSON.stringify(step.postMessagePayload))
    ) {
      grant.audit('denied', origin)
      throw new BrokerDenied('Browser postMessage payload blocked by destructive-payload denylist.')
    }

    const actions = sessionStepActions(step)
    validateVisitActions(actions, origin, grant, hasDestructiveInput)
    const validatedFetch = step.fetchTarget
      ? validateSameSiteFetch(step.fetchTarget, grant, hasDestructiveInput)
      : null

    return { step, origin, actions: actions.slice(0, maxInteractiveActions), validatedFetch }
  })
}
