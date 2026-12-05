/**
 * In-page interaction for {@link ScopedBrowser} visits and sessions (split from `scoped-browser.ts`): the
 * non-destructive SPA traversal used by pooled visits, and the shared, still 100% broker-proxied interactive action
 * runner (fill / click / select / waits / Kovo-authored read-only builtin inspectors) used by isolated visits and
 * multi-step sessions.
 */
import type { BrowserBuiltinCheck } from '../../../replay-spec.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { waitForBrowserSettle } from './scoped-browser-context-capture.ts'
import type {
  BrowserActionOutcome,
  BrowserDomSinkTrace,
  BrowserInteractiveAction,
  BrowserInteractiveTraversalSummary,
  BrowserXhrRecord,
  PlaywrightPage,
} from './scoped-browser-types.ts'

/**
 * Collect non-destructive SPA navigation affordances (tabs, drawers, pagination, filters, modals).
 * Form submits and destructive controls are excluded in read-only mode.
 */
async function collectInteractiveCandidates(
  page: PlaywrightPage,
): Promise<Array<{ selector: string; kind: string; text: string }>> {
  try {
    return await page.evaluate((readOnly: boolean) => {
      const destructive =
        /(?:^|\b)(?:delete|remove|destroy|drop|revoke|deactivate|logout|sign\s*out|pay|purchase|checkout|refund|charge|transfer|send|publish|deploy|reset|purge|wipe|approve|grant)(?:\b|$)/i
      const selectors = [
        '[role="tab"]',
        '[role="tablist"] [role="tab"]',
        '[data-testid*="tab" i]',
        '[data-test*="tab" i]',
        'a[rel="next"]',
        '[aria-label*="next" i]',
        '[data-testid*="pagination" i] a',
        '.pagination a',
        '[aria-expanded][aria-controls]',
        '[data-testid*="drawer" i] button',
        '[data-testid*="menu" i] button',
        '[data-testid*="filter" i] button',
        '[aria-haspopup="dialog"]',
        '[aria-haspopup="listbox"]',
        'button[aria-controls]',
      ]
      const cssPath = (el: Element): string => {
        const parts: string[] = []
        let node: Element | null = el
        let depth = 0
        while (node && node.nodeType === 1 && depth < 6) {
          let part = node.tagName.toLowerCase()
          const id = node.getAttribute('id')
          if (id && /^[A-Za-z][\w-]{0,63}$/.test(id)) {
            parts.unshift(`${part}#${id}`)
            break
          }
          const testId = node.getAttribute('data-testid')
          if (testId && /^[A-Za-z][\w-]{0,63}$/.test(testId)) {
            parts.unshift(`${part}[data-testid="${testId}"]`)
            break
          }
          const parent: Element | null = node.parentElement
          if (parent) {
            const siblings = Array.from(parent.children).filter(
              child => child.tagName === node!.tagName,
            )
            if (siblings.length > 1) part += `:nth-of-type(${siblings.indexOf(node) + 1})`
          }
          parts.unshift(part)
          node = parent
          depth += 1
        }
        return parts.join(' > ')
      }
      const seen = new Set<string>()
      const out: Array<{ selector: string; kind: string; text: string }> = []
      for (const base of selectors) {
        let nodes: Element[] = []
        try {
          nodes = Array.from(document.querySelectorAll(base))
        } catch {
          continue
        }
        // kovo-cap: render:interactive-candidate-window (per-selector sample of SPA affordances to click)
        for (const el of nodes.slice(0, 12)) {
          if (!(el instanceof HTMLElement)) continue
          if (el.closest('form') && readOnly) continue
          const tag = el.tagName.toLowerCase()
          if (readOnly && (tag === 'input' || tag === 'select' || tag === 'textarea')) continue
          if (readOnly && el.getAttribute('type') === 'submit') continue
          const text = (
            el.textContent ||
            el.getAttribute('aria-label') ||
            el.getAttribute('title') ||
            ''
          )
            .trim()
            .slice(0, 80)
          if (destructive.test(text)) continue
          const selector = cssPath(el)
          if (!selector || seen.has(selector)) continue
          seen.add(selector)
          out.push({ selector, kind: base, text })
          if (out.length >= 24) return out
        }
      }
      return out
    }, true)
  } catch {
    return []
  }
}

export async function traverseInteractive(
  page: PlaywrightPage,
  opts: {
    maxClicks: number
    readOnlyMode: boolean
    timeoutMs: number
    secrets: readonly NamedSecret[]
  },
): Promise<BrowserInteractiveTraversalSummary> {
  const candidates = await collectInteractiveCandidates(page)
  let clicked = 0
  let skipped = 0
  const visitedUrls: string[] = []
  for (const candidate of candidates) {
    if (clicked >= opts.maxClicks) break
    try {
      const before = page.url()
      if (typeof page.click === 'function') {
        await page.click(candidate.selector, { timeout: Math.min(2_500, opts.timeoutMs) })
      } else {
        await page.evaluate((selector: string) => {
          const el = document.querySelector(selector) as HTMLElement | null
          if (!el) throw new Error('candidate missing')
          el.click()
        }, candidate.selector)
      }
      await waitForBrowserSettle(page, Math.min(2_000, opts.timeoutMs))
      const after = page.url()
      clicked += 1
      if (after && after !== before && visitedUrls.length < 12) {
        visitedUrls.push(redact(after, [...opts.secrets]).slice(0, 512))
      }
    } catch {
      skipped += 1
    }
  }
  return {
    candidates: candidates.length,
    clicked,
    skipped: skipped + Math.max(0, candidates.length - clicked - skipped),
    visitedUrls,
    readOnlyMode: opts.readOnlyMode,
  }
}

/** Live per-visit (or per-session-step) state the shared interactive action runner reads and waits on. */
export interface InteractiveActionContext {
  deadline: AbortSignal
  /** Each action gets `max(500, budgetMs - (now - startedAt))` of the remaining visit/step budget. */
  budgetMs: number
  startedAt: number
  /** The visit's / step's live XHR records (appended by the wire tap). */
  xhrRequests: readonly BrowserXhrRecord[]
  /** Pending `wait_for_xhr` listeners, notified by the wire tap for every new XHR record. */
  xhrWaiters: Array<(rec: BrowserXhrRecord) => void>
  secrets: NamedSecret[]
  canaryToken: string | null
}

export interface InteractiveActionResults {
  actionResults: BrowserActionOutcome[]
  builtinResults: Record<string, Record<string, unknown>>
}

/** Strictly Kovo-authored read-only DOM/sink inspectors (never arbitrary JS!). */
function evaluateBuiltinCheck(
  page: PlaywrightPage,
  check: BrowserBuiltinCheck,
  canaryToken: string | null,
) {
  return page.evaluate(
    (opts: { check: BrowserBuiltinCheck; canaryToken: string | null }) => {
      const probe = (
        window as unknown as {
          __kovoBrowserProbe?: {
            handlers: Array<{ preview: string; checksOrigin: boolean }>
            hasOnMessage: boolean
            observedEvents: number
            sinkTraces?: BrowserDomSinkTrace[]
          }
        }
      ).__kovoBrowserProbe

      if (opts.check === 'dom_sinks') {
        return {
          // kovo-cap: render:dom-sink-trace-window (canary-first builtin report sample)
          sinkTraces: [...(probe?.sinkTraces ?? [])]
            .sort((a, b) => Number(b.containsCanary) - Number(a.containsCanary))
            .slice(0, 50),
          inlineScriptsCount: document.querySelectorAll('script:not([src])').length,
          eventHandlerAttrsCount: document.querySelectorAll(
            '[onclick],[onerror],[onload],[onmouseover]',
          ).length,
        }
      }
      if (opts.check === 'forms_inventory') {
        return {
          // kovo-cap: render:forms-inventory-window (builtin report sample)
          forms: Array.from(document.querySelectorAll('form'))
            .slice(0, 30)
            .map(form => ({
              action: form.getAttribute('action') || '',
              method: (form.getAttribute('method') || 'GET').toUpperCase(),
              hasCsrfInput: Boolean(
                form.querySelector(
                  'input[name*="csrf" i], input[name*="token" i], input[name*="nonce" i]',
                ),
              ),
            })),
        }
      }
      if (opts.check === 'storage_keys') {
        let ls: string[] = []
        let ss: string[] = []
        try {
          // kovo-cap: render:storage-key-name-window (builtin report sample)
          ls = Object.keys(window.localStorage).slice(0, 64)
        } catch {
          /* ignore */
        }
        try {
          // kovo-cap: render:storage-key-name-window (builtin report sample)
          ss = Object.keys(window.sessionStorage).slice(0, 64)
        } catch {
          /* ignore */
        }
        return { localStorageKeys: ls, sessionStorageKeys: ss }
      }
      if (opts.check === 'postmessage_audit') {
        return {
          count: probe?.handlers.length ?? 0,
          hasOnMessage: Boolean(probe?.hasOnMessage),
          uncheckedCount: (probe?.handlers ?? []).filter(h => !h.checksOrigin).length,
        }
      }
      if (opts.check === 'canary_presence') {
        const token = opts.canaryToken ?? ''
        const html = document.documentElement?.outerHTML ?? ''
        return {
          canaryToken: token || null,
          presentInHtml: Boolean(token && html.includes(token)),
          presentInSinkTraces: Boolean(
            token && (probe?.sinkTraces ?? []).some(t => t.containsCanary),
          ),
        }
      }
      return {
        // kovo-cap: render:page-title-excerpt (builtin report sample)
        title: document.title.slice(0, 300),
        readyState: document.readyState,
        iframeCount: document.querySelectorAll('iframe').length,
      }
    },
    { check, canaryToken },
  )
}

/** Resolve the first matching XHR (already observed, or the next one within `waitTimeout`), else `null`. */
function waitForMatchingXhr(
  xhrWaiters: Array<(rec: BrowserXhrRecord) => void>,
  matches: (r: BrowserXhrRecord) => boolean,
  waitTimeout: number,
): Promise<BrowserXhrRecord | null> {
  return new Promise<BrowserXhrRecord | null>(resolve => {
    const timer = setTimeout(() => {
      const idx = xhrWaiters.indexOf(onXhr)
      if (idx >= 0) xhrWaiters.splice(idx, 1)
      resolve(null)
    }, waitTimeout)
    const onXhr = (rec: BrowserXhrRecord) => {
      if (matches(rec)) {
        clearTimeout(timer)
        const idx = xhrWaiters.indexOf(onXhr)
        if (idx >= 0) xhrWaiters.splice(idx, 1)
        resolve(rec)
      }
    }
    xhrWaiters.push(onXhr)
  })
}

/** Execute safe interactive actions in order (still 100% broker-proxied); per-action failures are recorded, not thrown. */
export async function runInteractiveActions(
  page: PlaywrightPage,
  actions: readonly BrowserInteractiveAction[],
  ctx: InteractiveActionContext,
): Promise<InteractiveActionResults> {
  const actionResults: BrowserActionOutcome[] = []
  const builtinResults: Record<string, Record<string, unknown>> = {}

  for (const action of actions) {
    ctx.deadline.throwIfAborted()
    const remainingMs = Math.max(500, ctx.budgetMs - (Date.now() - ctx.startedAt))
    try {
      if (action.type === 'dom_xss_sink_hook') {
        actionResults.push({
          type: 'dom_xss_sink_hook',
          ok: true,
          detail: 'DOM XSS sink hook active.',
        })
      } else if (action.type === 'fill') {
        if (typeof page.fill === 'function') {
          await page.fill(action.selector, action.value, { timeout: Math.min(5_000, remainingMs) })
        } else {
          await page.evaluate(
            ({ selector, value }) => {
              const el = document.querySelector(selector) as
                | HTMLInputElement
                | HTMLTextAreaElement
                | null
              if (!el) throw new Error(`Element not found: ${selector}`)
              el.value = value
              el.dispatchEvent(new Event('input', { bubbles: true }))
              el.dispatchEvent(new Event('change', { bubbles: true }))
            },
            { selector: action.selector, value: action.value },
          )
        }
        actionResults.push({ type: 'fill', ok: true, detail: `Filled ${action.selector}` })
      } else if (action.type === 'click') {
        if (typeof page.click === 'function') {
          await page.click(action.selector, { timeout: Math.min(5_000, remainingMs) })
        } else {
          await page.evaluate(selector => {
            const el = document.querySelector(selector) as HTMLElement | null
            if (!el) throw new Error(`Element not found: ${selector}`)
            el.click()
          }, action.selector)
        }
        actionResults.push({ type: 'click', ok: true, detail: `Clicked ${action.selector}` })
      } else if (action.type === 'select_option') {
        if (typeof page.selectOption === 'function') {
          await page.selectOption(action.selector, action.value, {
            timeout: Math.min(5_000, remainingMs),
          })
        } else {
          await page.evaluate(
            ({ selector, value }) => {
              const el = document.querySelector(selector) as HTMLSelectElement | null
              if (!el) throw new Error(`Element not found: ${selector}`)
              el.value = value
              el.dispatchEvent(new Event('change', { bubbles: true }))
            },
            { selector: action.selector, value: action.value },
          )
        }
        actionResults.push({
          type: 'select_option',
          ok: true,
          detail: `Selected option on ${action.selector}`,
        })
      } else if (action.type === 'wait_for_selector') {
        const waitTimeout = Math.min(action.timeoutMs ?? 5_000, remainingMs)
        if (typeof page.waitForSelector === 'function') {
          await page.waitForSelector(action.selector, { timeout: waitTimeout })
        } else {
          const found = await page.evaluate(
            selector => Boolean(document.querySelector(selector)),
            action.selector,
          )
          if (!found) throw new Error(`Selector not found: ${action.selector}`)
        }
        actionResults.push({
          type: 'wait_for_selector',
          ok: true,
          detail: `Matched ${action.selector}`,
        })
      } else if (action.type === 'wait_for_xhr') {
        const waitTimeout = Math.min(action.timeoutMs ?? 5_000, remainingMs)
        const matches = (r: BrowserXhrRecord) =>
          !action.urlPattern || r.url.includes(action.urlPattern)
        const existing = ctx.xhrRequests.find(matches)
        if (existing) {
          actionResults.push({
            type: 'wait_for_xhr',
            ok: true,
            detail: `Matched XHR ${existing.method} ${existing.url}`,
          })
        } else {
          const matched = await waitForMatchingXhr(ctx.xhrWaiters, matches, waitTimeout)
          actionResults.push({
            type: 'wait_for_xhr',
            ok: Boolean(matched),
            detail: matched
              ? `Observed XHR ${matched.method} ${matched.url}`
              : 'Timed out waiting for matching XHR.',
          })
        }
      } else if (action.type === 'evaluate_builtin') {
        const data = await evaluateBuiltinCheck(page, action.builtinCheck, ctx.canaryToken)
        const safeData = JSON.parse(redact(JSON.stringify(data), ctx.secrets)) as Record<
          string,
          unknown
        >
        builtinResults[action.builtinCheck] = safeData
        actionResults.push({
          type: 'evaluate_builtin',
          ok: true,
          detail: action.builtinCheck,
          data: safeData,
        })
      }
    } catch (err) {
      actionResults.push({
        type: action.type,
        ok: false,
        detail: redact(err instanceof Error ? err.message : String(err), ctx.secrets).slice(0, 300),
      })
    }
  }
  return { actionResults, builtinResults }
}
