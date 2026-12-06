/**
 * In-page interaction for {@link ScopedBrowser} visits and sessions (split from `scoped-browser.ts`): the
 * non-destructive SPA traversal used by pooled visits, and the shared, still 100% broker-proxied interactive action
 * runner (fill / click / select / waits / Kovo-authored read-only builtin inspectors) used by isolated visits and
 * multi-step sessions.
 */
import { randomBytes } from 'node:crypto'
import type { BrowserBuiltinCheck } from '../../../replay-spec.ts'
import { redact, redactJsonValue } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { waitForBrowserSettle } from './scoped-browser-context-capture.ts'
import { isSessionDestructiveText } from './scoped-browser-request-policy.ts'
import type {
  BrowserActionOutcome,
  BrowserHarvestMode,
  BrowserDomSinkTrace,
  BrowserInteractiveAction,
  BrowserInteractiveTraversalSummary,
  BrowserXhrRecord,
  PlaywrightPage,
} from './scoped-browser-types.ts'

interface InteractiveCandidate {
  selector: string
  kind: string
  text: string
  href: string
}

/** Expected Playwright closed/detached errors during interactive DOM scans (navigation race or page teardown). */
const EXPECTED_PLAYWRIGHT_CLOSED_RE =
  /(?:target page, context or browser has been closed|execution context was destroyed|frame was detached|target closed|browser has been closed|page closed|cannot find context with specified id)/i

function handleInteractiveScanError(
  stage: 'collect_candidates' | 'collect_forms',
  err: unknown,
  onDiagnostic?: (stage: string, detail: string) => void,
): [] {
  const message = err instanceof Error ? err.message : String(err)
  if (!EXPECTED_PLAYWRIGHT_CLOSED_RE.test(message)) throw err
  onDiagnostic?.(stage, message)
  return []
}

/**
 * Collect non-destructive SPA navigation affordances (tabs, drawers, pagination, filters, modals).
 * Form submits and destructive controls are excluded in read-only mode. With `readOnly: false` (pass 1 of
 * `safe_interactive`) sidebar nav buttons, menu items, collapsed disclosures and dialog triggers join the
 * candidate set; session-destructive controls are always skipped.
 */
async function collectInteractiveCandidates(
  page: PlaywrightPage,
  readOnly: boolean,
  onDiagnostic?: (stage: string, detail: string) => void,
): Promise<InteractiveCandidate[]> {
  try {
    const scanned = await page.evaluate((readOnly: boolean) => {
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
        ...(readOnly
          ? []
          : [
              'nav button',
              'aside button',
              '[role="navigation"] button',
              '[role="menuitem"]',
              '[aria-expanded="false"]',
              '[aria-haspopup="menu"]',
              '[aria-haspopup="true"]',
            ]),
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
      const out: Array<{ selector: string; kind: string; text: string; href: string }> = []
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
          // Form controls / submits are exercised only by the bounded benign form pass, never by blind clicks.
          if (el.closest('form')) continue
          const tag = el.tagName.toLowerCase()
          if (tag === 'input' || tag === 'select' || tag === 'textarea') continue
          if (el.getAttribute('type') === 'submit') continue
          const text = (
            el.textContent ||
            el.getAttribute('aria-label') ||
            el.getAttribute('title') ||
            ''
          )
            .trim()
            .slice(0, 80)
          const href = el.getAttribute('href') || ''
          if (destructive.test(text)) continue
          const selector = cssPath(el)
          if (!selector || seen.has(selector)) continue
          seen.add(selector)
          out.push({ selector, kind: base, text, href })
          if (out.length >= 24) return out
        }
      }
      return out
    }, readOnly)
    // Session-destructive screen runs host-side (one authoritative predicate, no pattern shipping into the page).
    return scanned.filter(
      c => !isSessionDestructiveText(c.text) && !isSessionDestructiveText(c.href),
    )
  } catch (err) {
    return handleInteractiveScanError('collect_candidates', err, onDiagnostic)
  }
}

/** One visible, benign form eligible for the bounded deterministic submit pass. */
interface HarvestFormCandidate {
  selector: string
  fingerprint: string
  /** Action + labels + submit-button text (host-side session-destructive screen). */
  words: string
}

/**
 * Pass 2 candidates: visible forms (including forms inside open dialogs / drawers) that carry no password field, no
 * file-upload requirement, and no session-destructive or destructive wording in their action, labels or buttons.
 */
async function collectHarvestForms(
  page: PlaywrightPage,
  onDiagnostic?: (stage: string, detail: string) => void,
): Promise<HarvestFormCandidate[]> {
  try {
    const scanned = await page.evaluate(() => {
      const destructive =
        /(?:^|\b)(?:delete|remove|destroy|drop|revoke|deactivate|purge|wipe|refund|pay|purchase|checkout|transfer)(?:\b|$)/i
      const out: Array<{ selector: string; fingerprint: string; words: string }> = []
      const forms = Array.from(document.querySelectorAll('form'))
      forms.forEach((form, index) => {
        const box = form.getBoundingClientRect()
        if (box.width === 0 && box.height === 0) return
        if (form.querySelector('input[type="password"]')) return
        if (form.querySelector('input[type="file"][required]')) return
        const action = form.getAttribute('action') || ''
        const words = [
          action,
          form.getAttribute('aria-label') || '',
          form.getAttribute('name') || '',
          form.getAttribute('id') || '',
          ...Array.from(form.querySelectorAll('button, input[type="submit"]')).map(b =>
            (b.textContent || (b as HTMLInputElement).value || '').trim(),
          ),
        ].join(' ')
        if (destructive.test(words)) return
        const names = Array.from(form.querySelectorAll('input, select, textarea'))
          .map(
            el =>
              `${el.tagName.toLowerCase()}:${el.getAttribute('type') || ''}:${el.getAttribute('name') || ''}`,
          )
          .sort()
          .join(',')
        const method = (form.getAttribute('method') || 'GET').toUpperCase()
        if (!form.hasAttribute('data-kovo-hrv')) form.setAttribute('data-kovo-hrv', String(index))
        out.push({
          selector: `form[data-kovo-hrv="${form.getAttribute('data-kovo-hrv')}"]`,
          fingerprint: `${location.pathname}|${method}|${action}|${names}`,
          words,
        })
      })
      return out
    })
    return scanned.filter(form => !isSessionDestructiveText(form.words))
  } catch (err) {
    return handleInteractiveScanError('collect_forms', err, onDiagnostic)
  }
}

/**
 * Fill one form with deterministic benign values (`kovo_hrv_<hex>`, valid email / URL / number / date, first select
 * option) through the native value setters (framework-controlled inputs observe `input`/`change`), then submit via
 * `requestSubmit()` so the app's own submit handler issues the request through the WireTap.
 */
async function fillAndSubmitHarvestForm(
  page: PlaywrightPage,
  selector: string,
  token: string,
): Promise<boolean> {
  return page.evaluate(
    (args: { selector: string; token: string }) => {
      const form = document.querySelector(args.selector) as HTMLFormElement | null
      if (!form) return false
      const text = `kovo_hrv_${args.token}`
      const setNative = (el: HTMLInputElement | HTMLTextAreaElement, value: string) => {
        const proto =
          el instanceof HTMLTextAreaElement
            ? HTMLTextAreaElement.prototype
            : HTMLInputElement.prototype
        const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set
        if (setter) setter.call(el, value)
        else el.value = value
        el.dispatchEvent(new Event('input', { bubbles: true }))
        el.dispatchEvent(new Event('change', { bubbles: true }))
      }
      for (const el of Array.from(form.querySelectorAll('input, textarea, select'))) {
        if (el instanceof HTMLSelectElement) {
          const option = Array.from(el.options).find(o => o.value && !o.disabled)
          if (option) {
            el.value = option.value
            el.dispatchEvent(new Event('change', { bubbles: true }))
          }
          continue
        }
        if (el instanceof HTMLTextAreaElement) {
          if (!el.readOnly && !el.disabled) setNative(el, text)
          continue
        }
        if (!(el instanceof HTMLInputElement) || el.readOnly || el.disabled) continue
        const type = (el.getAttribute('type') || 'text').toLowerCase()
        if (
          ['hidden', 'submit', 'button', 'reset', 'image', 'file', 'checkbox', 'radio'].includes(
            type,
          )
        )
          continue
        const value =
          type === 'email'
            ? `kovo.hrv.${args.token}@example.com`
            : type === 'url'
              ? `https://example.com/${text}`
              : type === 'number' || type === 'range'
                ? el.min || '1'
                : type === 'tel'
                  ? '5550100'
                  : type === 'date'
                    ? '2024-01-01'
                    : type === 'color'
                      ? '#336699'
                      : text
        setNative(el, value)
      }
      if (typeof form.requestSubmit === 'function') form.requestSubmit()
      else form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
      return true
    },
    { selector, token },
  )
}

export interface InteractiveTraversalOptions {
  maxClicks: number
  readOnlyMode: boolean
  timeoutMs: number
  secrets: readonly NamedSecret[]
  /** Effective harvest mode; the benign form pass runs only for `safe_interactive` with `readOnlyMode: false`. */
  harvestMode?: BrowserHarvestMode
  /** Benign form submits allowed in this traversal (bounded by the caller's per-origin ledger). */
  maxFormSubmits?: number
  /** Per-origin form fingerprints already submitted (at most one submit per fingerprint). */
  submittedFormFingerprints?: Set<string>
  /** Structured diagnostic sink for expected Playwright closed/detached races during DOM scans. */
  onDiagnostic?: (stage: string, detail: string) => void
}

export async function traverseInteractive(
  page: PlaywrightPage,
  opts: InteractiveTraversalOptions,
): Promise<BrowserInteractiveTraversalSummary> {
  const readOnly = opts.readOnlyMode
  const candidates = await collectInteractiveCandidates(page, readOnly, opts.onDiagnostic)
  let clicked = 0
  let skipped = 0
  const visitedUrls: string[] = []
  const noteUrl = (before: string) => {
    const after = page.url()
    if (after && after !== before && visitedUrls.length < 12) {
      visitedUrls.push(redact(after, [...opts.secrets]).slice(0, 512))
    }
  }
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
      clicked += 1
      noteUrl(before)
    } catch {
      skipped += 1
    }
  }
  let formsSubmitted = 0
  const harvestMode: BrowserHarvestMode = opts.harvestMode ?? 'read_only'
  const formBudget = Math.max(0, opts.maxFormSubmits ?? 0)
  if (harvestMode === 'safe_interactive' && !readOnly && formBudget > 0) {
    const submitted = opts.submittedFormFingerprints ?? new Set<string>()
    for (const form of await collectHarvestForms(page, opts.onDiagnostic)) {
      if (formsSubmitted >= formBudget) break
      if (submitted.has(form.fingerprint)) continue
      submitted.add(form.fingerprint)
      try {
        const before = page.url()
        if (await fillAndSubmitHarvestForm(page, form.selector, randomBytes(4).toString('hex'))) {
          formsSubmitted += 1
          await waitForBrowserSettle(page, Math.min(2_000, opts.timeoutMs))
          noteUrl(before)
        }
      } catch {
        skipped += 1
      }
    }
  }
  return {
    candidates: candidates.length,
    clicked,
    skipped: skipped + Math.max(0, candidates.length - clicked - skipped),
    visitedUrls,
    readOnlyMode: opts.readOnlyMode,
    harvestMode,
    ...(formsSubmitted > 0 ? { formsSubmitted } : {}),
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
        const safeData = redactJsonValue(data, ctx.secrets) as Record<string, unknown>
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
