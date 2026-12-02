// ORG-SIM Tier 2 — non-UTC Playwright UI Atlas against the PRODUCTION kovo SSR/Vite bundle.
//
// Runs in a throwaway container from the same production image (`playwright-core` + headless Chromium shell
// under /opt/ms-playwright), sharing the `kovo` container's network namespace so it reaches the server on the
// allowed `127.0.0.1:8000` origin, with the `/data` volume mounted READ-ONLY for the session token:
//
//   docker run --rm -i --network container:<kovo> -v <project>_kovo_data:/data:ro -w /app \
//     -e ORG_SIM_UI_META='<json>' <kovo-image> node --input-type=module - < ui-atlas.mjs
//
// Timezone America/Los_Angeles (server stays UTC: the SSR/client hydration-mismatch class, React #418).
// Variants: 1280x720 light, 1280x720 dark, 390x844 mobile. Per page it records:
//   overflowX   document or primary container horizontally overflowing (non-scrollable)
//   clipped     buttons/cards whose text is vertically clipped (scrollHeight > clientHeight + 3)
//   zeroWidth   mobile 0px primary column
//   consoleErrors / pageErrors / http404s / http5xx (aborted SSE streams are benign)
//   noTranscript  "no durable transcript was recorded" visible on Workflow views
// Prints ONE JSON line: { ok, views, totals, offenders[] }. Never prints cookies or page bodies.
import { readFileSync } from 'node:fs'
import { chromium } from 'playwright-core'

const BASE = 'http://127.0.0.1:8000'
const NO_TRANSCRIPT = 'no durable transcript was recorded'
const meta = JSON.parse(process.env.ORG_SIM_UI_META || '{}')
const token = readFileSync('/data/local-session', 'utf8').trim()
if (!/^[0-9a-f]{64}$/.test(token)) { console.log(JSON.stringify({ ok: false, error: 'session token unavailable' })); process.exit(1) }

const VARIANTS = [
  { name: 'desktop-light', viewport: { width: 1280, height: 720 }, theme: 'light', isMobile: false },
  { name: 'desktop-dark', viewport: { width: 1280, height: 720 }, theme: 'dark', isMobile: false },
  { name: 'mobile', viewport: { width: 390, height: 844 }, theme: 'light', isMobile: true },
]

const workersWithTurns = (meta.workers ?? []).filter(w => w.turns > 0).slice(0, 2)
const VIEWS = [
  { id: 'home', path: '/' },
  { id: 'project-overview', path: `/projects/${meta.projectId}?tab=overview` },
  { id: 'project-runs', path: `/projects/${meta.projectId}?tab=runs` },
  { id: 'project-personas', path: `/projects/${meta.projectId}?tab=personas` },
  { id: 'project-sources', path: `/projects/${meta.projectId}?tab=sources` },
  { id: 'run-overview', path: `/runs/${meta.runId}?view=overview` },
  { id: 'run-workflow', path: `/runs/${meta.runId}?view=workflow`, workflow: true },
  ...workersWithTurns.map((w, i) => ({ id: `run-worker-${i + 1}`, path: `/runs/${meta.runId}?view=workflow&sel=worker:${w.id}`, workflow: true })),
  { id: 'run-findings', path: `/runs/${meta.runId}?view=findings` },
  { id: 'run-report', path: `/runs/${meta.runId}?view=report` },
  { id: 'settings', path: '/settings' },
]

const isBenign = (url, failure = '') => /\/api\/runs\/[^/]+\/events/.test(url) || /ERR_ABORTED|net::ERR_ABORTED/.test(failure) && /\/api\//.test(url)
const shortUrl = u => { try { const x = new URL(u); return `${x.pathname}`.slice(0, 80) } catch { return String(u).slice(0, 80) } }

/** In-page geometry probe (serializable; no closures over Node scope). */
function geometry(noTranscript) {
  const out = { overflowX: [], clipped: [], zeroWidth: [], noTranscript: 0 }
  const label = el => `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${el.getAttribute('data-slot') ? `[${el.getAttribute('data-slot')}]` : ''}:${(el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 32)}`
  const visible = el => { const r = el.getBoundingClientRect(); const cs = getComputedStyle(el); return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none' }
  const scrollableX = cs => /(auto|scroll|overlay)/.test(cs.overflowX)
  const scrollableY = cs => /(auto|scroll|overlay)/.test(cs.overflowY)
  const doc = document.documentElement
  if (doc.scrollWidth > doc.clientWidth + 1) out.overflowX.push(`document ${doc.scrollWidth}>${doc.clientWidth}`)
  for (const el of document.querySelectorAll('main, [role=dialog], dialog[open], [data-slot=dialog-body]')) {
    if (!visible(el)) continue
    const cs = getComputedStyle(el)
    if (!scrollableX(cs) && el.scrollWidth > el.clientWidth + 2) out.overflowX.push(`${label(el)} ${el.scrollWidth}>${el.clientWidth}`)
    if (el.tagName === 'MAIN' && el.getBoundingClientRect().width < 120) out.zeroWidth.push(`${label(el)} width=${Math.round(el.getBoundingClientRect().width)}`)
  }
  // Clipped/spilled TEXT: measure the rendered text box (DOM Range) against the element box. `scrollHeight` alone is
  // wrong here: touch-target hit areas (`::after { position:absolute; inset:-10px }`) inflate it with no clipped text.
  for (const el of document.querySelectorAll('button, [role=radio], [data-slot=card], [data-slot=badge]')) {
    if (!visible(el) || !(el.textContent || '').trim()) continue
    const cs = getComputedStyle(el)
    if (scrollableY(cs)) continue
    const box = el.getBoundingClientRect()
    // Per visible text node: skip screen-reader-only labels (clip / clip-path / <=1px absolute box), which report
    // their full text width to a Range even though they are visually clipped to nothing by design.
    const srOnly = node => {
      for (let p = node.parentElement; p && p !== el.parentElement; p = p.parentElement) {
        const ps = getComputedStyle(p), r = p.getBoundingClientRect()
        if (ps.display === 'none' || ps.visibility === 'hidden') return true
        if ((ps.clip && ps.clip !== 'auto') || (ps.clipPath && ps.clipPath !== 'none')) return true
        if (ps.position === 'absolute' && r.width <= 1 && r.height <= 1) return true
      }
      return false
    }
    const rects = []
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT)
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (!(n.textContent || '').trim() || srOnly(n)) continue
      const range = document.createRange()
      range.selectNodeContents(n)
      rects.push(...[...range.getClientRects()].filter(r => r.width > 0 && r.height > 0))
    }
    if (rects.length === 0) continue
    const top = Math.min(...rects.map(r => r.top)), bottom = Math.max(...rects.map(r => r.bottom))
    const left = Math.min(...rects.map(r => r.left)), right = Math.max(...rects.map(r => r.right))
    const ellipsis = cs.textOverflow === 'ellipsis' || [...el.querySelectorAll('*')].some(c => getComputedStyle(c).textOverflow === 'ellipsis')
    if (bottom > box.bottom + 2 || top < box.top - 2) out.clipped.push(`${label(el)} text-v ${Math.round(top - box.top)}/${Math.round(box.bottom - bottom)}`)
    else if (!ellipsis && (right > box.right + 2 || left < box.left - 2)) out.clipped.push(`${label(el)} text-h ${Math.round(left - box.left)}/${Math.round(box.right - right)}`)
  }
  for (const el of document.querySelectorAll('a, button')) {
    if (!visible(el)) continue
    const r = el.getBoundingClientRect()
    let p = el.parentElement, inScroller = false
    while (p) { if (scrollableX(getComputedStyle(p))) { inScroller = true; break } p = p.parentElement }
    if (!inScroller && r.right > window.innerWidth + 1) out.overflowX.push(`${label(el)} right=${Math.round(r.right)}>${window.innerWidth}`)
  }
  if ((document.body.innerText || '').includes(noTranscript)) out.noTranscript = 1
  return out
}

async function settle(page) {
  await page.waitForFunction(() => document.readyState === 'complete', null, { timeout: 15_000 }).catch(() => undefined)
  await page.evaluate(async () => {
    await document.fonts?.ready
    await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(undefined))))
  }).catch(() => undefined)
  await page.waitForTimeout(400)
}

async function runVariant(browser, variant) {
  const context = await browser.newContext({
    viewport: variant.viewport, isMobile: variant.isMobile, hasTouch: variant.isMobile, deviceScaleFactor: 1,
    timezoneId: 'America/Los_Angeles', locale: 'en-US', colorScheme: variant.theme,
  })
  await context.addCookies([{ name: 'kovo_local', value: token, domain: '127.0.0.1', path: '/', httpOnly: true, sameSite: 'Strict' }])
  await context.addInitScript({ content: 'globalThis.__name = globalThis.__name || (f => f)' })
  await context.addInitScript(theme => { try { localStorage.setItem('kovo-appearance', theme) } catch { /* storage blocked */ } }, variant.theme)
  const results = []
  for (const view of VIEWS) {
    const page = await context.newPage()
    const rec = { consoleErrors: [], pageErrors: [], http404s: [], http5xx: [], requestFailed: [] }
    page.on('console', m => { if (m.type() === 'error') rec.consoleErrors.push(m.text().slice(0, 160)) })
    page.on('pageerror', e => rec.pageErrors.push(String(e?.message ?? e).slice(0, 160)))
    page.on('response', r => {
      if (r.status() === 404) rec.http404s.push(shortUrl(r.url()))
      else if (r.status() >= 500) rec.http5xx.push(`${r.status()} ${shortUrl(r.url())}`)
    })
    page.on('requestfailed', r => { if (!isBenign(r.url(), r.failure()?.errorText)) rec.requestFailed.push(`${shortUrl(r.url())} ${r.failure()?.errorText ?? ''}`.slice(0, 120)) })
    let navStatus = 0
    try {
      const resp = await page.goto(`${BASE}${view.path}`, { waitUntil: 'load', timeout: 20_000 })
      navStatus = resp?.status() ?? 0
      await settle(page)
    } catch (err) {
      rec.pageErrors.push(`navigation: ${String(err?.message ?? err).slice(0, 120)}`)
    }
    const geo = await page.evaluate(geometry, NO_TRANSCRIPT).catch(err => ({ overflowX: [], clipped: [], zeroWidth: [], noTranscript: 0, evalError: String(err?.message ?? err).slice(0, 120) }))
    if (geo.evalError) rec.pageErrors.push(`geometry: ${geo.evalError}`)
    const theme = await page.evaluate(() => document.documentElement.dataset.theme ?? null).catch(() => null)
    await page.close()
    results.push({
      variant: variant.name, view: view.id, navStatus, theme,
      overflowX: geo.overflowX, clipped: geo.clipped, zeroWidth: geo.zeroWidth, noTranscript: view.workflow ? geo.noTranscript : 0,
      ...rec,
    })
  }
  await context.close()
  return results
}

/**
 * Negative control: the detectors must FIRE on a synthetic page with known defects (a text-clipping fixed-height
 * button + a document wider than the viewport) and must NOT fire on the two benign patterns the real UI uses
 * (screen-reader-only labels, absolutely positioned touch-target hit areas). Proves the gate is load-bearing.
 */
const SELFTEST_HTML = `<!doctype html><html><head><style>
  body { margin: 0; font: 14px/20px sans-serif }
  .clip { height: 20px; width: 80px; overflow: hidden; white-space: normal; padding: 0 }
  .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap }
  .hit { position: relative; height: 36px } .hit::after { content: ''; position: absolute; inset: -10px }
  .wide { width: 2000px; height: 4px }
</style></head><body><main>
  <button class="clip">Clipped label that wraps onto three separate lines</button>
  <button class="hit">Touch</button>
  <button><span aria-hidden="true">+</span><span class="sr">Add a model profile with a long accessible name</span></button>
  <div class="wide"></div>
</main></body></html>`

async function selfTest(browser) {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } })
  const page = await context.newPage()
  await page.setContent(SELFTEST_HTML)
  const geo = await page.evaluate(geometry, NO_TRANSCRIPT)
  await context.close()
  const clipped = geo.clipped.length, overflow = geo.overflowX.length
  return { ok: clipped === 1 && /Clipped label/.test(geo.clipped[0] ?? '') && overflow >= 1, clipped, overflowX: overflow }
}

const t0 = Date.now()
const browser = await chromium.launch({ headless: true })
let rows = []
let detectorSelfTest = { ok: false }
try {
  detectorSelfTest = await selfTest(browser)
  rows = (await Promise.all(VARIANTS.map(v => runVariant(browser, v)))).flat()
} finally {
  await browser.close()
}
const sum = key => rows.reduce((n, r) => n + (Array.isArray(r[key]) ? r[key].length : Number(r[key] ?? 0)), 0)
const totals = {
  pages: rows.length, overflowX: sum('overflowX'), clipped: sum('clipped'), zeroWidth: sum('zeroWidth'), consoleErrors: sum('consoleErrors'),
  pageErrors: sum('pageErrors'), http404s: sum('http404s'), http5xx: sum('http5xx'), requestFailed: sum('requestFailed'), noTranscript: sum('noTranscript'),
  navNon200: rows.filter(r => r.navStatus !== 200).length,
  themeMismatch: rows.filter(r => r.theme && r.theme !== (r.variant === 'desktop-dark' ? 'dark' : 'light')).length,
}
const offenders = rows.flatMap(r => [
  ...r.overflowX.map(d => `${r.variant}/${r.view} overflowX ${d}`),
  ...r.clipped.map(d => `${r.variant}/${r.view} clipped ${d}`),
  ...r.zeroWidth.map(d => `${r.variant}/${r.view} zeroWidth ${d}`),
  ...r.consoleErrors.map(d => `${r.variant}/${r.view} console ${d}`),
  ...r.pageErrors.map(d => `${r.variant}/${r.view} pageerror ${d}`),
  ...r.http404s.map(d => `${r.variant}/${r.view} 404 ${d}`),
  ...r.http5xx.map(d => `${r.variant}/${r.view} 5xx ${d}`),
  ...r.requestFailed.map(d => `${r.variant}/${r.view} requestfailed ${d}`),
  ...(r.noTranscript ? [`${r.variant}/${r.view} noTranscript`] : []),
  ...(r.navStatus !== 200 ? [`${r.variant}/${r.view} nav HTTP ${r.navStatus}`] : []),
])
const ok = detectorSelfTest.ok && Object.entries(totals).every(([k, v]) => k === 'pages' || v === 0)
console.log(JSON.stringify({ ok, ms: Date.now() - t0, detectorSelfTest, views: VIEWS.map(v => v.id), variants: VARIANTS.map(v => v.name), totals, offenders: offenders.slice(0, 60) }))
process.exit(ok ? 0 : 1)
