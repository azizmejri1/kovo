// UX Stream B: mobile run shell, hydration-safe local times, over-budget turns,
// accessible workflow rows, sanitized auth banner and report coverage matrix.
//
// Fast behavioral units run everywhere; the Playwright leg drives the production
// build in a non-UTC browser (America/Los_Angeles) against a UTC server at
// 1280×720, 1440×900 and 390×844 (light + dark) and asserts zero React #418
// hydration errors and zero horizontal overflow.
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Browser, BrowserContext, Page } from '@playwright/test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { fmtTime } from '../../src/components/run/format.ts'
import { authIssueCopy, fmtTurns, LocalTime, localDayKey, localTimeText } from '../../src/components/run/turn-format.ts'
import { HARDENED_NODE_FLAGS } from '../app.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const CI_MULT = process.env.CI ? 2 : 1
const HOOK_TIMEOUT_MS = 90_000 * CI_MULT
const SHOTS_DIR = process.env.UX_B_SCREENSHOT_DIR

describe('fmtTurns: over-budget workers are never hidden', () => {
  it('formats within-budget, over-budget and uncapped workers', () => {
    assert.deepEqual(fmtTurns(12, 150), { text: '12 / 150 turns', over: false, overBy: 0, pct: 8, tone: 'normal' })
    assert.deepEqual(fmtTurns(150, 150), { text: '150 / 150 turns', over: false, overBy: 0, pct: 100, tone: 'normal' })
    const over = fmtTurns(384, 150)
    assert.equal(over.text, '384 turns · +234 over 150')
    assert.equal(over.over, true)
    assert.equal(over.overBy, 234)
    assert.equal(over.tone, 'warn')
    assert.equal(over.pct, 100)
    assert.equal(fmtTurns(1, 0).text, '1 turn')
    assert.equal(fmtTurns(7, null).over, false)
    assert.equal(fmtTurns(Number.NaN, 10).text, '0 / 10 turns')
    assert.equal(fmtTurns(2500, 1000).text, '2,500 turns · +1,500 over 1,000')
  })
})

describe('hydration-safe local time', () => {
  const ms = Date.UTC(2026, 10, 30, 23, 45, 0)
  it('renders UTC wall-clock text before hydration (identical on server & client)', () => {
    assert.equal(localTimeText(ms, fmtTime, false), '23:45')
    assert.equal(localDayKey(ms, false), '2026-11-30')
    assert.equal(localTimeText(Number.NaN, fmtTime, true), '—')
    const html = renderToStaticMarkup(createElement(LocalTime, { ms, format: fmtTime, className: 'num' }))
    assert.match(html, /^<time class="num" dateTime="2026-11-30T23:45:00.000Z" data-local-time="utc">23:45<\/time>$/)
  })
})

describe('auth banner copy', () => {
  it('maps raw browser/network errors to concise operator copy with detail kept separately', () => {
    const raw = 'page.goto: net::ERR_PROXY_CONNECTION_FAILED at https://app.example.test/login\nCall log:\n  - navigating to "https://app.example.test/login", waiting until "load"'
    const refresh = authIssueCopy({ kind: 'persona.refresh_failed', message: raw, detail: { handle: 'tenant_a_admin' } })
    assert.equal(refresh.summary, 'Test account @tenant_a_admin couldn’t refresh its session.')
    assert.ok(refresh.detail?.includes('ERR_PROXY_CONNECTION_FAILED'))
    assert.doesNotMatch(refresh.summary, /net::|Call log|page\.goto/)
    const signIn = authIssueCopy({ kind: 'persona.auth_failed', message: 'boom', detail: {} })
    assert.equal(signIn.summary, 'A test account couldn’t sign in.')
    assert.equal(signIn.detail, 'boom')
    assert.equal(authIssueCopy({ kind: 'persona.auth_failed', message: '', detail: { handle: '@x' } }).summary, 'Test account @x couldn’t sign in.')
  })
})

// ---------------------------------------------------------------- Playwright

const SYSTEM_CHROMIUM = ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable']
interface PlaywrightModule {
  chromium: { executablePath(): string; launch(o?: { headless?: boolean; executablePath?: string; args?: string[] }): Promise<Browser> }
}
async function loadPlaywright(): Promise<{ pw: PlaywrightModule; executablePath: string } | null> {
  let pw: PlaywrightModule | null = null
  for (const mod of ['@playwright/test', 'playwright-core'] as const) {
    try {
      const loaded = (await import(mod)) as Partial<PlaywrightModule>
      if (loaded.chromium && typeof loaded.chromium.launch === 'function') { pw = loaded as PlaywrightModule; break }
    } catch { /* try next package */ }
  }
  if (!pw) return null
  let bundled = ''
  try { bundled = pw.chromium.executablePath() } catch { bundled = '' }
  if (bundled && existsSync(bundled)) return { pw, executablePath: bundled }
  const sys = SYSTEM_CHROMIUM.find(p => existsSync(p))
  return sys ? { pw, executablePath: sys } : null
}

async function freePort(): Promise<number> {
  const srv = createNetServer().listen(0, '127.0.0.1')
  await once(srv, 'listening')
  const addr = srv.address()
  if (!addr || typeof addr === 'string') throw new Error('no port')
  await new Promise<void>(done => srv.close(() => done()))
  return addr.port
}

function ensureBuilt(): void {
  if (existsSync(resolve(REPO_ROOT, 'build/server/server.js')) && existsSync(resolve(REPO_ROOT, 'build/client'))) return
  execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' })
}

interface Kovo { origin: string; dataDir: string; bootstrapSecret: string; stop(): Promise<void> }

async function startKovo(): Promise<Kovo> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-ux-b-'))
  await seedEnabledModelProfile(dataDir)
  const port = await freePort()
  const origin = `http://127.0.0.1:${port}`
  let output = ''
  const child: ChildProcess = spawn(process.execPath, [...HARDENED_NODE_FLAGS, 'scripts/serve.ts'], {
    cwd: REPO_ROOT,
    // The server renders in UTC; the browser below runs in America/Los_Angeles.
    env: { ...process.env, TZ: 'UTC', PORT: String(port), KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  child.stdout?.on('data', c => { output += String(c) })
  child.stderr?.on('data', c => { output += String(c) })
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit')
      child.kill('SIGTERM')
      if (await Promise.race([exited.then(() => false), delay(3_000, undefined, { ref: false }).then(() => true)]) && child.exitCode === null) {
        child.kill('SIGKILL')
        await once(child, 'exit')
      }
    }
    await rm(dataDir, { recursive: true, force: true })
  }
  let healthy = false
  for (let i = 0; i < 200 && child.exitCode === null; i += 1) {
    try {
      if ((await fetch(`${origin}/health`, { signal: AbortSignal.timeout(500) })).ok) { healthy = true; break }
    } catch { /* not bound yet */ }
    await delay(70)
  }
  if (!healthy) { await stop(); throw new Error(`serve.ts failed to start.\n${output.slice(-2000)}`) }
  let bootstrapSecret = ''
  for (let i = 0; i < 40 && !bootstrapSecret; i += 1) {
    try { bootstrapSecret = (await readFile(join(dataDir, 'bootstrap'), 'utf8')).trim() } catch { await delay(50) }
  }
  if (!bootstrapSecret) { await stop(); throw new Error('bootstrap secret missing') }
  return { origin, dataDir, bootstrapSecret, stop }
}

function withDb<T>(dataDir: string, fn: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    return fn(db)
  } finally {
    db.close()
  }
}

const ORIGINS = ['https://app.acme-cloud.example', 'https://api.acme-cloud.example', 'https://admin.acme-cloud.example']
const OVER_BUDGET_ID = 'w-over-budget'

/** A completed run at 81-worker-ish scale: long shared-prefix titles, over-budget and canceled workers, an auth failure, coverage and a report. */
function seedRun(dataDir: string, runId: string): void {
  // Late evening UTC: the previous calendar day (and a different clock) in Los Angeles.
  const base = Date.UTC(2026, 10, 30, 22, 15, 0)
  withDb(dataDir, db => {
    const meta = db.prepare('SELECT workspace_id, goal_revision FROM runs WHERE id = ?').get(runId) as { workspace_id: string; goal_revision: number }
    const g = meta.goal_revision ?? 1
    const candidates = ORIGINS.map((origin, i) => ({ id: `cand-${i + 1}`, origin, source: 'Project seed', thirdParty: false }))
    db.prepare(`UPDATE runs SET phase = 'complete', status = 'complete', scope_revision = 1, candidates = ?, approved = ?, spent_requests = 812, created_at = ? WHERE id = ?`)
      .run(JSON.stringify(candidates), JSON.stringify(candidates.map(c => c.id)), base - 3_600_000, runId)
    db.prepare('DELETE FROM assignments WHERE run_id = ?').run(runId)
    const ins = db.prepare(
      `INSERT INTO assignments (id, run_id, asset_id, step_id, input_assignment_id, phase, status, scope_revision, goal_revision,
         session_id, attempt, max_turns, turns_used, requests_used, parent_fact_ids, source_origins, title, objective, outcome, created_at)
       VALUES (?, ?, ?, NULL, NULL, ?, ?, 1, ?, ?, 0, ?, ?, ?, '[]', ?, ?, ?, ?, ?)`,
    )
    ins.run(OVER_BUDGET_ID, runId, 'cand-1', 'investigation', 'complete', g, 's-over', 150, 384, 211, JSON.stringify([ORIGINS[0]]),
      'Session fixation differential probe across login flows', 'Compare control vs. variant session cookies.', 'No issue found.', base - 3_000_000)
    for (let i = 0; i < 24; i += 1) {
      const origin = ORIGINS[i % 3]!
      const status = i % 7 === 3 ? 'canceled' : i % 9 === 4 ? 'failed' : 'complete'
      ins.run(`w-inv-${i}`, runId, `cand-${(i % 3) + 1}`, 'investigation', status, g, `s-inv-${i}`, 30, 6 + (i % 20), 10 + i, JSON.stringify([origin]),
        `Cross-tenant object reference differential check for the invoice export surface (${i})`,
        'Compare control vs. variant reads across tenants.', status === 'canceled' ? 'Stopped when run completed.' : 'No issue found.', base - 2_400_000 + i * 60_000)
    }
    const insEv = db.prepare('INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    insEv.run(meta.workspace_id, runId, 'persona.refresh_failed',
      'page.goto: net::ERR_PROXY_CONNECTION_FAILED at https://app.acme-cloud.example/login Call log: navigating to "https://app.acme-cloud.example/login", waiting until "load"',
      JSON.stringify({ handle: 'tenant_a_admin' }), base - 600_000)
    const insCov = db.prepare(
      `INSERT INTO coverage_entries (id, run_id, scope_revision, goal_revision, origin, category, status, summary, enforcing_control, proof_gap_reason, linked_finding_id, assignment_id, updated_at)
       VALUES (?, ?, 1, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`,
    )
    const cats = ['broken-access-control', 'auth-identity', 'injection-input', 'misconfig-exposure']
    const sts = ['no_issue_found', 'needs_follow_up', 'not_applicable', 'ruled_out']
    ORIGINS.forEach((origin, oi) => cats.forEach((cat, ci) => {
      insCov.run(`cov-${oi}-${ci}`, runId, g, origin, cat, sts[(oi + ci) % sts.length]!, 'Differential probe compared control and variant.', `w-inv-${oi}`, base - 900_000)
    }))
    db.prepare('INSERT INTO reports (id, run_id, version, partial, body, created_at) VALUES (?, ?, 1, 0, ?, ?)').run(`rep-${runId.slice(0, 8)}`, runId, JSON.stringify({
      goal: 'Verify tenant isolation', capabilityTier: 2, scope: candidates, scopeRevision: 1, goalRevision: g, coverage: [], findings: [], gaps: [],
    }), base)
  })
}

type Theme = 'light' | 'dark'
interface Combo { width: number; height: number; theme: Theme }
const COMBOS: Combo[] = [
  { width: 1280, height: 720, theme: 'light' },
  { width: 1280, height: 720, theme: 'dark' },
  { width: 1440, height: 900, theme: 'light' },
  { width: 1440, height: 900, theme: 'dark' },
  { width: 390, height: 844, theme: 'light' },
  { width: 390, height: 844, theme: 'dark' },
]
const VIEWS_UNDER_TEST = ['overview', 'workflow', 'findings', 'report'] as const
const label = (c: Combo) => `${c.width}x${c.height}-${c.theme}`

async function waitHydrated(page: Page): Promise<void> {
  await page.waitForFunction(() => {
    if (document.readyState !== 'complete') return false
    const el = document.querySelector('main button, nav button')
    return !!el && Object.keys(el).some(k => k.startsWith('__reactProps$') || k.startsWith('__reactFiber$'))
  }, undefined, { timeout: 20_000 * CI_MULT })
}

async function settle(page: Page): Promise<void> {
  await page.evaluate(async () => {
    try { await document.fonts?.ready } catch { /* offline */ }
    await new Promise<void>(r => requestAnimationFrame(() => requestAnimationFrame(() => r())))
  })
  await delay(250)
}

/** Horizontal overflow offenders (empty = clean). */
async function overflowOffenders(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = []
    const visible = (el: Element) => { const r = el.getBoundingClientRect(); return r.width > 1 && r.height > 1 }
    const doc = document.documentElement
    if (doc.scrollWidth > doc.clientWidth + 1) out.push(`document ${doc.scrollWidth}>${doc.clientWidth}`)
    const main = document.querySelector<HTMLElement>('main[aria-label="Run"]')
    if (!main) out.push('no main')
    else {
      if (main.scrollWidth > main.clientWidth + 1) out.push(`main ${main.scrollWidth}>${main.clientWidth}`)
      if (main.getBoundingClientRect().right > window.innerWidth + 1) out.push(`main right ${main.getBoundingClientRect().right}>${window.innerWidth}`)
      for (const b of main.querySelectorAll<HTMLElement>('button, a')) {
        if (!visible(b)) continue
        const r = b.getBoundingClientRect()
        // Controls inside a horizontal scroller (wide tables) may legitimately extend past the edge.
        if (r.right > window.innerWidth + 1 && !b.closest('.overflow-x-auto, .overflow-auto')) out.push(`control off-screen "${(b.textContent ?? '').trim().slice(0, 30)}" right=${Math.round(r.right)}`)
      }
    }
    return out
  })
}

// Each combo opens its own browser contexts against the read-only seeded run, so the combos run concurrently.
describe('UX-B run shell geometry + hydration (Playwright, America/Los_Angeles)', { concurrency: true }, () => {
  let skip: string | null = null
  let kovo: Kovo | undefined
  let browser: Browser | undefined
  let storageState: Awaited<ReturnType<BrowserContext['storageState']>> | undefined
  let runId = ''

  before(async () => {
    const env = await loadPlaywright()
    if (!env) { skip = 'Playwright or Chromium unavailable'; return }
    ensureBuilt()
    // Chromium boots while serve.ts comes up.
    const launching = env.pw.chromium.launch({ headless: true, executablePath: env.executablePath, args: ['--no-sandbox'] })
    try {
      kovo = await startKovo()
    } finally {
      browser = await launching
    }
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 } })
    const page = await ctx.newPage()
    await page.goto(`${kovo.origin}/?bootstrap=${encodeURIComponent(kovo.bootstrapSecret)}`, { waitUntil: 'load' })
    await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor({ state: 'visible', timeout: 20_000 * CI_MULT })
    await waitHydrated(page).catch(() => undefined)
    await page.getByLabel('Project name').fill('UX-B mobile run QA')
    await page.getByLabel('Sites').fill(ORIGINS.join('\n'))
    await page.getByRole('button', { name: 'Create project', exact: true }).click()
    await page.waitForURL(/\/projects\/[a-f0-9-]+/, { timeout: 20_000 * CI_MULT })
    await page.getByRole('button', { name: 'New run', exact: true }).click()
    const dialog = page.getByRole('dialog')
    await dialog.waitFor({ state: 'visible' })
    await dialog.getByRole('button', { name: 'Start run', exact: true }).click()
    await page.waitForURL(/\/runs\/[a-f0-9-]+/, { timeout: 20_000 * CI_MULT })
    runId = /\/runs\/([a-f0-9-]+)/.exec(page.url())?.[1] ?? ''
    assert.ok(runId)
    await delay(500)
    seedRun(kovo.dataDir, runId)
    storageState = await ctx.storageState()
    await ctx.close()
  }, { timeout: HOOK_TIMEOUT_MS })

  after(async () => {
    await browser?.close().catch(() => undefined)
    await kovo?.stop().catch(() => undefined)
  })

  async function open(combo: Combo, view: string): Promise<{ page: Page; ctx: BrowserContext; errors: string[] }> {
    const ctx = await browser!.newContext({
      viewport: { width: combo.width, height: combo.height },
      colorScheme: combo.theme,
      timezoneId: 'America/Los_Angeles',
      storageState,
    })
    await ctx.addInitScript({ content: 'globalThis.__name = globalThis.__name || (f => f)' })
    await ctx.addInitScript((theme: string) => { try { localStorage.setItem('kovo-appearance', theme) } catch { /* noop */ } }, combo.theme)
    const page = await ctx.newPage()
    page.setDefaultTimeout(20_000 * CI_MULT)
    const errors: string[] = []
    page.on('pageerror', err => { errors.push(err instanceof Error ? err.message : String(err)) })
    page.on('console', msg => {
      if (msg.type() !== 'error') return
      const text = msg.text()
      if (/#418|#423|#425|hydrat/i.test(text)) errors.push(text)
    })
    await page.goto(`${kovo!.origin}/runs/${runId}?view=${view}`, { waitUntil: 'load' })
    await page.locator('main[aria-label="Run"]').waitFor({ state: 'attached' })
    await waitHydrated(page)
    await settle(page)
    return { page, ctx, errors }
  }

  async function shot(page: Page, name: string): Promise<void> {
    if (!SHOTS_DIR) return
    mkdirSync(SHOTS_DIR, { recursive: true })
    await page.screenshot({ path: join(SHOTS_DIR, `${name}.png`) })
  }

  for (const combo of COMBOS) {
    it(`zero hydration errors and zero horizontal overflow on every run view at ${label(combo)}`, { timeout: 180_000 * CI_MULT }, async t => {
      if (skip || !runId) { t.skip(skip ?? 'not seeded'); return }
      const mobile = combo.width < 720
      for (const view of VIEWS_UNDER_TEST) {
        const { page, ctx, errors } = await open(combo, view)
        try {
          const hydrationErrors = errors.filter(e => /#418|#423|#425|hydrat/i.test(e))
          assert.deepEqual(hydrationErrors, [], `React hydration errors on ${view} at ${label(combo)}`)
          assert.deepEqual(errors, [], `page errors on ${view} at ${label(combo)}`)

          // Local times switch to the browser's zone after hydration.
          const times = await page.locator('main time[data-local-time], aside time[data-local-time]').evaluateAll(els => els.map(e => e.getAttribute('data-local-time')))
          assert.ok(times.every(v => v === 'local'), `${view}: every <LocalTime> hydrated to local time (${times.join(',')})`)

          assert.deepEqual(await overflowOffenders(page), [], `${view} overflow at ${label(combo)}`)
          const mainW = await page.locator('main[aria-label="Run"]').evaluate(el => el.getBoundingClientRect().width)
          assert.ok(mainW >= (mobile ? combo.width - 1 : 480), `${view}: main column is ${mainW}px wide at ${label(combo)}`)

          // A closed inspector renders nothing (no hidden board chips clipped into a 0px column).
          const paneOpen = await page.locator('aside[aria-label="Inspector"][data-pane-open]').count()
          if (!paneOpen) assert.equal(await page.locator('#paneInner *').count(), 0, `${view}: closed pane must be empty`)

          // Sanitized auth banner: concise copy, raw error only behind the disclosure; dismissible on a completed run.
          const banner = page.getByTestId('auth-issue-banner')
          await banner.waitFor({ state: 'visible' })
          const summary = await page.getByTestId('auth-issue-summary').innerText()
          assert.match(summary, /Test account @tenant_a_admin couldn’t refresh its session\./)
          assert.doesNotMatch(await banner.innerText(), /net::|Call log|page\.goto/)
          assert.equal(await page.getByTestId('auth-issue-dismiss').count(), 1)

          if (mobile) {
            const toggle = page.getByTestId('rail-drawer-toggle')
            assert.equal(await toggle.isVisible(), true, 'mobile nav toggle visible')
            const railBox = await page.locator('#run-rail').boundingBox()
            assert.ok(railBox && railBox.x + railBox.width <= 1, `rail drawer off-canvas when closed: ${JSON.stringify(railBox)}`)
          } else {
            assert.equal(await page.getByTestId('rail-drawer-toggle').isVisible(), false, 'no mobile toggle on desktop')
          }

          if (view === 'workflow') {
            const rows = page.locator('main [data-wf-row]')
            assert.ok((await rows.count()) > 10, 'worker rows rendered')
            const first = rows.first()
            assert.equal(await first.getAttribute('role'), 'button')
            assert.equal(await first.getAttribute('tabindex'), '0')
            assert.ok(((await first.getAttribute('aria-label')) ?? '').trim().length > 0, 'row has an accessible name')
            const overRow = page.locator(`main [data-wf-row][data-id="${OVER_BUDGET_ID}"]`).first()
            assert.match((await overRow.getAttribute('aria-label')) ?? '', /384 turns · \+234 over 150/, 'over-budget worker names its overrun')
            assert.equal(await overRow.locator('[data-wf-turns][data-over]').count(), 1, 'over-budget turns cell carries the warning state')
            // Canceled filter is offered (inline, or folded into "More · n" on narrower toolbars).
            if (!(await page.getByRole('tab', { name: /^Canceled/ }).count())) {
              await page.getByRole('button', { name: /^More · / }).click()
              await page.getByRole('menuitem', { name: /^Canceled/ }).waitFor({ state: 'visible' })
              await page.keyboard.press('Escape')
            }
          }
          if (view === 'report') {
            const cells = page.locator('main button[data-cov-cell], main [data-slot="coverage-matrix"] button')
            const names = await page.locator('main table button').evaluateAll(els => els.map(e => (e.getAttribute('aria-label') ?? e.textContent ?? '').trim()))
            assert.ok(names.length >= 12 || (await cells.count()) >= 12, `coverage matrix buttons rendered (${names.length})`)
            assert.ok(names.every(n => n.length > 0 && !/undefined|null/.test(n)), `coverage-matrix buttons have accessible names: ${JSON.stringify(names.slice(0, 4))}`)
          }
          if (view === 'findings') {
            assert.doesNotMatch(await page.locator('main').innerText(), /Every proposed finding was ruled out by replay/, 'no false "ruled out" copy when nothing was proposed')
          }

          if ((combo.width === 1280 || mobile) && SHOTS_DIR) await shot(page, `${view}-${label(combo)}`)

          if (mobile && view === 'workflow') {
            // Drawer opens over the content, is reachable, and closes on Escape.
            await page.getByTestId('rail-drawer-toggle').click()
            await page.waitForFunction(() => {
              const r = document.getElementById('run-rail')?.getBoundingClientRect()
              return !!r && r.x >= -1 && r.width > 200
            })
            await settle(page)
            assert.equal(await page.getByRole('navigation', { name: 'Investigation views' }).getByRole('button', { name: /^Report/ }).isVisible(), true)
            await shot(page, `rail-drawer-${label(combo)}`)
            await page.keyboard.press('Escape')
            await page.waitForFunction(() => document.getElementById('run-rail')?.getAttribute('data-drawer-open') === 'false')
            assert.equal(await page.getByTestId('rail-drawer-backdrop').count(), 0)

            // Keyboard-select a worker: Enter opens it in a full-width sheet without overflowing.
            const row = page.locator('main [data-wf-row]').nth(1)
            await row.focus()
            await page.keyboard.press('Enter')
            await page.waitForFunction(() => /[?&]sel=/.test(window.location.search))
            await page.locator('aside[aria-label="Inspector"][data-pane-open]').waitFor({ state: 'attached' })
            await settle(page)
            const pane = await page.locator('aside[aria-label="Inspector"]').boundingBox()
            assert.ok(pane && pane.x >= -1 && pane.x + pane.width <= combo.width + 1, `inspector sheet fits the viewport: ${JSON.stringify(pane)}`)
            await page.locator('aside[aria-label="Inspector"]').getByRole('button', { name: 'Copy worker link' }).waitFor({ state: 'visible' })
            assert.equal((await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)), true)
            await shot(page, `worker-sheet-${label(combo)}`)
          }
        } finally {
          await ctx.close()
        }
      }
    })
  }
})
