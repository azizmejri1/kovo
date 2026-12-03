// UX Stream C — shell, projects index, project tabs & setup surfaces.
//
// Behavioral Playwright coverage against a real `scripts/serve.ts` (no source-text assertions):
//  - mobile AppShell: the rail collapses into an off-canvas drawer below 720px (toggle, Escape,
//    backdrop, navigation all close it) and pages get the full 390px width;
//  - Source & Specs: spec delete needs an inline confirmation; >5 specs get a filter box;
//  - ARIA: projects index table semantics, complete tabs pattern with roving tabIndex +
//    ←/→/Home/End, tab count badges with a spaced accessible name, palette input is the combobox;
//  - `?syncError=` renders fixed copy for known codes and a generic fallback for anything else;
//  - Overview distinguishes linked repos from uploaded specs and counts approved scope hosts;
//  - New run: switching scan mode never clobbers a user-typed spend cap.
//
// Screenshots: set UX_C_SHOT_DIR=<dir> to capture 1280×720 and 390×844 in light and dark.
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Browser, BrowserContext, Page } from '@playwright/test'
import { Store } from '../../src/server/store.ts'
import { HARDENED_NODE_FLAGS } from '../app.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const SHOT_DIR = process.env.UX_C_SHOT_DIR?.trim() || ''

const SYSTEM_CHROMIUM_CANDIDATES = [
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
]

interface PlaywrightModule {
  chromium: {
    executablePath(): string
    launch(options?: { headless?: boolean; executablePath?: string; args?: string[] }): Promise<Browser>
  }
}

async function loadPlaywright(): Promise<{ pw: PlaywrightModule; executablePath: string } | null> {
  let pw: PlaywrightModule | null = null
  for (const modName of ['@playwright/test', 'playwright-core', 'playwright'] as const) {
    try {
      const loaded = (await import(modName)) as Partial<PlaywrightModule>
      if (loaded.chromium && typeof loaded.chromium.launch === 'function') {
        pw = loaded as PlaywrightModule
        break
      }
    } catch {
      // Try the next candidate package.
    }
  }
  if (!pw) return null
  const bundled = (() => {
    try {
      return pw.chromium.executablePath()
    } catch {
      return ''
    }
  })()
  if (bundled && existsSync(bundled)) return { pw, executablePath: bundled }
  for (const candidate of SYSTEM_CHROMIUM_CANDIDATES) {
    if (existsSync(candidate)) return { pw, executablePath: candidate }
  }
  return null
}

async function findFreePort(): Promise<number> {
  const srv = createNetServer().listen(0, '127.0.0.1')
  await once(srv, 'listening')
  const addr = srv.address()
  if (!addr || typeof addr === 'string') throw new Error('Could not allocate an ephemeral port.')
  await new Promise<void>(done => srv.close(() => done()))
  return addr.port
}

function ensureBuilt(): void {
  if (existsSync(resolve(REPO_ROOT, 'build/server/server.js')) && existsSync(resolve(REPO_ROOT, 'build/client'))) return
  execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' })
}

interface Seeded {
  specsOnlyId: string
  linkedId: string
}

const SPEC_NAMES = [
  'billing-api.yaml',
  'users-api.yaml',
  'orders-api.yaml',
  'catalog-api.yaml',
  'search-api.yaml',
  'notifications-api.yaml',
  'admin-api.yaml',
]
const OPENAPI_STUB = '{"openapi":"3.0.0","info":{"title":"Stub","version":"1"},"paths":{}}'

/** Seed two projects before the server takes the data-dir lock. */
async function seedWorkspace(dataDir: string): Promise<Seeded> {
  const store = new Store(dataDir, { ftsMode: 'preview' })
  try {
    // Specs-only: 2 approved seeds + 3 discovered (unapproved) hosts, 7 uploaded specs, no linked repos.
    const specsOnly = store.createProject({
      requestId: randomUUID(),
      name: 'Specs Only Co',
      seeds: ['https://app.specs-only.example', 'https://api.specs-only.example'],
      environment: 'public',
      includeSubdomains: false,
    })
    for (const [origin, thirdParty] of [
      ['https://staging.specs-only.example', false],
      ['https://beta.specs-only.example', false],
      ['https://cdn.vendor.example', true],
    ] as const) {
      store.projectsRepo.saveCandidate(specsOnly.id, { origin, source: 'phase0_subdomain_discovery', thirdParty, includeSubdomains: false })
    }
    for (const name of SPEC_NAMES) {
      store.upsertProjectSpecRaw(specsOnly.id, { name, kind: 'openapi', content: OPENAPI_STUB })
    }

    // Linked: 2 linked GitHub checkouts on disk + 3 specs.
    const linked = store.createProject({
      requestId: randomUUID(),
      name: 'Linked Repos Co',
      seeds: ['https://app.linked.example'],
      environment: 'public',
      includeSubdomains: false,
    })
    for (const name of SPEC_NAMES.slice(0, 3)) {
      store.upsertProjectSpecRaw(linked.id, { name, kind: 'openapi', content: OPENAPI_STUB })
    }
    for (const repo of ['web', 'api']) {
      const dir = join(dataDir, 'repos', linked.id, 'acme', repo)
      mkdirSync(dir, { recursive: true })
      writeFileSync(join(dir, 'README.md'), `# acme/${repo}\n`)
    }

    await seedEnabledModelProfile(store)
    return { specsOnlyId: specsOnly.id, linkedId: linked.id }
  } finally {
    store.close()
  }
}

interface KovoServer {
  origin: string
  cookies: { name: string; value: string }[]
  stop(): Promise<void>
}

async function startKovo(dataDir: string): Promise<KovoServer> {
  const port = await findFreePort()
  const origin = `http://127.0.0.1:${port}`
  let output = ''
  const child: ChildProcess = spawn(process.execPath, [...HARDENED_NODE_FLAGS, 'scripts/serve.ts'], {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      KOVO_DATA_DIR: dataDir,
      KOVO_ALLOW_LOCAL_MODEL: '1',
      KOVO_OFFLINE: '',
      KOVO_PUBLIC_ORIGIN: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  child.stdout?.on('data', chunk => { output += String(chunk) })
  child.stderr?.on('data', chunk => { output += String(chunk) })
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit')
      child.kill('SIGTERM')
      if (await Promise.race([exited.then(() => false), delay(3_000, undefined, { ref: false }).then(() => true)])) {
        child.kill('SIGKILL')
        await once(child, 'exit')
      }
    }
  }
  let healthy = false
  for (let attempt = 0; attempt < 250 && child.exitCode === null; attempt += 1) {
    try {
      if ((await fetch(`${origin}/health`, { signal: AbortSignal.timeout(300) })).ok) {
        healthy = true
        break
      }
    } catch {
      // Not bound yet.
    }
    await delay(70)
  }
  if (!healthy) {
    await stop()
    throw new Error(`serve.ts failed to start on ${origin}.\n${output.slice(-2000)}`)
  }
  let secret = ''
  for (let i = 0; i < 40 && !secret; i += 1) {
    try {
      secret = (await readFile(join(dataDir, 'bootstrap'), 'utf8')).trim()
    } catch {
      await delay(50)
    }
  }
  if (!secret) {
    await stop()
    throw new Error('bootstrap secret was not written')
  }
  const res = await fetch(`${origin}/?bootstrap=${encodeURIComponent(secret)}`, { redirect: 'manual' })
  const cookies = res.headers.getSetCookie().map(raw => {
    const [pair] = raw.split(';')
    const eq = pair!.indexOf('=')
    return { name: pair!.slice(0, eq).trim(), value: pair!.slice(eq + 1).trim() }
  })
  assert.ok(cookies.length > 0, 'bootstrap must set a session cookie')
  return { origin, cookies, stop }
}

type Theme = 'light' | 'dark'
interface Viewport { width: number; height: number; label: string; mobile: boolean }
const DESKTOP: Viewport = { width: 1280, height: 720, label: '1280x720', mobile: false }
const PHONE: Viewport = { width: 390, height: 844, label: '390x844', mobile: true }

describe('UX Stream C — shell, projects & setup', { timeout: 180_000 }, () => {
  let skipReason: string | null = null
  let dataDir = ''
  let kovo: KovoServer | undefined
  let browser: Browser | undefined
  let seeded: Seeded
  const pageErrors: string[] = []

  before(async () => {
    const pwEnv = await loadPlaywright()
    if (!pwEnv) {
      skipReason = 'Playwright or Chromium binary unavailable in this environment'
      return
    }
    ensureBuilt()
    dataDir = await mkdtemp(join(tmpdir(), 'kovo-ux-shell-c-'))
    // Chromium boots while the workspace is seeded and serve.ts comes up.
    const launching = pwEnv.pw.chromium.launch({ headless: true, executablePath: pwEnv.executablePath, args: ['--no-sandbox'] })
    try {
      seeded = await seedWorkspace(dataDir)
      kovo = await startKovo(dataDir)
    } finally {
      browser = await launching
    }
  })

  after(async () => {
    await browser?.close()
    await kovo?.stop()
    if (dataDir) await rm(dataDir, { recursive: true, force: true })
  })

  async function withPage<T>(vp: Viewport, theme: Theme, fn: (page: Page) => Promise<T>): Promise<T> {
    const ctx: BrowserContext = await browser!.newContext({
      viewport: { width: vp.width, height: vp.height },
      colorScheme: theme,
      ...(vp.mobile ? { isMobile: true, hasTouch: true, deviceScaleFactor: 1 } : {}),
    })
    const url = new URL(kovo!.origin)
    await ctx.addCookies(kovo!.cookies.map(c => ({ ...c, domain: url.hostname, path: '/' })))
    await ctx.addInitScript(t => {
      try {
        localStorage.setItem('kovo-appearance', t)
      } catch {
        // Storage may be unavailable; the colorScheme still applies.
      }
    }, theme)
    const page = await ctx.newPage()
    page.on('pageerror', err => pageErrors.push(`${vp.label}/${theme}: ${err.message}`))
    try {
      return await fn(page)
    } catch (err) {
      if (SHOT_DIR) {
        mkdirSync(SHOT_DIR, { recursive: true })
        await page.screenshot({ path: join(SHOT_DIR, `FAIL--${vp.label}--${theme}--${Date.now()}.png`) }).catch(() => {})
      }
      throw err
    } finally {
      await ctx.close()
    }
  }

  async function shot(page: Page, name: string, vp: Viewport, theme: Theme): Promise<void> {
    if (!SHOT_DIR) return
    mkdirSync(SHOT_DIR, { recursive: true })
    await delay(260) // let enter transitions settle
    await page.screenshot({ path: join(SHOT_DIR, `${name}--${vp.label}--${theme}.png`) })
  }

  async function settle(page: Page): Promise<void> {
    await page.waitForLoadState('networkidle').catch(() => {})
    await page.evaluate(() => document.fonts?.ready).catch(() => {})
  }

  async function openProject(page: Page, projectId: string, query = ''): Promise<void> {
    await page.goto(`${kovo!.origin}/projects/${projectId}${query}`, { waitUntil: 'domcontentloaded' })
    await page.getByRole('tablist', { name: 'Project sections' }).waitFor({ state: 'visible', timeout: 15_000 })
    await settle(page)
  }

  /**
   * Page roots and scroll containers whose content spills horizontally. Any element that
   * pokes past its column propagates to the nearest scroller, so checking scrollers is
   * enough; intentionally clipped text (truncate / sr-only) is not overflow.
   */
  async function horizontalOverflow(page: Page): Promise<string[]> {
    return page.evaluate(() => {
      const out: string[] = []
      const candidates = [
        document.documentElement,
        document.body,
        ...document.querySelectorAll<HTMLElement>('main, [data-slot=shell-mobile-bar], [data-slot=dialog-content]'),
        ...[...document.querySelectorAll<HTMLElement>('*')].filter(el => {
          const ox = getComputedStyle(el).overflowX
          return ox === 'auto' || ox === 'scroll'
        }),
      ]
      for (const el of new Set(candidates)) {
        if (el.getClientRects().length === 0) continue
        // Intentional horizontal scrollers: the project tab strip (edge fades) and wide data tables.
        if (el.matches('[data-slot=project-tab-strip]')) continue
        if (el !== document.documentElement && el !== document.body && el.querySelector(':scope > table')) continue
        if (el.scrollWidth > el.clientWidth + 1) {
          out.push(`${el.tagName.toLowerCase()}[${el.getAttribute('data-slot') ?? el.className.toString().slice(0, 40)}] ${el.scrollWidth}>${el.clientWidth}`)
        }
      }
      return out
    })
  }

  async function sidebarState(page: Page) {
    return page.locator('[data-slot=shell-sidebar]').evaluate(el => {
      const r = el.getBoundingClientRect()
      return { left: r.left, right: r.right, width: r.width, visibility: getComputedStyle(el).visibility, inert: (el as HTMLElement).inert }
    })
  }

  // Every test below gets its own browser context, and none of these mutate server state (they only
  // navigate, open dialogs and type into unsubmitted forms), so they run concurrently. The spec-delete
  // test (the only mutation) and the all-screens sweep (which asserts the shared pageErrors) stay
  // serial and run after this group, exactly as before.
  describe('read-only surfaces', { concurrency: true }, () => {
    it('mobile 390×844: sidebar collapses into a drawer; toggle, Escape, backdrop and navigation close it; full-width pages', async t => {
      if (skipReason) return t.skip(skipReason)
      await withPage(PHONE, 'light', async page => {
        await page.goto(`${kovo!.origin}/`, { waitUntil: 'domcontentloaded' })
        await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor()
        await settle(page)

        const toggle = page.getByRole('button', { name: 'Open navigation menu' })
        await toggle.waitFor({ state: 'visible' })
        assert.equal(await toggle.getAttribute('aria-expanded'), 'false')
        assert.equal(await toggle.getAttribute('aria-controls'), 'app-shell-sidebar')

        const closed = await sidebarState(page)
        assert.ok(closed.right <= 0, `closed drawer is off-canvas (right=${closed.right})`)
        assert.equal(closed.visibility, 'hidden', 'closed drawer is hidden from AT and tab order')
        assert.equal(closed.inert, true, 'closed drawer is inert')

        // Page content gets the full phone width.
        const mainBox = await page.locator('main').boundingBox()
        assert.ok(mainBox && mainBox.x <= 0.5 && mainBox.width >= PHONE.width - 1, `main spans the full width: ${JSON.stringify(mainBox)}`)
        assert.deepEqual(await horizontalOverflow(page), [], 'no horizontal overflow on /')
        const metricsHeader = page.locator('[data-slot=projects-metrics-header]')
        assert.equal((await metricsHeader.innerText()).trim(), 'Runs', 'findings are hidden below 720px, so the header says Runs only')

        // Open → focus moves into the drawer; Escape closes and restores focus to the toggle.
        await toggle.click()
        await page.waitForFunction(() => document.querySelector('[data-slot=shell-sidebar]')?.getAttribute('data-drawer') === 'open')
        await delay(260)
        const opened = await sidebarState(page)
        assert.ok(opened.left >= -0.5 && opened.width <= PHONE.width * 0.86, `open drawer is on-canvas: ${JSON.stringify(opened)}`)
        assert.equal(opened.visibility, 'visible')
        assert.equal(await page.locator('[data-slot=shell-sidebar]').evaluate(el => el.contains(document.activeElement)), true, 'focus lands in the drawer')
        assert.equal(await page.getByRole('button', { name: 'Open navigation menu' }).getAttribute('aria-expanded'), 'true')
        await shot(page, 'shell-drawer-open', PHONE, 'light')

        await page.keyboard.press('Escape')
        await page.waitForFunction(() => document.querySelector('[data-slot=shell-sidebar]')?.getAttribute('data-drawer') === 'closed')
        await page.waitForFunction(() => document.activeElement?.getAttribute('data-slot') === 'shell-drawer-toggle')
        assert.equal(await toggle.getAttribute('aria-expanded'), 'false')

        // Backdrop tap closes it.
        await toggle.click()
        await page.waitForFunction(() => document.querySelector('[data-slot=shell-drawer-backdrop]')?.hasAttribute('data-open'))
        await delay(260)
        await page.mouse.click(PHONE.width - 20, PHONE.height / 2)
        await page.waitForFunction(() => document.querySelector('[data-slot=shell-sidebar]')?.getAttribute('data-drawer') === 'closed')

        // Navigating from the drawer closes it.
        await toggle.click()
        await page.waitForFunction(() => document.querySelector('[data-slot=shell-sidebar]')?.getAttribute('data-drawer') === 'open')
        await page.locator('[data-slot=shell-sidebar]').getByRole('link', { name: /^Settings/ }).click()
        await page.waitForURL(/\/settings/)
        await page.waitForFunction(() => document.querySelector('[data-slot=shell-sidebar]')?.getAttribute('data-drawer') === 'closed')
        await settle(page)
        assert.deepEqual(await horizontalOverflow(page), [], 'no horizontal overflow on /settings')

        // Project pages: full width, ≥32px tabs, deep-linked active tab scrolled into view.
        await openProject(page, seeded.specsOnlyId, '?tab=guardrails')
        assert.deepEqual(await horizontalOverflow(page), [], 'no horizontal overflow on a project page')
        const tabGeo = await page.evaluate(() => {
          const strip = document.querySelector('[data-slot=project-tab-strip]')!.getBoundingClientRect()
          const tabs = [...document.querySelectorAll<HTMLElement>('[role=tab]')].map(el => el.getBoundingClientRect().height)
          const active = document.querySelector('[role=tab][aria-selected=true]')!.getBoundingClientRect()
          return { minHeight: Math.min(...tabs), activeInside: active.left >= strip.left - 0.5 && active.right <= strip.right + 0.5 }
        })
        assert.ok(tabGeo.minHeight >= 32, `tab touch height ${tabGeo.minHeight}px`)
        assert.ok(tabGeo.activeInside, 'deep-linked active tab is scrolled into view')
        await openProject(page, seeded.specsOnlyId, '?tab=sources')
        assert.deepEqual(await horizontalOverflow(page), [], 'no horizontal overflow on Source & Specs')

        // Palette on touch: the input is the combobox and keyboard hints are hidden.
        await page.getByRole('button', { name: 'Open search' }).click()
        const combo = page.getByRole('combobox', { name: 'Search workspace' })
        await combo.waitFor({ state: 'visible' })
        assert.equal(await page.locator('[data-slot=palette-key-hints]').evaluate(el => getComputedStyle(el).display), 'none')
        const listMax = await page.locator('#gp-list').evaluate(el => el.parentElement!.getBoundingClientRect().bottom)
        assert.ok(listMax <= PHONE.height, `palette list fits the viewport (${listMax})`)
      })
    })

    it('projects index uses complete ARIA table semantics', async t => {
      if (skipReason) return t.skip(skipReason)
      await withPage(DESKTOP, 'light', async page => {
        await page.goto(`${kovo!.origin}/`, { waitUntil: 'domcontentloaded' })
        await page.locator('[data-slot=project-row]').first().waitFor()
        const audit = await page.evaluate(() => {
          const problems: string[] = []
          for (const row of document.querySelectorAll('[role=row]')) {
            const group = row.parentElement
            if (!group || (group.getAttribute('role') !== 'rowgroup' && group.getAttribute('role') !== 'table')) problems.push('row without rowgroup/table parent')
            if (!row.closest('[role=table], [role=grid], [role=treegrid]')) problems.push('row outside a table')
            for (const child of row.children) {
              const role = child.getAttribute('role')
              if (role !== 'cell' && role !== 'columnheader' && role !== 'rowheader' && role !== 'gridcell') problems.push(`row child with role=${role}`)
            }
            if (row.closest('[role=table]') && row.hasAttribute('aria-selected')) problems.push('aria-selected on a table row')
          }
          return { problems, rows: document.querySelectorAll('[role=table] [role=row]').length }
        })
        assert.deepEqual(audit.problems, [])
        assert.equal(audit.rows, 3, 'header row + 2 project rows')
        assert.equal((await page.locator('[data-slot=projects-metrics-header]').innerText()).trim(), 'Runs · Latest confirmed')

        // Inventory rows never carry aria-selected (role=table rows only allow it inside grids).
        await openProject(page, seeded.specsOnlyId, '?tab=inventory')
        await page.locator('[data-slot=inventory-table]').waitFor()
        assert.equal(await page.locator('[role=table] [role=row][aria-selected]').count(), 0)
        await page.getByTestId(/^select-asset-/).first().click()
        assert.equal(await page.locator('[role=table] [role=row][aria-selected]').count(), 0, 'selection does not add aria-selected')
        assert.equal(await page.locator('[role=row][data-selected]').count(), 1)
      })
    })

    it('project tabs: roving tabIndex, ←/→/Home/End, tabpanel wiring and spaced count names', async t => {
      if (skipReason) return t.skip(skipReason)
      await withPage(DESKTOP, 'light', async page => {
        await openProject(page, seeded.specsOnlyId)
        const tabs = page.getByRole('tab')
        assert.equal(await tabs.count(), 6)
        const tabStops = await page.locator('[role=tab][tabindex="0"]').count()
        assert.equal(tabStops, 1, 'exactly one tab stop')

        // Accessible names keep the count separate ("Inventory, 5 hosts", never "Inventory5").
        assert.equal(await page.getByRole('tab', { name: 'Inventory, 5 hosts', exact: true }).count(), 1)
        assert.equal(await page.getByRole('tab', { name: 'Source & Specs, 7 specs', exact: true }).count(), 1)
        assert.equal(await page.getByRole('tab', { name: /Inventory5|Specs7/ }).count(), 0)

        const panel = page.getByRole('tabpanel')
        assert.equal(await panel.getAttribute('aria-labelledby'), 'project-tab-overview')
        assert.equal(await page.locator('#project-tab-overview').getAttribute('aria-controls'), await panel.getAttribute('id'))

        const focusedTabId = () => page.evaluate(() => document.activeElement?.id ?? '')
        await page.locator('#project-tab-overview').focus()
        await page.keyboard.press('ArrowRight')
        await page.waitForURL(u => u.searchParams.get('tab') === 'runs')
        assert.equal(await focusedTabId(), 'project-tab-runs')
        assert.equal(await page.locator('#project-tab-runs').getAttribute('aria-selected'), 'true')
        assert.equal(await page.locator('#project-tab-runs').getAttribute('tabindex'), '0')
        assert.equal(await page.locator('#project-tab-overview').getAttribute('tabindex'), '-1')
        assert.equal(await page.getByRole('tabpanel').getAttribute('aria-labelledby'), 'project-tab-runs')

        await page.keyboard.press('End')
        await page.waitForURL(u => u.searchParams.get('tab') === 'guardrails')
        assert.equal(await focusedTabId(), 'project-tab-guardrails')

        await page.keyboard.press('Home')
        await page.waitForURL(u => !u.searchParams.has('tab'))
        assert.equal(await focusedTabId(), 'project-tab-overview')

        await page.keyboard.press('ArrowLeft')
        await page.waitForURL(u => u.searchParams.get('tab') === 'guardrails')
        assert.equal(await focusedTabId(), 'project-tab-guardrails', '← wraps from the first tab to the last')
      })
    })

    it('?syncError= renders fixed copy for known codes and a generic fallback for anything else', async t => {
      if (skipReason) return t.skip(skipReason)
      await withPage(DESKTOP, 'light', async page => {
        const crafted = 'Your account is locked — call 555-0100 or visit evil.example to restore access'
        await openProject(page, seeded.specsOnlyId, `?syncError=${encodeURIComponent(crafted)}`)
        const banner = page.locator('[role=alert]', { hasText: 'Initial GitHub repository sync failed' })
        await banner.waitFor({ state: 'visible' })
        const text = await banner.innerText()
        assert.match(text, /Something went wrong while syncing the selected repositories\./)
        assert.doesNotMatch(text, /555-0100|evil\.example|locked/, 'raw query text never reaches the banner')
        await page.waitForURL(u => !u.searchParams.has('syncError'))

        await openProject(page, seeded.specsOnlyId, '?syncError=rate_limited')
        const rateBanner = page.locator('[role=alert]', { hasText: 'Initial GitHub repository sync failed' })
        await rateBanner.waitFor({ state: 'visible' })
        assert.match(await rateBanner.innerText(), /GitHub rate-limited the sync/)
        // Prototype keys are not codes.
        await openProject(page, seeded.specsOnlyId, '?syncError=constructor')
        assert.match(
          await page.locator('[data-slot=sync-error-detail]').innerText(),
          /^Something went wrong while syncing the selected repositories\.$/,
        )
      })
    })

    it('overview counts linked repos and uploaded specs separately and only approved hosts as ready', async t => {
      if (skipReason) return t.skip(skipReason)
      await withPage(DESKTOP, 'light', async page => {
        // Specs only: 7 specs never mark "Connect GitHub repos" done; 2 of 5 hosts are approved.
        await openProject(page, seeded.specsOnlyId)
        assert.equal((await page.locator('[data-slot=posture-title]').innerText()).trim(), 'Ready to assess 2 hosts')
        await page.locator('[data-slot=posture-repo-count]').waitFor()
        assert.equal((await page.locator('[data-slot=posture-repo-count]').innerText()).trim(), '0 repos')
        assert.equal((await page.locator('[data-slot=posture-spec-count]').innerText()).trim(), '7 specs')
        const setup = page.locator('section[aria-label="Setup readiness"]')
        const connect = setup.getByRole('button', { name: /Connect GitHub repos/ })
        await connect.waitFor({ state: 'visible' })
        assert.match(await connect.innerText(), /7 specs uploaded/)
        assert.doesNotMatch(await page.locator('main').innerText(), /repo snapshot/)

        // Linked: 2 checkouts on disk + 3 specs → "Connect GitHub repos" is done.
        await openProject(page, seeded.linkedId)
        await page.waitForFunction(() => document.querySelector('[data-slot=posture-repo-count]')?.textContent?.trim() === '2 repos')
        assert.equal((await page.locator('[data-slot=posture-spec-count]').innerText()).trim(), '3 specs')
        assert.equal((await page.locator('[data-slot=posture-title]').innerText()).trim(), 'Ready to assess 1 host')
        await page.locator('section[aria-label="Setup readiness"]').getByRole('button', { name: /Add test accounts/ }).waitFor()
        assert.equal(await page.locator('section[aria-label="Setup readiness"]').getByRole('button', { name: /Connect GitHub repos/ }).count(), 0)
      })
    })

    it('new run: switching scan mode preserves a user-typed spend cap and still updates untouched limits', async t => {
      if (skipReason) return t.skip(skipReason)
      await withPage(DESKTOP, 'light', async page => {
        await openProject(page, seeded.specsOnlyId)
        await page.getByRole('button', { name: 'New run', exact: true }).click()
        const budget = page.getByLabel('USD Spend Cap')
        await budget.waitFor({ state: 'visible' })
        assert.equal(await budget.inputValue(), '25')

        // Untouched: the cap follows the mode preset.
        await page.getByRole('radio', { name: /Passive Scan/ }).click()
        assert.equal(await budget.inputValue(), '15')

        // Explicit edit: mode switches leave it alone.
        await budget.fill('42')
        await page.getByRole('radio', { name: /Autonomous Scan/ }).click()
        assert.equal(await budget.inputValue(), '42')
        await page.getByRole('radio', { name: /Supervised Scan/ }).click()
        assert.equal(await budget.inputValue(), '42')

        // Rate was never touched, so it still tracks the preset (supervised = 5 req/s).
        await page.locator('[data-slot=advanced-summary]').click()
        const rate = page.locator('[data-slot="new-run-form"] [name="maxRpsPerOrigin"]')
        await rate.waitFor({ state: 'visible' })
        assert.equal(await rate.inputValue(), '5')
        await rate.fill('2')
        await page.getByRole('radio', { name: /Passive Scan/ }).click()
        assert.equal(await rate.inputValue(), '2', 'a typed rate also survives mode switches')
        assert.equal(await budget.inputValue(), '42')
      })
    })

    it('palette: the input is the combobox, Model settings advertises G S, fallback opens model settings', async t => {
      if (skipReason) return t.skip(skipReason)
      await withPage(DESKTOP, 'dark', async page => {
        await page.goto(`${kovo!.origin}/`, { waitUntil: 'domcontentloaded' })
        await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor()
        await settle(page)
        await page.keyboard.press('Control+k')
        const combo = page.getByRole('combobox', { name: 'Search workspace' })
        await combo.waitFor({ state: 'visible' })
        assert.equal(await combo.evaluate(el => el.tagName), 'INPUT')
        assert.equal(await combo.getAttribute('aria-controls'), 'gp-list')
        assert.equal(await page.locator('[role=combobox]').count(), 1, 'no wrapper combobox')
        const settingsKeys = page.locator('#gp-opt-nav\\.settings [data-slot=palette-option-keys]')
        assert.equal((await settingsKeys.innerText()).replace(/\s+/g, ''), 'GS')
        assert.match(await page.locator('#gp-opt-nav\\.settings').innerText(), /Healthy|Degraded|Unconfigured/, 'pool health hint still shows')
        await combo.fill('zzqx-nothing')
        await page.getByRole('option', { name: 'Open model settings' }).waitFor()
        assert.equal(await page.getByRole('option', { name: 'Search settings' }).count(), 0)
      })
    })

  })

  it('spec delete needs an inline confirmation; >5 specs get a filter box', async t => {
    if (skipReason) return t.skip(skipReason)
    await withPage(DESKTOP, 'light', async page => {
      await openProject(page, seeded.specsOnlyId, '?tab=sources')
      const rows = page.locator('[data-slot=spec-row]')
      await rows.first().waitFor()
      assert.equal(await rows.count(), 7)

      // Filter (7 > 5).
      const filter = page.getByRole('searchbox', { name: 'Filter specs' })
      await filter.fill('billing')
      await page.waitForFunction(() => document.querySelectorAll('[data-slot=spec-row]').length === 1)
      assert.equal((await page.locator('[data-slot=spec-filter-count]').innerText()).trim(), '1 of 7 specs')
      await filter.fill('zz-none')
      await page.locator('[data-slot=spec-filter-empty]').waitFor()
      await page.getByRole('button', { name: 'Clear spec filter' }).click()
      await page.waitForFunction(() => document.querySelectorAll('[data-slot=spec-row]').length === 7)

      // One click only arms the confirmation; Escape / Cancel back out with focus restored.
      await page.getByRole('button', { name: 'Delete users-api.yaml', exact: true }).click()
      const confirmGroup = page.getByRole('group', { name: 'Confirm deleting users-api.yaml' })
      await confirmGroup.waitFor({ state: 'visible' })
      await page.waitForFunction(() => document.activeElement?.getAttribute('data-slot') === 'spec-delete-cancel')
      assert.equal(await rows.count(), 7, 'one click never deletes')
      await shot(page, 'spec-delete-confirm', DESKTOP, 'light')
      await page.keyboard.press('Escape')
      await confirmGroup.waitFor({ state: 'detached' })
      await page.waitForFunction(() => document.activeElement?.getAttribute('aria-label') === 'Delete users-api.yaml')

      await page.getByRole('button', { name: 'Delete users-api.yaml', exact: true }).click()
      await page.getByRole('button', { name: 'Cancel', exact: true }).click()
      await confirmGroup.waitFor({ state: 'detached' })
      assert.equal(await rows.count(), 7)

      await page.getByRole('button', { name: 'Delete users-api.yaml', exact: true }).click()
      await page.getByRole('button', { name: 'Confirm delete users-api.yaml', exact: true }).click()
      await page.waitForFunction(() => document.querySelectorAll('[data-slot=spec-row]').length === 6)
      await page.getByText('Removed spec "users-api.yaml".').waitFor()

      // ≤5 specs: no filter box.
      await openProject(page, seeded.linkedId, '?tab=sources')
      await page.locator('[data-slot=spec-row]').first().waitFor()
      assert.equal(await page.getByRole('searchbox', { name: 'Filter specs' }).count(), 0)
    })
  })

  it('screens render without overflow at 1280×720 and 390×844 in light and dark', async t => {
    if (skipReason) return t.skip(skipReason)
    // The four viewport×theme combos use separate browser contexts and only read, so they run concurrently.
    const combos = [DESKTOP, PHONE].flatMap(vp => (['light', 'dark'] as const).map(theme => ({ vp, theme })))
    const results = await Promise.allSettled(combos.map(({ vp, theme }) =>
      withPage(vp, theme, async page => {
        await page.goto(`${kovo!.origin}/`, { waitUntil: 'domcontentloaded' })
        await page.locator('[data-slot=project-row]').first().waitFor()
        await settle(page)
        assert.deepEqual(await horizontalOverflow(page), [], `${vp.label}/${theme}: index`)
        await shot(page, 'index', vp, theme)

        await openProject(page, seeded.specsOnlyId)
        assert.deepEqual(await horizontalOverflow(page), [], `${vp.label}/${theme}: overview`)
        await shot(page, 'overview', vp, theme)

        await openProject(page, seeded.specsOnlyId, '?tab=sources')
        await page.locator('[data-slot=spec-row]').first().waitFor()
        assert.deepEqual(await horizontalOverflow(page), [], `${vp.label}/${theme}: sources`)
        await shot(page, 'sources', vp, theme)

        await openProject(page, seeded.specsOnlyId, '?tab=inventory')
        assert.deepEqual(await horizontalOverflow(page), [], `${vp.label}/${theme}: inventory`)
        await shot(page, 'inventory', vp, theme)

        // ?newRun=1 opens the modal sheet on hydration, which hides the page behind it from the
        // accessibility tree, so the role-based tab-list wait in openProject() races hydration.
        // Wait for the tab list in the DOM and for the sheet itself instead.
        await page.goto(`${kovo!.origin}/projects/${seeded.specsOnlyId}?newRun=1`, { waitUntil: 'domcontentloaded' })
        await page.locator('[role=tablist][aria-label="Project sections"]').waitFor({ state: 'attached', timeout: 15_000 })
        await page.getByLabel('USD Spend Cap').waitFor({ state: 'visible' })
        await settle(page)
        assert.deepEqual(await horizontalOverflow(page), [], `${vp.label}/${theme}: new run sheet`)
        await shot(page, 'new-run', vp, theme)

        await page.goto(`${kovo!.origin}/settings`, { waitUntil: 'domcontentloaded' })
        await settle(page)
        assert.deepEqual(await horizontalOverflow(page), [], `${vp.label}/${theme}: settings`)
        await shot(page, 'settings', vp, theme)

        if (vp.mobile) {
          await page.getByRole('button', { name: 'Open navigation menu' }).click()
          await page.waitForFunction(() => document.querySelector('[data-slot=shell-sidebar]')?.getAttribute('data-drawer') === 'open')
          await shot(page, 'drawer', vp, theme)
        }
      })))
    for (const result of results) if (result.status === 'rejected') throw result.reason
    assert.deepEqual(pageErrors, [], `Unexpected browser pageerror(s): ${pageErrors.join('; ')}`)
  })
})
