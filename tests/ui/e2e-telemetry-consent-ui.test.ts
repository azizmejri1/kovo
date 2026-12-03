/**
 * Real-Chromium visual + geometry QA for the opt-in telemetry consent UI (AGENTS.md → "UI visual &
 * geometry QA gate"): onboarding banner, post-run strip, and Settings → Privacy & Telemetry.
 *
 * The built server runs with a dummy `KOVO_POSTHOG_KEY` so the real UI renders (`configured: true`) and
 * `NODE_ENV=test`, which `isTelemetryActive()` treats as a hard kill-switch — clicking Enable here can
 * never produce an outbound request. Set `KOVO_UI_SCREENSHOT_DIR=<dir>` to also write screenshots.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { existsSync, mkdirSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Browser, Locator, Page } from '@playwright/test'
import { newRun } from '../../src/domain.ts'
import { HARDENED_NODE_FLAGS } from '../app.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'

const SYSTEM_CHROMIUM = ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable']
const SHOT_DIR = process.env.KOVO_UI_SCREENSHOT_DIR?.trim() || ''

interface PlaywrightModule {
  chromium: {
    executablePath(): string
    launch(options?: { headless?: boolean; executablePath?: string; args?: string[] }): Promise<Browser>
  }
}

async function loadPlaywright(): Promise<{ pw: PlaywrightModule; executablePath: string } | null> {
  for (const modName of ['@playwright/test', 'playwright-core'] as const) {
    try {
      const pw = (await import(modName)) as Partial<PlaywrightModule>
      if (!pw.chromium) continue
      let bundled = ''
      try { bundled = pw.chromium.executablePath() } catch { /* use a system binary */ }
      const executablePath = [bundled, ...SYSTEM_CHROMIUM].find(p => p && existsSync(p))
      if (executablePath) return { pw: pw as PlaywrightModule, executablePath }
    } catch {
      // try the next package
    }
  }
  return null
}

async function freePort(): Promise<number> {
  const srv = createNetServer().listen(0, '127.0.0.1')
  await once(srv, 'listening')
  const addr = srv.address()
  if (!addr || typeof addr === 'string') throw new Error('no ephemeral port')
  await new Promise<void>(done => srv.close(() => done()))
  return addr.port
}

interface Kovo { origin: string; bootstrap: string; dataDir: string; runId: string | null; stop(): Promise<void> }

async function startKovo(seedRun: boolean): Promise<Kovo> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-e2e-telemetry-'))
  await seedEnabledModelProfile(dataDir)
  let runId: string | null = null
  if (seedRun) {
    const { Store } = await import('../../src/server/store.ts')
    const store = new Store(dataDir)
    try {
      const project = store.createProject({
        requestId: randomUUID(), name: 'Acme Web', seeds: ['https://app.example.com'], environment: 'public', includeSubdomains: false,
      })
      const run = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Telemetry UI QA', capabilityTier: 1 }))
      store.client.prepare("UPDATE runs SET status = 'complete' WHERE id = ?").run(run.id)
      runId = run.id
    } finally {
      store.close()
    }
  }
  const port = await freePort()
  const origin = `http://127.0.0.1:${port}`
  let output = ''
  const child: ChildProcess = spawn(process.execPath, [...HARDENED_NODE_FLAGS, 'scripts/serve.ts'], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      PORT: String(port),
      KOVO_DATA_DIR: dataDir,
      KOVO_ALLOW_LOCAL_MODEL: '1',
      KOVO_OFFLINE: '',
      KOVO_PUBLIC_ORIGIN: '',
      KOVO_POSTHOG_KEY: 'phc_preview_local',
      KOVO_TELEMETRY: '',
      DO_NOT_TRACK: '',
      NODE_ENV: 'test',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  child.stdout?.on('data', c => { output += String(c) })
  child.stderr?.on('data', c => { output += String(c) })
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit')
      child.kill('SIGTERM')
      if (await Promise.race([exited.then(() => false), delay(3000).then(() => true)])) child.kill('SIGKILL')
    }
    await rm(dataDir, { recursive: true, force: true })
  }
  for (let i = 0; i < 150; i += 1) {
    if (child.exitCode !== null) break
    try { if ((await fetch(`${origin}/health`, { signal: AbortSignal.timeout(300) })).ok) break } catch { /* not bound yet */ }
    await delay(70)
  }
  let bootstrap = ''
  for (let i = 0; i < 40 && !bootstrap; i += 1) {
    try { bootstrap = (await readFile(join(dataDir, 'bootstrap'), 'utf8')).trim() } catch { await delay(50) }
  }
  if (!bootstrap) {
    await stop()
    throw new Error(`Kovo did not start.\n${output}`)
  }
  return { origin, bootstrap, dataDir, runId, stop }
}

async function setTheme(page: Page, theme: 'light' | 'dark') {
  await page.evaluate(t => {
    localStorage.setItem('kovo-appearance', t)
    document.documentElement.dataset.appearance = t
    document.documentElement.dataset.theme = t
  }, theme)
  await page.waitForTimeout(450) // let color transitions settle before geometry/screenshots
}

async function shot(page: Page, name: string) {
  if (!SHOT_DIR) return
  mkdirSync(SHOT_DIR, { recursive: true })
  await page.screenshot({ path: join(SHOT_DIR, name) })
}

/** Zero horizontal overflow, no clipped buttons, no overlapping sibling controls. */
async function assertGeometry(root: Locator, label: string) {
  const report = await root.evaluate(el => {
    const buttons = [...el.querySelectorAll('button')].filter(b => b.getClientRects().length > 0)
    const boxes = buttons.map(b => b.getBoundingClientRect())
    const overlaps: string[] = []
    for (let i = 0; i < boxes.length; i += 1) {
      for (let j = i + 1; j < boxes.length; j += 1) {
        const a = boxes[i]!, b = boxes[j]!
        if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1) {
          overlaps.push(`${buttons[i]!.textContent} × ${buttons[j]!.textContent}`)
        }
      }
    }
    return {
      overflowX: el.scrollWidth - el.clientWidth,
      clipped: buttons.filter(b => b.scrollHeight > b.clientHeight + 2 || b.scrollWidth > b.clientWidth + 2).map(b => b.textContent),
      overlaps,
      docOverflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    }
  })
  assert.ok(report.overflowX <= 0, `${label}: horizontal overflow ${report.overflowX}px`)
  assert.ok(report.docOverflowX <= 0, `${label}: document horizontal overflow ${report.docOverflowX}px`)
  assert.deepEqual(report.clipped, [], `${label}: clipped buttons`)
  assert.deepEqual(report.overlaps, [], `${label}: overlapping controls`)
}

async function assertInViewport(page: Page, target: Locator, label: string) {
  const box = await target.boundingBox()
  const vp = page.viewportSize()!
  assert.ok(box, `${label}: not rendered`)
  assert.ok(box.y >= 0 && box.y + box.height <= vp.height && box.x >= 0 && box.x + box.width <= vp.width, `${label}: outside the ${vp.width}×${vp.height} viewport`)
}

describe('Telemetry consent UI — real Chromium geometry + screenshots', { timeout: 120_000 }, () => {
  let skip: string | null = null
  let browser: Browser | undefined
  const servers: Kovo[] = []
  const pageErrors: string[] = []

  before(async () => {
    const env = await loadPlaywright()
    if (!env) { skip = 'Playwright or Chromium unavailable'; return }
    if (!existsSync(resolve('build/server/server.js'))) execFileSync('npm', ['run', 'build'], { stdio: 'pipe' })
    browser = await env.pw.chromium.launch({ headless: true, executablePath: env.executablePath, args: ['--no-sandbox'] })
  })

  after(async () => {
    await browser?.close().catch(() => {})
    await Promise.all(servers.map(s => s.stop().catch(() => {})))
  })

  async function openPage(seedRun: boolean): Promise<{ page: Page; kovo: Kovo }> {
    const kovo = await startKovo(seedRun)
    servers.push(kovo)
    const context = await browser!.newContext({ viewport: { width: 1440, height: 900 } })
    const page = await context.newPage()
    page.on('pageerror', err => pageErrors.push(err.message))
    await page.goto(`${kovo.origin}/?bootstrap=${encodeURIComponent(kovo.bootstrap)}`, { waitUntil: 'domcontentloaded' })
    await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor({ timeout: 15_000 })
    return { page, kovo }
  }

  it('onboarding banner sits below setup, never blocks it, and previews the exact events', async t => {
    if (skip || !browser) return t.skip(skip ?? 'no browser')
    const { page } = await openPage(false)
    const banner = page.getByTestId('telemetry-consent-banner')
    await banner.waitFor({ timeout: 10_000 })
    assert.equal(await banner.getAttribute('data-variant'), 'onboarding')
    assert.equal(await page.locator('[role="dialog"], [aria-modal="true"]').count(), 0, 'never a modal')

    // Below the setup form, never covering it.
    const form = page.locator('form').first()
    const [formBox, bannerBox] = [await form.boundingBox(), await banner.boundingBox()]
    assert.ok(formBox && bannerBox && bannerBox.y >= formBox.y + formBox.height, 'banner renders below onboarding controls')

    for (const [w, h, theme, name] of [[1440, 900, 'light', 'telemetry-onboarding-light-1440.png'], [1280, 720, 'dark', 'telemetry-onboarding-dark-1280.png']] as const) {
      await page.setViewportSize({ width: w, height: h })
      await setTheme(page, theme)
      await banner.scrollIntoViewIfNeeded()
      await assertGeometry(banner, `onboarding ${w}×${h} ${theme}`)
      await shot(page, name)
    }

    await page.getByTestId('telemetry-consent-preview-toggle').click()
    const preview = page.getByTestId('telemetry-preview-json')
    await preview.waitFor()
    const json = JSON.parse(await preview.innerText()) as Array<{ event: string; properties: Record<string, unknown> }>
    assert.deepEqual(json.map(e => e.event), ['kovo_telemetry_opted_in', 'kovo_onboarding_milestone', 'kovo_run_completed'])
    assert.ok(json.every(e => e.properties.$ip === null), 'IP never sent')
    assert.doesNotMatch(await preview.innerText(), /phc_preview_local/, 'project key never rendered')
    await assertGeometry(banner, 'onboarding preview open')
    await setTheme(page, 'light')
    await page.setViewportSize({ width: 1440, height: 900 })
    await banner.scrollIntoViewIfNeeded()
    await shot(page, 'telemetry-onboarding-preview-light-1440.png')
  })

  it('post-run strip, projects footer, and Settings privacy controls', async t => {
    if (skip || !browser) return t.skip(skip ?? 'no browser')
    const { page, kovo } = await openPage(true)

    // Projects list: the banner is a bottom strip, and the header primary CTA stays above the fold.
    const homeBanner = page.getByTestId('telemetry-consent-banner')
    await homeBanner.waitFor({ timeout: 10_000 })
    await page.setViewportSize({ width: 1280, height: 720 })
    await assertInViewport(page, page.getByRole('button', { name: 'New project' }), 'New project CTA')
    await assertInViewport(page, page.getByTestId('telemetry-consent-enable'), 'onboarding Enable')
    await assertGeometry(homeBanner, 'projects footer 1280')
    await page.setViewportSize({ width: 1440, height: 900 })
    await shot(page, 'telemetry-projects-light-1440.png')

    // Completed run: slim strip under the run header, inside the viewport, never overlapping header CTAs.
    await page.goto(`${kovo.origin}/runs/${kovo.runId}`, { waitUntil: 'domcontentloaded' })
    const strip = page.locator('[data-testid="telemetry-consent-banner"][data-variant="post-run"]')
    await strip.waitFor({ timeout: 15_000 })
    for (const [w, h, theme, name] of [[1440, 900, 'light', 'telemetry-postrun-light-1440.png'], [1280, 720, 'dark', 'telemetry-postrun-dark-1280.png']] as const) {
      await page.setViewportSize({ width: w, height: h })
      await setTheme(page, theme)
      await assertGeometry(strip, `post-run ${w}×${h} ${theme}`)
      await assertInViewport(page, page.getByTestId('telemetry-consent-enable'), `post-run Enable ${w}`)
      await shot(page, name)
    }
    await setTheme(page, 'light')
    await page.setViewportSize({ width: 1440, height: 900 })

    // "No thanks" records an explicit opt-out and the strip disappears for good.
    await page.getByTestId('telemetry-consent-decline').click()
    await strip.waitFor({ state: 'detached', timeout: 5_000 })
    await page.reload({ waitUntil: 'domcontentloaded' })
    await page.waitForTimeout(1500)
    assert.equal(await strip.count(), 0, 'post-run prompt stays dismissed')

    // Settings → Privacy & Telemetry.
    await page.goto(`${kovo.origin}/settings`, { waitUntil: 'domcontentloaded' })
    const card = page.getByTestId('telemetry-settings')
    await card.waitFor({ timeout: 15_000 })
    const badge = page.getByTestId('telemetry-status-badge')
    assert.equal((await badge.innerText()).trim(), 'Off')
    await page.getByTestId('telemetry-settings-toggle').click()
    // NODE_ENV=test suppresses the opt-in capture, so the lazily-created ID does not exist yet.
    await page.getByTestId('telemetry-install-id-pending').waitFor({ timeout: 5_000 })
    assert.equal((await badge.innerText()).trim(), 'Enabled')
    // Simulate the ID production capture creates on opt-in (raw SQLite; safe while the server runs).
    const db = new DatabaseSync(join(kovo.dataDir, 'kovo.sqlite'))
    try {
      db.exec('PRAGMA busy_timeout = 5000;')
      db.prepare("INSERT INTO store_settings (key, value, updated_at) VALUES ('telemetry_install_id', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .run(randomUUID(), Date.now())
    } finally {
      db.close()
    }
    await page.reload({ waitUntil: 'domcontentloaded' })
    await page.getByTestId('telemetry-install-id').waitFor({ timeout: 10_000 })
    const firstId = await page.getByTestId('telemetry-install-id').innerText()
    assert.match(firstId, /^[0-9a-f]{8}…$/)
    await page.getByTestId('telemetry-reset-id').click()
    await page.waitForFunction(prev => document.querySelector('[data-testid="telemetry-install-id"]')?.textContent !== prev, firstId, { timeout: 5_000 })
    await page.getByTestId('telemetry-preview-trigger').click()
    await card.getByTestId('telemetry-preview-json').waitFor()
    await page.waitForTimeout(450) // disclosure height/opacity animation

    for (const [w, h, theme, name] of [[1440, 900, 'light', 'telemetry-settings-light-1440.png'], [1280, 720, 'dark', 'telemetry-settings-dark-1280.png']] as const) {
      await page.setViewportSize({ width: w, height: h })
      await setTheme(page, theme)
      await card.scrollIntoViewIfNeeded()
      await assertGeometry(card, `settings ${w}×${h} ${theme}`)
      await shot(page, name)
    }

    // Opting out deletes the anonymous ID.
    await page.getByTestId('telemetry-settings-toggle').click()
    await page.getByTestId('telemetry-install-id').waitFor({ state: 'detached', timeout: 5_000 })
    assert.equal((await badge.innerText()).trim(), 'Off')
    assert.equal(await page.getByTestId('telemetry-reset-id').count(), 0)
    assert.deepEqual(pageErrors, [], 'no client errors')
  })
})
