/**
 * UX stream A: self-hosted fonts, airtight modal focus trap, hydration-stable formatting.
 *
 * Behavioral only: inspects the built client bundle, the served responses, the live DOM in
 * headless Chromium against a real `scripts/serve.ts`, and formatter output in a foreign locale.
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync, spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { promisify } from 'node:util'
import { after, before, describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Browser, Page } from '@playwright/test'
import { HARDENED_NODE_FLAGS } from '../app.ts'

const CLIENT_ASSETS = resolve('build/client/assets')
const SYSTEM_CHROMIUM = ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable']

function ensureBuilt(): void {
  if (existsSync(resolve('build/server/server.js')) && existsSync(CLIENT_ASSETS)) return
  execFileSync('npm', ['run', 'build'], { stdio: 'pipe' })
}

async function launchChromium(): Promise<Browser | null> {
  let chromium: { executablePath(): string; launch(o: object): Promise<Browser> } | undefined
  for (const mod of ['@playwright/test', 'playwright-core']) {
    try {
      chromium = ((await import(mod)) as { chromium?: typeof chromium }).chromium
      if (chromium) break
    } catch { /* next candidate */ }
  }
  if (!chromium) return null
  let executablePath = ''
  try { executablePath = chromium.executablePath() } catch { /* not downloaded */ }
  if (!executablePath || !existsSync(executablePath)) executablePath = SYSTEM_CHROMIUM.find(p => existsSync(p)) ?? ''
  if (!executablePath) return null
  return chromium.launch({ headless: true, executablePath, args: ['--no-sandbox'] })
}

interface Kovo { origin: string; secret: string; stop(): Promise<void> }

async function startKovo(): Promise<Kovo> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-ux-a-'))
  const probe = createServer().listen(0, '127.0.0.1')
  await once(probe, 'listening')
  const port = (probe.address() as { port: number }).port
  await new Promise<void>(done => probe.close(() => done()))
  const origin = `http://127.0.0.1:${port}`
  let output = ''
  const child: ChildProcess = spawn(process.execPath, [...HARDENED_NODE_FLAGS, 'scripts/serve.ts'], {
    env: { ...process.env, PORT: String(port), KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  child.stdout?.on('data', c => { output += String(c) })
  child.stderr?.on('data', c => { output += String(c) })
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit')
      child.kill('SIGTERM')
      if (await Promise.race([exited.then(() => false), delay(3_000, undefined, { ref: false }).then(() => true)])) child.kill('SIGKILL')
    }
    await rm(dataDir, { recursive: true, force: true })
  }
  for (let i = 0; i < 150 && child.exitCode === null; i++) {
    try { if ((await fetch(`${origin}/health`, { signal: AbortSignal.timeout(300) })).ok) break } catch { /* not bound yet */ }
    await delay(70)
  }
  let secret = ''
  for (let i = 0; i < 40 && !secret; i++) {
    try { secret = (await readFile(join(dataDir, 'bootstrap'), 'utf8')).trim() } catch { await delay(50) }
  }
  if (!secret) {
    await stop()
    throw new Error(`scripts/serve.ts did not start.\n${output}`)
  }
  return { origin, secret, stop }
}

/** Where focus sits relative to the open dialog popup, read synchronously (no rAF grace period). */
function focusReport(page: Page) {
  return page.evaluate(() => {
    const active = document.activeElement
    const popup = document.querySelector('[data-slot=dialog-content]')
    const label = active ? `${active.tagName.toLowerCase()} ${(active.getAttribute('aria-label') ?? active.textContent ?? '').trim().slice(0, 40)}` : 'none'
    return { inside: !!popup && !!active && popup.contains(active), label }
  })
}

/** Press Tab `n` times then Shift+Tab `n` times; every stop must stay inside the dialog. */
async function assertTabStaysInside(page: Page, name: string, n = 16) {
  const stops: string[] = []
  for (let i = 0; i < n * 2; i++) {
    await page.keyboard.press(i < n ? 'Tab' : 'Shift+Tab')
    const { inside, label } = await focusReport(page)
    stops.push(label)
    assert.ok(inside, `${name}: ${i < n ? 'Tab' : 'Shift+Tab'} #${(i % n) + 1} escaped the dialog to "${label}"`)
  }
  return new Set(stops).size
}

const backgroundInert = (page: Page) =>
  page.evaluate(() => [...document.body.children]
    .filter(el => !el.querySelector('[data-slot=dialog-content]') && !['SCRIPT', 'STYLE', 'LINK'].includes(el.tagName))
    .every(el => (el as HTMLElement).inert))

describe('UX-A: fonts, modal focus trap, hydration-stable formatting', { timeout: 120_000 }, () => {
  let kovo: Kovo | undefined
  let browser: Browser | null = null
  let page: Page | undefined
  let target: Server | undefined
  const pageErrors: string[] = []
  const consoleErrors: string[] = []
  const failedResponses: string[] = []

  before(async () => {
    ensureBuilt()
    // Chromium boots while serve.ts comes up (serve.ts is only used when Chromium is available).
    const launching = launchChromium()
    const starting = startKovo()
    browser = await launching.catch(async err => { await (await starting.catch(() => undefined))?.stop(); throw err })
    if (!browser) {
      await (await starting.catch(() => undefined))?.stop()
      return
    }
    kovo = await starting
    target = createServer((_req, res) => res.end('ok')).listen(0, '127.0.0.1')
    await once(target, 'listening')
    page = await (await browser.newContext({ viewport: { width: 1280, height: 720 } })).newPage()
    page.on('pageerror', err => pageErrors.push(err.message))
    page.on('console', msg => { if (msg.type() === 'error') consoleErrors.push(msg.text()) })
    page.on('response', res => { if (res.status() >= 400) failedResponses.push(`${res.status()} ${new URL(res.url()).pathname}`) })
    await page.goto(`${kovo.origin}/?bootstrap=${encodeURIComponent(kovo.secret)}`, { waitUntil: 'networkidle' })
    await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor({ timeout: 15_000 })
  })

  after(async () => {
    await browser?.close().catch(() => {})
    await kovo?.stop().catch(() => {})
    target?.close()
  })

  it('build emits hashed fonts under /assets and no stylesheet points at /dist', () => {
    const files = readdirSync(CLIENT_ASSETS)
    assert.ok(files.some(f => /^inter-[\w-]+\.woff2$/.test(f)), 'inter-*.woff2 missing from build/client/assets')
    assert.ok(files.some(f => /^instrument-serif-[\w-]+\.woff2$/.test(f)), 'instrument-serif-*.woff2 missing from build/client/assets')
    const fontUrls = files.filter(f => f.endsWith('.css'))
      .flatMap(f => [...readFileSync(join(CLIENT_ASSETS, f), 'utf8').matchAll(/url\(\s*['"]?([^'")]+\.woff2)/g)].map(m => m[1]!))
    assert.ok(fontUrls.length >= 2, `expected both @font-face urls in built CSS, got ${JSON.stringify(fontUrls)}`)
    for (const url of fontUrls) {
      assert.match(url, /^\/assets\/[\w.-]+\.woff2$/, `font url ${url} must resolve under /assets/`)
      assert.ok(existsSync(join(CLIENT_ASSETS, url.slice('/assets/'.length))), `${url} referenced but not emitted`)
    }
  })

  it('served page loads both webfonts with zero 404s', async t => {
    if (!page) return t.skip('Chromium unavailable')
    const loaded = await page.evaluate(async () => {
      await Promise.all([document.fonts.load('16px Inter'), document.fonts.load('16px "Instrument Serif"')])
      return [...document.fonts].filter(f => f.status === 'loaded').map(f => f.family.replace(/"/g, ''))
    })
    assert.ok(loaded.includes('Inter'), `Inter not loaded: ${loaded.join(', ')}`)
    assert.ok(loaded.includes('Instrument Serif'), `Instrument Serif not loaded: ${loaded.join(', ')}`)
    assert.deepEqual(failedResponses.filter(r => r.endsWith('.woff2') || r.includes('/dist/')), [])
  })

  it('⌘K palette keeps Tab / Shift+Tab inside, makes the shell inert, and releases it on close', async t => {
    if (!page) return t.skip('Chromium unavailable')
    await page.keyboard.press('Control+k')
    await page.locator('[data-slot=dialog-content]').waitFor()
    assert.equal(await backgroundInert(page), true, 'app shell must be inert behind the open palette')
    await assertTabStaysInside(page, '⌘K palette')
    await page.keyboard.press('Escape')
    await page.locator('[data-slot=dialog-content]').waitFor({ state: 'detached' })
    assert.equal(await page.evaluate(() => [...document.body.children].some(el => (el as HTMLElement).inert)), false, 'inert must be released after close')
  })

  it('? shortcut sheet keeps focus inside across repeated Tab presses', async t => {
    if (!page) return t.skip('Chromium unavailable')
    await page.locator('body').click({ position: { x: 640, y: 700 } })
    await page.keyboard.press('Shift+?')
    await page.locator('[data-slot=dialog-content]').waitFor()
    await assertTabStaysInside(page, '? shortcuts')
    await page.keyboard.press('Escape')
    await page.locator('[data-slot=dialog-content]').waitFor({ state: 'detached' })
  })

  it('New run dialog cycles through its controls without escaping and restores focus to its trigger', async t => {
    if (!page || !target) return t.skip('Chromium unavailable')
    const targetOrigin = `http://127.0.0.1:${(target.address() as { port: number }).port}`
    await page.getByLabel('Project name').fill('UX-A focus trap')
    await page.getByLabel('Sites').fill(targetOrigin)
    await page.getByRole('button', { name: /Advanced configuration/ }).click()
    await page.getByLabel('Target environment').selectOption('local-lab')
    await page.getByRole('button', { name: 'Create project', exact: true }).click()
    await page.waitForURL(/\/projects\/[a-f0-9-]+/, { timeout: 15_000 })
    const trigger = page.getByRole('button', { name: 'New run', exact: true })
    await trigger.focus()
    await page.keyboard.press('Enter')
    await page.locator('[data-slot=dialog-content]').waitFor()
    const distinct = await assertTabStaysInside(page, 'New run', 20)
    assert.ok(distinct >= 3, `expected Tab to visit several New run controls, saw ${distinct}`)
    assert.equal(await backgroundInert(page), true)
    await page.keyboard.press('Escape')
    await page.locator('[data-slot=dialog-content]').waitFor({ state: 'detached' })
    await page.waitForFunction(() => document.activeElement?.textContent?.trim() === 'New run', null, { timeout: 2_000 })
  })

  it('dark-mode reload hydrates without errors and paints dark from the first frame', async t => {
    if (!page) return t.skip('Chromium unavailable')
    await page.evaluate(() => localStorage.setItem('kovo-appearance', 'dark'))
    pageErrors.length = 0
    consoleErrors.length = 0
    await page.reload({ waitUntil: 'networkidle' })
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), 'dark')
    assert.deepEqual(pageErrors, [])
    assert.deepEqual(consoleErrors.filter(e => /hydrat|did not match/i.test(e)), [])
    await page.evaluate(() => localStorage.removeItem('kovo-appearance'))
  })

  it('fmtFullDateTime renders identically regardless of the host default locale', async () => {
    const script = `import('${resolve('src/components/run/format.ts')}').then(m => process.stdout.write(m.fmtFullDateTime(Date.UTC(2026, 10, 22, 14, 15))))`
    // The host default locale is fixed per process, so each locale needs its own process; they run concurrently.
    const run = async (lang: string) => (await promisify(execFile)(process.execPath, ['--input-type=module', '-e', script], {
      env: { ...process.env, LANG: lang, LC_ALL: lang, TZ: 'UTC' },
      encoding: 'utf8',
    })).stdout.replace(/\u202f/g, ' ')
    const [us, de, ja] = await Promise.all([run('en_US.UTF-8'), run('de_DE.UTF-8'), run('ja_JP.UTF-8')])
    assert.equal(us, 'Nov 22, 2026, 2:15 PM')
    assert.equal(de, us)
    assert.equal(ja, us)
  })
})
