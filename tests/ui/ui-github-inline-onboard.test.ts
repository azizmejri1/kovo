/**
 * GITHUB-ONBOARD-UX (a): connect GitHub inline inside New project — no detour to /settings.
 *
 * Pure helpers are unit-tested directly. The Playwright journeys drive the freshly built
 * bundle served by a hermetic `scripts/serve.ts` (temp KOVO_DATA_DIR). GitHub's Device Flow
 * and REST endpoints are answered by an in-process `fetch` mock that this file installs when
 * preloaded into the server (`KOVO_UI_ONBOARD_GITHUB_MOCK=1`); no network or real credentials.
 * Device Flow approval is simulated by creating the file named in `KOVO_UI_ONBOARD_APPROVE_FILE`.
 *
 * Covered journeys:
 *   1. Onboarding form (empty workspace): idle card geometry at 1280×720 / 1440×900 × light/dark,
 *      invalid token → inline error without submitting or clearing the form, Device Flow code →
 *      approval → repo picker in place with Project name + Sites untouched.
 *   2. New project modal: read-only token connects inline → repo picker, fields untouched.
 *
 * Set `KOVO_UI_ONBOARD_SCREENSHOT_DIR=<dir>` to capture the review screenshots.
 */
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
import { fileURLToPath } from 'node:url'
import type { Browser, BrowserContext, Page } from '@playwright/test'

const GITHUB_MOCK_ENV = 'KOVO_UI_ONBOARD_GITHUB_MOCK'
const APPROVE_FILE_ENV = 'KOVO_UI_ONBOARD_APPROVE_FILE'
const THIS_FILE = fileURLToPath(import.meta.url)
const FIXTURE_USER_CODE = 'WDJB-MJHT'
const VALID_TOKEN = `github_pat_fixture_valid_${'v'.repeat(24)}`
const INVALID_TOKEN = `github_pat_fixture_invalid_${'x'.repeat(24)}`

// ---------------------------------------------------------------------------
// Preload mode: hermetic GitHub mock inside the spawned Kovo server.
// ---------------------------------------------------------------------------

function mockRepos() {
  return ['storefront-api', 'checkout-web', 'billing-worker'].map((name, i) => ({
    full_name: `kovo-qa/${name}`,
    private: i % 2 === 0,
    default_branch: 'main',
    updated_at: new Date(Date.UTC(2026, 10, 20 - i)).toISOString(),
    description: i === 0 ? 'Storefront API gateway and session services.' : null,
  }))
}

function installGithubFetchMock(): void {
  const original = globalThis.fetch
  const approveFile = process.env[APPROVE_FILE_ENV] ?? ''
  globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url)
    if (url.hostname !== 'api.github.com' && url.hostname !== 'github.com') return original(input, init)
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    })
    if (url.hostname === 'github.com') {
      if (url.pathname === '/login/device/code') {
        return json({
          device_code: 'fixture-device-code',
          user_code: FIXTURE_USER_CODE,
          verification_uri: 'https://github.com/login/device',
          expires_in: 900,
          interval: 1,
        })
      }
      if (url.pathname === '/login/oauth/access_token') {
        return approveFile && existsSync(approveFile)
          ? json({ access_token: `ghu_fixture_${'a'.repeat(30)}`, token_type: 'bearer', expires_in: 28_800 })
          : json({ error: 'authorization_pending' })
      }
      return json({ error: 'not_found' }, 404)
    }
    const auth = new Headers(init?.headers).get('authorization') ?? ''
    if (auth.includes('invalid')) return json({ message: 'Bad credentials' }, 401)
    if (url.pathname === '/user') return json({ login: 'kovo-qa' })
    if (url.pathname === '/user/installations') {
      return json({ total_count: 1, installations: [{ id: 7, account: { login: 'kovo-qa', type: 'User' }, repository_selection: 'all' }] })
    }
    if (url.pathname === '/user/installations/7/repositories') {
      return json({ total_count: 3, repositories: Number(url.searchParams.get('page') ?? '1') > 1 ? [] : mockRepos() })
    }
    if (url.pathname === '/user/repos') return json(Number(url.searchParams.get('page') ?? '1') > 1 ? [] : mockRepos())
    return json({ message: 'Not Found' }, 404)
  }) as typeof fetch
}

// ---------------------------------------------------------------------------
// Harness (mirrors tests/ui-polish-projects.test.ts)
// ---------------------------------------------------------------------------

const HARDENED_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const SYSTEM_CHROMIUM = ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable']

interface PlaywrightModule {
  chromium: {
    executablePath(): string
    launch(options?: { headless?: boolean; executablePath?: string; args?: string[] }): Promise<Browser>
  }
}

async function loadPlaywright(): Promise<{ pw: PlaywrightModule; executablePath: string } | null> {
  for (const modName of ['@playwright/test', 'playwright-core'] as const) {
    let pw: PlaywrightModule | null = null
    try {
      const loaded = (await import(modName)) as Partial<PlaywrightModule>
      if (loaded.chromium && typeof loaded.chromium.launch === 'function') pw = loaded as PlaywrightModule
    } catch {
      continue
    }
    if (!pw) continue
    let bundled = ''
    try { bundled = pw.chromium.executablePath() } catch { bundled = '' }
    if (bundled && existsSync(bundled)) return { pw, executablePath: bundled }
    const system = SYSTEM_CHROMIUM.find(candidate => existsSync(candidate))
    if (system) return { pw, executablePath: system }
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

interface KovoServer {
  origin: string
  cookies: { name: string; value: string }[]
  stop(): Promise<void>
}

async function startKovo(dataDir: string, extraEnv: Record<string, string>): Promise<KovoServer> {
  const port = await findFreePort()
  const origin = `http://127.0.0.1:${port}`
  let output = ''
  const child: ChildProcess = spawn(process.execPath, [...HARDENED_FLAGS, '--import', THIS_FILE, 'scripts/serve.ts'], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      PORT: String(port),
      KOVO_DATA_DIR: dataDir,
      KOVO_OFFLINE: '',
      KOVO_PUBLIC_ORIGIN: '',
      KOVO_ALLOW_FIXTURE_GITHUB_PAT: '',
      KOVO_GITHUB_CLIENT_ID: '',
      [GITHUB_MOCK_ENV]: '1',
      ...extraEnv,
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
    await rm(dataDir, { recursive: true, force: true })
  }
  let healthy = false
  for (let attempt = 0; attempt < 200 && child.exitCode === null; attempt += 1) {
    try {
      if ((await fetch(`${origin}/health`, { signal: AbortSignal.timeout(300) })).ok) { healthy = true; break }
    } catch { /* not bound yet */ }
    await delay(70)
  }
  if (!healthy) { await stop(); throw new Error(`serve.ts failed to start on ${origin}.\n${output.slice(-2000)}`) }
  let secret = ''
  for (let i = 0; i < 40 && !secret; i += 1) {
    try { secret = (await readFile(join(dataDir, 'bootstrap'), 'utf8')).trim() } catch { await delay(50) }
  }
  if (!secret) { await stop(); throw new Error('bootstrap secret was not written') }
  const res = await fetch(`${origin}/?bootstrap=${encodeURIComponent(secret)}`, { redirect: 'manual' })
  const cookies = res.headers.getSetCookie().map(raw => {
    const [pair] = raw.split(';')
    const eq = pair!.indexOf('=')
    return { name: pair!.slice(0, eq).trim(), value: pair!.slice(eq + 1).trim() }
  })
  assert.ok(cookies.length > 0, 'bootstrap must set a session cookie')
  return { origin, cookies, stop }
}

async function seedOneProject(dataDir: string): Promise<void> {
  const { Store } = await import('../../src/server/store.ts')
  const s = new Store(dataDir)
  try {
    s.createProject({ requestId: randomUUID(), name: 'Existing project', seeds: ['https://existing.example.com'], environment: 'public', includeSubdomains: false } as never)
  } finally {
    s.close()
  }
}

type Theme = 'light' | 'dark'
interface Viewport { width: number; height: number; label: string }
const VP_1280: Viewport = { width: 1280, height: 720, label: '1280' }
const VP_1440: Viewport = { width: 1440, height: 900, label: '1440' }
const SHOT_DIR = process.env.KOVO_UI_ONBOARD_SCREENSHOT_DIR?.trim() || ''

async function newContext(browser: Browser, server: KovoServer, vp: Viewport, theme: Theme): Promise<BrowserContext> {
  const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, colorScheme: theme })
  const url = new URL(server.origin)
  await ctx.addCookies(server.cookies.map(c => ({ ...c, domain: url.hostname, path: '/' })))
  await ctx.addInitScript(t => { try { localStorage.setItem('kovo-appearance', t) } catch { /* ignore */ } }, theme)
  return ctx
}

async function shot(page: Page, name: string): Promise<void> {
  if (!SHOT_DIR) return
  mkdirSync(SHOT_DIR, { recursive: true })
  await delay(250) // let enter transitions settle
  await page.screenshot({ path: join(SHOT_DIR, `${name}.png`) })
}

async function settle(page: Page): Promise<void> {
  await page.waitForLoadState('networkidle').catch(() => {})
  await page.evaluate(() => document.fonts?.ready).catch(() => {})
}

/**
 * Geometry invariants for the GitHub card and its form: zero horizontal overflow on the
 * containers, zero clipped buttons/links/badges/code (`scrollHeight <= clientHeight + 2`),
 * and no descendant spilling past the card's right edge.
 */
async function geometryProblems(page: Page, containers: string): Promise<string[]> {
  return page.evaluate(sel => {
    const problems: string[] = []
    const label = (el: Element) => `${el.tagName.toLowerCase()}[${el.getAttribute('data-slot') ?? ''}] "${(el.textContent ?? '').trim().slice(0, 32)}"`
    for (const el of document.querySelectorAll(sel)) {
      if (el.getClientRects().length > 0 && el.scrollWidth > el.clientWidth + 1) problems.push(`overflow-x ${label(el)} ${el.scrollWidth}>${el.clientWidth}`)
    }
    const card = document.querySelector('[data-slot=create-project-github]')
    if (!card) return ['missing create-project-github card']
    const edge = card.getBoundingClientRect().right + 1
    for (const el of card.querySelectorAll('button, a, code, input, [data-slot=badge], [role=alert], [role=status]')) {
      const r = el.getBoundingClientRect()
      if (r.width === 0 || r.height === 0) continue
      if (el.scrollHeight > el.clientHeight + 2 && el.tagName !== 'INPUT') problems.push(`clipped-y ${label(el)} ${el.scrollHeight}>${el.clientHeight}`)
      if (el.scrollWidth > el.clientWidth + 1 && el.tagName !== 'INPUT') problems.push(`clipped-x ${label(el)} ${el.scrollWidth}>${el.clientWidth}`)
      if (r.right > edge) problems.push(`spill ${label(el)} right=${Math.round(r.right)} edge=${Math.round(edge)}`)
    }
    return problems
  }, containers)
}

async function formValues(page: Page, scope: string): Promise<{ name: string; sites: string }> {
  return {
    name: await page.locator(`${scope} input[name=name]`).inputValue(),
    sites: await page.locator(`${scope} textarea[name=seeds]`).inputValue(),
  }
}

async function assertInViewport(page: Page, selector: string, vp: Viewport, ctx: string): Promise<void> {
  const box = await page.locator(selector).first().boundingBox()
  assert.ok(box && box.x >= 0 && box.x + box.width <= vp.width && box.y >= 0 && box.y + box.height <= vp.height, `${ctx}: ${selector} visible above the fold`)
}

// ---------------------------------------------------------------------------
// Suite
// ---------------------------------------------------------------------------

function defineSuite(): void {
  describe('inline GitHub connect helpers', () => {
    it('picks Device Flow unless the server reports no Client ID', async () => {
      const m = await import('../../src/components/github/github-inline-connect.ts')
      assert.equal(m.inlineConnectMode(true), 'device')
      assert.equal(m.inlineConnectMode(undefined), 'device', 'older status payloads default to the Kovo app')
      assert.equal(m.inlineConnectMode(false), 'pat')
      assert.equal(m.canSubmitGithubToken('   short   '), false)
      assert.equal(m.canSubmitGithubToken(` ${'g'.repeat(m.MIN_GITHUB_TOKEN_LENGTH)} `), true)
    })

    it('keeps in-place installation details when the loader refreshes the same account', async () => {
      const m = await import('../../src/components/github/github-inline-connect.ts')
      const base = { configured: true, source: 'vault' as const, tokenKind: 'github_app' as const, login: 'kovo-qa' }
      const installations = [{ id: 7, accountLogin: 'kovo-qa', accountType: 'User', repositorySelection: 'all' as const }]
      const rich = { ...base, installations, privateRepoCount: 2, needsAppInstall: false }
      assert.deepEqual(m.adoptLoaderStatus(rich, base), rich, 'same account keeps listing fields')
      const other = { ...base, login: 'someone-else' }
      assert.deepEqual(m.adoptLoaderStatus(rich, other), other, 'account switch adopts the loader status')
      const disconnected = { configured: false, source: null, tokenKind: null }
      assert.deepEqual(m.adoptLoaderStatus(rich, disconnected), disconnected)
      const fresher = { ...base, installations: [] }
      assert.deepEqual(m.adoptLoaderStatus(rich, fresher), fresher, 'loader installations win when present')
    })
  })

  describe('New project inline GitHub onboarding (Playwright)', { timeout: 300_000 }, () => {
    let skipReason: string | null = null
    let browser: Browser | undefined
    let onboarding: KovoServer | undefined
    let modal: KovoServer | undefined
    let approveFile = ''
    const pageErrors: string[] = []

    before(async () => {
      const pwEnv = await loadPlaywright()
      if (!pwEnv) { skipReason = 'Playwright/Chromium unavailable'; return }
      if (!existsSync(resolve('build/server/server.js'))) execFileSync('npm', ['run', 'build'], { stdio: 'pipe' })
      const onboardingDir = await mkdtemp(join(tmpdir(), 'kovo-ui-gh-onboard-'))
      const modalDir = await mkdtemp(join(tmpdir(), 'kovo-ui-gh-modal-'))
      approveFile = join(onboardingDir, 'device-flow-approved')
      await seedOneProject(modalDir)
      ;[onboarding, modal, browser] = await Promise.all([
        startKovo(onboardingDir, { [APPROVE_FILE_ENV]: approveFile }),
        startKovo(modalDir, {}),
        pwEnv.pw.chromium.launch({ headless: true, executablePath: pwEnv.executablePath, args: ['--no-sandbox'] }),
      ])
    })

    after(async () => {
      await browser?.close().catch(() => {})
      await onboarding?.stop().catch(() => {})
      await modal?.stop().catch(() => {})
    })

    async function withPage<T>(server: KovoServer, vp: Viewport, theme: Theme, fn: (page: Page) => Promise<T>): Promise<T> {
      const ctx = await newContext(browser!, server, vp, theme)
      const page = await ctx.newPage()
      page.on('pageerror', err => pageErrors.push(`${vp.label}/${theme}: ${err.message}`))
      try {
        return await fn(page)
      } catch (err) {
        if (SHOT_DIR) await page.screenshot({ path: join(SHOT_DIR, `FAIL--gh-onboard--${vp.label}--${theme}--${Date.now()}.png`) }).catch(() => {})
        throw err
      } finally {
        await ctx.close()
      }
    }

    async function openOnboarding(page: Page): Promise<void> {
      await page.goto(onboarding!.origin + '/', { waitUntil: 'domcontentloaded' })
      await page.getByRole('heading', { name: 'Start your first project' }).waitFor()
      await settle(page)
    }

    // These three only read the not-yet-connected onboarding server (an invalid token is never
    // stored) or use the separate modal server, each in its own browser context, so they run
    // concurrently. Device Flow approval (which connects the onboarding server) runs after them and
    // the shared pageErrors check stays last.
    describe('before Device Flow approval', { concurrency: true }, () => {
      it('idle Connect GitHub card: geometry at 1280×720 and 1440×900, light and dark', async t => {
        if (skipReason) return t.skip(skipReason)
        const combos = [VP_1280, VP_1440].flatMap(vp => (['light', 'dark'] as const).map(theme => ({ vp, theme })))
        await Promise.all(combos.map(({ vp, theme }) => withPage(onboarding!, vp, theme, async page => {
          const ctx = `${vp.label}/${theme}`
          await openOnboarding(page)
          const card = page.locator('[data-slot=create-project-github]')
          assert.equal(await card.getAttribute('data-state'), 'idle', ctx)
          assert.equal(await card.getByRole('link', { name: /Connect in Settings/ }).count(), 0, `${ctx}: no detour CTA`)
          await assertInViewport(page, '[data-slot=github-inline-connect-cta]', vp, ctx)
          await assertInViewport(page, 'main form button[type=submit]', vp, `${ctx} Create project`)
          await card.getByRole('button', { name: 'or use a Personal Access Token' }).click()
          await card.getByLabel('GitHub personal access token').waitFor()
          assert.deepEqual(await geometryProblems(page, 'main, main form, [data-slot=create-project-github]'), [], ctx)
        })))
      })

      it('invalid token shows an inline error and never submits or clears the form', async t => {
        if (skipReason) return t.skip(skipReason)
        await withPage(onboarding!, VP_1280, 'light', async page => {
          await openOnboarding(page)
          await page.getByLabel('Project name').fill('Acme Web')
          await page.getByLabel('Sites').fill('https://app.acme.example')
          const card = page.locator('[data-slot=create-project-github]')
          await card.getByRole('button', { name: 'or use a Personal Access Token' }).click()
          const input = card.getByLabel('GitHub personal access token')
          assert.equal(await input.getAttribute('type'), 'password')
          assert.equal(await input.getAttribute('name'), null, 'token field never joins the project FormData')
          await input.fill(INVALID_TOKEN)
          await input.press('Enter') // must connect the token, not submit New project
          await card.getByRole('alert').waitFor({ timeout: 15_000 })
          assert.match(await card.getByRole('alert').innerText(), /401|Bad credentials/i)
          assert.equal(new URL(page.url()).pathname, '/', 'still on the New project form')
          assert.deepEqual(await formValues(page, 'main'), { name: 'Acme Web', sites: 'https://app.acme.example' })
          assert.equal(await input.inputValue(), INVALID_TOKEN, 'rejected token stays editable')
          assert.deepEqual(await geometryProblems(page, 'main, main form, [data-slot=create-project-github]'), [])
          await shot(page, 'kovo-github-onboard-token-error-1280-light')
        })
      })

      it('New project modal: read-only token connects inline and unlocks the repo picker', async t => {
        if (skipReason) return t.skip(skipReason)
        await withPage(modal!, VP_1280, 'light', async page => {
          await page.goto(modal!.origin + '/?new=1', { waitUntil: 'domcontentloaded' })
          const dialog = '[data-slot=dialog-content]'
          await page.locator(dialog).waitFor({ state: 'visible', timeout: 10_000 })
          await settle(page)
          await page.locator(`${dialog} input[name=name]`).fill('Modal Web')
          await page.locator(`${dialog} textarea[name=seeds]`).fill('https://modal.acme.example')
          const card = page.locator(`${dialog} [data-slot=create-project-github]`)
          await card.getByRole('button', { name: 'or use a Personal Access Token' }).click()
          await card.getByLabel('GitHub personal access token').fill(VALID_TOKEN)
          assert.deepEqual(await geometryProblems(page, `${dialog}, ${dialog} form, [data-slot=create-project-github]`), [], 'modal token')
          const submit = await page.getByRole('button', { name: 'Create project', exact: true }).boundingBox()
          assert.ok(submit && submit.y + submit.height <= VP_1280.height, 'Create project stays above the fold')
          await card.getByRole('button', { name: 'Connect token' }).click()
          await page.locator(`${dialog} [data-slot=create-project-github] input[type=search]`).waitFor({ timeout: 15_000 })
          await page.locator(dialog).getByText('billing-worker', { exact: true }).first().waitFor()
          assert.ok(await page.locator(dialog).isVisible(), 'modal stays open')
          assert.deepEqual(await formValues(page, dialog), { name: 'Modal Web', sites: 'https://modal.acme.example' })
          assert.deepEqual(await geometryProblems(page, `${dialog}, ${dialog} form, [data-slot=create-project-github]`), [], 'modal connected')
        })
      })
    })

    it('Device Flow in place: code panel, approval, then repo picker with the form untouched', async t => {
      if (skipReason) return t.skip(skipReason)
      // Dark 1440 view of the code panel (cancelled before approval is granted).
      await withPage(onboarding!, VP_1440, 'dark', async page => {
        await openOnboarding(page)
        await page.getByLabel('Project name').fill('Acme Web')
        await page.getByLabel('Sites').fill('https://app.acme.example')
        await page.locator('[data-slot=github-inline-connect-cta]').click()
        await page.locator('[data-slot=github-device-code]').waitFor({ timeout: 15_000 })
        assert.deepEqual(await geometryProblems(page, 'main, main form, [data-slot=create-project-github]'), [], '1440/dark device flow')
        await assertInViewport(page, '[data-slot=github-inline-device] a', VP_1440, '1440/dark')
        await shot(page, 'kovo-github-onboard-inline-1440-dark')
        await page.getByRole('region', { name: 'GitHub device authorization' }).getByRole('button', { name: 'Cancel' }).click()
        await page.locator('[data-slot=github-inline-connect-cta]').waitFor()
        assert.deepEqual(await formValues(page, 'main'), { name: 'Acme Web', sites: 'https://app.acme.example' })
      })

      await withPage(onboarding!, VP_1280, 'light', async page => {
        await openOnboarding(page)
        await page.getByLabel('Project name').fill('Acme Web')
        await page.getByLabel('Sites').fill('https://app.acme.example\nhttps://api.acme.example')
        await page.locator('[data-slot=github-inline-connect-cta]').click()
        const region = page.getByRole('region', { name: 'GitHub device authorization' })
        await region.waitFor({ timeout: 15_000 })
        assert.equal(await page.locator('[data-slot=github-device-code]').innerText(), FIXTURE_USER_CODE)
        const open = region.getByRole('link', { name: 'Copy code & open GitHub ↗' })
        assert.equal(await open.getAttribute('target'), '_blank')
        assert.equal(await open.getAttribute('rel'), 'noopener noreferrer')
        assert.equal(await open.getAttribute('href'), 'https://github.com/login/device')
        assert.match(await region.getByRole('status').innerText(), /Waiting for GitHub authorization…/)
        assert.deepEqual(await geometryProblems(page, 'main, main form, [data-slot=create-project-github]'), [], '1280/light device flow')
        await assertInViewport(page, '[data-slot=github-inline-device] a', VP_1280, '1280/light')
        await shot(page, 'kovo-github-onboard-inline-1280-light')

        writeFileSync(approveFile, 'approved\n')
        const picker = page.locator('[data-slot=create-project-github] input[type=search]')
        await picker.waitFor({ timeout: 20_000 })
        await page.getByText('storefront-api', { exact: true }).first().waitFor({ timeout: 15_000 })
        assert.equal(new URL(page.url()).pathname, '/', 'no navigation')
        assert.deepEqual(await formValues(page, 'main'), { name: 'Acme Web', sites: 'https://app.acme.example\nhttps://api.acme.example' })
        assert.match(await page.locator('[data-slot=create-project-github]').innerText(), /@kovo-qa/)
        assert.equal(await page.evaluate(() => document.activeElement?.getAttribute('type')), 'search', 'focus lands on repo search')
        await picker.fill('checkout')
        await page.getByText('checkout-web', { exact: true }).first().click()
        await page.getByRole('button', { name: 'Create & sync (1)' }).waitFor()
        assert.deepEqual(await formValues(page, 'main'), { name: 'Acme Web', sites: 'https://app.acme.example\nhttps://api.acme.example' })
        assert.deepEqual(await geometryProblems(page, 'main, main form, [data-slot=create-project-github]'), [], '1280/light connected')
        await shot(page, 'kovo-github-onboard-connected-1280-light')
      })
    })

    it('no uncaught page errors', t => {
      if (skipReason) return t.skip(skipReason)
      assert.deepEqual(pageErrors, [])
    })
  })
}

// Entry point (kept last so every module-level constant above is initialised).
if (process.env[GITHUB_MOCK_ENV] === '1') {
  installGithubFetchMock()
} else {
  defineSuite()
}
