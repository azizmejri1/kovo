/**
 * Guided Owner A / Member A / Owner B persona capture (Test accounts tab).
 *
 * Drives the freshly built bundle served by a hermetic `scripts/serve.ts` (temp KOVO_DATA_DIR seeded
 * through the real Store API). Checks, at 1280×720 and 1440×900 in light and dark:
 * - the 3-slot strip and the pre-seeded PersonaFormModal have zero horizontal overflow and no clipped text;
 * - Capture / Save CTAs sit inside the viewport without scrolling;
 * - Capture opens the wizard seeded with the slot's role label, privilege, and tenant;
 * - saving a captured account flips the slot to ready and advances "Next:" sequencing;
 * - no `null` / `undefined` copy and no credential value ever reaches the DOM or a response body.
 *
 * Set `KOVO_UI_SHOTS_DIR=<dir>` to write visual-QA screenshots (strip-1280-light.png, …, modal-1280-dark.png).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Browser, BrowserContext, Page } from '@playwright/test'
import { HARDENED_NODE_FLAGS, spawnKovoServer } from '../helpers/kovo-server.ts'
import type { KovoServerProcess } from '../helpers/kovo-server.ts'

const SYSTEM_CHROMIUM = [
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
]

interface PlaywrightModule {
  chromium: {
    executablePath(): string
    launch(options?: {
      headless?: boolean
      executablePath?: string
      args?: string[]
    }): Promise<Browser>
  }
}

async function loadPlaywright(): Promise<{ pw: PlaywrightModule; executablePath: string } | null> {
  for (const modName of ['@playwright/test', 'playwright-core'] as const) {
    let pw: PlaywrightModule | null = null
    try {
      const loaded = (await import(modName)) as Partial<PlaywrightModule>
      if (loaded.chromium && typeof loaded.chromium.launch === 'function')
        pw = loaded as PlaywrightModule
    } catch {
      continue
    }
    if (!pw) continue
    let bundled = ''
    try {
      bundled = pw.chromium.executablePath()
    } catch {
      bundled = ''
    }
    if (bundled && existsSync(bundled)) return { pw, executablePath: bundled }
    const system = SYSTEM_CHROMIUM.find(candidate => existsSync(candidate))
    if (system) return { pw, executablePath: system }
  }
  return null
}

interface KovoServer {
  origin: string
  cookies: { name: string; value: string }[]
  stop(): Promise<void>
}

async function startKovo(dataDir: string): Promise<KovoServer> {
  let server: KovoServerProcess
  try {
    server = await spawnKovoServer({
      dataDir,
      nodeArgs: [...HARDENED_NODE_FLAGS],
      env: { KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    })
  } catch (error) {
    await rm(dataDir, { recursive: true, force: true })
    throw error
  }
  const stop = async () => {
    await server.stop()
    await rm(dataDir, { recursive: true, force: true })
  }
  const secret = await server.readBootstrapSecret().catch(() => '')
  if (!secret) {
    await stop()
    throw new Error('bootstrap secret was not written')
  }
  const res = await fetch(`${server.origin}/?bootstrap=${encodeURIComponent(secret)}`, {
    redirect: 'manual',
  })
  const cookies = res.headers.getSetCookie().map(raw => {
    const [pair] = raw.split(';')
    const eq = pair!.indexOf('=')
    return { name: pair!.slice(0, eq).trim(), value: pair!.slice(eq + 1).trim() }
  })
  assert.ok(cookies.length > 0, 'bootstrap must set a session cookie')
  return { origin: server.origin, cookies, stop }
}

/** Seeded credential values: none of them may ever surface in the DOM or a response body. */
const SEEDED_SECRET = `session=qa-seeded-${randomUUID()}`
const CAPTURED_CANARY = `qa-captured-${randomUUID()}`

interface SeedIds {
  /** Owner A filled (tenant `acme`), so the next guided slot is Member A. */
  partial: string
  /** One empty project per save-flow combo so each context mutates its own slots. */
  flow: string
}

async function seedWorkspace(dataDir: string): Promise<SeedIds> {
  const { Store } = await import('../../src/server/store.ts')
  const { createProjectPersona } = await import('../../src/server/boundary/custody/vault.ts')
  const s = new Store(dataDir)
  const mk = (name: string) =>
    s.createProject({
      requestId: randomUUID(),
      name,
      seeds: ['https://app.example.com'],
      environment: 'public',
      includeSubdomains: false,
    } as never)
  try {
    const partial = mk('Guided capture geometry')
    const flow = mk('Guided capture save flow')
    createProjectPersona(s, {
      requestId: randomUUID(),
      projectId: partial.id,
      handle: 'owner-a',
      roleLabel: 'Owner A',
      privilege: 'owner',
      tenantRef: 'acme',
      originAllowlist: ['https://app.example.com'],
      authKind: 'cookie',
      secret: SEEDED_SECRET,
      canaryMarkers: [],
    } as never)
    return { partial: partial.id, flow: flow.id }
  } finally {
    s.close()
  }
}

type Theme = 'light' | 'dark'
interface Viewport {
  width: number
  height: number
  label: string
}
const VIEWPORTS: readonly Viewport[] = [
  { width: 1280, height: 720, label: '1280' },
  { width: 1440, height: 900, label: '1440' },
]
const THEMES: readonly Theme[] = ['light', 'dark']
const SHOT_DIR = process.env.KOVO_UI_SHOTS_DIR?.trim() || ''

async function newContext(
  browser: Browser,
  server: KovoServer,
  vp: Viewport,
  theme: Theme,
): Promise<BrowserContext> {
  const ctx = await browser.newContext({
    viewport: { width: vp.width, height: vp.height },
    colorScheme: theme,
  })
  const url = new URL(server.origin)
  await ctx.addCookies(server.cookies.map(c => ({ ...c, domain: url.hostname, path: '/' })))
  await ctx.addInitScript(t => {
    try {
      localStorage.setItem('kovo-appearance', t)
    } catch {
      /* storage unavailable: theme falls back to colorScheme */
    }
  }, theme)
  return ctx
}

async function shot(page: Page, name: string): Promise<void> {
  if (!SHOT_DIR) return
  mkdirSync(SHOT_DIR, { recursive: true })
  await delay(220) // let enter transitions settle
  await page.screenshot({ path: join(SHOT_DIR, `${name}.png`) })
}

async function openPersonas(page: Page, server: KovoServer, projectId: string): Promise<void> {
  await page.goto(`${server.origin}/projects/${projectId}?tab=personas`, {
    waitUntil: 'domcontentloaded',
  })
  await page.locator('[data-slot=persona-slots]').waitFor({ state: 'visible', timeout: 15_000 })
  await page.waitForLoadState('networkidle').catch(() => {})
}

/** Elements matching `selector` whose content overflows horizontally. */
async function horizontalOverflow(page: Page, selector: string): Promise<string[]> {
  return page.$$eval(selector, els =>
    els
      .filter(el => el.getClientRects().length > 0 && el.scrollWidth > el.clientWidth + 1)
      .map(
        el =>
          `${el.getAttribute('data-slot') ?? el.tagName.toLowerCase()} ${el.scrollWidth}>${el.clientWidth}`,
      ),
  )
}

/** Cards/buttons whose text is clipped vertically. */
async function clippedBoxes(page: Page, selector: string): Promise<string[]> {
  return page.$$eval(selector, els =>
    els
      .filter(el => el.getClientRects().length > 0 && el.scrollHeight > el.clientHeight + 2)
      .map(
        el =>
          `${el.getAttribute('data-slot') ?? el.tagName.toLowerCase()} "${(el.textContent ?? '').trim().slice(0, 30)}"`,
      ),
  )
}

/** Pairs of sibling controls (buttons / badges) inside `selector` whose boxes intersect. */
async function overlappingControls(page: Page, selector: string): Promise<string[]> {
  return page.$$eval(selector, roots =>
    roots.flatMap(root => {
      const boxes = [...root.querySelectorAll('button, [data-slot=badge]')]
        .filter(el => el.getClientRects().length > 0)
        .map(el => ({
          text: (el.textContent ?? '').trim().slice(0, 20),
          r: el.getBoundingClientRect(),
        }))
      const hits: string[] = []
      for (let i = 0; i < boxes.length; i += 1) {
        for (let j = i + 1; j < boxes.length; j += 1) {
          const a = boxes[i]!.r
          const b = boxes[j]!.r
          const overlap =
            a.left < b.right - 1 &&
            b.left < a.right - 1 &&
            a.top < b.bottom - 1 &&
            b.top < a.bottom - 1
          if (overlap) hits.push(`${boxes[i]!.text} x ${boxes[j]!.text}`)
        }
      }
      return hits
    }),
  )
}

async function insideViewport(page: Page, selector: string): Promise<boolean> {
  return page
    .locator(selector)
    .first()
    .evaluate(el => {
      const r = el.getBoundingClientRect()
      return (
        r.width > 0 && r.top >= 0 && r.left >= 0 && r.bottom <= innerHeight && r.right <= innerWidth
      )
    })
}

async function domText(page: Page): Promise<string> {
  return page.evaluate(() => document.body.innerText)
}

async function domHtml(page: Page): Promise<string> {
  return page.evaluate(() => document.documentElement.outerHTML)
}

describe('guided Owner A / Member A / Owner B capture (Playwright)', { timeout: 600_000 }, () => {
  let skipReason: string | null = null
  let browser: Browser | undefined
  let server: KovoServer | undefined
  let ids: SeedIds | undefined
  const pageErrors: string[] = []

  before(async () => {
    const pwEnv = await loadPlaywright()
    if (!pwEnv) {
      skipReason = 'Playwright/Chromium unavailable'
      return
    }
    if (!existsSync(resolve('build/server/server.js')))
      execFileSync('npm', ['run', 'build'], { stdio: 'pipe' })
    const dataDir = await mkdtemp(join(tmpdir(), 'kovo-ui-persona-capture-'))
    ids = await seedWorkspace(dataDir)
    ;[server, browser] = await Promise.all([
      startKovo(dataDir),
      pwEnv.pw.chromium.launch({
        headless: true,
        executablePath: pwEnv.executablePath,
        args: ['--no-sandbox'],
      }),
    ])
  })

  after(async () => {
    await browser?.close().catch(() => {})
    await server?.stop().catch(() => {})
  })

  async function withPage<T>(
    vp: Viewport,
    theme: Theme,
    fn: (page: Page, bodies: string[]) => Promise<T>,
  ): Promise<T> {
    const ctx = await newContext(browser!, server!, vp, theme)
    const page = await ctx.newPage()
    const bodies: string[] = []
    page.on('pageerror', err => pageErrors.push(`${vp.label}/${theme}: ${err.message}`))
    page.on('response', res => {
      if (!res.url().startsWith(server!.origin)) return
      bodies.push('')
      const slot = bodies.length - 1
      res.text().then(
        body => (bodies[slot] = body),
        () => {},
      )
    })
    try {
      return await fn(page, bodies)
    } finally {
      await ctx.close()
    }
  }

  it('strip + pre-seeded modal geometry at 1280×720 / 1440×900 in light and dark', async t => {
    if (skipReason) return t.skip(skipReason)
    await Promise.all(
      VIEWPORTS.flatMap(vp =>
        THEMES.map(theme =>
          withPage(vp, theme, async (page, bodies) => {
            const ctx = `${vp.label}/${theme}`
            await openPersonas(page, server!, ids!.partial)
            const strip = '[data-slot=persona-slots-strip]'
            const cards = '[data-slot=persona-slots] [data-slot=persona-slot]'
            assert.equal(await page.locator(cards).count(), 3, `${ctx}: three slots`)
            assert.equal(
              await page
                .locator('[data-slot=persona-slot][data-slot-key=ownerA]')
                .getAttribute('data-slot-ready'),
              'true',
              `${ctx}: seeded Owner A ready`,
            )
            assert.equal(
              await page
                .locator('[data-slot=persona-slot][data-slot-next=true]')
                .getAttribute('data-slot-key'),
              'memberA',
              `${ctx}: Member A is next`,
            )
            assert.match(
              await page.locator('[data-slot=persona-slots-progress]').innerText(),
              /1 of 3 ready · Next: Member A/,
            )
            assert.deepEqual(
              await horizontalOverflow(page, `${strip}, ${strip} *`),
              [],
              `${ctx}: strip overflow`,
            )
            assert.deepEqual(
              await clippedBoxes(page, `${cards}, ${cards} button`),
              [],
              `${ctx}: strip clipping`,
            )
            assert.deepEqual(
              await overlappingControls(page, cards),
              [],
              `${ctx}: strip controls overlap`,
            )
            const captureMember = '[data-slot-key=memberA] [data-slot=persona-slot-capture]'
            assert.equal(await page.locator(captureMember).innerText(), 'Capture Member A')
            assert.equal(
              await page.locator('[data-slot-key=ownerA] [data-slot=persona-slot-capture]').count(),
              0,
            )
            if (vp.width === 1280)
              assert.ok(await insideViewport(page, captureMember), `${ctx}: Capture CTA above fold`)
            assert.doesNotMatch(
              await page.locator(strip).innerText(),
              /\bnull\b|\bundefined\b/,
              ctx,
            )
            if (vp.label === '1280' || theme === 'dark')
              await shot(page, `strip-${vp.label}-${theme}`)

            await page.locator(captureMember).click()
            const modal = page.locator('[data-slot=dialog-content]')
            await modal.waitFor({ state: 'visible' })
            assert.equal(
              await modal.locator('input[name=roleLabel]').inputValue(),
              'Member A',
              `${ctx}: label seeded`,
            )
            assert.equal(
              await modal.locator('select[name=privilege]').inputValue(),
              'member',
              `${ctx}: privilege`,
            )
            assert.equal(
              await modal.locator('input[name=tenantRef]').inputValue(),
              'acme',
              `${ctx}: shared tenant`,
            )
            assert.deepEqual(
              await horizontalOverflow(page, '[data-slot=dialog-content], [data-slot=dialog-body]'),
              [],
              ctx,
            )
            if (vp.width === 1280) {
              const cont = '[data-slot=dialog-content] button:has-text("Continue")'
              assert.ok(await insideViewport(page, cont), `${ctx}: Continue CTA above fold`)
            }
            if (vp.label === '1280' && theme === 'dark') await shot(page, 'modal-1280-dark')
            await modal.getByRole('button', { name: /Continue/ }).click()
            await modal
              .getByRole('radiogroup', { name: 'Authentication mode' })
              .getByRole('radio')
              .nth(1)
              .click()
            await modal.getByRole('button', { name: /Continue/ }).click()
            const save = modal.getByRole('button', { name: /Save test account/ })
            await save.waitFor({ state: 'visible' })
            if (vp.width === 1280) {
              const box = await save.boundingBox()
              assert.ok(
                box && box.y >= 0 && box.y + box.height <= vp.height,
                `${ctx}: Save CTA above fold`,
              )
            }
            assert.deepEqual(
              await horizontalOverflow(page, '[data-slot=dialog-content]'),
              [],
              `${ctx}: modal overflow`,
            )
            assert.deepEqual(
              await clippedBoxes(page, '[data-slot=dialog-content] button'),
              [],
              `${ctx}: modal clipping`,
            )
            if (vp.label === '1280' && theme === 'dark') await shot(page, 'modal-save-1280-dark')
            assert.doesNotMatch(
              await domText(page),
              /\bnull\b|\bundefined\b/,
              `${ctx}: nullable copy`,
            )
            const secretValue = SEEDED_SECRET.split('=')[1]!
            assert.ok(
              !(await domHtml(page)).includes(secretValue),
              `${ctx}: seeded credential in DOM`,
            )
            await delay(50)
            assert.ok(
              !bodies.some(body => body.includes(secretValue)),
              `${ctx}: seeded credential in a response`,
            )
          }),
        ),
      ),
    )
    assert.deepEqual(pageErrors, [])
  })

  it('Capture Owner A → save flips the slot to ready and advances to Member A', async t => {
    if (skipReason) return t.skip(skipReason)
    await withPage(VIEWPORTS[0]!, 'light', async (page, bodies) => {
      await openPersonas(page, server!, ids!.flow)
      assert.match(
        await page.locator('[data-slot=persona-slots-progress]').innerText(),
        /0 of 3 ready · Next: Owner A/,
      )
      await page.locator('[data-slot-key=ownerA] [data-slot=persona-slot-capture]').click()
      const modal = page.locator('[data-slot=dialog-content]')
      await modal.waitFor({ state: 'visible' })
      assert.equal(await modal.locator('input[name=roleLabel]').inputValue(), 'Owner A')
      assert.equal(await modal.locator('select[name=privilege]').inputValue(), 'owner')
      assert.equal(await modal.locator('input[name=tenantRef]').inputValue(), 'org-a')
      // The tenant stays editable before save.
      await modal.locator('input[name=tenantRef]').fill('northwind')
      await modal.getByRole('button', { name: /Continue/ }).click()
      await modal
        .getByRole('radiogroup', { name: 'Authentication mode' })
        .getByRole('radio')
        .nth(1)
        .click()
      await modal.getByRole('button', { name: /Continue/ }).click()
      await modal.locator('input[name=secret]').fill(`session=${CAPTURED_CANARY}`)
      await modal.getByRole('button', { name: /Save test account/ }).click()
      await modal.waitFor({ state: 'hidden', timeout: 15_000 })

      const ownerA = page.locator('[data-slot=persona-slot][data-slot-key=ownerA]')
      await page.waitForFunction(
        () =>
          document.querySelector('[data-slot-key=ownerA]')?.getAttribute('data-slot-ready') ===
          'true',
        undefined,
        { timeout: 10_000 },
      )
      assert.match(await ownerA.innerText(), /owner-a · Owner A · northwind/)
      assert.equal(await ownerA.locator('[data-slot=persona-slot-capture]').count(), 0)
      assert.equal(
        await page
          .locator('[data-slot=persona-slot][data-slot-next=true]')
          .getAttribute('data-slot-key'),
        'memberA',
      )
      assert.match(
        await page.locator('[data-slot=persona-slots-progress]').innerText(),
        /1 of 3 ready · Next: Member A/,
      )

      // Member A now inherits the tenant the user typed for Owner A.
      await page.locator('[data-slot-key=memberA] [data-slot=persona-slot-capture]').click()
      await modal.waitFor({ state: 'visible' })
      assert.equal(await modal.locator('input[name=roleLabel]').inputValue(), 'Member A')
      assert.equal(await modal.locator('input[name=tenantRef]').inputValue(), 'northwind')
      await page.keyboard.press('Escape')
      await modal.waitFor({ state: 'hidden' })

      assert.doesNotMatch(await domText(page), /\bnull\b|\bundefined\b/)
      assert.ok(!(await domHtml(page)).includes(CAPTURED_CANARY), 'captured credential in DOM')
      await delay(100)
      assert.ok(
        !bodies.some(body => body.includes(CAPTURED_CANARY)),
        'captured credential in a response body',
      )
    })
    assert.deepEqual(pageErrors, [])
  })
})
