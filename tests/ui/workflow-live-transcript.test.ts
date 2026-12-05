// UI/UX Lens 2 Stream B — resilient live transcripts, Follow latest, and worker activity (Playwright).
//
// Seeds a paused run with two running workers (one fresh, one stale) and a 45-turn durable session,
// then verifies on the real built app:
//   - a failed transcript refresh keeps the loaded `turn-trace` and shows `transcript-refresh-error`;
//     Retry recovers and the newest turn lands in view (Follow latest is on while running);
//   - past the 40-turn window, Follow latest keeps the last `[data-turn]` in the viewport;
//   - clicking a dimmed `[data-rail-turn]` under the Errors filter resets to `all` and focuses it;
//   - the circular `worker-open-full-page` link is gone (Copy worker link instead);
//   - running list rows and graph cards carry `[data-wf-last-activity]`, warn-toned when stale;
//   - zero horizontal overflow / clipped buttons at 1280×720 and 1440×900 in light and dark.
// Set `KOVO_UI_SHOTS_DIR=<dir>` to also capture screenshots.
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
import type { Browser, BrowserContext, Page, Route } from '@playwright/test'
import { HARDENED_NODE_FLAGS } from '../app.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const CI_MULT = process.env.CI ? 2 : 1
const HOOK_TIMEOUT_MS = 90_000 * CI_MULT
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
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
  let pw: PlaywrightModule | null = null
  for (const modName of ['@playwright/test', 'playwright-core', 'playwright'] as const) {
    try {
      const loaded = (await import(modName)) as Partial<PlaywrightModule>
      if (loaded.chromium && typeof loaded.chromium.launch === 'function') {
        pw = loaded as PlaywrightModule
        break
      }
    } catch {
      // try the next package
    }
  }
  if (!pw) return null
  let bundled = ''
  try {
    bundled = pw.chromium.executablePath()
  } catch {
    bundled = ''
  }
  if (bundled && existsSync(bundled)) return { pw, executablePath: bundled }
  const sys = SYSTEM_CHROMIUM.find(p => existsSync(p))
  return sys ? { pw, executablePath: sys } : null
}

async function freePort(): Promise<number> {
  const srv = createNetServer().listen(0, '127.0.0.1')
  await once(srv, 'listening')
  const addr = srv.address()
  if (!addr || typeof addr === 'string') throw new Error('Could not allocate a port.')
  await new Promise<void>(done => srv.close(() => done()))
  return addr.port
}

function ensureBuilt(): void {
  if (
    existsSync(resolve(REPO_ROOT, 'build/server/server.js')) &&
    existsSync(resolve(REPO_ROOT, 'build/client'))
  )
    return
  execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' })
}

interface Kovo {
  origin: string
  dataDir: string
  bootstrapSecret: string
  stop(): Promise<void>
}

async function startKovo(): Promise<Kovo> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-wf-live-transcript-'))
  // Web-UI scans require an enabled model profile (MODEL_REQUIRED); seed an inert loopback one.
  await seedEnabledModelProfile(dataDir)
  const port = await freePort()
  const origin = `http://127.0.0.1:${port}`
  let output = ''
  const child: ChildProcess = spawn(
    process.execPath,
    [...HARDENED_NODE_FLAGS, 'scripts/serve.ts'],
    {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        PORT: String(port),
        KOVO_DATA_DIR: dataDir,
        KOVO_ALLOW_LOCAL_LAB: '1',
        KOVO_ALLOW_LOCAL_MODEL: '1',
        KOVO_OFFLINE: '',
        KOVO_PUBLIC_ORIGIN: '',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  child.stdout?.on('data', c => {
    output += String(c)
  })
  child.stderr?.on('data', c => {
    output += String(c)
  })
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit')
      child.kill('SIGTERM')
      const timedOut = await Promise.race([exited.then(() => false), delay(3_000).then(() => true)])
      if (timedOut && child.exitCode === null) {
        child.kill('SIGKILL')
        await once(child, 'exit')
      }
    }
    await rm(dataDir, { recursive: true, force: true })
  }
  let healthy = false
  for (let i = 0; i < 200 && child.exitCode === null; i += 1) {
    try {
      const res = await fetch(`${origin}/health`, { signal: AbortSignal.timeout(500) })
      if (res.ok) {
        healthy = true
        break
      }
    } catch {
      // not bound yet
    }
    await delay(70)
  }
  if (!healthy) {
    await stop()
    throw new Error(`serve.ts failed to start.\n${output}`)
  }
  let bootstrapSecret = ''
  for (let i = 0; i < 40 && !bootstrapSecret; i += 1) {
    try {
      bootstrapSecret = (await readFile(join(dataDir, 'bootstrap'), 'utf8')).trim()
    } catch {
      await delay(50)
    }
  }
  if (!bootstrapSecret) {
    await stop()
    throw new Error('bootstrap secret missing')
  }
  return { origin, dataDir, bootstrapSecret, stop }
}

function withDb<T>(path: string, fn: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(path)
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    return fn(db)
  } finally {
    db.close()
  }
}

const ORIGINS = ['https://app.acme-cloud.example', 'https://api.acme-cloud.example']
// Worker ids are UUIDs: `readWorkerSessionAction` validates them.
const LIVE = 'a1a1a1a1-0000-4000-8000-00000000000a'
const STALE = 'a1a1a1a1-0000-4000-8000-00000000000b'
const DONE = 'a1a1a1a1-0000-4000-8000-00000000000c'
const LIVE_TURNS = 45
/** Every 7th turn (3, 10, …, 45) ends in a failed tool call, so the Errors filter dims the rest. */
const isErrTurn = (n: number) => n % 7 === 3
const LONG_RESULT = Array.from(
  { length: 12 },
  (_, i) =>
    `line ${i + 1}: control vs. variant status parity check recorded for /api/v2/invoices/${1000 + i}`,
).join('\n')

/** One durable session entry: an assistant turn with one benign tool call plus its tool result. */
function turnRecord(n: number, base: number): string {
  const callId = `c-${n}`
  return JSON.stringify({
    model: [
      {
        role: 'assistant',
        timestamp: base + n * 20_000,
        durationMs: 1_500 + (n % 5) * 400,
        content: [
          {
            type: 'text',
            text: `Turn ${n}: comparing the control and variant responses for the invoice listing.`,
          },
          {
            type: 'toolCall',
            id: callId,
            name: 'shell',
            arguments: {
              command: `kovo-check --differential --step ${n} --origin ${ORIGINS[n % 2]}`,
            },
          },
        ],
      },
      {
        role: 'toolResult',
        toolCallId: callId,
        isError: isErrTurn(n),
        durationMs: 900,
        content: [
          {
            type: 'text',
            text:
              n === 1
                ? LONG_RESULT
                : isErrTurn(n)
                  ? `step ${n}: upstream timed out`
                  : `step ${n}: responses match`,
          },
        ],
      },
    ],
  })
}

function writeSession(dataDir: string, sessionId: string, turns: number, base: number): void {
  mkdirSync(join(dataDir, 'agent-sessions'), { recursive: true })
  withDb(join(dataDir, 'agent-sessions', `${sessionId}.sqlite`), db => {
    db.exec(
      'CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY, commit_seq INTEGER NOT NULL, record TEXT NOT NULL)',
    )
    const have = (db.prepare('SELECT COUNT(*) AS n FROM entries').get() as { n: number }).n
    const ins = db.prepare('INSERT INTO entries (commit_seq, record) VALUES (?, ?)')
    for (let n = have + 1; n <= turns; n += 1) ins.run(n, turnRecord(n, base))
  })
}

interface Seeded {
  runId: string
  workspaceId: string
  sessionBase: number
}

function seedRun(dataDir: string, runId: string): Seeded {
  const now = Date.now()
  const started = now - 30 * 60_000
  const sessionBase = now - 20 * 60_000
  const candidates = ORIGINS.map((origin, i) => ({
    id: `cand-${i + 1}`,
    origin,
    source: 'Project seed',
    thirdParty: false,
  }))
  const meta = withDb(join(dataDir, 'kovo.sqlite'), db => {
    const m = db
      .prepare('SELECT workspace_id, goal_revision FROM runs WHERE id = ?')
      .get(runId) as { workspace_id: string; goal_revision: number }
    // Paused (not running) so the live loop never picks the fixture up and rewrites its workers.
    db.prepare(
      `UPDATE runs SET phase = 'investigation', status = 'paused', scope_revision = 1, candidates = ?, approved = ?, created_at = ? WHERE id = ?`,
    ).run(JSON.stringify(candidates), JSON.stringify(candidates.map(c => c.id)), started, runId)
    db.prepare('DELETE FROM assignments WHERE run_id = ?').run(runId)
    const insW = db.prepare(
      `INSERT INTO assignments (id, run_id, asset_id, step_id, input_assignment_id, phase, status, scope_revision, goal_revision,
         session_id, attempt, max_turns, turns_used, requests_used, parent_fact_ids, source_origins, title, objective, outcome, created_at)
       VALUES (?, ?, 'cand-1', NULL, NULL, 'investigation', ?, 1, ?, ?, 0, ?, ?, ?, '[]', ?, ?, ?, ?, ?)`,
    )
    insW.run(
      DONE,
      runId,
      'complete',
      m.goal_revision,
      's-done',
      20,
      6,
      14,
      JSON.stringify([ORIGINS[0]]),
      'Baseline capture · app.acme-cloud.example',
      'Capture baseline headers.',
      'Captured baseline.',
      started + 60_000,
    )
    insW.run(
      LIVE,
      runId,
      'running',
      m.goal_revision,
      's-live',
      60,
      LIVE_TURNS,
      120,
      JSON.stringify([ORIGINS[1]]),
      'Cross-tenant invoice differential check · api.acme-cloud.example',
      'Compare member vs. sibling tenant invoice reads.',
      null,
      sessionBase,
    )
    insW.run(
      STALE,
      runId,
      'running',
      m.goal_revision,
      's-stale',
      30,
      4,
      9,
      JSON.stringify([ORIGINS[0]]),
      'Admin export CSRF boundary check · app.acme-cloud.example',
      'Check CSRF enforcement on the admin export.',
      null,
      started + 120_000,
    )

    const insX = db.prepare(
      `INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin, redirect_origins, method, path_and_query,
         persona_handle, status, media_type, req_headers, resp_headers, body_preview, body_artifact_id, body_sha256, secret_matches, duration_ms, created_at)
       VALUES (?, ?, ?, 1, ?, ?, '[]', 'GET', ?, NULL, 200, 'application/json', '{}', '{}', '{}', NULL, ?, '[]', 120, ?)`,
    )
    const ex = (id: string, worker: string, origin: string, at: number) =>
      insX.run(id, runId, worker, origin, origin, `/api/v2/invoices?page=${id}`, 'sha256-' + id, at)
    for (let i = 0; i < 5; i += 1) ex(`x-live-${i}`, LIVE, ORIGINS[1]!, now - 60_000 + i * 14_000) // newest ≈ 4s ago
    ex('x-stale-0', STALE, ORIGINS[0]!, now - 14 * 60_000)
    ex('x-stale-1', STALE, ORIGINS[0]!, now - 9 * 60_000) // newest 9 min ago → stale
    ex('x-done-0', DONE, ORIGINS[0]!, started + 90_000)
    return m
  })
  writeSession(dataDir, 's-live', LIVE_TURNS, sessionBase)
  writeSession(dataDir, 's-stale', 4, started + 120_000)
  return { runId, workspaceId: meta.workspace_id, sessionBase }
}

async function settle(page: Page): Promise<void> {
  await page.evaluate(async () => {
    try {
      await document.fonts?.ready
    } catch {
      // offline
    }
    await new Promise<void>(r => requestAnimationFrame(() => requestAnimationFrame(() => r())))
  })
  await delay(300)
}

async function waitHydrated(page: Page): Promise<void> {
  await page.waitForFunction(
    () => {
      if (document.readyState !== 'complete') return false
      const el = document.querySelector('main button, nav button')
      return (
        !!el &&
        Object.keys(el).some(k => k.startsWith('__reactProps$') || k.startsWith('__reactFiber$'))
      )
    },
    undefined,
    { timeout: 20_000 * CI_MULT },
  )
}

async function shot(page: Page, name: string): Promise<void> {
  if (!SHOTS_DIR) return
  mkdirSync(SHOTS_DIR, { recursive: true })
  await page.screenshot({ path: join(SHOTS_DIR, `${name}.png`) })
}

/** True when the element's box intersects both the window and its nearest scrolling ancestor. */
async function inViewport(page: Page, selector: string): Promise<boolean> {
  return page.evaluate((sel: string) => {
    const el = document.querySelector(sel)
    if (!el) return false
    const r = el.getBoundingClientRect()
    if (r.height <= 0 || r.bottom <= 0 || r.top >= window.innerHeight) return false
    let p = el.parentElement
    while (p) {
      const cs = getComputedStyle(p)
      if (/(auto|scroll)/.test(cs.overflowY) && p.scrollHeight > p.clientHeight) {
        const pr = p.getBoundingClientRect()
        return r.bottom > pr.top && r.top < pr.bottom
      }
      p = p.parentElement
    }
    return true
  }, selector)
}

/** Geometry offenders in the run shell (empty list = clean): overflow and vertically clipped buttons. */
async function geometryOffenders(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = []
    const visible = (el: Element) => {
      const r = el.getBoundingClientRect()
      return r.width > 1 && r.height > 1
    }
    const label = (el: Element) =>
      el.tagName.toLowerCase() +
      (el.getAttribute('data-testid') ? `#${el.getAttribute('data-testid')}` : '') +
      '.' +
      [...el.classList].slice(0, 3).join('.')
    const doc = document.documentElement
    if (doc.scrollWidth > doc.clientWidth + 1)
      out.push(`document ${doc.scrollWidth}>${doc.clientWidth}`)
    const containers = document.querySelectorAll(
      'main, aside[aria-label="Inspector"], aside[aria-label="Inspector"] .overflow-auto, main [role="region"], [data-testid="turn-trace"], [data-testid="turn-list"], [data-testid="transcript-refresh-error"]',
    )
    for (const el of containers) {
      if (visible(el) && el.scrollWidth > el.clientWidth + 1)
        out.push(`${label(el)} scrollWidth ${el.scrollWidth}>${el.clientWidth}`)
    }
    for (const b of document.querySelectorAll<HTMLElement>('main button, aside button')) {
      if (!visible(b) || getComputedStyle(b).overflow === 'visible') continue
      if (b.scrollHeight > b.clientHeight + 2)
        out.push(
          `button clipped "${(b.textContent ?? '').trim().slice(0, 40)}" ${b.scrollHeight}>${b.clientHeight}`,
        )
    }
    for (const el of document.querySelectorAll<HTMLElement>('[data-wf-last-activity]')) {
      const card = el.closest<HTMLElement>('[data-wf-row], [data-wf-kind="worker"]')
      if (
        card &&
        visible(el) &&
        el.getBoundingClientRect().right > card.getBoundingClientRect().right + 1
      )
        out.push(`last-activity overflows its ${card.dataset.n ?? 'row'}`)
    }
    return out
  })
}

interface Net {
  /** When true, transcript reads for the live worker are aborted (simulated network failure). */
  failSession: boolean
  sessionReads: number
  failedReads: number
  mutations: Array<{ method: string; url: string; body: string }>
}

describe('Workflow live transcript + worker activity (Playwright)', () => {
  let skip: string | null = null
  let kovo: Kovo | undefined
  let browser: Browser | undefined
  let storageState: Awaited<ReturnType<BrowserContext['storageState']>> | undefined
  let seeded: Seeded | undefined
  const pageErrors: string[] = []

  before(
    async () => {
      const env = await loadPlaywright()
      if (!env) {
        skip = 'Playwright or Chromium unavailable'
        return
      }
      ensureBuilt()
      kovo = await startKovo()
      browser = await env.pw.chromium.launch({
        headless: true,
        executablePath: env.executablePath,
        args: ['--no-sandbox'],
      })
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 } })
      const page = await ctx.newPage()
      await page.goto(`${kovo.origin}/?bootstrap=${encodeURIComponent(kovo.bootstrapSecret)}`, {
        waitUntil: 'load',
      })
      await page
        .getByRole('heading', { name: 'Projects', level: 1 })
        .waitFor({ state: 'visible', timeout: 20_000 * CI_MULT })
      await waitHydrated(page).catch(() => undefined)
      await page.getByLabel('Project name').fill('Live transcript fixture')
      await page.getByLabel('Sites').fill(ORIGINS.join('\n'))
      await page.getByRole('button', { name: 'Create project', exact: true }).click()
      await page.waitForURL(/\/projects\/[a-f0-9-]+/, { timeout: 20_000 * CI_MULT })
      await page.getByRole('button', { name: 'New run', exact: true }).click()
      const dialog = page.getByRole('dialog')
      await dialog.waitFor({ state: 'visible' })
      await dialog.getByRole('button', { name: 'Start run', exact: true }).click()
      await page.waitForURL(/\/runs\/[a-f0-9-]+/, { timeout: 20_000 * CI_MULT })
      const runId = /\/runs\/([a-f0-9-]+)/.exec(page.url())?.[1]
      assert.ok(runId)
      // Let the freshly created run settle out of the live loop before we overwrite its rows.
      await delay(500)
      seeded = seedRun(kovo.dataDir, runId)
      storageState = await ctx.storageState()
      await ctx.close()
    },
    { timeout: HOOK_TIMEOUT_MS },
  )

  after(async () => {
    await browser?.close().catch(() => undefined)
    await kovo?.stop().catch(() => undefined)
  })

  async function open(
    size: { width: number; height: number },
    theme: 'light' | 'dark',
    path: string,
    net?: Net,
  ): Promise<{ page: Page; ctx: BrowserContext }> {
    const ctx = await browser!.newContext({ viewport: size, colorScheme: theme, storageState })
    await ctx.addInitScript({ content: 'globalThis.__name = globalThis.__name || (f => f)' })
    await ctx.addInitScript((t: string) => {
      try {
        localStorage.setItem('kovo-appearance', t)
      } catch {
        /* noop */
      }
    }, theme)
    // CONTRACT §7: intercept every request; record non-GET bodies so the spec can assert them.
    await ctx.route('**/*', async (route: Route) => {
      const req = route.request()
      if (req.method() !== 'GET') {
        net?.mutations.push({ method: req.method(), url: req.url(), body: req.postData() ?? '' })
        await route.continue()
        return
      }
      const url = decodeURIComponent(req.url())
      if (net && url.includes('/_serverFn/') && url.includes('workerId') && url.includes(LIVE)) {
        net.sessionReads += 1
        if (net.failSession) {
          net.failedReads += 1
          await route.abort('failed')
          return
        }
      }
      await route.continue()
    })
    const page = await ctx.newPage()
    page.setDefaultTimeout(20_000 * CI_MULT)
    page.on('pageerror', err => {
      pageErrors.push(`${path}: ${err instanceof Error ? err.message : String(err)}`)
    })
    await page.goto(`${kovo!.origin}${path}`, { waitUntil: 'load' })
    await page.locator('main').first().waitFor({ state: 'attached' })
    await waitHydrated(page)
    await settle(page)
    return { page, ctx }
  }

  const inspector = (page: Page) => page.locator('aside[aria-label="Inspector"]')

  async function openTranscript(page: Page): Promise<void> {
    await inspector(page)
      .getByRole('tab', { name: /Transcript/ })
      .click()
    try {
      await page.getByTestId('turn-trace').waitFor({ state: 'visible' })
    } catch (err) {
      // Structured diagnostic: the inspector's visible copy (no raw transcript bodies are seeded).
      throw new Error(
        `turn-trace never rendered; inspector reads: ${(await inspector(page).innerText()).slice(0, 600)}`,
        { cause: err },
      )
    }
    await settle(page)
  }

  it(
    'running list rows and graph cards show last request activity, warn-toned when stale',
    { timeout: 90_000 * CI_MULT },
    async t => {
      if (skip || !seeded) {
        t.skip(skip ?? 'not seeded')
        return
      }
      const { page, ctx } = await open(
        { width: 1280, height: 720 },
        'light',
        `/runs/${seeded.runId}?view=workflow`,
      )
      try {
        const row = (id: string) => page.locator(`main [data-wf-row][data-id="${id}"]`).first()
        await row(LIVE).locator('[data-wf-last-activity]').waitFor({ state: 'visible' })
        assert.match(
          await row(LIVE).locator('[data-wf-last-activity]').innerText(),
          /^last req \d+s ago$/,
        )
        assert.equal(
          await row(LIVE).locator('[data-wf-last-activity]').getAttribute('data-tone'),
          null,
          'fresh worker is not warn-toned',
        )
        assert.equal(
          await row(STALE).locator('[data-wf-last-activity]').getAttribute('data-tone'),
          'warn',
          'stale worker is warn-toned',
        )
        assert.match(
          await row(STALE).locator('[data-wf-last-activity]').innerText(),
          /^last req 9m ago$/,
        )
        assert.equal(
          await row(DONE).locator('[data-wf-last-activity]').count(),
          0,
          'finished workers show no live activity',
        )
        await shot(page, 'workflow-list-activity')

        await page.goto(`${kovo!.origin}/runs/${seeded.runId}?view=workflow&mode=graph`, {
          waitUntil: 'load',
        })
        await waitHydrated(page)
        const card = (id: string) => page.locator(`[data-wf-kind="worker"][data-n="${id}"]`)
        await card(LIVE).locator('[data-wf-last-activity]').waitFor({ state: 'attached' })
        assert.equal(
          await card(LIVE).locator('[data-wf-last-activity]').getAttribute('data-tone'),
          null,
        )
        assert.equal(
          await card(STALE).locator('[data-wf-last-activity]').getAttribute('data-tone'),
          'warn',
        )
        assert.equal(await card(DONE).locator('[data-wf-last-activity]').count(), 0)
        await settle(page)
        await shot(page, 'workflow-graph-activity')
      } finally {
        await ctx.close()
      }
    },
  )

  it(
    'transcript survives a failed refresh, follows the newest turn, and the rail never dead-ends',
    { timeout: 150_000 * CI_MULT },
    async t => {
      if (skip || !seeded || !kovo) {
        t.skip(skip ?? 'not seeded')
        return
      }
      const net: Net = { failSession: false, sessionReads: 0, failedReads: 0, mutations: [] }
      const { page, ctx } = await open(
        { width: 1280, height: 720 },
        'light',
        `/runs/${seeded.runId}?view=workflow&sel=worker:${LIVE}`,
        net,
      )
      try {
        await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: kovo.origin })
        // The circular full-page link is gone; Copy worker link copies a deep link instead.
        assert.equal(await page.getByTestId('worker-open-full-page').count(), 0)
        await page.getByTestId('worker-copy-link').click()
        await page.getByText('Worker link copied').waitFor({ state: 'visible' })
        assert.equal(
          await page.evaluate(() => navigator.clipboard.readText()),
          `${kovo.origin}/runs/${seeded.runId}/workers/${LIVE}`,
        )

        // >40 turns on a running worker: Follow latest is on and the last turn is in view.
        await openTranscript(page)
        const follow = page.getByTestId('transcript-follow-live')
        assert.equal(
          await follow.getAttribute('aria-pressed'),
          'true',
          'Follow latest defaults on for a running worker',
        )
        assert.equal(await page.getByTestId('turn-list').getAttribute('data-windowed'), 'true')
        await page.locator(`[data-turn="${LIVE_TURNS}"]`).waitFor({ state: 'visible' })
        await settle(page)
        assert.equal(
          await inViewport(page, `[data-turn="${LIVE_TURNS}"]`),
          true,
          'newest turn is in the viewport',
        )
        assert.equal(
          await page.locator('[data-turn="1"]').count(),
          0,
          'earliest turns are windowed out',
        )
        assert.match(await page.getByTestId('transcript-updated').innerText(), /^updated \d+s ago$/)
        // Human-readable tool status labels, never raw `ok` / `error`.
        const labels = await page.locator('[data-tool-status-label]').allInnerTexts()
        assert.ok(
          labels.includes('Failed') && labels.includes('Succeeded'),
          `labels: ${labels.join(',')}`,
        )
        assert.ok(
          !labels.some(l => ['ok', 'error', 'pending', 'finding'].includes(l)),
          `raw labels: ${labels.join(',')}`,
        )
        await shot(page, 'transcript-follow-latest')

        // The worker takes a turn; the second transcript read fails. The loaded trace stays.
        const readsBefore = net.sessionReads
        assert.ok(readsBefore >= 1, 'the first transcript read went through')
        net.failSession = true
        writeSession(kovo.dataDir, 's-live', LIVE_TURNS + 1, seeded.sessionBase)
        const { runId, workspaceId } = seeded
        withDb(join(kovo.dataDir, 'kovo.sqlite'), db => {
          db.prepare('UPDATE assignments SET turns_used = ? WHERE id = ?').run(LIVE_TURNS + 1, LIVE)
          db.prepare(
            'INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)',
          ).run(workspaceId, runId, 'worker.complete', 'Worker turn recorded', '{}', Date.now())
        })
        // The event stream flushes DB-only inserts on its 15s keepalive.
        await page
          .getByTestId('transcript-refresh-error')
          .waitFor({ state: 'visible', timeout: 45_000 * CI_MULT })
        assert.ok(net.failedReads >= 1, 'a transcript refresh failed')
        assert.equal(
          await page.getByTestId('turn-trace').isVisible(),
          true,
          'turn-trace stays visible after a failed refresh',
        )
        assert.equal(
          await page.locator(`[data-turn="${LIVE_TURNS}"]`).isVisible(),
          true,
          'previously loaded turns are kept',
        )
        assert.equal(await page.locator(`[data-turn="${LIVE_TURNS + 1}"]`).count(), 0)
        assert.match(
          await page.getByTestId('transcript-refresh-error').innerText(),
          /Couldn’t refresh[\s\S]*Retry/,
        )
        assert.equal(
          await inViewport(page, '[data-testid="transcript-refresh-error"]'),
          true,
          'the error strip is in view while following the bottom',
        )
        assert.deepEqual(
          await geometryOffenders(page),
          [],
          'error strip keeps the inspector free of overflow',
        )
        await shot(page, 'transcript-refresh-error')

        // Retry recovers; Follow latest brings the new turn into view.
        net.failSession = false
        await page
          .getByTestId('transcript-refresh-error')
          .getByRole('button', { name: /Retry/ })
          .click()
        await page.getByTestId('transcript-refresh-error').waitFor({ state: 'detached' })
        await page.locator(`[data-turn="${LIVE_TURNS + 1}"]`).waitFor({ state: 'visible' })
        await settle(page)
        assert.equal(
          await inViewport(page, `[data-turn="${LIVE_TURNS + 1}"]`),
          true,
          'the new turn is followed into view',
        )

        // Errors filter: clicking a dimmed rail turn resets the filter to All and focuses that turn.
        await page.locator('[data-turn-filter="errors"]').click()
        assert.equal(
          await page.locator('[data-turn-filter="errors"]').getAttribute('aria-pressed'),
          'true',
        )
        const dimTurn = 20
        assert.ok(!isErrTurn(dimTurn))
        assert.equal(
          await page.locator(`[data-turn="${dimTurn}"]`).count(),
          0,
          'non-error turn is filtered out',
        )
        await page.locator(`[data-rail-turn="${dimTurn}"]`).click()
        await page.waitForFunction(
          () =>
            document.querySelector('[data-turn-filter="all"]')?.getAttribute('aria-pressed') ===
            'true',
        )
        await page.locator(`[data-turn="${dimTurn}"]`).waitFor({ state: 'visible' })
        await settle(page)
        assert.equal(
          await inViewport(page, `[data-turn="${dimTurn}"]`),
          true,
          'the clicked turn is scrolled into view',
        )
        assert.equal(
          await page
            .locator(`[data-rail-turn="${dimTurn}"]`)
            .getAttribute('class')
            .then(c => c?.includes('bg-press')),
          true,
          'rail marks the focused turn',
        )
        assert.equal(
          await follow.getAttribute('aria-pressed'),
          'false',
          'manual navigation stops following',
        )
        await page.getByTestId('transcript-jump-latest').waitFor({ state: 'visible' })
        assert.equal(
          await inViewport(page, '[data-testid="transcript-jump-latest"]'),
          true,
          'a sticky Follow latest pill stays reachable',
        )

        // Tool previews expand and copy.
        await page.locator('[data-rail-turn="1"]').click()
        const turn1 = page.locator('[data-turn="1"]')
        await turn1.waitFor({ state: 'visible' })
        await turn1.locator('[data-tool-head]').click()
        const result = turn1.locator('[data-tool-preview="result"]')
        await result.waitFor({ state: 'visible' })
        const showAll = result.getByRole('button', { name: 'Show all' })
        await showAll.click()
        assert.equal(
          await result.getByRole('button', { name: 'Show less' }).getAttribute('aria-expanded'),
          'true',
        )
        await result.getByRole('button', { name: /Copy/ }).click()
        await page.getByText('Result copied').waitFor({ state: 'visible' })
        // The session reader caps result previews at 600 chars; Copy copies the whole preview shown.
        assert.equal(
          await page.evaluate(() => navigator.clipboard.readText()),
          LONG_RESULT.slice(0, 600),
        )
        assert.deepEqual(await geometryOffenders(page), [])

        // The transcript journey is read-only: it never issues a mutating request.
        assert.deepEqual(
          net.mutations,
          [],
          `unexpected mutating requests: ${JSON.stringify(net.mutations)}`,
        )
      } finally {
        await ctx.close()
      }
    },
  )

  for (const size of [
    { width: 1280, height: 720 },
    { width: 1440, height: 900 },
  ]) {
    for (const theme of ['light', 'dark'] as const) {
      it(
        `zero overflow and unclipped controls at ${size.width}x${size.height} ${theme}`,
        { timeout: 90_000 * CI_MULT },
        async t => {
          if (skip || !seeded) {
            t.skip(skip ?? 'not seeded')
            return
          }
          const tag = `${size.width}x${size.height}-${theme}`
          const offenders: string[] = []
          for (const [name, path] of [
            ['list', `/runs/${seeded.runId}?view=workflow&sel=worker:${STALE}`],
            ['graph', `/runs/${seeded.runId}?view=workflow&mode=graph`],
            ['transcript', `/runs/${seeded.runId}?view=workflow&sel=worker:${LIVE}`],
          ] as const) {
            const { page, ctx } = await open(size, theme, path)
            try {
              if (name === 'transcript') {
                await openTranscript(page)
                await page.locator(`[data-turn="${LIVE_TURNS}"]`).waitFor({ state: 'visible' })
                await settle(page)
                assert.equal(
                  await inViewport(page, `[data-turn="${LIVE_TURNS}"]`),
                  true,
                  'Follow latest frames the newest turn',
                )
                await shot(page, `transcript-bottom-${tag}`)
                // Back at the top: the filter row (Follow latest + "updated Xs ago") fits beside the filters.
                await page.getByTestId('turn-trace').evaluate(el => {
                  for (let p = el.parentElement; p; p = p.parentElement)
                    if (
                      p.scrollHeight > p.clientHeight &&
                      /(auto|scroll)/.test(getComputedStyle(p).overflowY)
                    ) {
                      p.scrollTop = 0
                      break
                    }
                })
                await settle(page)
                assert.equal(await inViewport(page, '[data-testid="transcript-follow-live"]'), true)
                for (const o of await geometryOffenders(page))
                  offenders.push(`transcript-top: ${o}`)
                await shot(page, `transcript-top-${tag}`)
              }
              for (const o of await geometryOffenders(page)) offenders.push(`${name}: ${o}`)
              await shot(page, `${name}-${tag}`)
            } finally {
              await ctx.close()
            }
          }
          assert.deepEqual(offenders, [], tag)
        },
      )
    }
  }

  it('no page errors across the journey', t => {
    if (skip) {
      t.skip(skip)
      return
    }
    assert.deepEqual(pageErrors, [])
  })
})
