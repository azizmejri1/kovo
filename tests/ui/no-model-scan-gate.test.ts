/**
 * NO-MODEL-SCAN-UX (a): web-UI scans fail closed without an enabled model profile.
 *
 * - RPC: `runsRpc.createRun` and `runsRpc.commandRun({ action: 'scope' | 'resume' })` reject with
 *   `MODEL_REQUIRED` until an enabled profile exists; `pause` stays available.
 * - Playwright: the New Run sheet disables "Start run", offers "Configure a model", opens the
 *   quick-add `ModelProfileSheet` in place, preserves the run form, and unlocks once a model is saved;
 *   the consent view gates "Approve & start" the same way.
 *
 * `--no-llm` stays an internal CLI/benchmark path: those callers use `Store` directly, never `runsRpc`.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Browser, BrowserContext, Locator, Page } from '@playwright/test'
import { createActionContext } from '../../src/server/app/action-context.ts'
import type { ActionContext } from '../../src/server/app/action-context.ts'
import { projectsRpc } from '../../src/server/app/rpc/projects.ts'
import { runsRpc } from '../../src/server/app/rpc/runs.ts'
import { newRun } from '../../src/domain.ts'
import { Store } from '../../src/server/store.ts'
import { HARDENED_NODE_FLAGS } from '../app.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')

// ---------------------------------------------------------------------------------------------
// RPC fail-closed guard
// ---------------------------------------------------------------------------------------------

function rpcContext(storage: Store): { ctx: ActionContext; wakes: () => number } {
  let wakes = 0
  const execution = {
    // Background subdomain discovery is never launched in this hermetic test (zero network).
    runSupervisedBackgroundTask: async () => {},
    wake: () => { wakes += 1 },
  }
  const ctx = createActionContext({
    store: () => storage,
    execution: () => execution as unknown as ReturnType<ActionContext['execution']>,
    vcs: { authStatus: () => ({ configured: false }) } as unknown as ActionContext['vcs'],
  })
  return { ctx, wakes: () => wakes }
}

describe('MODEL_REQUIRED server guard (runsRpc)', () => {
  let dir = ''
  let storage: Store
  const previousEnv = { model: process.env.KOVO_ALLOW_LOCAL_MODEL, lab: process.env.KOVO_ALLOW_LOCAL_LAB }

  before(() => {
    process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    dir = mkdtempSync(join(tmpdir(), 'kovo-no-model-gate-rpc-'))
    storage = new Store(dir)
  })

  after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    for (const [key, value] of [['KOVO_ALLOW_LOCAL_MODEL', previousEnv.model], ['KOVO_ALLOW_LOCAL_LAB', previousEnv.lab]] as const) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  })

  it('rejects createRun / scope / resume without an enabled model and accepts them once one exists', async () => {
    const { ctx } = rpcContext(storage)
    const project = storage.createProject({
      requestId: randomUUID(),
      name: 'No-model gate',
      seeds: ['http://127.0.0.1:9'],
      environment: 'local-lab',
      includeSubdomains: false,
    })
    const runInput = () => newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify the no-model scan gate',
      sourceMode: 'public',
      capabilityTier: 1,
      approvalPolicy: 'auto_review',
      budgetUsd: 1,
      budgetRequests: 50,
      maxRpsPerOrigin: 1,
    })

    // projectData exposes the flag the UI gates on.
    assert.equal(projectsRpc.projectData(ctx, { projectId: project.id }).hasModel, false)

    // 1. createRun fails closed and creates nothing.
    const runsBefore = storage.projectDetail(project.id).runs.length
    await assert.rejects(runsRpc.createRun(ctx, runInput()), /^Error: MODEL_REQUIRED: Configure an AI model provider in Settings/)
    assert.equal(storage.projectDetail(project.id).runs.length, runsBefore, 'a rejected createRun must not persist a run')

    // A disabled profile does not count as configured.
    await seedEnabledModelProfile(storage, { name: 'Disabled fixture', enabled: false })
    await assert.rejects(runsRpc.createRun(ctx, runInput()), /MODEL_REQUIRED/)
    assert.equal(projectsRpc.projectData(ctx, { projectId: project.id }).hasModel, false)

    // 2. With an enabled profile, createRun succeeds.
    const profileId = await seedEnabledModelProfile(storage)
    assert.equal(projectsRpc.projectData(ctx, { projectId: project.id }).hasModel, true)
    const created = await runsRpc.createRun(ctx, runInput())
    const review = storage.run(created.id)
    assert.equal(review.phase, 'review', 'local-lab run lands in scope review after auto-discover')
    const scope = () => ({
      requestId: randomUUID(),
      runId: created.id,
      action: 'scope' as const,
      assetIds: review.candidates.map(c => c.id),
      expectedScopeRevision: review.scopeRevision,
      consent: true as const,
    })

    // 3. Disable the model mid-flow: scope approval fails closed, the run stays in review.
    storage.client.prepare('UPDATE model_profiles SET enabled = 0 WHERE id = ?').run(profileId)
    await assert.rejects(runsRpc.commandRun(ctx, scope()), /MODEL_REQUIRED/)
    assert.equal(storage.run(created.id).phase, 'review')

    // 4. Re-enable: scope approval starts the run.
    storage.client.prepare('UPDATE model_profiles SET enabled = 1 WHERE id = ?').run(profileId)
    await runsRpc.commandRun(ctx, scope())
    assert.equal(storage.run(created.id).status, 'running')

    // 5. Disable again: pause still works (wind-down is never gated), resume fails closed.
    storage.client.prepare('UPDATE model_profiles SET enabled = 0 WHERE id = ?').run(profileId)
    await runsRpc.commandRun(ctx, { requestId: randomUUID(), runId: created.id, action: 'pause' })
    assert.equal(storage.run(created.id).status, 'paused')
    await assert.rejects(
      runsRpc.commandRun(ctx, { requestId: randomUUID(), runId: created.id, action: 'resume' }),
      /MODEL_REQUIRED/,
    )
    assert.equal(storage.run(created.id).status, 'paused')

    // 6. Re-enable: resume succeeds.
    storage.client.prepare('UPDATE model_profiles SET enabled = 1 WHERE id = ?').run(profileId)
    await runsRpc.commandRun(ctx, { requestId: randomUUID(), runId: created.id, action: 'resume' })
    assert.equal(storage.run(created.id).status, 'running')
  })
})

// ---------------------------------------------------------------------------------------------
// Playwright: New Run sheet + consent gate with in-place quick-add
// ---------------------------------------------------------------------------------------------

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
      // Try next candidate package.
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
  const serverEntry = resolve(REPO_ROOT, 'build/server/server.js')
  const clientDir = resolve(REPO_ROOT, 'build/client')
  if (existsSync(serverEntry) && existsSync(clientDir)) return
  execFileSync('npm', ['run', 'build'], { cwd: REPO_ROOT, stdio: 'pipe' })
}

/** Minimal Responses-API SSE stream returning one tool call (the model connection check). */
function responsesSseToolCall(toolName: string, args: Record<string, unknown>): string {
  const responseId = `resp_${randomUUID().slice(0, 12)}`
  const fcId = `fc_${randomUUID().slice(0, 8)}`
  const callId = `call_${randomUUID().slice(0, 8)}`
  const serialized = JSON.stringify(args)
  const item = { id: fcId, type: 'function_call', call_id: callId, name: toolName }
  const events: Record<string, unknown>[] = [
    { type: 'response.created', response: { id: responseId, status: 'in_progress', output: [] } },
    { type: 'response.output_item.added', output_index: 0, item: { ...item, status: 'in_progress', arguments: '' } },
    { type: 'response.function_call_arguments.delta', output_index: 0, item_id: fcId, delta: serialized },
    { type: 'response.function_call_arguments.done', output_index: 0, item_id: fcId, name: toolName, arguments: serialized },
    { type: 'response.output_item.done', output_index: 0, item: { ...item, status: 'completed', arguments: serialized } },
    {
      type: 'response.completed',
      response: {
        id: responseId,
        status: 'completed',
        output: [{ ...item, status: 'completed', arguments: serialized }],
        usage: { input_tokens: 120, output_tokens: 32, total_tokens: 152 },
      },
    },
  ]
  return `${events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')}data: [DONE]\n\n`
}

/** Loopback mock provider that answers the save-time connection check (zero external LLM). */
async function startMockModelProvider(acceptedKey: string): Promise<{ origin: string; server: Server }> {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      for await (const _chunk of req) { /* drain */ }
      if (String(req.headers.authorization ?? '') !== `Bearer ${acceptedKey}`) {
        res.writeHead(401, { 'content-type': 'application/json' }).end(JSON.stringify({ error: { message: 'Invalid mock API key' } }))
        return
      }
      res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' })
        .end(responsesSseToolCall('kovo_connection', { status: 'ready' }))
    })().catch(() => {
      if (!res.headersSent) res.writeHead(500)
      res.end()
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const addr = server.address()
  if (!addr || typeof addr === 'string') throw new Error('Could not bind mock model provider.')
  return { origin: `http://127.0.0.1:${addr.port}`, server }
}

interface SpawnedKovoServer {
  origin: string
  dataDir: string
  bootstrapSecret: string
  stop(): Promise<void>
}

async function startKovoServer(): Promise<SpawnedKovoServer> {
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-no-model-gate-ui-'))
  const port = await findFreePort()
  const origin = `http://127.0.0.1:${port}`
  let output = ''
  const child: ChildProcess = spawn(process.execPath, [...HARDENED_NODE_FLAGS, 'scripts/serve.ts'], {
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
  })
  child.stdout?.on('data', chunk => { output += String(chunk) })
  child.stderr?.on('data', chunk => { output += String(chunk) })

  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit')
      child.kill('SIGTERM')
      const timedOut = await Promise.race([exited.then(() => false), delay(3_000, undefined, { ref: false }).then(() => true)])
      if (timedOut && child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL')
        await once(child, 'exit')
      }
    }
    await rm(dataDir, { recursive: true, force: true })
  }

  let healthy = false
  for (let attempt = 0; attempt < 150 && child.exitCode === null; attempt += 1) {
    try {
      const res = await fetch(`${origin}/health`, { signal: AbortSignal.timeout(300) })
      if (res.ok) {
        healthy = true
        break
      }
    } catch {
      // Server not bound yet.
    }
    await delay(70)
  }
  if (!healthy) {
    await stop()
    throw new Error(`scripts/serve.ts failed to start on ${origin}.\n${output}`)
  }
  let bootstrapSecret = ''
  for (let read = 0; read < 30 && !bootstrapSecret; read += 1) {
    try {
      bootstrapSecret = (await readFile(join(dataDir, 'bootstrap'), 'utf8')).trim()
    } catch {
      await delay(50)
    }
  }
  if (!bootstrapSecret) {
    await stop()
    throw new Error(`Bootstrap secret file was not written in ${dataDir}.\n${output}`)
  }
  return { origin, dataDir, bootstrapSecret, stop }
}

function withSqlite<T>(dataDir: string, fn: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    return fn(db)
  } finally {
    db.close()
  }
}

async function setAppearance(page: Page, mode: 'light' | 'dark'): Promise<void> {
  await page.evaluate(next => {
    const root = (globalThis as unknown as { document: { documentElement: { setAttribute(k: string, v: string): void } } }).document.documentElement
    root.setAttribute('data-appearance', next)
    root.setAttribute('data-theme', next)
  }, mode)
}

/**
 * Wait until the page has loaded, its webfonts have settled and `target` (the control the test
 * interacts with next) is visible and hydrated (React props attached). This replaces
 * `waitUntil: 'networkidle'` (a fixed ≥500ms idle window per navigation) with the readiness the
 * test actually needs; every assertion after it still waits on its own concrete element.
 */
async function waitInteractive(page: Page, target: Locator): Promise<void> {
  await target.waitFor({ state: 'visible', timeout: 15_000 })
  await page.waitForLoadState('load')
  await page.evaluate(() => document.fonts?.ready)
  const deadline = Date.now() + 15_000
  while (!(await target.evaluate(el => Object.keys(el).some(k => k.startsWith('__reactProps$'))).catch(() => false))) {
    if (Date.now() > deadline) throw new Error('target control never hydrated')
    await delay(25)
  }
}

async function assertNoOverflow(locator: Locator, label: string): Promise<void> {
  const m = await locator.evaluate(el => ({
    scrollWidth: el.scrollWidth,
    clientWidth: el.clientWidth,
  }))
  assert.ok(m.scrollWidth <= m.clientWidth + 1, `${label} must not overflow horizontally: ${JSON.stringify(m)}`)
}

async function assertNotClipped(locator: Locator, label: string): Promise<void> {
  const m = await locator.evaluate(el => ({
    scrollWidth: el.scrollWidth,
    clientWidth: el.clientWidth,
    scrollHeight: el.scrollHeight,
    clientHeight: el.clientHeight,
  }))
  assert.ok(m.scrollHeight <= m.clientHeight + 2, `${label} text must not clip vertically: ${JSON.stringify(m)}`)
  assert.ok(m.scrollWidth <= m.clientWidth + 1, `${label} text must not clip horizontally: ${JSON.stringify(m)}`)
}

async function assertInViewport(page: Page, locator: Locator, label: string): Promise<void> {
  const box = await locator.boundingBox()
  const vp = page.viewportSize()
  assert.ok(box && vp, `${label} must have a bounding box`)
  assert.ok(box.y >= 0 && box.y + box.height <= vp.height + 1, `${label} must be visible above the fold: ${JSON.stringify(box)}`)
  assert.ok(box.x >= 0 && box.x + box.width <= vp.width + 1, `${label} must be inside the viewport width: ${JSON.stringify(box)}`)
}

describe('NO-MODEL-SCAN-UX (a): Playwright New Run + consent gate', { timeout: 150_000 }, () => {
  const MODEL_KEY = `sk-no-model-gate-${randomUUID().replace(/-/g, '')}`
  let skipReason: string | null = null
  let kovo: SpawnedKovoServer | undefined
  let modelServer: { origin: string; server: Server } | undefined
  let browser: Browser | undefined
  let context: BrowserContext | undefined
  let page: Page | undefined
  const pageErrors: string[] = []
  let projectId = ''

  before(async () => {
    const pwEnv = await loadPlaywright()
    if (!pwEnv) {
      skipReason = 'Playwright or Chromium binary unavailable in this environment'
      return
    }
    ensureBuilt()
    // Chromium boots while the mock provider and serve.ts come up.
    const launching = pwEnv.pw.chromium.launch({ headless: true, executablePath: pwEnv.executablePath, args: ['--no-sandbox'] })
    try {
      modelServer = await startMockModelProvider(MODEL_KEY)
      kovo = await startKovoServer()
    } finally {
      browser = await launching
    }
    context = await browser.newContext({ viewport: { width: 1280, height: 720 } })
    page = await context.newPage()
    page.on('pageerror', err => { pageErrors.push(err instanceof Error ? err.message : String(err)) })

    await page.goto(`${kovo.origin}/?bootstrap=${encodeURIComponent(kovo.bootstrapSecret)}`, { waitUntil: 'domcontentloaded' })
    await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor({ state: 'visible', timeout: 15_000 })
    await page.getByLabel('Project name').fill('No Model Gate Lab')
    // Local-lab loopback target: auto-discovery is skipped, so creating a run sends zero external traffic.
    await page.getByLabel('Sites').fill('http://127.0.0.1:9')
    await page.getByRole('button', { name: /Advanced configuration/ }).click()
    await page.locator('select[name="environment"]').selectOption('local-lab')
    await page.getByRole('button', { name: 'Create project', exact: true }).click()
    await page.waitForURL(/\/projects\/[a-f0-9-]+/, { timeout: 15_000 })
    projectId = /\/projects\/([a-f0-9-]+)/.exec(page.url())?.[1] ?? ''
    assert.ok(projectId, `Expected project URL, got ${page.url()}`)
  })

  after(async () => {
    if (context) await context.close().catch(() => {})
    if (browser) await browser.close().catch(() => {})
    if (kovo) await kovo.stop().catch(() => {})
    if (modelServer) {
      modelServer.server.closeAllConnections()
      await new Promise<void>(done => modelServer!.server.close(() => done()))
    }
  })

  it('New Run: gates Start run, quick-adds a model in place, preserves the form, then unlocks', async t => {
    if (skipReason || !page || !kovo || !modelServer) {
      t.skip(skipReason ?? 'Browser setup unavailable')
      return
    }
    const captureDir = process.env.KOVO_CAPTURE_NO_MODEL_SHOTS_DIR
    if (captureDir) mkdirSync(captureDir, { recursive: true })

    const viewports = [
      { width: 1280, height: 720, shots: [['light', 'kovo-no-model-scan-gate-1280-light.png'], ['dark', 'kovo-no-model-scan-gate-1280-dark.png']] },
      { width: 1440, height: 900, shots: [['light', 'kovo-no-model-scan-gate-1440-light.png'], ['dark', 'kovo-no-model-scan-gate-1440-dark.png']] },
    ] as const

    for (const vp of viewports) {
      await page.setViewportSize({ width: vp.width, height: vp.height })
      await page.goto(`${kovo.origin}/projects/${projectId}`, { waitUntil: 'domcontentloaded' })
      await waitInteractive(page, page.getByRole('button', { name: 'New run', exact: true }))
      await page.getByRole('button', { name: 'New run', exact: true }).click()
      const dialog = page.getByRole('dialog')
      await dialog.waitFor({ state: 'visible', timeout: 10_000 })

      const callout = dialog.getByTestId('model-required-callout')
      await callout.waitFor({ state: 'visible', timeout: 5_000 })
      const calloutText = await callout.innerText()
      assert.match(calloutText, /Add an AI model provider to start scanning/)
      assert.match(calloutText, /requires an enabled LLM model profile/)

      const start = dialog.getByRole('button', { name: 'Start run', exact: true })
      assert.equal(await start.isDisabled(), true, `Start run must be disabled without a model at ${vp.width}x${vp.height}`)
      assert.equal(await start.getAttribute('aria-disabled'), 'true')
      const configure = dialog.getByRole('button', { name: 'Configure a model', exact: true })
      assert.equal(await configure.isEnabled(), true)

      await assertNoOverflow(dialog, `New Run dialog at ${vp.width}x${vp.height}`)
      await assertNoOverflow(callout, `Model-required callout at ${vp.width}x${vp.height}`)
      for (const [label, button] of [['Start run', start], ['Configure a model', configure]] as const) {
        await assertNotClipped(button, `${label} at ${vp.width}x${vp.height}`)
        await assertInViewport(page, button, `${label} at ${vp.width}x${vp.height}`)
      }
      const startBox = await start.boundingBox()
      const configureBox = await configure.boundingBox()
      assert.ok(startBox && configureBox)
      assert.ok(
        configureBox.x + configureBox.width <= startBox.x + 1 || startBox.x + startBox.width <= configureBox.x + 1,
        'Configure a model and Start run must not overlap',
      )

      if (captureDir) {
        for (const [mode, name] of vp.shots) {
          await setAppearance(page, mode)
          await page.screenshot({ path: join(captureDir, name), fullPage: false, animations: 'disabled' })
        }
        await setAppearance(page, 'light')
      }
      await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
      await dialog.waitFor({ state: 'hidden', timeout: 5_000 })
    }

    // Quick-add flow at 1280x720: customize the run form, add a model in place, form state survives.
    await page.setViewportSize({ width: 1280, height: 720 })
    await page.goto(`${kovo.origin}/projects/${projectId}`, { waitUntil: 'domcontentloaded' })
    await waitInteractive(page, page.getByRole('button', { name: 'New run', exact: true }))
    await page.getByRole('button', { name: 'New run', exact: true }).click()
    const runDialog = page.locator('[data-slot="new-run-form"]')
    await runDialog.waitFor({ state: 'visible', timeout: 10_000 })
    await runDialog.getByRole('radio', { name: /Passive Scan/ }).click()
    await runDialog.locator('[name="budgetUsd"]').fill('12')
    const goalField = runDialog.locator('textarea').first()
    const hasGoal = await goalField.count() > 0 && await goalField.isVisible()
    if (hasGoal) await goalField.fill('Focus on the billing export endpoints')
    const summaryBefore = await runDialog.locator('[data-slot="new-run-footer-summary"]').innerText()
    assert.match(summaryBefore, /Passive Scan · \$12 cap/)

    await runDialog.getByRole('button', { name: 'Configure a model', exact: true }).click()
    const sheet = page.getByRole('dialog').filter({ hasText: 'Add model profile' })
    await sheet.waitFor({ state: 'visible', timeout: 10_000 })
    assert.equal(page.url().includes(`/projects/${projectId}`), true, 'Quick-add must not navigate away from the project')
    assert.equal(await runDialog.isVisible(), true, 'New Run sheet stays mounted under the quick-add modal')
    await assertNoOverflow(sheet, 'Quick-add model sheet')
    if (captureDir) {
      await page.screenshot({ path: join(captureDir, 'kovo-no-model-quick-add-1280-light.png'), fullPage: false, animations: 'disabled' })
      await setAppearance(page, 'dark')
      await page.screenshot({ path: join(captureDir, 'kovo-no-model-quick-add-1280-dark.png'), fullPage: false, animations: 'disabled' })
      await setAppearance(page, 'light')
    }

    await sheet.getByRole('radio', { name: /Custom provider/ }).click()
    await sheet.locator('input[name="endpoint"]').fill(`${modelServer.origin}/api/v1`)
    await sheet.locator('input[name="key"]').fill(MODEL_KEY)
    await sheet.getByRole('button', { name: 'Save model', exact: true }).click()
    await sheet.waitFor({ state: 'hidden', timeout: 15_000 })

    // Back on the untouched New Run sheet: gate lifted, inputs intact.
    await runDialog.waitFor({ state: 'visible', timeout: 5_000 })
    const start = runDialog.getByRole('button', { name: 'Start run', exact: true })
    await page.waitForFunction(
      () => {
        const button = [...document.querySelectorAll('[data-slot="new-run-form"] button[type="submit"]')][0] as HTMLButtonElement | undefined
        return Boolean(button && !button.disabled)
      },
      undefined,
      { timeout: 10_000 },
    )
    assert.equal(await start.getAttribute('aria-disabled'), null)
    assert.equal(await runDialog.getByTestId('model-required-callout').count(), 0)
    assert.equal(await runDialog.getByRole('button', { name: 'Configure a model', exact: true }).count(), 0)
    assert.equal(await runDialog.getByRole('radio', { name: /Passive Scan/ }).getAttribute('aria-checked'), 'true')
    assert.equal(await runDialog.locator('[name="budgetUsd"]').inputValue(), '12')
    if (hasGoal) assert.equal(await goalField.inputValue(), 'Focus on the billing export endpoints')
    if (captureDir) await page.screenshot({ path: join(captureDir, 'kovo-no-model-unlocked-1280-light.png'), fullPage: false, animations: 'disabled' })

    const profileCount = withSqlite(kovo.dataDir, db =>
      (db.prepare('SELECT COUNT(*) AS n FROM model_profiles WHERE enabled = 1').get() as { n: number }).n)
    assert.equal(profileCount, 1)

    // Start the run (local-lab loopback seed, auto-discovery skipped) and land in scope review.
    await start.click()
    await page.waitForURL(/\/runs\/[a-f0-9-]+/, { timeout: 15_000 })
    await page.getByRole('heading', { name: 'Review scope', level: 1 }).waitFor({ state: 'visible', timeout: 15_000 })
    assert.deepEqual(pageErrors, [], `Unexpected browser pageerror(s): ${pageErrors.join('; ')}`)
  })

  it('Consent: disabling the model gates Approve & start until a model is quick-added in place', async t => {
    if (skipReason || !page || !kovo || !modelServer) {
      t.skip(skipReason ?? 'Browser setup unavailable')
      return
    }
    assert.match(page.url(), /\/runs\/[a-f0-9-]+/, 'previous test leaves the page on the new run')
    withSqlite(kovo.dataDir, db => db.prepare('UPDATE model_profiles SET enabled = 0').run())

    for (const vp of [{ width: 1280, height: 720 }, { width: 1440, height: 900 }]) {
      await page.setViewportSize(vp)
      await page.reload({ waitUntil: 'domcontentloaded' })
      await page.getByRole('heading', { name: 'Review scope', level: 1 }).waitFor({ state: 'visible', timeout: 15_000 })
      const approve = page.getByTestId('consent-approve')
      await waitInteractive(page, page.getByTestId('consent-sticky-bar').getByRole('button', { name: 'Configure a model', exact: true }))
      await page.getByTestId('model-required-callout').waitFor({ state: 'visible', timeout: 10_000 })
      assert.equal(await approve.isDisabled(), true, `Approve & start must be disabled without a model at ${vp.width}x${vp.height}`)
      assert.equal(await approve.getAttribute('aria-disabled'), 'true')
      assert.match(await page.getByTestId('consent-footer-note').innerText(), /Add an AI model provider to start scanning/)
      const configure = page.getByTestId('consent-sticky-bar').getByRole('button', { name: 'Configure a model', exact: true })
      await assertInViewport(page, configure, `Consent Configure a model at ${vp.width}x${vp.height}`)
      await assertInViewport(page, approve, `Approve & start at ${vp.width}x${vp.height}`)
      await assertNotClipped(configure, `Consent Configure a model at ${vp.width}x${vp.height}`)
      await assertNoOverflow(page.getByTestId('consent-scroll-container'), `Consent scroll container at ${vp.width}x${vp.height}`)
    }

    await page.getByTestId('consent-sticky-bar').getByRole('button', { name: 'Configure a model', exact: true }).click()
    const sheet = page.getByRole('dialog').filter({ hasText: 'Add model profile' })
    await sheet.waitFor({ state: 'visible', timeout: 10_000 })
    await sheet.getByRole('radio', { name: /Custom provider/ }).click()
    await sheet.locator('input[name="endpoint"]').fill(`${modelServer.origin}/api/v1`)
    await sheet.locator('input[name="key"]').fill(MODEL_KEY)
    await sheet.getByRole('button', { name: 'Save model', exact: true }).click()
    await sheet.waitFor({ state: 'hidden', timeout: 15_000 })

    await page.waitForFunction(
      () => {
        const button = document.querySelector('[data-testid="consent-approve"]') as HTMLButtonElement | null
        return Boolean(button && !button.disabled)
      },
      undefined,
      { timeout: 10_000 },
    )
    assert.match(page.url(), /\/runs\/[a-f0-9-]+/, 'quick-add must keep the operator on the run')
    assert.equal(await page.getByTestId('model-required-callout').count(), 0)
    assert.deepEqual(pageErrors, [], `Unexpected browser pageerror(s): ${pageErrors.join('; ')}`)
  })
})
