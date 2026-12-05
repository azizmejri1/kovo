// Finding inspector proof trust (UI/UX Lens 2 Stream A): patch diff before Approve, honest "Copy as cURL",
// loud clipboard failures, and the verdict-card proof provenance line.
//
// Playwright only (auto-discovered as a tests/ui Chromium suite). Seeded isolated server with three findings on
// one origin that ALSO carries an uncited `GET /` exchange (the old fallback this suite proves is gone):
//   - `f-replayed`: cited exchange + replay spec (3 attempts, oracle rule, compiled predicate sha) + two patch
//     proposals (a draft that breaks legitimate callers, an approved one);
//   - `f-receipt`: no cited exchange, receipt target only → cURL labeled "receipt target, not replayed";
//   - `f-static`:  no exchange, no replay → "Copy as cURL" disabled, "Not replayed" provenance.
// Every non-GET request is intercepted and fulfilled with a mock (CONTRACT.md §7); payloads are asserted.
// `KOVO_UI_SHOTS_DIR=<dir>` captures `fpt-*.png` at 1280×720 and 1440×900 in light and dark.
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
import type { Browser, BrowserContext, Page, Request } from '@playwright/test'
import { HARDENED_NODE_FLAGS } from '../app.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const CI_MULT = process.env.CI ? 2 : 1
const HOOK_TIMEOUT_MS = 90_000 * CI_MULT
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''

const ORIGIN = 'https://shop.proof-trust.example'
/** Exchange ids are validated as UUIDs by `readExchange`. */
const EX_ROOT = 'fd44fd44-0000-4000-8000-000000000000'
const EX_CITED = 'fd44fd44-0000-4000-8000-000000000001'
const PREDICATE_SHA = 'ab12cd34ef567890a1b2c3d4e5f60718293a4b5c6d7e8f900112233445566778'
const ORACLE_RULE = 'cross_tenant_read'
const RISKY_DIFF = [
  'diff --git a/src/routes/orders.ts b/src/routes/orders.ts',
  '--- a/src/routes/orders.ts',
  '+++ b/src/routes/orders.ts',
  '@@ -10,3 +10,4 @@ export async function getOrder(req, res) {',
  '   const order = await db.orders.find(req.params.id)',
  '-  return res.json(order)',
  '+  if (order.tenantId !== req.user.tenantId) return res.status(404).end()',
  '+  return res.json(order)',
].join('\n')
const APPROVED_DIFF = [
  'diff --git a/src/routes/export.ts b/src/routes/export.ts',
  '--- a/src/routes/export.ts',
  '+++ b/src/routes/export.ts',
  '@@ -4,2 +4,3 @@ export async function exportOrders(req, res) {',
  '-  const rows = await db.orders.all()',
  '+  requireRole(req.user, "admin")',
  '+  const rows = await db.orders.forTenant(req.user.tenantId)',
].join('\n')
const APPROVED_FILE = 'kovo-f-replayed-p-approved.patch'

// ---------------------------------------------------------------------------
// Playwright harness
// ---------------------------------------------------------------------------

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
      // try next package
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
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-fpt-'))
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

function withDb<T>(dataDir: string, fn: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    return fn(db)
  } finally {
    db.close()
  }
}

/** Seeds the three findings, both exchanges, one replay spec per replayed finding and two patch proposals. */
function seedRun(dataDir: string, runId: string): void {
  const now = Date.now()
  const started = now - 2 * 3_600_000
  const candidates = [{ id: 'cand-1', origin: ORIGIN, source: 'Project seed', thirdParty: false }]
  withDb(dataDir, db => {
    const meta = db.prepare('SELECT goal_revision FROM runs WHERE id = ?').get(runId) as {
      goal_revision: number
    }
    const g = meta.goal_revision
    db.prepare(
      `UPDATE runs SET phase = 'investigation', status = 'paused', scope_revision = 1, candidates = ?, approved = ?, created_at = ? WHERE id = ?`,
    ).run(JSON.stringify(candidates), JSON.stringify(['cand-1']), started, runId)
    db.prepare('DELETE FROM assignments WHERE run_id = ?').run(runId)
    db.prepare(
      `INSERT INTO assignments (id, run_id, asset_id, step_id, input_assignment_id, phase, status, scope_revision, goal_revision,
         session_id, attempt, max_turns, turns_used, requests_used, parent_fact_ids, source_origins, title, objective, outcome, created_at)
       VALUES ('w-1', ?, 'cand-1', NULL, NULL, 'investigation', 'complete', 1, ?, 's-1', 0, 40, 9, 12, '[]', ?, 'Tenant isolation worker', 'Differential probe on the approved surface.', 'Done.', ?)`,
    ).run(runId, g, JSON.stringify([ORIGIN]), started)

    const insX = db.prepare(
      `INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin, redirect_origins, method, path_and_query,
         persona_handle, status, media_type, req_headers, resp_headers, body_preview, body_artifact_id, body_sha256, secret_matches, duration_ms, created_at)
       VALUES (?, ?, 'w-1', 1, ?, ?, '[]', ?, ?, ?, ?, 'application/json', ?, ?, ?, NULL, ?, '[]', ?, ?)`,
    )
    // The uncited landing-page exchange the inspector used to fall back to.
    insX.run(
      EX_ROOT,
      runId,
      ORIGIN,
      ORIGIN,
      'GET',
      '/',
      null,
      200,
      '{}',
      JSON.stringify({ 'content-type': 'text/html' }),
      '"<html></html>"',
      'sha256-root0000',
      30,
      started + 60_000,
    )
    insX.run(
      EX_CITED,
      runId,
      ORIGIN,
      ORIGIN,
      'GET',
      '/api/orders/42',
      'user_b',
      200,
      JSON.stringify({ cookie: 'sid=fpt-session-cookie-value' }),
      JSON.stringify({ 'content-type': 'application/json' }),
      JSON.stringify({ id: 42, tenantId: 'tenant-a' }),
      'sha256-cited000',
      44,
      started + 2 * 60_000,
    )

    const insRs = db.prepare(
      `INSERT INTO replay_specs (id, run_id, finding_id, assignment_id, scope_revision, goal_revision, spec, spec_sha256, source_origins, last_verification_diff,
         proof_verdict, proof_receipt, attempt_count, created_at)
       VALUES (?, ?, ?, 'w-1', 1, ?, ?, ?, ?, NULL, 'confirmed', ?, ?, ?)`,
    )
    const spec = (title: string) =>
      JSON.stringify({
        version: 1,
        kind: 'http_chain',
        origin: ORIGIN,
        title,
        category: 'broken-access-control',
        cwe: 'CWE-639',
        severity: 'high',
        severityRationale: 'Kernel corroborated.',
        impact: title,
        remediation: 'Scope the lookup by tenant.',
        recheckInstructions: 'Re-run the replay.',
        steps: [
          {
            id: 'control',
            role: 'control',
            description: 'Control',
            request: {
              origin: ORIGIN,
              method: 'GET',
              pathAndQuery: '/api/orders/42',
              followRedirects: false,
            },
          },
        ],
      })
    const insF = db.prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, replay_spec_id, provenance, verification_class,
         source_origins, status, severity, cwe, origin, triage_status, finding)
       VALUES (?, ?, 'cand-1', ?, 'chain', ?, 'multi_step_chain', ?, 'agent_only', ?, ?, ?, 'high', 'CWE-639', ?, 'open', ?)`,
    )
    const defs = [
      {
        id: 'f-replayed',
        title: 'Cross-tenant order read on GET /api/orders/42',
        status: 'confirmed',
        tier: 'runtime_confirmed',
        exchangeIds: [EX_CITED],
        receipt: {
          receipt: {
            vulnClass: 'bola',
            target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/orders/42' },
            exchangeIds: [EX_CITED],
            oobEventIds: [],
            browserTraceIds: [],
            claimedDelta: 'User B reads tenant A order',
          },
          verification: {
            confirmed: true,
            vulnClass: 'bola',
            rule: ORACLE_RULE,
            reason: 'Tenant B read tenant A order 42.',
            expected: 'Cross-tenant read denied',
            observed: 'HTTP 200 with tenant-a order',
          },
          compiledPredicate: { predicateSha256: PREDICATE_SHA },
        },
        attempts: 3,
      },
      {
        id: 'f-receipt',
        title: 'Unscoped order export on POST /api/export',
        status: 'confirmed',
        tier: 'runtime_confirmed',
        exchangeIds: [] as string[],
        receipt: {
          receipt: {
            vulnClass: 'bfla',
            target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/export' },
            exchangeIds: [],
            oobEventIds: [],
            browserTraceIds: [],
            claimedDelta: 'Member exports all orders',
          },
          verification: {
            confirmed: true,
            vulnClass: 'bfla',
            rule: 'role_restriction',
            reason: 'Member exported every tenant order.',
            expected: 'Admin only',
            observed: 'HTTP 200',
          },
        },
        attempts: 1,
      },
      {
        id: 'f-static',
        title: 'Order lookup lacks a tenant guard in source',
        status: 'needs_review',
        tier: 'static_verified',
        exchangeIds: [] as string[],
        receipt: null,
        attempts: 0,
      },
    ]
    for (const [i, d] of defs.entries()) {
      const rsId = d.receipt ? `rs-${d.id}` : null
      const finding = {
        id: d.id,
        origin: ORIGIN,
        title: d.title,
        cwe: 'CWE-639',
        category: 'broken-access-control',
        severity: 'high',
        status: d.status,
        reason: d.receipt
          ? d.receipt.verification.reason
          : 'Static review found no tenant guard on the order lookup.',
        impact: 'Tenant data can be read across organizations.',
        remediation: 'Scope `orders.find` by the authenticated tenant id.',
        recheck: 'Re-run Verify Fix.',
        confidence: 'high',
        verificationTier: d.tier,
        evidenceIds: [],
        exchangeIds: d.exchangeIds,
        scopeRevision: 1,
        findingKind: 'multi_step_chain',
        replaySpecId: rsId,
        codeLocations: null,
      }
      if (rsId && d.receipt)
        insRs.run(
          rsId,
          runId,
          d.id,
          g,
          spec(d.title),
          `sha-fpt-${i}`,
          JSON.stringify([ORIGIN]),
          JSON.stringify(d.receipt),
          d.attempts,
          started,
        )
      insF.run(
        d.id,
        runId,
        g,
        `fpt-case-${i}`,
        rsId,
        d.tier === 'static_verified' ? 'static_advisory' : d.tier,
        JSON.stringify([ORIGIN]),
        d.status,
        ORIGIN,
        JSON.stringify(finding),
      )
    }

    const insP = db.prepare(
      `INSERT INTO patch_proposals (id, run_id, finding_id, repo, status, caller_compatibility, diff, code_locations, review_notes, dynamic_retest_verdict, created_at, updated_at)
       VALUES (?, ?, 'f-replayed', 'acme/shop', ?, ?, ?, '[]', '', ?, ?, ?)`,
    )
    insP.run(
      'p-risky',
      runId,
      'draft',
      'breaks_callers',
      RISKY_DIFF,
      'skipped',
      started + 10 * 60_000,
      started + 10 * 60_000,
    )
    insP.run(
      'p-approved',
      runId,
      'approved',
      'attacker_only',
      APPROVED_DIFF,
      'fixed',
      started + 11 * 60_000,
      started + 11 * 60_000,
    )
  })
}

type Theme = 'light' | 'dark'
interface Combo {
  width: number
  height: number
  theme: Theme
}
const COMBOS: Combo[] = [
  { width: 1280, height: 720, theme: 'light' },
  { width: 1280, height: 720, theme: 'dark' },
  { width: 1440, height: 900, theme: 'light' },
  { width: 1440, height: 900, theme: 'dark' },
]
const size = (c: Combo) => `${c.width}x${c.height}`

/** Horizontal overflow and clipped controls inside the run shell and inspector (empty = clean). */
async function geometryOffenders(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = []
    const visible = (el: Element) => {
      const r = el.getBoundingClientRect()
      return r.width > 1 && r.height > 1
    }
    const doc = document.documentElement
    if (doc.scrollWidth > doc.clientWidth + 1)
      out.push(`document ${doc.scrollWidth}>${doc.clientWidth}`)
    const sel = [
      'main',
      'aside[aria-label="Inspector"]',
      'aside[aria-label="Inspector"] .overflow-auto',
      '[data-slot="verdict-card"]',
      '[data-testid="proof-provenance"]',
      '[data-slot="patch-proposal"]',
      '[data-slot="patch-export"]',
      '[data-slot="patch-approve-confirm"]',
      '[data-slot="patch-proposal-review"]',
      '[data-slot="repro-block"]',
      '[data-slot="pane-footer"]',
      '[data-slot="copy-menu"]',
    ].join(', ')
    for (const el of document.querySelectorAll(sel)) {
      if (
        visible(el) &&
        el.scrollWidth > el.clientWidth + 1 &&
        getComputedStyle(el).overflowX !== 'auto'
      ) {
        out.push(
          `${el.tagName.toLowerCase()}[${el.getAttribute('data-slot') ?? el.getAttribute('data-testid') ?? ''}] ${el.scrollWidth}>${el.clientWidth}`,
        )
      }
    }
    for (const b of document.querySelectorAll<HTMLElement>('main button, aside button')) {
      if (!visible(b)) continue
      if (b.scrollWidth > b.clientWidth + 2 && getComputedStyle(b).overflowX !== 'visible')
        out.push(`button clipped-x "${(b.textContent ?? '').trim().slice(0, 40)}"`)
      if (b.scrollHeight > b.clientHeight + 2)
        out.push(
          `button clipped-y "${(b.textContent ?? '').trim().slice(0, 40)}" ${b.scrollHeight}>${b.clientHeight}`,
        )
    }
    for (const c of document.querySelectorAll<HTMLElement>(
      '[data-testid="proof-provenance"], [data-slot="patch-apply-hint"], [data-slot="copy-item-note"]',
    )) {
      if (visible(c) && c.scrollHeight > c.clientHeight + 2)
        out.push(`clipped text "${(c.textContent ?? '').trim().slice(0, 40)}"`)
    }
    return out
  })
}

async function settle(page: Page): Promise<void> {
  await page.evaluate(async () => {
    try {
      await document.fonts?.ready
    } catch {
      /* offline */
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

interface Intercepted {
  method: string
  url: string
  body: string
}

describe('finding proof trust: patch diff before approve, honest cURL, provenance (Playwright)', () => {
  let skip: string | null = null
  let kovo: Kovo | undefined
  let browser: Browser | undefined
  let storageState: Awaited<ReturnType<BrowserContext['storageState']>> | undefined
  let runId = ''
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
      await page.getByLabel('Project name').fill('Proof trust')
      await page.getByLabel('Sites').fill(ORIGIN)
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
    },
    { timeout: HOOK_TIMEOUT_MS },
  )

  after(async () => {
    await browser?.close().catch(() => undefined)
    await kovo?.stop().catch(() => undefined)
  })

  /**
   * Opens a finding with every non-GET request intercepted (CONTRACT.md §7): the request is recorded and fulfilled
   * with a mock JSON body; nothing mutating reaches the server.
   */
  async function open(
    combo: Combo,
    id: string,
    opts: { clipboard?: boolean; noClipboard?: boolean } = {},
  ) {
    const ctx = await browser!.newContext({
      viewport: { width: combo.width, height: combo.height },
      colorScheme: combo.theme,
      storageState,
      acceptDownloads: true,
    })
    if (opts.clipboard)
      await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: kovo!.origin })
    await ctx.addInitScript({ content: 'globalThis.__name = globalThis.__name || (f => f)' })
    await ctx.addInitScript((theme: string) => {
      try {
        localStorage.setItem('kovo-appearance', theme)
      } catch {
        /* noop */
      }
    }, combo.theme)
    if (opts.noClipboard) {
      // Plain-HTTP, non-localhost origins expose no Clipboard API at all.
      await ctx.addInitScript(() => {
        Object.defineProperty(Navigator.prototype, 'clipboard', {
          get: () => undefined,
          configurable: true,
        })
      })
    }
    const posts: Intercepted[] = []
    await ctx.route('**/*', async route => {
      const req: Request = route.request()
      if (req.method() === 'GET' || req.method() === 'HEAD') {
        await route.continue()
        return
      }
      posts.push({ method: req.method(), url: req.url(), body: req.postData() ?? '' })
      await route.fulfill({ status: 200, contentType: 'application/json', body: '{}' })
    })
    const page = await ctx.newPage()
    page.setDefaultTimeout(20_000 * CI_MULT)
    page.on('pageerror', err => {
      pageErrors.push(`${id}: ${err instanceof Error ? err.message : String(err)}`)
    })
    await page.goto(`${kovo!.origin}/runs/${runId}?view=findings&sel=finding:${id}`, {
      waitUntil: 'load',
    })
    await page.locator('main').first().waitFor({ state: 'attached' })
    await waitHydrated(page)
    await inspector(page).locator('[data-slot="verdict-card"]').waitFor({ state: 'visible' })
    await settle(page)
    return { page, ctx, posts }
  }
  const inspector = (page: Page) => page.locator('aside[aria-label="Inspector"]')
  const reviewPosts = (posts: Intercepted[]) => posts.filter(p => p.body.includes('proposalId'))
  /**
   * Polls the clipboard until it starts with `prefix` and returns that exact value. (An async `waitForFunction`
   * predicate resolves on its truthy Promise immediately, so it cannot be used to wait for a clipboard write.)
   */
  const waitClip = async (page: Page, prefix: string): Promise<string> => {
    let last = ''
    for (let i = 0; i < 100; i += 1) {
      last = await page.evaluate(() => navigator.clipboard.readText())
      if (last.startsWith(prefix)) return last
      await delay(50)
    }
    throw new Error(
      `clipboard never started with ${JSON.stringify(prefix)}; last value: ${JSON.stringify(last.slice(0, 200))}`,
    )
  }

  /** Flex items are blockified, so `innerText` splits them across lines; compare whitespace-normalized text. */
  const flatText = async (page: Page) =>
    ((await inspector(page).getByTestId('proof-provenance').textContent()) ?? '')
      .replace(/\s+/g, ' ')
      .trim()

  for (const combo of COMBOS) {
    it(
      `provenance, patch review and footer render cleanly at ${size(combo)} ${combo.theme}`,
      { timeout: 90_000 * CI_MULT },
      async t => {
        if (skip || !runId) {
          t.skip(skip ?? 'not seeded')
          return
        }
        const { page, ctx } = await open(combo, 'f-replayed')
        try {
          const aside = inspector(page)
          const promptBtn = await aside.getByTestId('copy-primary').boundingBox()
          assert.ok(
            promptBtn &&
              promptBtn.y >= 0 &&
              promptBtn.y + promptBtn.height <= combo.height &&
              promptBtn.x + promptBtn.width <= combo.width,
            `Copy fix prompt is above the fold: ${JSON.stringify(promptBtn)}`,
          )
          const prov = aside.getByTestId('proof-provenance')
          const provBox = await prov.boundingBox()
          assert.ok(
            provBox && provBox.y + provBox.height <= combo.height,
            'provenance line is above the fold',
          )
          assert.deepEqual(await geometryOffenders(page), [], 'verdict + footer geometry')
          await shot(page, `fpt-verdict-${combo.theme}-${combo.width}`)

          const risky = aside.locator('[data-slot="patch-proposal"][data-status="draft"]')
          await risky.scrollIntoViewIfNeeded()
          await risky.getByTestId('patch-approve').click()
          await aside.locator('[data-slot="patch-approve-confirm"]').waitFor({ state: 'visible' })
          await aside.locator('[data-slot="patch-export"]').scrollIntoViewIfNeeded()
          await settle(page)
          assert.deepEqual(
            await geometryOffenders(page),
            [],
            'patch diff, confirm strip and export row geometry',
          )
          await risky.scrollIntoViewIfNeeded()
          await shot(page, `fpt-patches-${combo.theme}-${combo.width}`)

          await aside.getByTestId('copy-menu').click()
          const menu = aside.locator('[data-slot="copy-menu"]')
          await menu.waitFor({ state: 'visible' })
          const [mb, ab] = [await menu.boundingBox(), await aside.boundingBox()]
          assert.ok(
            mb &&
              ab &&
              mb.x >= ab.x &&
              mb.x + mb.width <= ab.x + ab.width &&
              mb.y >= 0 &&
              mb.y + mb.height <= combo.height,
            'copy menu stays inside the inspector',
          )
          assert.deepEqual(await geometryOffenders(page), [], 'open copy menu geometry')
        } finally {
          await ctx.close()
        }

        const s = await open(combo, 'f-static')
        try {
          await s.page.getByTestId('copy-menu').click()
          await inspector(s.page).locator('[data-slot="copy-menu"]').waitFor({ state: 'visible' })
          assert.deepEqual(
            await geometryOffenders(s.page),
            [],
            'two-line disabled cURL item geometry',
          )
          await shot(s.page, `fpt-static-menu-${combo.theme}-${combo.width}`)
        } finally {
          await s.ctx.close()
        }
      },
    )
  }

  it(
    'draft patch shows its diff before Approve; breaks_callers is danger-toned and approval needs confirmation',
    { timeout: 60_000 * CI_MULT },
    async t => {
      if (skip || !runId) {
        t.skip(skip ?? 'not seeded')
        return
      }
      const { page, ctx, posts } = await open(COMBOS[2]!, 'f-replayed')
      try {
        const risky = inspector(page).locator('[data-slot="patch-proposal"][data-status="draft"]')
        await risky.scrollIntoViewIfNeeded()
        const diff = risky.locator('[data-slot="patch-diff"]')
        await diff.waitFor({ state: 'visible' })
        assert.ok(
          (await diff.innerText()).includes('req.user.tenantId'),
          'draft diff content is visible before Approve',
        )
        const diffBox = await diff.boundingBox()
        const approveBox = await risky.getByTestId('patch-approve').boundingBox()
        assert.ok(
          diffBox && approveBox && diffBox.y < approveBox.y,
          'diff renders above the Approve button',
        )

        const caller = risky.locator('[data-slot="patch-caller-tag"]')
        assert.equal(await caller.getAttribute('data-tone'), 'danger')
        assert.match(await caller.innerText(), /Breaks legitimate callers/)
        const colors = await risky.evaluate(el => {
          const tag = el.querySelector('[data-slot="patch-caller-tag"] > span')!
          const probe = document.createElement('span')
          probe.className = 'text-danger'
          el.appendChild(probe)
          const want = getComputedStyle(probe).color
          probe.remove()
          return { got: getComputedStyle(tag).color, want }
        })
        assert.equal(colors.got, colors.want, 'breaks_callers tag uses the danger color')
        assert.equal(
          await risky.locator('[data-slot="patch-retest-tag"]').getAttribute('data-tone'),
          'neutral',
        )
        assert.equal(
          await inspector(page)
            .locator(
              '[data-slot="patch-proposal"][data-status="approved"] [data-slot="patch-retest-tag"]',
            )
            .getAttribute('data-tone'),
          'ok',
        )

        await risky.getByTestId('patch-approve').click()
        const confirm = risky.getByRole('alertdialog', { name: 'Confirm patch approval' })
        await confirm.waitFor({ state: 'visible' })
        assert.match(await confirm.innerText(), /breaks legitimate callers/)
        await delay(200)
        assert.equal(reviewPosts(posts).length, 0, 'first Approve click sends nothing')
        await confirm.getByRole('button', { name: 'Cancel' }).click()
        await confirm.waitFor({ state: 'hidden' })
        assert.equal(reviewPosts(posts).length, 0, 'Cancel sends nothing')

        await risky.getByTestId('patch-approve').click()
        await risky.getByTestId('patch-approve-confirm').click()
        await page.waitForFunction(() => document.body.innerText.includes('Patch approved'))
        const sent = reviewPosts(posts)
        assert.equal(sent.length, 1, 'exactly one review request after confirming')
        assert.equal(sent[0]!.method, 'POST')
        for (const want of ['p-risky', 'approved', runId])
          assert.ok(
            sent[0]!.body.includes(want),
            `review payload carries ${want}: ${sent[0]!.body}`,
          )
      } finally {
        await ctx.close()
      }
    },
  )

  it(
    'approved patch offers Copy diff, Download .patch (filename) and a git apply hint',
    { timeout: 60_000 * CI_MULT },
    async t => {
      if (skip || !runId) {
        t.skip(skip ?? 'not seeded')
        return
      }
      const { page, ctx, posts } = await open(COMBOS[2]!, 'f-replayed', { clipboard: true })
      try {
        const approved = inspector(page).locator(
          '[data-slot="patch-proposal"][data-status="approved"]',
        )
        await approved.scrollIntoViewIfNeeded()
        await approved.locator('[data-slot="patch-diff"]').waitFor({ state: 'visible' })
        assert.match(
          await approved.locator('[data-slot="patch-apply-hint"]').innerText(),
          new RegExp(`git apply ${APPROVED_FILE.replace(/\./g, '\\.')}`),
        )
        assert.match(
          await approved.locator('[data-slot="patch-apply-hint"]').innerText(),
          /Apply from the root of acme\/shop:/,
        )

        await approved.getByTestId('patch-copy-diff').click()
        assert.equal(await waitClip(page, 'diff --git'), APPROVED_DIFF + '\n')

        const [download] = await Promise.all([
          page.waitForEvent('download'),
          approved.getByTestId('patch-download').click(),
        ])
        assert.equal(download.suggestedFilename(), APPROVED_FILE)
        const path = await download.path()
        assert.equal(await readFile(path, 'utf8'), APPROVED_DIFF + '\n')
        assert.equal(
          await inspector(page)
            .locator('[data-slot="patch-proposal"][data-status="draft"] [data-slot="patch-export"]')
            .count(),
          0,
          'draft patches have no export row',
        )
        assert.equal(posts.length, 0, 'export actions send no requests')
      } finally {
        await ctx.close()
      }
    },
  )

  it(
    'no cited exchange and no receipt target: Copy as cURL is disabled and the fix prompt carries no GET / line',
    { timeout: 60_000 * CI_MULT },
    async t => {
      if (skip || !runId) {
        t.skip(skip ?? 'not seeded')
        return
      }
      const { page, ctx } = await open(COMBOS[0]!, 'f-static', { clipboard: true })
      try {
        const aside = inspector(page)
        const prov = aside.getByTestId('proof-provenance')
        assert.equal(await prov.getAttribute('data-replayed'), 'false')
        assert.equal(await flatText(page), 'Not replayed — judge/static evidence only')
        assert.ok(
          (await prov.getAttribute('class'))?.includes('text-warn'),
          'warn-toned when not replayed',
        )
        assert.equal(
          await aside.locator('[data-slot="repro-block"]').count(),
          0,
          'no inline Reproduce block without a request',
        )

        await aside.getByTestId('copy-menu').click()
        const curlItem = aside.locator('[data-slot="copy-menu"] [data-copy-kind="curl"]')
        await curlItem.waitFor({ state: 'visible' })
        assert.ok(await curlItem.isDisabled(), 'Copy as cURL is disabled')
        assert.equal(await curlItem.getAttribute('title'), 'No cited request or receipt target')
        assert.match(await curlItem.innerText(), /No cited request or receipt target/)
        await page.keyboard.press('Escape')

        await page.evaluate(() => navigator.clipboard.writeText(''))
        await aside.getByTestId('copy-primary').click()
        const md = await waitClip(page, '# Fix: ')
        assert.ok(!md.includes('curl '), `no cURL in the prompt:\n${md}`)
        assert.ok(!md.includes(`${ORIGIN}/'`), 'no uncited landing-page request')
        assert.match(md, /raw request was not recorded/)
      } finally {
        await ctx.close()
      }
    },
  )

  it(
    'receipt-only finding: cURL and fix prompt use the labeled receipt target, never the uncited GET /',
    { timeout: 60_000 * CI_MULT },
    async t => {
      if (skip || !runId) {
        t.skip(skip ?? 'not seeded')
        return
      }
      const { page, ctx } = await open(COMBOS[0]!, 'f-receipt', { clipboard: true })
      try {
        const aside = inspector(page)
        await aside.getByTestId('copy-menu').click()
        const curlItem = aside.locator('[data-slot="copy-menu"] [data-copy-kind="curl"]')
        await curlItem.waitFor({ state: 'visible' })
        assert.ok(await curlItem.isEnabled())
        assert.match(await curlItem.innerText(), /receipt target, not replayed/)
        await page.evaluate(() => navigator.clipboard.writeText(''))
        await curlItem.click()
        const curl = await waitClip(page, '# Kovo')
        assert.match(curl, /^# Kovo receipt target, not replayed/)
        assert.ok(curl.includes(`'POST' '${ORIGIN}/api/export'`), curl)

        await page.evaluate(() => navigator.clipboard.writeText(''))
        await aside.getByTestId('copy-primary').click()
        const md = await waitClip(page, '# Fix: ')
        assert.ok(
          md.includes('receipt target, not replayed') &&
            md.includes(`'POST' '${ORIGIN}/api/export'`),
          md,
        )
        assert.ok(!md.includes(`'GET' '${ORIGIN}/'`), 'never the uncited GET /')

        const repro = aside.locator('[data-slot="repro-block"]')
        await repro.scrollIntoViewIfNeeded()
        assert.match(
          await repro.locator('[data-slot="repro-receipt-note"]').innerText(),
          /receipt target, not replayed/,
        )
      } finally {
        await ctx.close()
      }

      // A finding WITH a cited exchange copies that exchange (redacted), not the receipt or landing page.
      const r = await open(COMBOS[0]!, 'f-replayed', { clipboard: true })
      try {
        await r.page.evaluate(() => navigator.clipboard.writeText(''))
        await r.page.getByTestId('copy-menu').click()
        const curlItem = inspector(r.page).locator(
          '[data-slot="copy-menu"] [data-copy-kind="curl"]',
        )
        assert.equal((await curlItem.innerText()).trim(), 'Copy as cURL')
        await curlItem.click()
        const curl = await waitClip(r.page, 'curl')
        assert.ok(
          curl.includes(`${ORIGIN}/api/orders/42`) && !curl.includes('fpt-session-cookie-value'),
          curl,
        )
      } finally {
        await r.ctx.close()
      }
    },
  )

  it(
    'missing Clipboard API: Copy fix prompt shows an error toast, never "Copied!"',
    { timeout: 60_000 * CI_MULT },
    async t => {
      if (skip || !runId) {
        t.skip(skip ?? 'not seeded')
        return
      }
      const { page, ctx } = await open(COMBOS[0]!, 'f-replayed', { noClipboard: true })
      try {
        assert.equal(await page.evaluate(() => typeof navigator.clipboard), 'undefined')
        const promptBtn = inspector(page).getByTestId('copy-primary')
        await promptBtn.click()
        const toast = page.getByTestId('toast-region').getByText('Could not copy to clipboard')
        await toast.waitFor({ state: 'visible' })
        await delay(150)
        assert.equal(
          (await promptBtn.innerText()).trim(),
          'Copy fix prompt',
          'button never claims success',
        )
        assert.equal(
          await inspector(page)
            .locator('[data-testid="copy-primary"] [data-slot="copy-morph"][data-copied]')
            .count(),
          0,
        )
      } finally {
        await ctx.close()
      }
    },
  )

  it(
    'verdict provenance line: replay status, attempt count, oracle rule and copyable predicate sha prefix',
    { timeout: 60_000 * CI_MULT },
    async t => {
      if (skip || !runId) {
        t.skip(skip ?? 'not seeded')
        return
      }
      const { page, ctx } = await open(COMBOS[2]!, 'f-replayed', { clipboard: true })
      try {
        const card = inspector(page).locator('[data-slot="verdict-card"]')
        const prov = card.getByTestId('proof-provenance')
        assert.equal(await prov.getAttribute('data-replayed'), 'true')
        const txt = await flatText(page)
        for (const want of [
          'Replayed from clean session',
          '3 attempts',
          `oracle ${ORACLE_RULE}`,
          `predicate sha256 ${PREDICATE_SHA.slice(0, 12)}…`,
        ]) {
          assert.ok(txt.includes(want), `provenance shows "${want}": ${txt}`)
        }
        assert.ok(!txt.includes(PREDICATE_SHA.slice(0, 13)), 'only the 12-char prefix is shown')
        const [pb, tagsBottom] = [
          await prov.boundingBox(),
          await card.evaluate(el => el.firstElementChild!.getBoundingClientRect().bottom),
        ]
        assert.ok(pb && pb.y >= tagsBottom - 0.5, 'provenance sits under the verdict tags')
        await page.evaluate(() => navigator.clipboard.writeText(''))
        await prov.getByTestId('provenance-sha').click()
        assert.equal(await waitClip(page, PREDICATE_SHA.slice(0, 8)), PREDICATE_SHA)
      } finally {
        await ctx.close()
      }

      const r = await open(COMBOS[2]!, 'f-receipt')
      try {
        const txt = await flatText(r.page)
        assert.match(txt, /^Replayed from clean session · 1 attempt · oracle role_restriction$/)
        assert.ok(!txt.includes('predicate'), 'no predicate segment without a compiled predicate')
      } finally {
        await r.ctx.close()
      }
    },
  )

  it('no page errors across proof-trust views', t => {
    if (skip || !runId) {
      t.skip(skip ?? 'not seeded')
      return
    }
    assert.deepEqual(pageErrors, [])
  })
})
