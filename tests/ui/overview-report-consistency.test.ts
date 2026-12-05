// Overview / Report consistency (UI/UX Lens 2 Stream C): Overview's "Most serious findings" uses the same
// triage projection as Findings and Report, settled runs never say "so far", phase bars stack done / running /
// paused / failed, Report rows are keyboard-expandable, structured "Observed" values pretty-print, and the header
// export confirms the exported report version with a toast.
//
// Playwright only (auto-discovered as a tests/ui Chromium suite). Seeded isolated server, one stopped run:
//   - `f-fp`:  machine-critical, triaged false positive → absent from Overview's top list;
//   - `f-op`:  machine-low, operator severity override → critical, first row with "(op)";
//   - `f-hi` / `f-med`: plain high / medium rows; the report body gives `f-hi` a structured Observed value;
//   - investigation workers: 2 complete, 1 running, 1 paused, 1 failed (stacked phase bar segments).
// Every non-GET request is intercepted and fulfilled with a mock (CONTRACT.md §7); none should be sent here.
// `KOVO_UI_SHOTS_DIR=<dir>` captures `orc-*.png` at 1280×720 and 1440×900 in light and dark.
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
import type { Browser, BrowserContext, Page, Request } from '@playwright/test'
import { HARDENED_NODE_FLAGS } from '../app.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const CI_MULT = process.env.CI ? 2 : 1
const HOOK_TIMEOUT_MS = 90_000 * CI_MULT
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''

const ORIGIN = 'https://app.overview-report.example'
const DRAFT_DIFF = [
  '--- a/src/routes/orders.ts',
  '+++ b/src/routes/orders.ts',
  '@@ -10,2 +10,3 @@',
  '   const order = await db.orders.find(req.params.id)',
  '+  if (order.tenantId !== req.user.tenantId) return res.status(404).end()',
  '   return res.json(order)',
].join('\n')
const OBSERVED = { status: 200, tenant: 'tenant-a', rows: 3, fields: ['id', 'tenantId', 'total'] }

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
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-orc-'))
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

/** Seeds the stopped run: five workers in one phase, four findings (one FP, one overridden) and report v2 (partial). */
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
      `UPDATE runs SET phase = 'investigation', status = 'stopped', scope_revision = 1, candidates = ?, approved = ?, created_at = ? WHERE id = ?`,
    ).run(JSON.stringify(candidates), JSON.stringify(['cand-1']), started, runId)
    db.prepare('DELETE FROM assignments WHERE run_id = ?').run(runId)
    const insA = db.prepare(
      `INSERT INTO assignments (id, run_id, asset_id, step_id, input_assignment_id, phase, status, scope_revision, goal_revision,
         session_id, attempt, max_turns, turns_used, requests_used, parent_fact_ids, source_origins, title, objective, outcome, created_at)
       VALUES (?, ?, 'cand-1', NULL, NULL, 'investigation', ?, 1, ?, ?, 0, 40, 4, 6, '[]', ?, ?, 'Differential probe on the approved surface.', NULL, ?)`,
    )
    const workers: [string, string][] = [
      ['w-1', 'complete'],
      ['w-2', 'complete'],
      ['w-3', 'running'],
      ['w-4', 'paused'],
      ['w-5', 'failed'],
    ]
    for (const [i, [id, status]] of workers.entries())
      insA.run(
        id,
        runId,
        status,
        g,
        `s-${id}`,
        JSON.stringify([ORIGIN]),
        `Worker ${i + 1}`,
        started + i * 1_000,
      )

    const insF = db.prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, replay_spec_id, provenance, verification_class,
         source_origins, status, severity, cwe, origin, triage_status, finding)
       VALUES (?, ?, 'cand-1', ?, 'tenant-isolation', ?, 'baseline_check', NULL, 'agent_only', ?, ?, ?, ?, 'CWE-639', ?, ?, ?)`,
    )
    for (const [i, d] of FINDINGS.entries()) {
      const finding = {
        id: d.id,
        origin: ORIGIN,
        title: d.title,
        cwe: 'CWE-639',
        category: 'broken-access-control',
        severity: d.severity,
        status: d.status,
        reason: 'Control and variant responses differ across tenants.',
        impact: 'Tenant data can be read across organizations.',
        remediation: 'Scope the lookup by the authenticated tenant id.',
        recheck: 'Re-run Verify Fix.',
        confidence: 'high',
        evidenceIds: [],
        exchangeIds: [],
        scopeRevision: 1,
        findingKind: 'baseline_check',
        replaySpecId: null,
        codeLocations: null,
        ...(d.triage ? { operatorTriage: d.triage } : {}),
      }
      insF.run(
        d.id,
        runId,
        g,
        `orc-case-${i}`,
        d.status === 'confirmed' ? 'runtime_confirmed' : 'static_advisory',
        JSON.stringify([ORIGIN]),
        d.status,
        d.severity,
        ORIGIN,
        d.triage?.status ?? 'open',
        JSON.stringify(finding),
      )
    }

    const reportFindings = FINDINGS.map(d => ({
      id: d.id,
      origin: ORIGIN,
      title: d.title,
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: d.severity,
      status: d.status,
      reason: 'Control and variant responses differ across tenants.',
      remediation: 'Scope the lookup by the authenticated tenant id.',
      evidenceIds: [],
      findingKind: 'baseline_check',
      ...(d.id === 'f-hi'
        ? {
            check: {
              id: 'tenant-isolation',
              caseId: 'orc-case-2',
              expected: 'Cross-tenant read denied',
              observed: OBSERVED,
            },
          }
        : {}),
    }))
    db.prepare(
      `INSERT INTO patch_proposals (id, run_id, finding_id, repo, status, caller_compatibility, diff, code_locations, review_notes, dynamic_retest_verdict, created_at, updated_at)
       VALUES ('p-draft', ?, 'f-hi', 'acme/shop', 'draft', 'attacker_only', ?, '[]', '', 'skipped', ?, ?)`,
    ).run(runId, DRAFT_DIFF, started + 40 * 60_000, started + 40 * 60_000)
    const insR = db.prepare(
      'INSERT INTO reports (id, run_id, version, partial, body, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    )
    const body = (findings: unknown[]) =>
      JSON.stringify({
        goal: 'Verify tenant isolation',
        capabilityTier: 2,
        scope: candidates,
        scopeRevision: 1,
        goalRevision: g,
        coverage: [],
        findings,
        gaps: [],
        threatModel: [
          {
            origin: ORIGIN,
            riskTier: 'high',
            surfaceTags: ['orders', 'export'],
            rationale: 'Tenant-scoped order APIs.',
          },
        ],
        openProofGaps: [
          {
            origin: ORIGIN,
            category: 'broken-access-control',
            summary: 'Export route needs a second persona.',
            proofGapReason: 'No second tenant persona was available for the export route.',
          },
        ],
      })
    insR.run(randomUUID(), runId, 1, 1, body([]), started + 30 * 60_000)
    insR.run(randomUUID(), runId, 2, 1, body(reportFindings), started + 60 * 60_000)
  })
}

interface SeedFinding {
  id: string
  title: string
  severity: string
  status: string
  triage?: { status: string; severityOverride?: string }
}
const FINDINGS: SeedFinding[] = [
  {
    id: 'f-fp',
    title: 'Admin export leaks every tenant order',
    severity: 'critical',
    status: 'confirmed',
    triage: { status: 'false_positive' },
  },
  {
    id: 'f-op',
    title: 'Order history exposes tenant ids',
    severity: 'low',
    status: 'confirmed',
    triage: { status: 'open', severityOverride: 'critical' },
  },
  {
    id: 'f-hi',
    title: 'Cross-tenant order read on GET /api/orders/:id',
    severity: 'high',
    status: 'confirmed',
  },
  {
    id: 'f-med',
    title: 'Invoice listing lacks a tenant guard',
    severity: 'medium',
    status: 'needs_review',
  },
]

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

/** Horizontal overflow and clipped controls in the run shell, Overview and Report (empty = clean). */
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
      '[data-ov-workflow]',
      '[data-ov-phase]',
      '[data-ov-finding]',
      '[data-ov-worst]',
      'article',
      '[data-report-patch]',
      '[data-slot="patch-proposal"]',
      '[data-testid="toast-region"] > div',
    ].join(', ')
    for (const el of document.querySelectorAll(sel)) {
      if (
        visible(el) &&
        el.scrollWidth > el.clientWidth + 1 &&
        getComputedStyle(el).overflowX !== 'auto'
      ) {
        out.push(
          `${el.tagName.toLowerCase()}[${el.getAttribute('data-slot') ?? el.getAttribute('data-ov-phase') ?? el.getAttribute('data-ov-finding') ?? ''}] ${el.scrollWidth}>${el.clientWidth}`,
        )
      }
    }
    for (const b of document.querySelectorAll<HTMLElement>('main button')) {
      if (!visible(b)) continue
      if (b.scrollWidth > b.clientWidth + 2 && getComputedStyle(b).overflowX !== 'visible')
        out.push(`button clipped-x "${(b.textContent ?? '').trim().slice(0, 40)}"`)
      if (b.scrollHeight > b.clientHeight + 2)
        out.push(
          `button clipped-y "${(b.textContent ?? '').trim().slice(0, 40)}" ${b.scrollHeight}>${b.clientHeight}`,
        )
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

describe('overview / report consistency: triage-aware top list, stacked phases, keyboard report, export toast (Playwright)', () => {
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
      await page.getByLabel('Project name').fill('Overview report')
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

  /** Opens a run view with every non-GET request intercepted (CONTRACT.md §7) and recorded. */
  async function open(combo: Combo, view: 'overview' | 'report') {
    const ctx = await browser!.newContext({
      viewport: { width: combo.width, height: combo.height },
      colorScheme: combo.theme,
      storageState,
      acceptDownloads: true,
    })
    await ctx.addInitScript({ content: 'globalThis.__name = globalThis.__name || (f => f)' })
    await ctx.addInitScript((theme: string) => {
      try {
        localStorage.setItem('kovo-appearance', theme)
      } catch {
        /* noop */
      }
    }, combo.theme)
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
      pageErrors.push(`${view}: ${err instanceof Error ? err.message : String(err)}`)
    })
    await page.goto(`${kovo!.origin}/runs/${runId}?view=${view}`, { waitUntil: 'load' })
    await page.locator('main').first().waitFor({ state: 'attached' })
    await waitHydrated(page)
    if (view === 'overview')
      await page.locator('[data-ov-phase="investigation"]').waitFor({ state: 'visible' })
    else await page.locator('tr[data-fid]').first().waitFor({ state: 'visible' })
    await settle(page)
    return { page, ctx, posts }
  }

  const setRunStatus = (status: 'paused' | 'stopped') =>
    withDb(kovo!.dataDir, db =>
      db.prepare('UPDATE runs SET status = ? WHERE id = ?').run(status, runId),
    )

  const ready = (t: { skip: (m?: string) => void }) => {
    if (skip || !runId) {
      t.skip(skip ?? 'not seeded')
      return false
    }
    return true
  }

  it(
    'Overview top list follows triage: FP hidden, override sorted first with "(op)", settled run wording',
    { timeout: 60_000 * CI_MULT },
    async t => {
      if (!ready(t)) return
      const { page, ctx, posts } = await open(COMBOS[2]!, 'overview')
      try {
        const ids = await page
          .locator('[data-ov-finding]')
          .evaluateAll(els => els.map(e => e.getAttribute('data-ov-finding')))
        assert.deepEqual(
          ids,
          ['f-op', 'f-hi', 'f-med'],
          'FP hidden; effective-severity order matches the Findings tab',
        )
        const first = page.locator('[data-ov-finding="f-op"]')
        assert.equal(await first.getAttribute('data-sev'), 'critical')
        const op = first.locator('[data-slot="sev-override"]')
        assert.equal((await op.textContent())?.trim(), '(op)')
        assert.match((await op.getAttribute('title')) ?? '', /machine severity Low/)
        assert.equal(
          await page.locator('[data-ov-finding="f-hi"] [data-slot="sev-override"]').count(),
          0,
        )
        const heading = page.getByRole('heading', { name: /Most serious findings/ })
        assert.match((await heading.textContent()) ?? '', /3 of 3/)

        const worst = page.locator('[data-ov-worst]')
        const worstText = (await worst.textContent()) ?? ''
        assert.ok(!worstText.includes('so far'), `stopped run never says "so far": ${worstText}`)
        assert.match(worstText, /^Most serious/)
        assert.ok(
          worstText.includes('Order history exposes tenant ids'),
          'worst line follows the operator override',
        )
        assert.equal(await worst.locator('[data-slot="sev-override"]').count(), 1)
        assert.deepEqual(posts, [], 'Overview sends no mutating requests')
      } finally {
        await ctx.close()
      }
    },
  )

  it(
    'live (paused) run: [data-ov-phase] bar stacks done / running / paused / failed segments, "so far" wording',
    { timeout: 60_000 * CI_MULT },
    async t => {
      if (!ready(t)) return
      // Settled runs project in-flight workers as settled, so the live segments need a live run for this check.
      setRunStatus('paused')
      const { page, ctx } = await open(COMBOS[2]!, 'overview')
      try {
        assert.match(
          (await page.locator('[data-ov-worst]').textContent()) ?? '',
          /^Most severe so far/,
        )
        const bar = page.locator('[data-ov-phase="investigation"] [data-ov-phase-bar]')
        const segs = await bar.locator('[data-seg]').evaluateAll(els =>
          els.map(e => ({
            seg: e.getAttribute('data-seg'),
            n: Number(e.getAttribute('data-count')),
            w: e.getBoundingClientRect().width,
          })),
        )
        assert.deepEqual(
          segs.map(s => [s.seg, s.n]),
          [
            ['done', 2],
            ['running', 1],
            ['paused', 1],
            ['failed', 1],
          ],
        )
        for (const s of segs) assert.ok(s.w >= 2, `segment ${s.seg} is visible (${s.w}px)`)
        const done = segs.find(s => s.seg === 'done')!
        const run = segs.find(s => s.seg === 'running')!
        assert.ok(done.w > run.w, 'segment width is proportional to the worker count')
        const colors = await bar
          .locator('[data-seg]')
          .evaluateAll(els => els.map(e => getComputedStyle(e).backgroundColor))
        assert.equal(
          new Set(colors).size,
          colors.length,
          `segments use distinct colours: ${colors.join(' | ')}`,
        )
        assert.equal(
          await bar.getAttribute('aria-label'),
          '2 done · 1 running · 1 paused · 1 failed',
        )
      } finally {
        await ctx.close()
        setRunStatus('stopped')
      }
    },
  )

  it(
    'Report: Tab + Enter expands a finding row and structured Observed pretty-prints',
    { timeout: 60_000 * CI_MULT },
    async t => {
      if (!ready(t)) return
      const { page, ctx, posts } = await open(COMBOS[2]!, 'report')
      try {
        const rows = page.locator('[data-slot="report-row-toggle"]')
        // f-fp is suppressed and the needs_review f-med is an unverified lead (its own report section, C19 W0).
        assert.ok((await rows.count()) >= 2)
        assert.equal(
          await page.locator('tr[aria-expanded]').count(),
          0,
          'no mouse-only <tr aria-expanded> remains',
        )
        const toggle = page.locator('tr[data-fid="f-hi"] [data-slot="report-row-toggle"]')
        assert.equal(await toggle.getAttribute('aria-expanded'), 'false')
        // Focus the toggle before it, then Tab onto f-hi's button and press Enter (keyboard only).
        const idx = await rows.evaluateAll(els =>
          els.findIndex(e => e.closest('tr')?.getAttribute('data-fid') === 'f-hi'),
        )
        assert.ok(idx > 0, 'f-hi is not the first report row')
        await rows.nth(idx - 1).focus()
        await page.keyboard.press('Tab')
        assert.equal(
          await page.evaluate(() =>
            document.activeElement?.closest('tr')?.getAttribute('data-fid'),
          ),
          'f-hi',
        )
        await page.keyboard.press('Enter')
        await page.waitForFunction(
          () =>
            document
              .querySelector('tr[data-fid="f-hi"] [data-slot="report-row-toggle"]')
              ?.getAttribute('aria-expanded') === 'true',
        )
        const pre = page.locator('[data-slot="observed-pretty"]')
        await pre.waitFor({ state: 'visible' })
        const txt = await pre.innerText()
        assert.ok(txt.split('\n').length >= 5, `Observed renders on several lines:\n${txt}`)
        assert.ok(txt.includes('"tenant": "tenant-a"'), 'Observed is indented JSON')
        const maxH = await pre.evaluate(el => getComputedStyle(el).maxHeight)
        assert.notEqual(maxH, 'none', 'Observed block is height-limited')
        await page.keyboard.press('Space')
        await page.waitForFunction(
          () =>
            document
              .querySelector('tr[data-fid="f-hi"] [data-slot="report-row-toggle"]')
              ?.getAttribute('aria-expanded') === 'false',
        )

        // Draft patches render through the shared PatchProposalCard: one diff block, shown before Approve.
        const patch = page.locator('[data-report-patch="p-draft"]')
        await patch.scrollIntoViewIfNeeded()
        assert.equal(
          await patch.locator('[data-slot="patch-diff"]').count(),
          1,
          'draft diff shown once',
        )
        assert.equal(await patch.locator('pre').count(), 1, 'no duplicate inline diff block')
        assert.ok(
          (await patch.locator('[data-slot="patch-diff"]').innerText()).includes(
            'req.user.tenantId',
          ),
        )

        const opens = page.locator('[data-slot="report-row-open"]')
        assert.equal(await opens.count(), 2, 'threat-model and proof-gap rows expose real buttons')
        for (const b of await opens.all()) assert.equal(await b.evaluate(e => e.tagName), 'BUTTON')
        assert.deepEqual(posts, [], 'Report keyboard flow sends no mutating requests')
      } finally {
        await ctx.close()
      }
    },
  )

  it(
    'header Export SARIF shows a toast with the exported report version',
    { timeout: 60_000 * CI_MULT },
    async t => {
      if (!ready(t)) return
      const { page, ctx } = await open(COMBOS[2]!, 'overview')
      try {
        await page.getByRole('button', { name: 'More actions' }).click()
        const dl = page.waitForEvent('download').catch((e: unknown) => e as Error)
        await page.getByRole('menuitem', { name: /Export SARIF 2\.1\.0/ }).click()
        const region = page.getByTestId('toast-region')
        await region.locator('> div').first().waitFor({ state: 'visible' })
        const toast = region.locator('> div').filter({ hasText: 'Exported SARIF' })
        assert.equal(await toast.count(), 1, `export toast: ${await region.innerText()}`)
        const file = await dl
        assert.ok(!(file instanceof Error), `SARIF download fired: ${String(file)}`)
        assert.match(file.suggestedFilename(), /v2\.sarif/)
        assert.match(
          (await toast.innerText()).replace(/\s+/g, ' '),
          /Exported SARIF · report v2 \(partial\)/,
        )
        assert.deepEqual(await geometryOffenders(page), [], 'toast geometry')
      } finally {
        await ctx.close()
      }
    },
  )

  for (const combo of COMBOS) {
    it(
      `Overview and Report render with zero overflow at ${size(combo)} ${combo.theme}`,
      { timeout: 90_000 * CI_MULT },
      async t => {
        if (!ready(t)) return
        const o = await open(combo, 'overview')
        try {
          assert.deepEqual(await geometryOffenders(o.page), [], 'overview geometry')
          const bar = await o.page.locator('[data-ov-phase="investigation"]').boundingBox()
          assert.ok(bar && bar.x + bar.width <= combo.width, 'phase row stays inside the viewport')
          await shot(o.page, `orc-overview-${combo.theme}-${combo.width}`)
        } finally {
          await o.ctx.close()
        }
        const r = await open(combo, 'report')
        try {
          await r.page.locator('tr[data-fid="f-hi"] [data-slot="report-row-toggle"]').click()
          await r.page.locator('[data-slot="observed-pretty"]').waitFor({ state: 'visible' })
          await settle(r.page)
          assert.deepEqual(
            await geometryOffenders(r.page),
            [],
            'report geometry with an expanded row',
          )
          await r.page.locator('tr[data-fid="f-hi"]').scrollIntoViewIfNeeded()
          await shot(r.page, `orc-report-${combo.theme}-${combo.width}`)
          await r.page.locator('[data-report-patch="p-draft"]').scrollIntoViewIfNeeded()
          await settle(r.page)
          assert.deepEqual(await geometryOffenders(r.page), [], 'report patch geometry')
          await shot(r.page, `orc-report-patch-${combo.theme}-${combo.width}`)
        } finally {
          await r.ctx.close()
        }
      },
    )
  }

  it('no page errors across overview / report views', t => {
    if (!ready(t)) return
    assert.deepEqual(pageErrors, [])
  })
})
