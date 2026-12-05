// C19 W0 — confirmed-vs-leads UI truthfulness (Playwright). Seeded isolated server, one stopped run with
// 2 runtime-confirmed findings + 3 unverified leads (needs_review / pending / inconclusive), checked at
// 1280×720 and 1440×900 in light and dark:
//   - Overview chart, "Most serious findings", rail Findings badge and Findings → Confirmed show 2 (never 5);
//     leads are disclosed apart (rail amber pill, Overview link, Unverified leads tab = 3);
//   - Findings defaults to Confirmed; the Leads tab renders one `lead-disclosure-card` per lead (amber banner,
//     trace rows, reject code / missing fact / witness kind) with zero severity or "Confirmed" glyphs and zero
//     Verify Fix / patch actions;
//   - geometry: no horizontal overflow, first disclosure banner above the fold at 1280×720, no clipped
//     buttons, no overlapping lead actions;
//   - a typed operator note survives a real data refresh (dismissing another lead through the server).
// Screenshots: `KOVO_UI_SHOTS_DIR=<dir>` (default git-ignored `.kovo-scratch/c19-ui`) → `c19-ui-*.png`.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import type { Browser, BrowserContext, Page } from '@playwright/test'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import type { KovoServerProcess } from '../helpers/kovo-server.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const T = 20_000 * (process.env.CI ? 2 : 1)
const IT = { timeout: 4 * T }
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? join(REPO_ROOT, '.kovo-scratch', 'c19-ui')
const ORIGIN = 'https://app.leads-ux.example'
const ENV = { KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: '' }
const exId = (i: number) => `c19c19c1-0000-4000-8000-00000000000${i}`

/** [id, title, severity, status]; per-lead structured extras live in `EXTRA`. */
const SEEDS: [string, string, string, string][] = [
  ['f-c1', 'Cross-tenant invoice read on GET /api/invoices/:id', 'high', 'confirmed'],
  ['f-c2', 'Order export omits the tenant guard', 'medium', 'confirmed'],
  ['l-nr', 'Possible role bypass on the admin settings route', 'critical', 'needs_review'],
  ['l-pe', 'Coupon redemption may skip the per-user limit', 'high', 'pending'],
  ['l-in', 'Report download may leak another tenant’s file', 'high', 'inconclusive'],
]
const NR_CODES = { rejectCode: 'missing_role_restriction_premise', missingFact: 'victim_anchor' }
const EXTRA: Record<string, object> = {
  'l-nr': { ...NR_CODES, witnessKind: 'http_exchange', exchangeIds: [exId(1), exId(2)] },
  'l-in': { exchangeIds: [exId(3)] },
}
const BASE = { cwe: 'CWE-639', category: 'broken-access-control', reason: 'Responses differ.' }
const BASE2 = {
  remediation: 'Scope by tenant.',
  evidenceIds: [],
  exchangeIds: [],
  scopeRevision: 1,
}
const CONFIRMED_IDS = ['f-c1', 'f-c2']
const LEAD_IDS = ['l-nr', 'l-pe', 'l-in']
/** Severity glyph fills/strokes and the confirmed status glyph: none may render in a lead card. */
const SEV_OR_CONFIRMED_GLYPH = ['crit', 'high', 'med']
  .map(c => `svg [fill="var(--${c})"], svg [stroke="var(--${c})"]`)
  .concat('[data-status-glyph="confirmed"]', '[data-slot="sev-override"]')
  .join(', ')
const FORBIDDEN = /Verify Fix|Generate verified patch|Confirmed by replay|undefined|\bnull\b/
const OPEN_CARDS = '[data-slot="lead-disclosure-card"][data-lead-state="open"]'
const ACTIONS = '[data-slot="lead-reverify"], [data-slot="lead-dismiss"]'

type Combo = { width: number; height: number; theme: 'light' | 'dark' }
const COMBOS: Combo[] = [
  { width: 1280, height: 720, theme: 'light' },
  { width: 1280, height: 720, theme: 'dark' },
  { width: 1440, height: 900, theme: 'light' },
  { width: 1440, height: 900, theme: 'dark' },
]
const tag = (c: Combo) => `${c.width}x${c.height}-${c.theme}`

async function chromium() {
  try {
    const pw = await import('@playwright/test')
    const fallback = ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome']
    const exe = [pw.chromium.executablePath(), ...fallback].find(p => p && existsSync(p))
    return exe ? { pw, exe } : null
  } catch {
    return null
  }
}

function seedRun(dataDir: string, runId: string): void {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    const q = 'SELECT goal_revision g FROM runs WHERE id = ?'
    const { g } = db.prepare(q).get(runId) as { g: number }
    const cand = `[{"id":"cand-1","origin":"${ORIGIN}","source":"Project seed","thirdParty":false}]`
    db.prepare(`UPDATE runs SET phase = 'investigation', status = 'stopped', scope_revision = 1,
      candidates = ?, approved = '["cand-1"]' WHERE id = ?`).run(cand, runId)
    const ins = db.prepare(`INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id,
      case_id, finding_kind, replay_spec_id, provenance, verification_class, source_origins, status,
      severity, cwe, origin, triage_status, finding) VALUES (?, ?, 'cand-1', ?, 'tenant-isolation',
      ?, 'baseline_check', NULL, 'agent_only', ?, ?, ?, ?, 'CWE-639', ?, 'open', ?)`)
    for (const [id, title, severity, status] of SEEDS) {
      const core = { id, origin: ORIGIN, title, severity, status, findingKind: 'baseline_check' }
      const finding = JSON.stringify({ ...core, ...BASE, ...BASE2, ...EXTRA[id] })
      const cls = status === 'confirmed' ? 'runtime_confirmed' : 'open_proof_gap'
      ins.run(id, runId, g, `c19-${id}`, cls, `["${ORIGIN}"]`, status, severity, ORIGIN, finding)
    }
  } finally {
    db.close()
  }
}

/** Geometry offenders: horizontal overflow, clipped buttons, overlapping lead actions (empty = clean). */
function geometryOffenders(page: Page): Promise<string[]> {
  return page.evaluate(actions => {
    const out: string[] = []
    const vis = (el: Element) => el.getBoundingClientRect().width > 1
    const doc = document.documentElement
    if (doc.scrollWidth > doc.clientWidth + 1) out.push(`document ${doc.scrollWidth}`)
    const boxes = 'main, [data-slot="leads-view"], [data-slot="lead-disclosure-card"]'
    for (const el of document.querySelectorAll(boxes)) {
      const wide = el.scrollWidth > el.clientWidth + 1
      if (vis(el) && wide && getComputedStyle(el).overflowX !== 'auto')
        out.push(`overflow ${el.tagName}`)
    }
    for (const b of document.querySelectorAll<HTMLElement>('main button')) {
      const label = (b.textContent ?? '').trim().slice(0, 40)
      if (vis(b) && b.scrollHeight > b.clientHeight + 2) out.push(`clipped-y "${label}"`)
      const clipX = getComputedStyle(b).overflowX !== 'visible'
      if (vis(b) && clipX && b.scrollWidth > b.clientWidth + 2) out.push(`clipped-x "${label}"`)
    }
    for (const card of document.querySelectorAll('[data-slot="lead-disclosure-card"]')) {
      const [a, c] = [...card.querySelectorAll(actions)].map(b => b.getBoundingClientRect())
      if (!a || !c) continue
      const xOverlap = a.left < c.right - 1 && c.left < a.right - 1
      if (xOverlap && a.top < c.bottom - 1 && c.top < a.bottom - 1) out.push('overlapping actions')
    }
    return out
  }, ACTIONS)
}

async function settle(page: Page): Promise<void> {
  await page.evaluate(() => document.fonts.ready.then(() => undefined))
  await page.waitForTimeout(300)
}

async function shot(page: Page, name: string): Promise<void> {
  mkdirSync(SHOTS_DIR, { recursive: true })
  await page.screenshot({ path: join(SHOTS_DIR, `c19-ui-${name}.png`) })
}

const attrs = (page: Page, sel: string, attr: string) =>
  page.locator(sel).evaluateAll((els, a) => els.map(e => e.getAttribute(a)).sort(), attr)
const railFindings = async (page: Page) =>
  (await page.locator('#run-rail button', { hasText: 'Findings' }).first().textContent()) ?? ''
const leadSlot = (page: Page, id: string, slot: string) =>
  page.locator(`[data-lead-id="finding:${id}"] [data-slot="${slot}"]`)

describe('C19 W0: confirmed vs unverified leads — no inflation, Leads tab, disclosure cards', () => {
  let skip: string | null = null
  let server: KovoServerProcess | undefined
  let dataDir = ''
  let browser: Browser | undefined
  let storageState: Awaited<ReturnType<BrowserContext['storageState']>> | undefined
  let runId = ''
  const pageErrors: string[] = []

  before(
    async () => {
      const env = await chromium()
      if (!env) return void (skip = 'Playwright or Chromium unavailable')
      if (!existsSync(join(REPO_ROOT, 'build/server/server.js')))
        return void (skip = 'npm run build')
      dataDir = await mkdtemp(join(tmpdir(), 'kovo-c19-'))
      await seedEnabledModelProfile(dataDir)
      const serverEnv = { ...ENV, KOVO_PUBLIC_ORIGIN: '' }
      server = await spawnKovoServer({ dataDir, cwd: REPO_ROOT, env: serverEnv })
      const secret = await server.readBootstrapSecret()
      const launch = { headless: true, executablePath: env.exe, args: ['--no-sandbox'] }
      browser = await env.pw.chromium.launch(launch)
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 } })
      const page = await ctx.newPage()
      page.setDefaultTimeout(T)
      const url = `${server.origin}/?bootstrap=${encodeURIComponent(secret)}`
      await page.goto(url, { waitUntil: 'load' })
      await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor({ state: 'visible' })
      await page.getByLabel('Project name').fill('Leads UX')
      await page.getByLabel('Sites').fill(ORIGIN)
      await page.getByRole('button', { name: 'Create project', exact: true }).click()
      await page.waitForURL(/\/projects\/[a-f0-9-]+/)
      await page.getByRole('button', { name: 'New run', exact: true }).click()
      const start = page.getByRole('dialog').getByRole('button', { name: 'Start run', exact: true })
      await start.click()
      await page.waitForURL(/\/runs\/[a-f0-9-]+/)
      runId = /\/runs\/([a-f0-9-]+)/.exec(page.url())?.[1] ?? ''
      assert.ok(runId)
      await page.waitForTimeout(500)
      seedRun(dataDir, runId)
      storageState = await ctx.storageState()
      await ctx.close()
    },
    { timeout: 6 * T },
  )

  after(async () => {
    await browser?.close().catch(() => undefined)
    await server?.stop().catch(() => undefined)
    if (dataDir) await rm(dataDir, { recursive: true, force: true }).catch(() => undefined)
  })

  async function open(combo: Combo, view: 'overview' | 'findings') {
    const viewport = { width: combo.width, height: combo.height }
    const ctx = await browser!.newContext({ viewport, colorScheme: combo.theme, storageState })
    await ctx.addInitScript({ content: 'globalThis.__name = globalThis.__name || (f => f)' })
    await ctx.addInitScript(
      `try { localStorage.setItem('kovo-appearance', '${combo.theme}') } catch {}`,
    )
    const page = await ctx.newPage()
    page.setDefaultTimeout(T)
    page.on('pageerror', err => pageErrors.push(`${view}: ${String(err)}`))
    await page.goto(`${server!.origin}/runs/${runId}?view=${view}`, { waitUntil: 'load' })
    const ready = view === 'overview' ? '[data-ov-confirmed-chart]' : '[data-findings-tab]'
    await page.locator(ready).first().waitFor({ state: 'visible' })
    await settle(page)
    return { page, ctx }
  }

  async function openLeadsTab(page: Page) {
    await page.getByRole('tab', { name: /Unverified leads/ }).click()
    await page.locator(OPEN_CARDS).first().waitFor({ state: 'visible' })
    await settle(page)
  }

  const ready = (t: { skip: (m?: string) => void }) =>
    skip || !runId ? (t.skip(skip ?? 'not seeded'), false) : true

  for (const combo of COMBOS) {
    it(`counts 2 confirmed, discloses 3 leads apart (${tag(combo)})`, IT, async t => {
      if (!ready(t)) return
      const ov = await open(combo, 'overview')
      try {
        const chart = ov.page.locator('[data-ov-confirmed-chart]')
        assert.equal(await chart.getAttribute('data-confirmed-total'), '2')
        const bars = (await chart.locator('span.text-right').allTextContents()).map(Number)
        assert.equal(
          bars.reduce((a, b) => a + b, 0),
          2,
          `confirmed bars: ${bars.join(',')}`,
        )
        assert.equal(await ov.page.locator('[data-ov-leads]').getAttribute('data-ov-leads'), '3')
        const top = await attrs(ov.page, '[data-ov-finding]', 'data-ov-finding')
        assert.deepEqual(top, CONFIRMED_IDS, 'Most serious findings never lists a lead')
        assert.match(await railFindings(ov.page), /Findings\s*2\s*3/, 'badge 2 + leads pill 3')
        const text = await ov.page.locator('main').innerText()
        assert.doesNotMatch(text, /\b5 findings\b|undefined|\bnull\b/)
        assert.deepEqual(await geometryOffenders(ov.page), [])
        await shot(ov.page, `overview-${tag(combo)}`)
      } finally {
        await ov.ctx.close()
      }

      const { page, ctx } = await open(combo, 'findings')
      try {
        const tab = await page.locator('[data-findings-tab]').getAttribute('data-findings-tab')
        assert.equal(tab, 'confirmed', 'Findings defaults to Confirmed')
        const rows = await attrs(page, '[data-findings-tab] [data-id]', 'data-id')
        assert.deepEqual(rows, CONFIRMED_IDS, 'Confirmed never lists a lead')
        await openLeadsTab(page)
        assert.equal(await page.locator(OPEN_CARDS).count(), 3)
        const firstBanner = page.locator(OPEN_CARDS).first().locator('[data-slot$="banner"]')
        const box = await firstBanner.boundingBox()
        assert.ok(box && box.y + box.height <= combo.height, 'disclosure banner above the fold')
        for (const id of LEAD_IDS) {
          const card = page.locator(`[data-lead-id="finding:${id}"]`)
          const banner = await leadSlot(page, id, 'lead-disclosure-banner').innerText()
          assert.match(banner, /Unverified Lead — Not Confirmed/)
          assert.doesNotMatch(await card.innerText(), FORBIDDEN)
          assert.equal(await card.locator(SEV_OR_CONFIRMED_GLYPH).count(), 0, `${id}: no glyphs`)
        }
        const reject = await leadSlot(page, 'l-nr', 'lead-reject-code').innerText()
        assert.equal(reject, 'missing_role_restriction_premise')
        assert.equal(await leadSlot(page, 'l-nr', 'lead-missing-fact').innerText(), 'victim_anchor')
        assert.equal(await leadSlot(page, 'l-nr', 'lead-witness-kind').innerText(), 'http_exchange')
        assert.equal(await leadSlot(page, 'l-nr', 'lead-trace-row').count(), 2)
        assert.equal(await leadSlot(page, 'l-pe', 'lead-reject-code').innerText(), 'Not recorded')
        assert.ok(await leadSlot(page, 'l-nr', 'lead-reverify').isDisabled(), 'stopped run')
        assert.deepEqual(await geometryOffenders(page), [])
        await shot(page, `leads-${tag(combo)}`)
      } finally {
        await ctx.close()
      }
    })
  }

  it(
    'a typed note survives a real refresh; dismissing a lead keeps confirmed at 2',
    IT,
    async t => {
      if (!ready(t)) return
      const { page, ctx } = await open(COMBOS[0]!, 'findings')
      try {
        await openLeadsTab(page)
        const note = leadSlot(page, 'l-nr', 'lead-note')
        await note.fill('Retry with the second tenant persona')
        await leadSlot(page, 'l-in', 'lead-dismiss').click()
        const dismissed = '[data-lead-id="finding:l-in"][data-lead-state="dismissed"]'
        await page.locator(dismissed).waitFor({ state: 'visible' })
        await settle(page)
        assert.equal(await note.inputValue(), 'Retry with the second tenant persona', 'note kept')
        assert.equal(await page.locator(OPEN_CARDS).count(), 2)
        assert.match(await railFindings(page), /Findings\s*2\s*2/, 'confirmed badge stays 2')
        await shot(page, 'leads-after-dismiss-1280x720-light')
      } finally {
        await ctx.close()
      }
    },
  )

  it('no page errors across overview / findings / leads', t => {
    if (ready(t)) assert.deepEqual(pageErrors, [])
  })
})
