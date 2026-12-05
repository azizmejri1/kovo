/**
 * `--no-llm` mode parity & run-detail lead parity (audit P0 #2, P0 #4, P1 #19), driven through the production
 * composition root (`composeRun` -> `RunSession` -> `createNullTurnSource`) against real loopback twins + a real `Store`:
 *
 *   1. The null turn source threads the session's host-verified `hostRolePremises` (built from the mounted repo's
 *      policy model) into the matrix sweep, so a same-tenant member's privileged read confirms through the kernel on
 *      the vulnerable twin and the clean twin persists `0` findings (`0` FP).
 *   2. The null turn source closes its session with the sweep's executed exchanges (`sweep !== null`), so every probed
 *      origin gets its per-origin sweep coverage cell (`no_issue_found` when the sweep completed cleanly).
 *   3. `runDetail` projects the SAME live `verification_leads` rows (and rollup `leadsCount`) the Leads tab lists.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { V9_SWEEP_COVERAGE_CATEGORY } from '../src/server/engine/live-seam-helpers.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { Store } from '../src/server/store.ts'
import { openLeadCount, projectRunLeads } from '../src/report-summary.ts'
import { runNullTestSession } from './helpers/live-run-graph.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const TOKENS = {
  org_a_owner: 'tok_audit_parity_org_a_owner',
  org_a_member: 'tok_audit_parity_org_a_member',
  org_b_owner: 'tok_audit_parity_org_b_owner',
} as const

const PROCEDURE_PATH = '/api/trpc/billing.listInvoices'

/** Code-first tRPC app mounted at `/api/trpc` whose list procedure carries an explicit owner role guard. */
const OWNER_GUARDED_TRPC_REPO: Readonly<Record<string, string>> = {
  'package.json': JSON.stringify({
    name: 'mono',
    private: true,
    workspaces: ['packages/*', 'apps/*'],
  }),
  'packages/trpc/package.json': JSON.stringify({
    name: '@x/trpc',
    dependencies: { '@trpc/server': '11.0.0' },
  }),
  'packages/trpc/server/trpc.ts': [
    "import { initTRPC, TRPCError } from '@trpc/server'",
    'const t = initTRPC.context<{ user: { role: string } }>().create()',
    'export const router = t.router',
    'export const authenticatedProcedure = t.procedure',
    'export function requireRole(ctx: { user: { role: string } }, role: string) {',
    "  if (ctx.user.role !== role) throw new TRPCError({ code: 'FORBIDDEN' })",
    '}',
  ].join('\n'),
  'packages/trpc/server/router.ts': [
    "import { router, authenticatedProcedure, requireRole } from './trpc'",
    'export const billingRouter = router({',
    '  listInvoices: authenticatedProcedure.query(({ ctx }) => {',
    "    requireRole(ctx, 'owner')",
    '    return []',
    '  }),',
    '})',
    'export const appRouter = router({ billing: billingRouter })',
  ].join('\n'),
  'apps/web/package.json': JSON.stringify({
    name: 'web',
    dependencies: { hono: '4.0.0', '@trpc/server': '11.0.0' },
  }),
  'apps/web/server/router.ts': [
    "import { Hono } from 'hono'",
    "import { trpcServer } from '@hono/trpc-server'",
    "import { appRouter } from '@x/trpc/server/router'",
    'const app = new Hono()',
    "app.get('/api/health', c => c.json({ ok: true }))",
    "app.use('/api/trpc/*', trpcServer({ endpoint: '/api/trpc', router: appRouter }))",
    'export default app',
  ].join('\n'),
}

type Mode = 'vulnerable' | 'clean'
type After = { after: (fn: () => void | Promise<void>) => void }

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** Privileged tRPC list read: owner-only on the clean twin; the vulnerable twin also serves same-tenant members. */
async function startPrivilegedReadTwin(t: After, mode: Mode): Promise<string> {
  const actors: Record<string, { tenant: string; role: string }> = {
    [TOKENS.org_a_owner]: { tenant: 'org-a', role: 'owner' },
    [TOKENS.org_a_member]: { tenant: 'org-a', role: 'member' },
    [TOKENS.org_b_owner]: { tenant: 'org-b', role: 'owner' },
  }
  const server = createServer((req, res) => {
    const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
    const auth = req.headers.authorization
    const actor =
      typeof auth === 'string' && auth.startsWith('Bearer ')
        ? (actors[auth.slice(7).trim()] ?? null)
        : null
    if (pathOnly === '/api/health') return sendJson(res, 200, { ok: true })
    if (pathOnly !== PROCEDURE_PATH || (req.method ?? 'GET') !== 'GET')
      return sendJson(res, 404, { error: 'not_found' })
    if (!actor) return sendJson(res, 401, { error: { json: { message: 'UNAUTHORIZED' } } })
    if (mode === 'clean' && actor.role !== 'owner')
      return sendJson(res, 403, { error: { json: { message: 'FORBIDDEN' } } })
    const invoices = [1, 2].map(n => ({
      id: `inv_${actor.tenant}_${n}`,
      amountCents: 1200 * n,
      tenant: actor.tenant,
      status: 'open',
    }))
    return sendJson(res, 200, { result: { data: { json: invoices } } })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  })
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

/** One approved local-lab run over `origin` with the guarded repo mounted, driven by the `--no-llm` turn source. */
async function runNoLlm(t: After, mode: Mode) {
  const origin = await startPrivilegedReadTwin(t, mode)
  const dir = mkdtempSync(join(tmpdir(), `kovo-audit-nollm-${mode}-`))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, {
    environment: 'local-lab',
    seeds: [origin],
    tier: 3,
    personas: [
      { handle: 'org_a_owner', roleLabel: 'owner', authKind: 'bearer', secret: TOKENS.org_a_owner },
      {
        handle: 'org_a_member',
        roleLabel: 'member',
        authKind: 'bearer',
        secret: TOKENS.org_a_member,
      },
      { handle: 'org_b_owner', roleLabel: 'owner', authKind: 'bearer', secret: TOKENS.org_b_owner },
    ],
    goal: 'no-llm mode parity audit',
  })
  for (const pathAndQuery of ['/api/health', PROCEDURE_PATH]) {
    storage.noteEndpointProbe({
      runId: run.id,
      scopeRevision: run.scopeRevision,
      origin,
      method: 'GET',
      pathAndQuery,
      testedClass: 'phase0',
      source: 'spa_crawl',
      status: 200,
    })
  }
  const repoMount = join(projectReposDir(dir, run.projectId), 'mono')
  for (const [rel, text] of Object.entries(OWNER_GUARDED_TRPC_REPO)) {
    mkdirSync(dirname(join(repoMount, rel)), { recursive: true })
    writeFileSync(join(repoMount, rel), text)
  }
  const summary = await runNullTestSession(
    {
      storage,
      broker: new RequestBroker(),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      maxDurationMs: 30_000,
      profiles: [],
      signal: new AbortController().signal,
      permitted: () => true,
    },
    run,
  )
  return { storage, run, origin, summary }
}

test('--no-llm threads hostRolePremises: same-tenant privileged read confirms on the vulnerable twin, 0 FP on the clean twin', async t => {
  const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
  })

  const vuln = await runNoLlm(t, 'vulnerable')
  assert.equal(vuln.storage.run(vuln.run.id).status, 'complete')
  const rejected = vuln.summary.confirm.rejectedReasons
  assert.equal(
    rejected.includes('intra_read:no_role_premise'),
    false,
    `the session premise must reach the sweep confirm; rejected ${JSON.stringify(rejected)}`,
  )
  const rbac = vuln.summary.confirm.confirmed.filter(c => c.oracleId === 'intra_tenant_rbac_bfla')
  assert.equal(rbac.length, 1, `privileged read must confirm; rejected ${JSON.stringify(rejected)}`)
  assert.equal(rbac[0]!.method, 'GET')
  assert.ok(rbac[0]!.path.startsWith(PROCEDURE_PATH))
  const persisted = vuln.storage.queryFindings(vuln.run.id)
  assert.ok(vuln.summary.confirmedPersisted >= 1)
  assert.ok(persisted.length >= 1 && persisted.every(f => f.status === 'confirmed'))
  for (const f of persisted) {
    const ev = vuln.storage.assertConfirmationEvidence(vuln.run.id, {
      findingId: f.id,
      replaySpecId: f.replaySpecId,
      verificationTier: f.verificationTier,
      status: f.status,
    })
    assert.equal(ev.backed, true)
  }

  const clean = await runNoLlm(t, 'clean')
  assert.equal(clean.storage.run(clean.run.id).status, 'complete')
  assert.equal(clean.summary.confirm.confirmed.length, 0, 'clean twin: 0 confirmed')
  assert.equal(clean.summary.confirmedPersisted, 0)
  assert.equal(clean.storage.queryFindings(clean.run.id).length, 0, 'clean twin: 0 findings (0 FP)')
})

test('--no-llm closes the session with its sweep exchanges: the probed origin gets a per-origin sweep coverage cell', async t => {
  const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
  })

  const { storage, run, origin, summary } = await runNoLlm(t, 'clean')
  assert.ok(summary.probesSent > 0, 'the sweep probed the origin')
  const cells = storage
    .runDetail(run.id)
    .coverageEntries.filter(c => c.origin === origin && c.category === V9_SWEEP_COVERAGE_CATEGORY)
  assert.equal(
    cells.length,
    1,
    'closeSweep wrote exactly one sweep coverage cell for the probed origin',
  )
  assert.equal(
    cells[0]!.status,
    'no_issue_found',
    'a cleanly completed sweep closes the origin as clean',
  )
})

test('runDetail leads / leadsCount match the live verification_leads rows the Leads tab lists', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-audit-detail-leads-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { environment: 'local-lab' })

  const empty = storage.runDetail(run.id)
  assert.deepEqual(empty.leads, [])
  assert.equal(empty.leadsCount, 0)

  const origin = 'http://127.0.0.1:9'
  const lead = (opKey: string, vulnClass = 'bola') =>
    storage.upsertVerificationLead({
      runId: run.id,
      origin,
      method: 'GET',
      pathTemplate: `/api/${opKey}/{id}`,
      operationKey: `GET /api/${opKey}/{id}`,
      vulnClass,
      oracle: 'tenancy_canary',
      rejectCode: 'missing_victim_canary',
      missingFact: 'victim_canary',
      exchangeIds: [`ex_${opKey}`],
    })
  const open = lead('notes')
  const reverify = lead('invoices', 'bfla')
  const dismissed = lead('teams')
  const superseded = lead('orgs')
  storage.setVerificationLeadDisposition(run.id, reverify.id, 'reverify_requested')
  storage.setVerificationLeadDisposition(run.id, dismissed.id, 'dismissed')
  storage.supersedeVerificationLeadByOperation(run.id, origin, superseded.operationKey, 'finding_x')

  const detail = storage.runDetail(run.id)
  const live = storage
    .listVerificationLeadsForRun(run.id)
    .filter(l => l.operatorDisposition !== 'dismissed')
  assert.deepEqual(
    detail.leads.map(l => l.leadId).sort(),
    [open.id, reverify.id].sort(),
    'only live (non-superseded, non-dismissed) stored leads',
  )
  assert.deepEqual(detail.leads.map(l => l.leadId).sort(), live.map(l => l.id).sort())
  assert.equal(detail.leadsCount, 2)
  assert.equal(detail.leadsCount, storage.countVerificationLeadsForRun(run.id))

  // The UI projection reads `detail.leads`: its open count now agrees with the Leads tab / rollup count.
  const projected = projectRunLeads({ leads: detail.leads, findings: [] })
  assert.equal(openLeadCount(projected), detail.leadsCount)
  const notes = projected.find(l => l.id === `lead:${open.id}`)
  assert.ok(notes, 'one lead identity (`lead:<leadId>`) across surfaces')
  assert.equal(notes.origin, origin)
  assert.equal(notes.rejectCode, 'missing_victim_canary')
  assert.equal(notes.missingFact, 'victim_canary')
  assert.deepEqual(
    notes.trace.map(x => x.exchangeId),
    ['ex_notes'],
  )
})
