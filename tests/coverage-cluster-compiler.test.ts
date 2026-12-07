/**
 * Coverage-loop gap-analysis: deterministic stage-loss classifier (`kovo.gap-diff/v1`) + cross-app
 * coverage-cluster compiler (`kovo.coverage-cluster/v1`). Synthetic multi-app fixture covers every
 * loss stage + CONVERTED, proves only >= 2-app clusters become actionable (single-app quirks stay
 * quarantined), honours the shared fingerprint ledger, and scans emitted JSON for leaked bodies /
 * secrets. Hermetic: in-memory snapshots + one real temp read-only SQLite DB.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (name: string) => pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', name)).href
type Fn = (...args: any[]) => any
const compiler = (await import(lib('coverage-cluster-compiler.mjs'))) as Record<string, Fn>
const types = (await import(lib('coverage-gap-types.mjs'))) as Record<string, any>

const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'coverage-cluster-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const SECRET = 'Bearer sk-live-canary-9f8e7d6c5b4a'
const BODY_MARKER = 'RAW_BODY_CANARY_do_not_print'

let seq = 0
const gt = (repo: string, over: Record<string, unknown> = {}) => ({
  schema: 'kovo.ground-truth/v2',
  id: `gt-${++seq}`,
  repo,
  vulnClass: 'idor_read',
  status: 'kernel_confirmed',
  receipts: { mode: 'internal', coldBoots: 2, vulnPass: [true, true], patchedFail: [true, true] },
  method: 'GET',
  pathTemplate: '/api/projects/:projectId',
  ...over,
})

const staticRow = (method: string, pathTemplate: string, extra: Record<string, unknown> = {}) => ({
  method,
  pathTemplate,
  opId: `op:${method}:${pathTemplate}`,
  operationKey: `${method} ${pathTemplate}`,
  sinkFile: 'src/api/projects.ts',
  ...extra,
})
const reached = (method: string, pathTemplate: string) => ({
  staticRows: [staticRow(method, pathTemplate)],
  schedulerUnits: [{ operationKey: `${method} ${pathTemplate}`, status: 'completed' }],
  exchanges: [{ method, pathTemplate: pathTemplate.replace(/:\w+/g, '42'), status: 200 }],
  attempts: [] as Record<string, unknown>[],
  confirmed: [] as Record<string, unknown>[],
})
const P = '/api/projects/:projectId'

/** One snapshot per loss stage (the repo label decides cross-app grouping). */
const STAGE_FIXTURES: Record<string, () => Record<string, unknown>> = {
  S0_STATIC_MISS: () => ({ staticRows: [staticRow('GET', '/api/other')] }),
  S1_SCHEDULER_DROP: () => ({
    ...reached('GET', P),
    schedulerUnits: [{ operationKey: `GET ${P}`, status: 'starved' }],
  }),
  S2_NO_DYNAMIC_REACH: () => ({
    ...reached('GET', P),
    exchanges: [{ method: 'GET', pathTemplate: '/api/projects/7', status: 401 }],
  }),
  S3_PREFLIGHT_REJECT: () => ({
    ...reached('GET', P),
    attempts: [
      {
        method: 'GET',
        pathTemplate: P,
        oracleId: 'tenancy',
        reasonCode: 'premise_gap',
        stage: 'preflight',
      },
    ],
  }),
  S4_CHOREOGRAPHY_REJECT: () => ({
    ...reached('GET', P),
    attempts: [
      {
        method: 'GET',
        pathTemplate: P,
        oracleId: 'tenancy',
        reasonCode: 'premise_gap',
        stage: 'preflight',
      },
      {
        operationKey: `GET ${P}`,
        oracleId: 'tenancy',
        failedStage: 'exchange_match_missing',
        reasonCode: 'exchange_match_missing',
      },
    ],
  }),
  S5_KERNEL_REJECT: () => ({
    ...reached('GET', P),
    attempts: [
      {
        opId: `op:GET:${P}`,
        oracleId: 'tenancy',
        reasonCode: 'probe_target_object_mismatch',
        stage: 'kernel',
      },
    ],
  }),
  CONVERTED: () => ({
    ...reached('GET', P),
    confirmed: [{ opId: `op:GET:${P}`, oracleId: 'tenancy' }],
  }),
}

describe('classifyGroundTruthLoss', () => {
  it('classifies every loss stage + CONVERTED with the exact secret-free tuple', () => {
    const expectReason: Record<string, string> = {
      S0_STATIC_MISS: 'no_static_route_row',
      S1_SCHEDULER_DROP: 'unit_starved',
      S2_NO_DYNAMIC_REACH: 'reach_status_401',
      S3_PREFLIGHT_REJECT: 'premise_gap',
      S4_CHOREOGRAPHY_REJECT: 'exchange_match_missing',
      S5_KERNEL_REJECT: 'probe_target_object_mismatch',
      CONVERTED: 'confirmed',
    }
    for (const [stage, snap] of Object.entries(STAGE_FIXTURES)) {
      const rec = compiler.classifyGroundTruthLoss(gt('acme/shop'), snap())
      assert.equal(rec.failedStage, stage)
      assert.equal(rec.reasonCode, expectReason[stage], stage)
      assert.equal(rec.method, 'GET')
      assert.equal(rec.pathTemplate, '/api/projects/:param')
      assert.equal(rec.sinkFamily, 'authz')
      assert.equal(rec.repo, 'acme-shop')
      assert.equal(rec.schema, 'kovo.gap-diff/v1')
      if (
        ['S3_PREFLIGHT_REJECT', 'S4_CHOREOGRAPHY_REJECT', 'S5_KERNEL_REJECT', 'CONVERTED'].includes(
          stage,
        )
      )
        assert.equal(rec.oracleId, 'tenancy', stage)
      assert.deepEqual(types.validateGapDiffRecord(rec).errors, [])
    }
  })

  it('reached-but-unattempted is S3 no_verify_attempt; no locator is S0 gt_locator_missing', () => {
    assert.equal(
      compiler.classifyGroundTruthLoss(gt('a/x'), reached('GET', P)).reasonCode,
      'no_verify_attempt',
    )
    const r = compiler.classifyGroundTruthLoss(
      gt('a/x', { method: undefined, pathTemplate: undefined }),
      reached('GET', P),
    )
    assert.deepEqual(
      [r.failedStage, r.reasonCode, r.pathTemplate],
      ['S0_STATIC_MISS', 'gt_locator_missing', 'none'],
    )
  })

  it('joins a sink-file-only ground truth through the static row and is deterministic', () => {
    const entry = gt('a/x', {
      method: undefined,
      pathTemplate: undefined,
      sinkFile: 'src/api/projects.ts',
    })
    const snap = STAGE_FIXTURES.S5_KERNEL_REJECT()
    const a = compiler.classifyGroundTruthLoss(entry, snap)
    assert.equal(a.failedStage, 'S5_KERNEL_REJECT')
    assert.deepEqual([a.method, a.pathTemplate], ['GET', '/api/projects/:param'])
    assert.deepEqual(compiler.classifyGroundTruthLoss(entry, snap), a)
  })

  it('rejects refuted / invalid ground-truth records', () => {
    const refuted = gt('a/x', { status: 'refuted' })
    ;(refuted.receipts as any).patchedFail = [true, false]
    assert.throws(
      () => compiler.classifyGroundTruthLoss(refuted, reached('GET', P)),
      /not confirmed/,
    )
    assert.throws(
      () => compiler.classifyGroundTruthLoss(gt('a/x', { evidence: 'static' }), reached('GET', P)),
      /static_only/,
    )
  })
})

function multiAppLosses() {
  const out = []
  // General engine gap: S4 choreography loss on the same oracle across 3 apps.
  for (const repo of ['acme/shop', 'beta/crm', 'gamma/wiki'])
    out.push(
      compiler.classifyGroundTruthLoss(
        gt(repo, { cvss: 8.1 }),
        STAGE_FIXTURES.S4_CHOREOGRAPHY_REJECT(),
      ),
    )
  // Cross-app S0 static miss on two apps (twice in one of them).
  for (const repo of ['acme/shop', 'beta/crm', 'beta/crm'])
    out.push(
      compiler.classifyGroundTruthLoss(
        gt(repo, { severity: 'high' }),
        STAGE_FIXTURES.S0_STATIC_MISS(),
      ),
    )
  // Single-app quirks (S1, S2, S3, S5) + one conversion + one unlocatable record.
  for (const stage of [
    'S1_SCHEDULER_DROP',
    'S2_NO_DYNAMIC_REACH',
    'S3_PREFLIGHT_REJECT',
    'S5_KERNEL_REJECT',
  ])
    out.push(
      compiler.classifyGroundTruthLoss(gt('delta/forum', { cvss: 9.8 }), STAGE_FIXTURES[stage]()),
    )
  out.push(compiler.classifyGroundTruthLoss(gt('gamma/wiki'), STAGE_FIXTURES.CONVERTED()))
  out.push(
    compiler.classifyGroundTruthLoss(
      gt('gamma/wiki', { method: undefined, pathTemplate: undefined }),
      {},
    ),
  )
  return out
}

describe('compileCoverageClusters', () => {
  it('promotes >= 2-app gaps, quarantines single-app quirks, and ranks by apps * cvss * missed', () => {
    const report = compiler.compileCoverageClusters(multiAppLosses(), { minApps: 2 })
    assert.equal(report.schema, 'kovo.coverage-cluster/v1')
    assert.deepEqual(types.validateCoverageClusterReport(report).errors, [])
    assert.deepEqual(report.totals, {
      records: 12,
      converted: 1,
      lost: 11,
      unlocatable: 1,
      apps: 4,
    })
    assert.equal(report.stageCounts.S0_STATIC_MISS, 4)
    const [top, second] = report.actionableClusters
    assert.equal(report.actionableClusters.length, 2)
    assert.deepEqual(
      [
        top.lossStage,
        top.reasonCode,
        top.oracleId,
        top.distinctAppsCount,
        top.missedFindingsCount,
        top.score,
        top.rank,
      ],
      ['S4_CHOREOGRAPHY_REJECT', 'exchange_match_missing', 'tenancy', 3, 3, 72.9, 1],
    )
    assert.deepEqual(top.apps, ['acme-shop', 'beta-crm', 'gamma-wiki'])
    assert.deepEqual(
      [second.lossStage, second.distinctAppsCount, second.missedFindingsCount, second.score],
      ['S0_STATIC_MISS', 2, 3, 48],
    )
    assert.ok(report.actionableClusters.every((c: any) => c.singleAppDiagnostic === false))
    // Single-app S1/S2/S3/S5 quirks stay quarantined out of actionableClusters despite cvss 9.8.
    const diag = report.singleAppDiagnostics
    assert.deepEqual(diag.map((c: any) => c.lossStage).sort(), [
      'S1_SCHEDULER_DROP',
      'S2_NO_DYNAMIC_REACH',
      'S3_PREFLIGHT_REJECT',
      'S5_KERNEL_REJECT',
    ])
    assert.ok(
      diag.every(
        (c: any) =>
          c.singleAppDiagnostic === true && c.distinctAppsCount === 1 && c.rank === undefined,
      ),
    )
    assert.ok(
      top.exemplars.length <= compiler.MAX_EXEMPLARS &&
        new Set(top.exemplars.map((e: any) => e.repo)).size === top.exemplars.length,
    )
  })

  it('skips clusters already open or resolved in the shared fingerprint ledger', () => {
    const losses = multiAppLosses()
    const base = compiler.compileCoverageClusters(losses)
    const [top, second] = base.actionableClusters
    const ledger = {
      findings: { [top.clusterId]: { status: 'open' }, [second.clusterId]: { status: 'fixed' } },
    }
    const report = compiler.compileCoverageClusters(losses, { minApps: 2, ledger })
    assert.equal(report.actionableClusters.length, 0)
    assert.deepEqual(report.skippedClusters.map((c: any) => c.ledgerStatus).sort(), [
      'fixed',
      'open',
    ])
  })

  it('clusters synonym sink families across apps under one canonical sinkFamily key', () => {
    const loss = (repo: string, sinkFamily: string) => ({
      schema: 'kovo.gap-diff/v1',
      fingerprint: `gt-${repo}`,
      repo,
      vulnClass: 'ssrf',
      cvss: 8,
      failedStage: 'S3_PREFLIGHT_REJECT',
      reasonCode: 'premise_gap',
      oracleId: 'oob_callback',
      method: 'POST',
      pathTemplate: '/api/webhooks',
      sinkFamily,
    })
    const report = compiler.compileCoverageClusters([
      loss('acme-shop', 'http_client_fetch'),
      loss('beta-crm', 'outbound_http_fetch'),
      loss('gamma-wiki', 'HTTP-Client-Request'),
    ])
    assert.deepEqual(types.validateCoverageClusterReport(report).errors, [])
    assert.equal(report.singleAppDiagnostics.length, 0)
    assert.equal(report.actionableClusters.length, 1)
    const [c] = report.actionableClusters
    assert.equal(c.sinkFamily, 'outbound_http_fetch')
    assert.equal(c.distinctAppsCount, 3)
    assert.ok(c.clusterId.includes(':outbound_http_fetch:'))
    assert.ok(c.exemplars.every((e: any) => e.sinkFamily === 'outbound_http_fetch'))
  })

  it('canonicalizes known taxonomy synonyms and preserves unknown snake_case codes', () => {
    assert.equal(types.canonicalizeVulnClass('server_side_request_forgery'), 'ssrf')
    assert.equal(types.canonicalizeVulnClass('Insecure-Direct-Object-Reference'), 'idor')
    assert.equal(types.canonicalizeVulnClass('broken_object_level_authorization'), 'idor')
    assert.equal(types.canonicalizeVulnClass('idor_read'), 'idor_read')
    assert.equal(types.canonicalizeSinkFamily('file_read'), 'filesystem_read')
    assert.equal(types.canonicalizeSinkFamily('http_client_request'), 'outbound_http_fetch')
    assert.equal(types.canonicalizeSinkFamily('graphql_resolver'), 'graphql_resolver')
    assert.equal(types.canonicalizeSinkFamily(undefined), '')
    for (const c of types.CANONICAL_VULN_CLASSES) assert.equal(types.canonicalizeVulnClass(c), c)
    for (const c of types.CANONICAL_SINK_FAMILIES) assert.equal(types.canonicalizeSinkFamily(c), c)
  })

  it('refuses minApps < 2 and invalid loss records', () => {
    assert.throws(() => compiler.compileCoverageClusters([], { minApps: 1 }), /minApps/)
    assert.throws(
      () => compiler.compileCoverageClusters([{ schema: 'kovo.gap-diff/v1' }]),
      /lossRecords\[0\] invalid/,
    )
  })
})

describe('secret-free output', () => {
  it('never leaks raw bodies, headers, concrete ids, or secrets from SQLite or ground truth', async () => {
    const path = join(ROOT, 'kovo.sqlite')
    const db = new DatabaseSync(path)
    db.exec(`
      CREATE TABLE static_surface_rows (method TEXT, path_template TEXT, op_id TEXT, operation_key TEXT, sink_file TEXT, truncated INTEGER);
      CREATE TABLE swarm_unit_ledger (operation_key TEXT, status TEXT);
      CREATE TABLE broker_exchanges (method TEXT, path_and_query TEXT, status INTEGER, req_headers TEXT, body_preview TEXT);
      CREATE TABLE findings (id TEXT, status TEXT);
      CREATE TABLE verification_leads (method TEXT, path_template TEXT, oracle TEXT, reject_code TEXT, admit_class TEXT,
        superseded_by_finding_id TEXT, evidence_json TEXT);
      CREATE TABLE kernel_input_snapshots (oracle TEXT, op_id TEXT, outcome TEXT, reason_code TEXT, snapshot_json TEXT);
      CREATE TABLE events (kind TEXT, message TEXT, detail TEXT);
    `)
    db.prepare(
      `INSERT INTO static_surface_rows VALUES ('GET', '/api/projects/{id}', 'op1', 'GET /api/projects/:id', 'src/p.ts', 0)`,
    ).run()
    db.prepare(
      `INSERT INTO static_surface_rows VALUES ('POST', '/api/notes', 'op2', 'POST /api/notes', 'src/n.ts', 0)`,
    ).run()
    db.prepare(
      `INSERT INTO swarm_unit_ledger VALUES ('GET /api/projects/:id', 'completed'), ('POST /api/notes', 'completed')`,
    ).run()
    const ex = db.prepare(`INSERT INTO broker_exchanges VALUES (?, ?, ?, ?, ?)`)
    ex.run('GET', '/api/projects/123?access_token=sk-live-canary', 200, SECRET, BODY_MARKER)
    ex.run('POST', '/api/notes', 201, SECRET, BODY_MARKER)
    db.prepare(
      `INSERT INTO kernel_input_snapshots VALUES ('tenancy', 'op1', 'rejected', 'probe_target_object_mismatch', ?)`,
    ).run(JSON.stringify({ body: BODY_MARKER, auth: SECRET }))
    db.prepare(`INSERT INTO findings VALUES ('f1', 'confirmed')`).run()
    db.prepare(
      `INSERT INTO verification_leads VALUES ('POST', '/api/notes', 'xss_reflect', NULL, NULL, 'f1', ?)`,
    ).run(BODY_MARKER)
    db.prepare(`INSERT INTO events VALUES ('v9.option7.verify_result', ?, ?)`).run(
      SECRET,
      JSON.stringify({
        verified: false,
        failedStage: 'script_execution_error',
        reason: `${BODY_MARKER} ${SECRET}`,
        operationKey: 'GET /api/projects/:id',
        oracleId: 'tenancy',
      }),
    )
    db.close()

    const snap = await compiler.readCoverageSnapshot(path)
    const snapJson = JSON.stringify(snap)
    assert.ok(
      !snapJson.includes(BODY_MARKER) && !snapJson.includes('sk-live') && !snapJson.includes('123'),
    )
    const leakyGt = gt('acme/shop', {
      pathTemplate: '/api/projects/123?token=sk-live-canary',
      notes: `${SECRET} ${BODY_MARKER}`,
      oracleId: 'tenancy',
    })
    const loss = compiler.classifyGroundTruthLoss(leakyGt, snap)
    assert.deepEqual(
      [loss.failedStage, loss.reasonCode, loss.pathTemplate],
      ['S5_KERNEL_REJECT', 'probe_target_object_mismatch', '/api/projects/:param'],
    )
    const conv = compiler.classifyGroundTruthLoss(
      gt('beta/crm', { method: 'POST', pathTemplate: '/api/notes', vulnClass: 'xss_stored' }),
      snap,
    )
    assert.equal(conv.failedStage, 'CONVERTED')
    const twin = compiler.classifyGroundTruthLoss(gt('beta/crm', { oracleId: 'tenancy' }), snap)
    const report = compiler.compileCoverageClusters([loss, conv, twin])
    const json = JSON.stringify(report)
    for (const needle of [BODY_MARKER, 'sk-live', 'Bearer', 'token', '123', 'src/p.ts'])
      assert.ok(!json.includes(needle), `leaked ${needle}`)
    assert.deepEqual(types.findLeaks(report), [])
    assert.deepEqual(types.findLeaks({ a: [{ b: `x ${SECRET}` }] }), ['$.a[0].b'])
    assert.equal(report.actionableClusters[0].lossStage, 'S5_KERNEL_REJECT')
  })

  it('normalizes path templates without emitting concrete ids or secret-shaped segments', () => {
    const n = types.normalizePathTemplate as Fn
    assert.equal(n('/api/orgs/{orgId}/users/[userId]/:x'), '/api/orgs/:param/users/:param/:param')
    assert.equal(
      n('https://h.example/api/v1/items/550e8400-e29b-41d4-a716-446655440000?x=1'),
      '/api/v1/items/:param',
    )
    assert.equal(n('/api/password=hunter2'), null)
    assert.equal(n('/a/../b'), null)
  })
})
