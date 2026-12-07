/**
 * Coverage-gap oracle contracts: paired Fable+Opus candidate dedup/triangulation, the fail-closed
 * 2x cold-boot + patch-diff promotion gate (strict 0 FP on patched build / clean twin), valid
 * `kovo.ground-truth/v2` ledger output, the cohort firewall, and the $8.00 default Flash budget.
 * Hermetic: temp dirs + an injected dispatch stub; nothing touches ~/.config or spawns workers.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mod = (rel: string) => pathToFileURL(join(REPO_ROOT, 'scripts', rel)).href
type Fn = (...args: any[]) => any
const oracle = (await import(mod('lib/coverage-gap-oracle.mjs'))) as Record<string, any>
const gts = (await import(mod('lib/ground-truth-schema.mjs'))) as Record<string, Fn>
const cli = (await import(mod('coverage-gap-audit.mjs'))) as Record<string, Fn>

const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'coverage-gap-oracle-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const freshDir = () => {
  const d = join(ROOT, `case-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}

const REPO = 'acme/widget-shop'
const cand = (over: Record<string, unknown> = {}) => ({
  vulnClass: 'idor_read',
  sinkFamily: 'orm_lookup',
  file: 'app/controllers/orders.rb',
  line: 42,
  symbol: 'OrdersController#show',
  routeShape: 'GET /orders/{id}',
  expectedCvssMin: 6.5,
  controlHypothesis: 'Lookup is not scoped to the current tenant.',
  ...over,
})
const fenced = (items: unknown[]) => `Summary.\n\n\`\`\`json\n${JSON.stringify(items)}\n\`\`\`\n`
const goodReceipt = (over: Record<string, unknown> = {}) => ({
  mode: 'internal',
  coldBoots: 2,
  vulnPass: [true, true],
  patchedFail: [true, true],
  cleanTwinPass: [false, false],
  ...over,
})
const writeManifest = (dir: string, cohort = 'train') => {
  const p = join(dir, 'manifest.json')
  const manifest = {
    schema: 'kovo.oss-corpus-manifest/v1',
    heldOutPct: 20,
    repos: { [REPO]: { cohort } },
  }
  writeFileSync(p, JSON.stringify(manifest))
  return p
}

describe('paired candidate parsing + triangulation', () => {
  it('drops malformed candidates with fixed codes and fails closed on unparseable output', () => {
    const bad = [
      cand({ file: '../etc/x' }),
      cand({ line: 0 }),
      cand({ expectedCvssMin: 11 }),
      'nope',
    ]
    const r = oracle.parseAuditCandidates(fenced([cand(), ...bad]))
    assert.equal(r.candidates.length, 1)
    assert.deepEqual(r.rejected, {
      invalid_file: 1,
      invalid_line: 1,
      invalid_cvss_min: 1,
      not_an_object: 1,
    })
    const none = oracle.parseAuditCandidates('no structured answer')
    assert.deepEqual(none, { candidates: [], rejected: { unparseable_output: 1 }, parsed: false })
  })

  it('deduplicates by ledger fingerprint and tags paired vs single agreement', () => {
    const shared = cand()
    const fable = [
      shared,
      cand({ line: 40, expectedCvssMin: 5 }),
      cand({ symbol: 'OrdersController#index' }),
    ]
    const opus = [
      cand({ routeShape: null, line: 44 }),
      cand({ vulnClass: 'sqli_boolean', sinkFamily: 'raw_sql' }),
    ]
    const out = oracle.triangulateCandidates({ fable, opus })
    assert.equal(out.length, 3)
    const [paired, ...singles] = out
    assert.equal(paired.key, 'app/controllers/orders.rb:OrdersController#show:idor_read')
    assert.equal(paired.agreement, 'paired')
    assert.deepEqual(paired.sources, ['fable', 'opus'])
    assert.equal(paired.line, 40)
    assert.equal(paired.expectedCvssMin, 5)
    assert.equal(paired.routeShape, 'GET /orders/{id}')
    assert.ok(singles.every((c: any) => c.agreement === 'single' && c.sources.length === 1))
  })
})

describe('canonical taxonomy triangulation', () => {
  it('pairs synonym vulnClass / sinkFamily spellings from the two auditors on one canonical key', () => {
    const fable = oracle.parseAuditCandidates(
      fenced([cand({ vulnClass: 'ssrf', sinkFamily: 'http_client_fetch' })]),
    ).candidates
    const opus = oracle.parseAuditCandidates(
      fenced([
        cand({ vulnClass: 'server_side_request_forgery', sinkFamily: 'outbound_http_fetch' }),
      ]),
    ).candidates
    const out = oracle.triangulateCandidates({ fable, opus })
    assert.equal(out.length, 1)
    assert.equal(out[0].agreement, 'paired')
    assert.equal(out[0].key, 'app/controllers/orders.rb:OrdersController#show:ssrf')
    assert.equal(out[0].vulnClass, 'ssrf')
    assert.equal(out[0].sinkFamily, 'outbound_http_fetch')
  })

  it('canonicalizes raw (unvalidated) candidates inside triangulation too', () => {
    const out = oracle.triangulateCandidates({
      fable: [cand({ vulnClass: 'insecure_direct_object_reference' })],
      opus: [cand({ vulnClass: 'broken_object_level_authorization', sinkFamily: 'file_read' })],
    })
    assert.equal(out.length, 1)
    assert.equal(out[0].agreement, 'paired')
    assert.equal(out[0].vulnClass, 'idor')
  })

  it('keeps unknown snake_case codes and embeds the canonical enums in the auditor contract', () => {
    const v = oracle.validateCandidate(cand({ vulnClass: 'idor_read', sinkFamily: 'orm_lookup' }))
    assert.equal(v.candidate.vulnClass, 'idor_read')
    assert.equal(v.candidate.sinkFamily, 'orm_lookup')
    const prompt = oracle.buildCandidateAuditPrompt({ system: 'S', cohort: 'train' })
    assert.ok(prompt.includes('ssrf') && prompt.includes('outbound_http_fetch'))
    assert.ok(!prompt.includes('server_side_request_forgery'))
  })
})

describe('2x cold-boot + patch-diff promotion gate', () => {
  const [candidate] = oracle.triangulateCandidates({ fable: [cand()], opus: [cand()] })
  const check = (receipt: unknown) =>
    oracle.validateGroundTruthCandidate({ repo: REPO, candidate, receipt })

  it('rejects a candidate that fails cold-boot #2', () => {
    const v = check(goodReceipt({ vulnPass: [true, false] }))
    assert.equal(v.ok, false)
    assert.deepEqual(v.errors, ['cold_boot_2_vuln_not_confirmed'])
  })

  it('rejects any trigger on the patched build or clean twin (strict 0 FP)', () => {
    assert.deepEqual(check(goodReceipt({ patchedFail: [true, false] })).errors, [
      'patched_build_false_positive',
    ])
    assert.deepEqual(check(goodReceipt({ cleanTwinPass: [false, true] })).errors, [
      'clean_twin_false_positive',
    ])
  })

  it('rejects missing, static-only, single-boot, and non-internal receipts', () => {
    assert.ok(check(undefined).errors.includes('missing_receipt'))
    assert.ok(check(goodReceipt({ evidence: 'static' })).errors.includes('static_only_rejected'))
    const oneBoot = check(goodReceipt({ coldBoots: 1, vulnPass: [true] }))
    assert.ok(oneBoot.errors.includes('receipt_needs_two_cold_boots'))
    assert.ok(oneBoot.errors.includes('invalid_vuln_pass_pair'))
    assert.ok(check(goodReceipt({ mode: 'external' })).errors.includes('receipt_not_internal_mode'))
  })

  it('promotes only passing candidates into a valid kovo.ground-truth/v2 ledger', () => {
    const ledgerPath = join(freshDir(), 'gt.jsonl')
    const [a, b] = oracle.triangulateCandidates({
      fable: [cand(), cand({ vulnClass: 'sqli_boolean', sinkFamily: 'raw_sql' })],
      opus: [cand()],
    })
    const extra = oracle.triangulateCandidates({ fable: [cand({ symbol: 'Other#run' })] })
    const receiptsByKey = {
      [a.key]: goodReceipt({ kernelConfirmed: true }),
      [b.key]: goodReceipt({ vulnPass: [true, false] }),
    }
    const r = oracle.promoteCandidates({
      repo: REPO,
      candidates: [a, b, ...extra],
      receiptsByKey,
      ledgerPath,
    })
    assert.deepEqual(
      r.promoted.map((p: any) => [p.key, p.status]),
      [[a.key, 'kernel_confirmed']],
    )
    assert.deepEqual(r.rejected, [{ key: b.key, errors: ['cold_boot_2_vuln_not_confirmed'] }])
    assert.deepEqual(r.unverified, [extra[0].key])
    const ledger = gts.loadGroundTruthLedger(ledgerPath)
    assert.equal(ledger.rejected.length, 0)
    assert.equal(ledger.records.length, 1)
    const [rec] = ledger.records
    assert.equal(rec.schema, 'kovo.ground-truth/v2')
    assert.deepEqual(gts.validateGroundTruthRecord(rec), { ok: true, errors: [] })
    assert.deepEqual(rec.sources, ['fable', 'opus'])
    assert.equal(rec.receipts.coldBoots, 2)
  })
})

describe('coverage-gap-audit CLI', () => {
  const quiet = () => {}

  it('defaults the Flash comparison budget to $8.00/repo and fails fast above the $10 ceiling', () => {
    const dir = freshDir()
    const argv = ['--target', REPO, '--mirror', dir, '--manifest', writeManifest(dir), '--dry-run']
    const out = join(dir, 'report.json')
    assert.equal(cli.main([...argv, '--out', out], quiet, { workDir: dir }), 0)
    const report = JSON.parse(readFileSync(out, 'utf8'))
    assert.deepEqual(report.flashComparisonBudget, { usdPerRepo: 8, ceilingUsdPerRepo: 10 })
    assert.equal(report.plan.length, 2)
    for (const argvPlan of report.plan) {
      assert.ok(argvPlan.includes('research') && argvPlan.includes('--target-mirror'))
    }
    assert.equal(cli.main([...argv, '--out', out, '--flash-budget-usd', '10.5'], quiet), 1)
  })

  it('refuses held-out repos via the cohort firewall', () => {
    const dir = freshDir()
    const argv = ['--target', REPO, '--mirror', dir, '--out', join(dir, 'r.json'), '--dry-run']
    assert.equal(cli.main([...argv, '--manifest', writeManifest(dir, 'held_out_sealed')], quiet), 1)
  })

  it('runs the paired dispatch, triangulates, and promotes only receipt-verified candidates', () => {
    const dir = freshDir()
    const answers: Record<string, string> = {
      fable: fenced([cand(), cand({ vulnClass: 'path_traversal', sinkFamily: 'fs_read' })]),
      opus: fenced([cand({ line: 43 })]),
    }
    const calls: string[][] = []
    const runDispatch = (argv: string[]) => {
      calls.push(argv)
      const model = argv[argv.indexOf('--model') + 1]
      writeFileSync(argv[argv.indexOf('--out') + 1], answers[model])
      return { status: 0 }
    }
    const key = 'app/controllers/orders.rb:OrdersController#show:idor_read'
    const receipts = join(dir, 'receipts.json')
    writeFileSync(receipts, JSON.stringify({ [key]: goodReceipt() }))
    const ledger = join(dir, 'gt.jsonl')
    const out = join(dir, 'report.json')
    const argv = ['--target', REPO, '--mirror', dir, '--out', out, '--manifest', writeManifest(dir)]
    const code = cli.main([...argv, '--receipts', receipts, '--ledger', ledger], quiet, {
      workDir: dir,
      runDispatch,
    })
    assert.equal(code, 0)
    assert.deepEqual(
      calls.map(a => a[a.indexOf('--model') + 1]),
      ['fable', 'opus'],
    )
    const report = JSON.parse(readFileSync(out, 'utf8'))
    assert.deepEqual(report.counts, { total: 2, paired: 1, single: 1 })
    assert.deepEqual(report.promotion.promoted, [
      { key, status: 'lab_confirmed_kernel_gap', fingerprint: key },
    ])
    assert.equal(report.promotion.unverified.length, 1)
    assert.equal(gts.loadGroundTruthLedger(ledger).records.length, 1)
  })
})
