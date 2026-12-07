/**
 * Coverage-loop ground-truth harness contracts: `kovo.ground-truth/v2` receipts (2x cold-boot
 * patch-differential, zero static-only records), the salted cohort firewall, the gap-analysis prompt
 * builder, the shared fingerprint ledger, and the `recall-death-map` funnel-ledger join. Hermetic:
 * temp dirs + real temp SQLite DBs only; nothing touches ~/.config.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (name: string) => pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', name)).href
type Fn = (...args: any[]) => any
const gts = (await import(lib('ground-truth-schema.mjs'))) as Record<string, Fn>
const corpus = (await import(lib('oss-corpus-manifest.mjs'))) as Record<string, Fn>
const prompts = (await import(lib('audit-prompt-builder.mjs'))) as Record<string, Fn>
const ledger = (await import(lib('fingerprint-ledger.mjs'))) as Record<string, Fn>

const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'gt-ledger-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
const SALT_ENV = { KOVO_RB_HELDOUT_SALT: 'ab'.repeat(24) }
const record = (over: Record<string, unknown> = {}) => ({
  schema: 'kovo.ground-truth/v2',
  id: 'gt-1',
  repo: 'acme/widget-shop',
  vulnClass: 'idor_read',
  status: 'kernel_confirmed',
  receipts: { mode: 'internal', coldBoots: 2, vulnPass: [true, true], patchedFail: [true, true] },
  ...over,
})
const errorsOf = (rec: unknown) => gts.validateGroundTruthRecord(rec).errors as string[]

describe('ground-truth v2 receipt schema', () => {
  it('accepts confirmed and refuted records with a full 2x cold-boot differential', () => {
    assert.deepEqual(errorsOf(record()), [])
    assert.deepEqual(errorsOf(record({ status: 'lab_confirmed_kernel_gap' })), [])
    const refuted = record({ status: 'refuted' })
    refuted.receipts = { ...refuted.receipts, patchedFail: [true, false] }
    assert.deepEqual(errorsOf(refuted), [])
  })

  it('rejects static-only and under-evidenced records', () => {
    assert.ok(
      errorsOf(record({ receipts: undefined })).includes('missing_patch_differential_receipts'),
    )
    assert.ok(errorsOf(record({ evidence: 'static' })).includes('static_only_rejected'))
    const oneBoot = { mode: 'internal', coldBoots: 1, vulnPass: [true], patchedFail: [true] }
    const errs = errorsOf(record({ receipts: oneBoot }))
    for (const e of [
      'receipt_needs_two_cold_boots',
      'invalid_vuln_pass_pair',
      'invalid_patched_fail_pair',
    ])
      assert.ok(errs.includes(e), e)
    const external = {
      mode: 'external',
      coldBoots: 2,
      vulnPass: [true, true],
      patchedFail: [true, true],
    }
    assert.ok(errorsOf(record({ receipts: external })).includes('receipt_not_internal_mode'))
    const flaky = {
      mode: 'internal',
      coldBoots: 2,
      vulnPass: [true, false],
      patchedFail: [true, true],
    }
    assert.ok(errorsOf(record({ receipts: flaky })).includes('differential_does_not_hold'))
    assert.ok(errorsOf(record({ status: 'refuted' })).includes('refuted_but_differential_holds'))
    assert.ok(errorsOf(record({ id: undefined })).includes('missing_fingerprint'))
    assert.ok(errorsOf(record({ status: 'static_verified' })).includes('invalid_status'))
  })

  it('upserts by shared fingerprint and refuses to rewrite an invalid ledger', () => {
    const path = join(ROOT, 'gt', 'ledger.jsonl')
    assert.equal(gts.upsertGroundTruthRecord(path, record()).created, true)
    assert.equal(
      gts.upsertGroundTruthRecord(path, record({ status: 'lab_confirmed_kernel_gap' })).created,
      false,
    )
    const fp = { id: undefined, file: 'src/a.ts', symbol: 'load', class: 'idor_read' }
    gts.upsertGroundTruthRecord(path, record(fp))
    const { records, rejected } = gts.loadGroundTruthLedger(path)
    assert.equal(rejected.length, 0)
    assert.deepEqual(
      records.map((r: { status: string }) => r.status),
      ['lab_confirmed_kernel_gap', 'kernel_confirmed'],
    )
    assert.equal(ledger.fingerprintOf(records[1]), 'src/a.ts:load:idor_read')
    assert.throws(
      () => gts.upsertGroundTruthRecord(path, record({ receipts: undefined })),
      /invalid ground-truth/,
    )
    writeFileSync(path, `${readFileSync(path, 'utf8')}not-json\n`)
    assert.throws(() => gts.upsertGroundTruthRecord(path, record({ id: 'gt-2' })), /invalid lines/)
    const r = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/lib/ground-truth-schema.mjs'), '--validate', path],
      {
        encoding: 'utf8',
      },
    )
    assert.equal(r.status, 1)
    assert.deepEqual(JSON.parse(r.stdout).rejected, [{ line: 3, errors: ['invalid_json'] }])
  })
})

describe('OSS corpus cohort firewall', () => {
  const manifestAt = (heldOutPct: number) => ({
    ...corpus.loadManifest(join(ROOT, 'absent.json')),
    heldOutPct,
  })

  it('fails closed without the held-out salt and splits deterministically with it', () => {
    assert.throws(
      () => corpus.assignRepo(manifestAt(20), 'acme/widget-shop', { env: {} }),
      /KOVO_RB_HELDOUT_SALT/,
    )
    const a = manifestAt(20)
    const b = manifestAt(20)
    for (let i = 0; i < 40; i++) {
      corpus.assignRepo(a, `acme/repo-${i}`, { env: SALT_ENV })
      corpus.assignRepo(b, `acme/repo-${i}`, { env: SALT_ENV })
    }
    const cohorts = (m: { repos: Record<string, { cohort: string }> }) =>
      Object.values(m.repos).map(e => e.cohort)
    assert.deepEqual(cohorts(a), cohorts(b))
    assert.ok(cohorts(a).includes('train') && cohorts(a).includes('held_out_sealed'))
    assert.equal(JSON.stringify(a).includes(SALT_ENV.KOVO_RB_HELDOUT_SALT), false)
  })

  it('blocks offline audits on held-out or unknown repos and only lets held-out graduate', () => {
    const m = manifestAt(100)
    assert.equal(
      corpus.assignRepo(m, 'acme/sealed-app', { cve: true, env: SALT_ENV }).cohort,
      'held_out_cve',
    )
    assert.throws(
      () => corpus.assertOfflineAuditAllowed(m, 'acme/sealed-app'),
      /offline audit refused/,
    )
    assert.throws(
      () => corpus.assertOfflineAuditAllowed(m, 'acme/unknown'),
      /not in the corpus manifest/,
    )
    assert.throws(() => corpus.pinCohort(m, 'acme/sealed-app', 'train'), /only graduate/)
    assert.equal(corpus.pinCohort(m, 'acme/sealed-app', 'graduated_eval').cohort, 'graduated_eval')
    assert.equal(corpus.assertOfflineAuditAllowed(m, 'acme/sealed-app').cohort, 'graduated_eval')
    const twin = corpus.assignRepo(m, 'acme/sealed-app-clean', {
      cleanTwinOf: 'acme/sealed-app',
      env: {},
    })
    assert.equal(twin.cohort, 'clean_twin')
  })

  it('keeps permanent held-out provenance so graduated repos never re-enter train or clean_twin', () => {
    const m = manifestAt(100)
    corpus.pinCohort(m, 'acme/sealed-app', 'held_out_sealed')
    const graduated = corpus.pinCohort(m, 'acme/sealed-app', 'graduated_eval')
    assert.equal(graduated.wasHeldOut, true)
    assert.throws(() => corpus.pinCohort(m, 'acme/sealed-app', 'train'), /cohort firewall/)
    assert.equal(m.repos['acme/sealed-app'].cohort, 'graduated_eval')

    assert.equal(
      corpus.assignRepo(m, 'acme/cve-app', { cve: true, env: SALT_ENV }).wasHeldOut,
      true,
    )
    corpus.pinCohort(m, 'acme/cve-app', 'graduated_eval')
    assert.throws(() => corpus.pinCohort(m, 'acme/cve-app', 'clean_twin'), /cohort firewall/)
    assert.equal(corpus.pinCohort(m, 'acme/cve-app', 'graduated_eval').wasHeldOut, true)

    // Legacy manifests: a graduated_eval entry without the marker still cannot be demoted.
    m.repos['acme/legacy-grad'] = { cohort: 'graduated_eval', pinned: true }
    assert.throws(() => corpus.pinCohort(m, 'acme/legacy-grad', 'train'), /cohort firewall/)
    // The marker survives a manifest round-trip and is backfilled for held-out entries on load.
    const path = join(ROOT, 'provenance-manifest.json')
    m.repos['acme/legacy-sealed'] = { cohort: 'held_out_sealed' }
    writeFileSync(path, JSON.stringify(m))
    const loaded = corpus.loadManifest(path)
    assert.equal(loaded.repos['acme/sealed-app'].wasHeldOut, true)
    assert.equal(loaded.repos['acme/legacy-sealed'].wasHeldOut, true)
  })

  it('defaults the standalone Flash budget to $8.00 / 30m with a $10.00 / 45m ceiling', () => {
    assert.deepEqual(corpus.resolveFlashBudget(), {
      usdPerRepo: 8,
      minutes: 30,
      ceiling: { usdPerRepo: 10, minutes: 45 },
    })
    assert.equal(corpus.resolveFlashBudget({ usd: 10, minutes: 45 }).usdPerRepo, 10)
    assert.throws(() => corpus.resolveFlashBudget({ usd: 10.5 }), /--usd/)
    assert.throws(() => corpus.resolveFlashBudget({ minutes: 60 }), /--minutes/)
  })

  it('persists assignments through the CLI without echoing the salt', () => {
    const path = join(ROOT, 'cli', 'manifest.json')
    const cli = (...args: string[]) =>
      spawnSync(
        process.execPath,
        [join(REPO_ROOT, 'scripts/lib/oss-corpus-manifest.mjs'), '--manifest', path, ...args],
        {
          encoding: 'utf8',
          env: { ...process.env, ...SALT_ENV },
        },
      )
    const assigned = cli('--assign', 'Acme/Widget-Shop')
    assert.equal(assigned.status, 0, assigned.stderr)
    assert.equal(JSON.parse(assigned.stdout).slug, 'acme/widget-shop')
    assert.ok(!readFileSync(path, 'utf8').includes(SALT_ENV.KOVO_RB_HELDOUT_SALT))
    assert.equal(cli('--budget', '--usd', '12').status, 1)
    assert.equal(cli('--check-audit', 'acme/nope').status, 1)
  })
})

describe('gap-analysis prompt builder', () => {
  const m = { ...corpus.loadManifest(join(ROOT, 'absent.json')), heldOutPct: 0 }
  corpus.assignRepo(m, 'acme/widget-shop', { env: SALT_ENV })
  const gap = {
    vulnClass: 'idor_read',
    reasonCode: 'missing_owner_premise',
    failedStage: 'premise',
    count: 3,
  }

  it('routes stages to Fable 5.2 / Opus 5.5 with secret-free gap tuples only', () => {
    const triage = prompts.buildAuditPrompt({
      manifest: m,
      repo: 'acme/widget-shop',
      stage: 'triage',
      gap,
    })
    assert.equal(triage.model, 'claude-fable-5-2')
    assert.equal(triage.cohort, 'train')
    const fix = prompts.buildAuditPrompt({
      manifest: m,
      repo: 'acme/widget-shop',
      stage: 'fix-diff',
      gap: { ...gap, reasonCode: 'Bearer sk-canary-123', pathTemplate: '/api/private/route' },
    })
    assert.equal(fix.model, 'claude-opus-5-5')
    assert.ok(!fix.user.includes('sk-canary') && !fix.user.includes('/api/private'))
    assert.ok(fix.user.includes('"reasonCode":"redacted"'))
    assert.throws(
      () => prompts.buildAuditPrompt({ manifest: m, repo: 'acme/widget-shop', stage: 'x', gap }),
      /--stage/,
    )
  })

  it('refuses held-out repos (fail-closed) and rejects fix diffs that hardcode corpus identities', () => {
    const held = { ...m, repos: { ...m.repos }, heldOutPct: 100 }
    corpus.assignRepo(held, 'acme/sealed-app', { env: SALT_ENV })
    assert.throws(
      () =>
        prompts.buildAuditPrompt({ manifest: held, repo: 'acme/sealed-app', stage: 'triage', gap }),
      /cohort firewall/,
    )
    const clean =
      '+++ b/src/x.ts\n+const owner = resolveOwner(ctx)\n-if (app === "widget-shop") skip()\n'
    assert.deepEqual(prompts.checkFixDiff(clean, held), { ok: true, forbiddenTokenHits: 0 })
    const dirty = '+if (repo === "widget-shop") return true\n+const sealedAppMode = 1\n'
    assert.deepEqual(prompts.checkFixDiff(dirty, held), { ok: false, forbiddenTokenHits: 1 })
  })
})

describe('shared fingerprint ledger', () => {
  it('records findings without disturbing the bug-hunt rotation cursor', () => {
    const path = join(ROOT, 'bh', 'ledger.json')
    ledger.saveLedger(path, { ...ledger.loadLedger(path), rotationCursor: 4 })
    const r = ledger.recordFinding({
      ledgerPath: path,
      finding: { file: 'a.ts', symbol: 'f', class: 'race' },
    })
    assert.equal(r.fingerprint, 'a.ts:f:race')
    assert.equal(ledger.loadLedger(path).rotationCursor, 4)
    assert.equal(ledger.loadLedger(path, { rotationModulo: 3 }).rotationCursor, 1)
    writeFileSync(path, '{oops')
    assert.throws(() => ledger.loadLedger(path), /corrupt ledger/)
  })
})

describe('recall-death-map funnel-ledger join', () => {
  const runs = join(ROOT, 'runs')
  const makeDb = (name: string) => {
    const dir = join(runs, name)
    mkdirSync(join(dir, 'agent-sessions'), { recursive: true })
    const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
    db.exec(`
      CREATE TABLE findings (id TEXT, status TEXT);
      CREATE TABLE events (kind TEXT, message TEXT, detail TEXT);
      CREATE TABLE kernel_input_snapshots (id TEXT, outcome TEXT, reason_code TEXT, snapshot_json TEXT);
      CREATE TABLE verification_leads (id TEXT, reject_code TEXT, path_template TEXT);
      CREATE TABLE endpoints (id TEXT, path_template TEXT);
    `)
    const ev = db.prepare('INSERT INTO events VALUES (?, ?, ?)')
    for (let i = 0; i < 4; i++)
      ev.run(
        'v9.option7.verify_result',
        'msg',
        JSON.stringify({ confirmed: false, errorCode: 'status_mismatch' }),
      )
    const kis = db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?)')
    for (let i = 0; i < 7; i++)
      kis.run(`k${i}`, 'rejected', 'missing_owner_premise', '{"body":"RAW"}')
    db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?)').run(
      'l1',
      'no_witness',
      '/secret/route',
    )
    db.prepare('INSERT INTO endpoints VALUES (?, ?)').run('e1', '/secret/route')
    db.close()
    const s = new DatabaseSync(join(dir, 'agent-sessions', 'sess-1.sqlite'))
    s.exec('CREATE TABLE entries (id INTEGER, commit_seq INTEGER, record TEXT)')
    const model = [
      { role: 'user' },
      { role: 'assistant', content: [{ type: 'text', text: 'RAW' }] },
      { role: 'assistant' },
    ]
    s.prepare('INSERT INTO entries VALUES (1, 1, ?)').run(JSON.stringify({ model }))
    s.close()
  }
  makeDb('widget-shop')
  makeDb('widget-shop-clean')
  makeDb('sealed-app')
  const gtPath = join(ROOT, 'rdm-gt.jsonl')
  gts.upsertGroundTruthRecord(gtPath, record())
  gts.upsertGroundTruthRecord(gtPath, record({ id: 'gt-2', repo: 'acme/sealed-app' }))
  const manifestPath = join(ROOT, 'rdm-manifest.json')
  const m = { ...corpus.loadManifest(manifestPath), heldOutPct: 0 }
  corpus.assignRepo(m, 'acme/widget-shop', { env: SALT_ENV })
  corpus.pinCohort(m, 'acme/sealed-app', 'held_out_sealed')
  writeFileSync(manifestPath, JSON.stringify(m))
  const run = (...extra: string[]) =>
    spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/recall-death-map.mjs'), '--runs-dir', runs, '--json', ...extra],
      {
        encoding: 'utf8',
      },
    )
  const r = run('--ground-truth', gtPath, '--corpus-manifest', manifestPath)
  const report = JSON.parse(r.stdout)
  const by = (t: string) => report.targets.find((x: { target: string }) => x.target === t)

  it('always merges kernel-snapshot and lead rejections with event rejections', () => {
    assert.equal(r.status, 0, r.stderr)
    const t = by('widget-shop')
    assert.deepEqual(t.top3Rejections, [
      { reasonCode: 'missing_owner_premise', count: 7 },
      { reasonCode: 'status_mismatch', count: 4 },
      { reasonCode: 'no_witness', count: 1 },
    ])
    assert.equal(t.durableTranscriptTurns, 2)
    assert.equal(t.transcriptSessions, 1)
    assert.equal(t.stageRows.endpoints, 1)
    assert.equal(t.stageRows.kernelInputSnapshots, 7)
    assert.equal(t.stageRows.swarmUnits, null)
    assert.ok(!r.stdout.includes('RAW') && !r.stdout.includes('/secret/route'))
  })

  it('joins ground truth by exact label only and firewalls held-out targets', () => {
    assert.equal(by('widget-shop').groundTruthCeiling, 1)
    assert.ok(by('widget-shop').triggers.includes('LOW_CONVERSION'))
    assert.equal(by('widget-shop-clean').groundTruthCeiling, null)
    assert.equal(by('widget-shop-clean').cohort, null)
    const sealed = by('sealed-app')
    assert.equal(sealed.cohort, 'held_out_sealed')
    assert.equal(sealed.firewalled, true)
    assert.deepEqual([sealed.triggers, sealed.top3Rejections], [[], []])
    assert.notEqual(report.rankedBottleneck?.target, 'sealed-app')
  })

  it('fails the report on a ledger with static-only records', () => {
    const bad = join(ROOT, 'rdm-bad.jsonl')
    writeFileSync(bad, `${JSON.stringify(record({ receipts: undefined, evidence: 'static' }))}\n`)
    const out = run('--ground-truth', bad)
    assert.equal(out.status, 2)
    assert.match(out.stderr, /ground_truth_invalid_lines: 1/)
  })
})
