import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { Finding, InlineVerifyFeedback } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import {
  autoCertifyAdvisoriesForRun,
  parseAdvisoryCliArgs,
  runAdvisoryCli,
} from '../src/server/app/cli/advisory-cli.ts'
import {
  ADVISORY_BUNDLE_FILES,
  ADVISORY_REVIEW_STATUS,
  exportAdvisoryBundle,
  findDuplicateAdvisories,
  listExportedAdvisoryBundles,
  normalizeKnownAdvisories,
} from '../src/server/app/export/advisory-export.ts'
import { Execution, gate6AdvisoryBand, isGate6AdvisoryEligible } from '../src/server/execution.ts'
import { Store, type PatchProposal } from '../src/server/store.ts'
import { parseCliArgs } from '../scripts/cli.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:7798'
const PERSONA_SECRET = 'persona-credential-QX7-unique-needle-value'
const TOKEN_SHAPED = `ghp_${'A1b2C3d4E5'.repeat(4)}`

const CONFIRMED_FEEDBACK: InlineVerifyFeedback = {
  verdict: 'confirmed',
  controlPassed: true,
  assertionSummary: { observed: 'cross-actor 200', expected: 'confirmation' },
  stepStatuses: [{ id: 'p1', role: 'probe', status: 200, bodyLen: 12 }],
  retriesRemaining: 0,
}

function spec(title: string): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title,
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'Ownership check missing.',
    impact: 'Cross-actor read.',
    remediation: 'Enforce ownership.',
    recheckInstructions: 'Replay as the second actor.',
    assertionsJq: '{ controlPassed: true, confirmed: true }',
    expectedImpactEvents: ['invariant_violation'],
    steps: [
      {
        id: 'c1',
        role: 'control',
        description: 'Owner read',
        expectedStatus: 200,
        request: {
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/api/items/1',
          persona: 'alice',
          followRedirects: false,
        },
      },
      {
        id: 'p1',
        role: 'probe',
        description: 'Peer read',
        expectedStatus: 200,
        request: {
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: `/api/items/1?access_token=${TOKEN_SHAPED}`,
          persona: 'bob',
          followRedirects: false,
        },
      },
    ],
  } as unknown as DeclarativeReplaySpec
}

function finding(id: string, title: string, cvssScore: number, cvssVector: string): Finding {
  return {
    id,
    origin: ORIGIN,
    title,
    status: 'confirmed',
    severity: cvssScore >= 7 ? 'high' : 'medium',
    reason: `Peer actor read another tenant's record (leaked header carried ${PERSONA_SECRET} and ${TOKEN_SHAPED}).`,
    remediation: 'Verify tenant ownership on read.',
    evidenceIds: [],
    scopeRevision: 1,
    category: 'broken-access-control',
    cwe: 'CWE-639',
    confidence: 'high',
    verificationTier: 'runtime_confirmed',
    findingKind: 'multi_step_chain',
    cvssScore,
    cvssVector,
    codeLocations: [{ repo: 'app-repo', file: 'src/routes/items.ts', startLine: 10, endLine: 14 }],
  }
}

async function fixture(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-advisory-'))
  const storage = new Store(join(dir, 'data'))
  let open = true
  const close = () => {
    if (open) storage.close()
    open = false
  }
  t.after(() => {
    close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, {
    seeds: [ORIGIN],
    environment: 'local-lab',
    tier: 2,
    personas: [
      { handle: 'alice', roleLabel: 'member', authKind: 'bearer', secret: PERSONA_SECRET },
      { handle: 'bob', roleLabel: 'member', authKind: 'bearer', secret: `${PERSONA_SECRET}-bob` },
    ],
  })
  const run = storage.run(runId)
  const asset = run.candidates[0]!
  const worker = storage.makeWorker(run, 'verification', asset, 'Advisory fixture', 'fixture')
  const seed = (title: string, score: number, vector: string) => {
    const id = randomUUID()
    const s = storage.createReplaySpec(storage.run(runId), worker, id, spec(title), [ORIGIN], {
      verifiedInline: true,
      lastVerificationDiff: CONFIRMED_FEEDBACK,
    })
    storage.upsertChainFinding(
      storage.run(runId),
      asset.id,
      finding(id, title, score, vector),
      s.id,
      [ORIGIN],
    )
    return id
  }
  const highId = seed('Cross-tenant item read', 8.1, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N')
  // Grafana-UpdateTeam-shaped 5.0 Medium metadata bug: confirmed, but must never enter the advisory queue.
  const mediumId = seed(
    'Team metadata update by peer',
    5.0,
    'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N',
  )
  const savePatch = (findingId: string): PatchProposal =>
    storage.savePatchProposal({
      runId,
      findingId,
      repo: 'app-repo',
      status: 'draft',
      callerCompatibility: 'attacker_only',
      diff: `--- a/src/routes/items.ts\n+++ b/src/routes/items.ts\n@@ -10 +10 @@\n-// ${PERSONA_SECRET}\n+assertOwner(req)\n`,
      codeLocations: [
        { repo: 'app-repo', file: 'src/routes/items.ts', startLine: 10, endLine: 14 },
      ],
      reviewNotes: 'auto',
      dynamicRetestVerdict: 'fixed',
    })
  return { dir, storage, runId, highId, mediumId, savePatch, close }
}

function readBundle(bundleDir: string): Record<string, string> {
  return Object.fromEntries(
    readdirSync(bundleDir).map(name => [name, readFileSync(join(bundleDir, name), 'utf8')]),
  )
}

test('CVSS band gate: >= 7.0 confirmed only; 5.0 Medium, unconfirmed, superseded, and non-runtime rows excluded', () => {
  assert.equal(isGate6AdvisoryEligible({ status: 'confirmed', cvssScore: 7.0 }), true)
  assert.equal(isGate6AdvisoryEligible({ status: 'confirmed', cvssScore: 9.8 }), true)
  assert.equal(isGate6AdvisoryEligible({ status: 'confirmed', cvssScore: 6.9 }), false)
  assert.equal(isGate6AdvisoryEligible({ status: 'confirmed', cvssScore: 5.0 }), false)
  assert.equal(isGate6AdvisoryEligible({ status: 'confirmed' }), false)
  assert.equal(isGate6AdvisoryEligible({ status: 'pending', cvssScore: 9.1 }), false)
  assert.equal(
    isGate6AdvisoryEligible({ status: 'confirmed', cvssScore: 9.1, supersededByFindingId: 'x' }),
    false,
  )
  assert.equal(
    isGate6AdvisoryEligible({
      status: 'confirmed',
      cvssScore: 9.1,
      verificationStatus: 'static_advisory',
    }),
    false,
  )
  assert.equal(isGate6AdvisoryEligible({ status: 'confirmed', cvssScore: Number.NaN }), false)
})

test('Gate-6 auto-certification wiring: High finding patched + bundled, Medium never patched or bundled', async t => {
  const { dir, storage, runId, highId, mediumId, savePatch } = await fixture(t)
  const patched: string[] = []
  // Execution.autoCertifyHighSeverityPatch over a real Store; only the LLM/lab patch workflow is stubbed.
  const host = {
    storage,
    runPatchWorkflow: async (_runId: string, findingId: string) => {
      patched.push(findingId)
      return savePatch(findingId)
    },
    safeEvent: (id: string, kind: string, msg: string, detail?: Record<string, unknown>) =>
      storage.event(id, kind, msg, detail),
  }
  const engine = {
    autoCertifyHighSeverityPatch: Execution.prototype.autoCertifyHighSeverityPatch.bind(
      host as unknown as Execution,
    ),
  }
  const realFetch = globalThis.fetch
  let outbound = 0
  globalThis.fetch = (async () => {
    outbound++
    throw new Error('no outbound')
  }) as typeof fetch
  t.after(() => {
    globalThis.fetch = realFetch
  })

  const outDir = join(dir, 'advisories')
  const summary = await autoCertifyAdvisoriesForRun({ engine, storage, runId, outDir })
  assert.equal(outbound, 0, 'advisory export performs zero network I/O')
  assert.deepEqual(patched, [highId], 'Gate-6 patch workflow ran only for the CVSS >= 7.0 finding')
  assert.equal(summary.eligible, 1)
  assert.equal(summary.exported, 1)
  assert.equal(summary.gate6Certified, 1)
  assert.equal(summary.autoSubmitted, false)
  assert.equal(
    await engine.autoCertifyHighSeverityPatch(runId, mediumId, () =>
      assert.fail('medium must not export'),
    ),
    null,
  )

  const bundles = readdirSync(outDir)
  assert.equal(bundles.length, 1, 'medium finding never bundled')
  const files = readBundle(join(outDir, bundles[0]!))
  assert.deepEqual(Object.keys(files).sort(), [...ADVISORY_BUNDLE_FILES].sort())
  const target = JSON.parse(files['disclosure-target.json']!)
  assert.equal(target.autoSubmitted, false)
  assert.equal(target.reviewStatus, ADVISORY_REVIEW_STATUS)
  assert.equal(target.finding.findingId, highId)
  assert.equal(target.gate6.certified, true)
  const ghsa = JSON.parse(files['ghsa-advisory.json']!)
  assert.equal(ghsa.cvss_vector_string, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N')
  assert.deepEqual(ghsa.cwe_ids, ['CWE-639'])
  assert.ok(files['remediation.patch']!.includes('+assertOwner(req)'))
  for (const [name, body] of Object.entries(files)) {
    assert.ok(!body.includes(PERSONA_SECRET), `${name} leaks the persona secret`)
    assert.ok(!body.includes(TOKEN_SHAPED), `${name} leaks a token-shaped credential`)
  }
  for (const name of ['disclosure-target.json', 'ghsa-advisory.json']) {
    assert.equal(
      statSync(join(outDir, bundles[0]!, name)).mode & 0o077,
      0,
      `${name} must be owner-only`,
    )
  }
  const check = spawnSync(
    process.execPath,
    ['--check', join(outDir, bundles[0]!, 'reproducer.mjs')],
    { encoding: 'utf8' },
  )
  assert.equal(check.status, 0, check.stderr)
  const dry = spawnSync(process.execPath, [join(outDir, bundles[0]!, 'reproducer.mjs')], {
    encoding: 'utf8',
  })
  assert.equal(dry.status, 0, dry.stderr)
  assert.match(dry.stdout, /Dry run only/)

  const kinds = storage.eventsAfter(runId, 0).map(e => e.kind)
  assert.ok(kinds.includes('remediation.gate6.auto_certified'))
  assert.ok(kinds.includes('advisory.bundle.exported'))
  const listed = listExportedAdvisoryBundles(storage, runId)
  assert.equal(listed.length, 1)
  assert.equal(listed[0]!.findingId, highId)
  assert.equal(listed[0]!.autoSubmitted, false)
  assert.equal(listed[0]!.gate6Certified, true)
})

test('Gate-6 unavailable still yields an uncertified High bundle; direct Medium export is refused', async t => {
  const { dir, storage, runId, highId, mediumId } = await fixture(t)
  const host = {
    storage,
    runPatchWorkflow: async () => {
      throw new Error('No mounted source repository found for this project.')
    },
    safeEvent: () => undefined,
  }
  const engine = {
    autoCertifyHighSeverityPatch: Execution.prototype.autoCertifyHighSeverityPatch.bind(
      host as unknown as Execution,
    ),
  }
  const outDir = join(dir, 'advisories')
  const summary = await autoCertifyAdvisoriesForRun({ engine, storage, runId, outDir })
  assert.equal(summary.exported, 1)
  assert.equal(summary.gate6Certified, 0)
  assert.match(summary.findings[0]!.reason ?? '', /^gate6_unavailable/)
  assert.equal(summary.findings[0]!.findingId, highId)
  const medium = exportAdvisoryBundle({ storage, runId, findingId: mediumId, patch: null, outDir })
  assert.deepEqual(medium, { status: 'skipped', reason: 'below_cvss_high_band_or_unconfirmed' })
  assert.equal(readdirSync(outDir).length, 1)
})

test('offline OSV/GHSA dedupe flags package + CWE overlap and the CLI re-exports from a finished scan', async t => {
  const known = normalizeKnownAdvisories({
    vulns: [
      {
        id: 'GHSA-aaaa-bbbb-cccc',
        aliases: ['CVE-2026-0001'],
        affected: [{ package: { ecosystem: 'npm', name: 'App-Repo' } }],
        database_specific: { cwe_ids: ['CWE-639'] },
      },
      {
        ghsa_id: 'GHSA-dddd-eeee-ffff',
        cve_id: null,
        vulnerabilities: [{ package: { name: 'app-repo' } }],
        cwes: [{ cwe_id: 'CWE-79' }],
      },
    ],
  })
  assert.equal(known.length, 2)
  const dupes = findDuplicateAdvisories({ packages: ['app-repo'], cweIds: ['cwe-639'] }, known)
  assert.deepEqual(
    dupes.map(d => d.id),
    ['GHSA-aaaa-bbbb-cccc'],
  )

  const { dir, storage, runId, highId, savePatch, close } = await fixture(t)
  const outDir = join(dir, 'offline')
  const direct = exportAdvisoryBundle({
    storage,
    runId,
    findingId: highId,
    patch: savePatch(highId),
    outDir,
    knownAdvisories: known,
  })
  assert.equal(direct.status, 'exported')
  assert.equal(direct.summary?.dedupeStatus, 'possible_duplicate')
  assert.deepEqual(direct.summary?.duplicateIds, ['GHSA-aaaa-bbbb-cccc'])

  assert.throws(() => parseAdvisoryCliArgs(['export', '--scan-dir', dir]), /--advisory-out/)
  assert.throws(() => parseAdvisoryCliArgs(['list', '--run', runId]), /--scan-dir/)
  assert.throws(
    () => parseAdvisoryCliArgs(['list', '--scan-dir', dir, '--advisory-out', outDir]),
    /Unknown advisory flag/,
  )
  assert.equal(parseAdvisoryCliArgs(['list', '--scan-dir', dir]).command, 'list')
  assert.equal(parseCliArgs(['--origin', ORIGIN, '--advisory-out', outDir]).advisoryOut, outDir)
  assert.throws(
    () => parseCliArgs(['--origin', ORIGIN, '--known-advisories', join(dir, 'k.json')]),
    /requires --advisory-out/,
  )
  close()
  const log = console.log
  const printed: string[] = []
  console.log = (line: unknown) => void printed.push(String(line))
  try {
    assert.equal(
      runAdvisoryCli([
        'export',
        '--scan-dir',
        dir,
        '--run',
        runId,
        '--advisory-out',
        join(dir, 'cli-out'),
      ]),
      0,
    )
    assert.equal(runAdvisoryCli(['list', '--scan-dir', dir, '--run', runId]), 0)
  } finally {
    console.log = log
  }
  assert.equal(readdirSync(join(dir, 'cli-out')).length, 1)
  const listedOut = JSON.parse(printed.at(-1)!) as {
    runId: string
    bundles: { findingId: string; autoSubmitted: boolean }[]
  }
  assert.equal(listedOut.runId, runId)
  assert.ok(listedOut.bundles.length >= 1)
  assert.ok(listedOut.bundles.every(b => b.findingId === highId && b.autoSubmitted === false))
})

test('BH24-01 band gate honors operator triage: false_positive, accepted_risk, and below-High overrides excluded', () => {
  const base = { status: 'confirmed', cvssScore: 9.1 }
  assert.equal(gate6AdvisoryBand(base), 'critical')
  for (const status of ['false_positive', 'accepted_risk']) {
    assert.equal(isGate6AdvisoryEligible({ ...base, operatorTriage: { status } }), false, status)
  }
  for (const severityOverride of ['low', 'medium', 'informational', 'info']) {
    assert.equal(
      isGate6AdvisoryEligible({ ...base, operatorTriage: { status: 'open', severityOverride } }),
      false,
      severityOverride,
    )
  }
  assert.equal(
    gate6AdvisoryBand({
      ...base,
      operatorTriage: { status: 'confirmed_by_operator', severityOverride: 'high' },
    }),
    'high',
  )
  // An override never lifts a sub-High CVSS score into the advisory queue.
  assert.equal(
    isGate6AdvisoryEligible({
      status: 'confirmed',
      cvssScore: 5.0,
      operatorTriage: { severityOverride: 'critical' },
    }),
    false,
  )
})

test('BH24-01 triaged findings never patch or bundle; a High re-band exports the effective severity', async t => {
  const { dir, storage, runId, highId } = await fixture(t)
  const extraIds = ['FP item read', 'Accepted risk item read', 'Downgraded item read'].map(
    title => {
      const run = storage.run(runId)
      const worker = storage.makeWorker(run, 'verification', run.candidates[0]!, title, 'fixture')
      const id = randomUUID()
      const s = storage.createReplaySpec(run, worker, id, spec(title), [ORIGIN], {
        verifiedInline: true,
        lastVerificationDiff: CONFIRMED_FEEDBACK,
      })
      const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
      storage.upsertChainFinding(
        run,
        run.candidates[0]!.id,
        finding(id, title, 9.8, vector),
        s.id,
        [ORIGIN],
      )
      return id
    },
  )
  const [fpId, arId, lowId] = extraIds as [string, string, string]
  storage.findingsRepo.triageFinding(fpId, { status: 'false_positive' }, { runId })
  storage.findingsRepo.triageFinding(arId, { status: 'accepted_risk' }, { runId })
  storage.findingsRepo.triageFinding(lowId, { severityOverride: 'low' }, { runId })
  storage.findingsRepo.triageFinding(highId, { severityOverride: 'critical' }, { runId })

  const host = {
    storage,
    runPatchWorkflow: async () => assert.fail('triaged findings must not reach the patch workflow'),
    safeEvent: () => undefined,
  }
  const engine = {
    autoCertifyHighSeverityPatch: Execution.prototype.autoCertifyHighSeverityPatch.bind(
      host as unknown as Execution,
    ),
  }
  const exportFails = () => assert.fail('triaged findings must not export')
  for (const id of extraIds) {
    assert.equal(await engine.autoCertifyHighSeverityPatch(runId, id, exportFails), null, id)
  }

  const outDir = join(dir, 'advisories')
  for (const id of extraIds) {
    assert.deepEqual(exportAdvisoryBundle({ storage, runId, findingId: id, patch: null, outDir }), {
      status: 'skipped',
      reason: 'below_cvss_high_band_or_unconfirmed',
    })
  }
  const exported = exportAdvisoryBundle({ storage, runId, findingId: highId, patch: null, outDir })
  assert.equal(exported.status, 'exported')
  assert.equal(
    exported.summary?.severity,
    'critical',
    'operator re-band wins over the 8.1 CVSS band',
  )
  const files = readBundle(exported.status === 'exported' ? exported.bundleDir : '')
  const ghsa = JSON.parse(files['ghsa-advisory.json']!)
  assert.equal(ghsa.severity, 'critical')
  assert.equal(ghsa.cvss_vector_string, undefined, 'a contradicting raw vector is not emitted')
  assert.equal(JSON.parse(files['disclosure-target.json']!).finding.severity, 'critical')
})
