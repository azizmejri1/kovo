// @isolated: spawns slow governance CLIs (check-clones, check-function-growth, check-kernel-review, parallel-pulse.sh) and temp git repos; formerly path-isolated as r3-10*
/**
 * @fixes R3-05, R3-10
 *
 * Governance ratchet suite.
 *
 * Consolidates the former per-ticket governance guard suites: the independent kernel review lane
 * (`check-verdict-flip.ts`, `check-kernel-review.ts`, `merge-stream.sh` review enforcement), the
 * function-size / fix-provenance / AST-clone ratchets (`check-function-growth.ts`,
 * `check-fix-provenance.ts`, `check-clones.ts`, `safety-primitives.ts`), and the repeat-patch
 * escalation tripwire in `parallel-pulse.sh` plus the broker target-load-policy delegation.
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { execFile, execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, posix, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runCloneCheck } from '../scripts/check-clones.ts'
import type { CloneCheckReport } from '../scripts/check-clones.ts'
import {
  loadConfirmationKernelFiles,
  FALLBACK_CONFIRMATION_KERNEL_FILES as PROVENANCE_FALLBACK_CONFIRMATION_KERNEL_FILES,
  resolveIdInPlans,
  runFixProvenanceCheck,
} from '../scripts/check-fix-provenance.ts'
import { extractSplitTickets, loadSizeBaseline, runFunctionGrowthCheck } from '../scripts/check-function-growth.ts'
import {
  checkKernelReviewRepo,
  evaluateKernelReview,
  extractModelFamily,
  formatKernelReviewReport,
  FALLBACK_CONFIRMATION_KERNEL_FILES,
  gitTrailerLines,
  isConcreteReviewerModelId,
  isConcreteReviewId,
  loadConfirmationKernelManifest,
  parseClosesPostReviewTrailers,
  parsePostReviewPendingTrailers,
  scanPostReviews,
} from '../scripts/check-kernel-review.ts'
import {
  checkVerdictFlipRepo,
  detectVerdictFlips,
  evaluateVerdictFlipCommit,
  isGateRepairSubject,
} from '../scripts/check-verdict-flip.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  constantTimeStringEqual,
  isSensitiveRepoEntry,
  isSensitiveRepoRelativePath,
} from '../src/server/safety-primitives.ts'
import {
  resolveBrokerPerOriginConcurrencyCap,
  resolveBrokerPerOriginRpsCap,
  resolveExternalApexBucketKey,
  resolveExternalApexRpsCap,
} from '../src/server/target-load-policy.ts'

// Consolidated from tests/r3-05-kernel-lane.test.ts.
describe('R3-05 independent kernel review lane (verdict-flip, kernel review, merge-stream)', () => {
  /**
   * R3-05 fast hermetic guard tests (`plans/claude_quality_3.md` §5):
   *  1. `scripts/check-verdict-flip.ts`:
   *     - catches un-trailered `confirmed: true <-> false` flips in `KERNEL_TEST_RE`, `@kernel`-tagged
   *       test files, and existing `tests/parity/corpus/*.json` files;
   *     - catches un-trailered edits to existing TP/FP fixtures (e.g. status 404 -> 200) while
   *       allowing newly added corpus files and pure trailing-comma additive JSON edits;
   *     - catches `fix(worker-gate)` / `test(worker-gate)` / `fix(gate)` commits touching files
   *       outside `tests/` unless BOTH `Kernel-change:` and `Reviewed-by:` trailers are present;
   *     - passes when proper `Verdict-flip:` / `Kernel-change:` + `Reviewed-by:` trailers exist.
   *  2. `scripts/check-kernel-review.ts`:
   *     - passes cleanly on non-kernel diffs;
   *     - loads `scripts/kernel-manifest.json` when present and falls back to the 20-file kernel set;
   *     - rejects kernel diffs missing `Reviewed-by:`, citing a placeholder / non-concrete
   *       reviewer model ID, or citing a missing / non-rejecting (TP) bypass corpus case;
   *     - passes when a concrete `Reviewed-by:` (same-family fresh session allowed, e.g.
   *       `claude-opus-5-5` reviewing `claude-opus-5-5`) + newly added rejecting FP corpus case
   *       (or `--allow-case-id` / `Expedited-kernel-fix:` override) is present.
   *  3. `scripts/merge-stream.sh` hook & `AGENTS.md` kernel-lane policy.
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const CHECK_VERDICT_FLIP_TS = join(REPO_ROOT, 'scripts/check-verdict-flip.ts')
  const CHECK_KERNEL_REVIEW_TS = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
  const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')

  function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function initTempGitRepo(t: { after: (fn: () => void) => void }, prefix: string): {
    repo: string
    git: (...args: string[]) => string
  } {
    const repo = makeTempDir(t, prefix)
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
    git('init', '-b', 'main')
    git('config', 'user.email', 'r305-test@example.invalid')
    git('config', 'user.name', 'R305 Tester')
    return { repo, git }
  }

  function makeBypassCorpusJson(id: string, confirmed: boolean, side: 'fp' | 'tp' = confirmed ? 'tp' : 'fp'): string {
    return JSON.stringify(
      {
        id,
        side,
        archetype: 'kernel-bypass-variant',
        description: 'Independent reviewer bypass-variant negative control case.',
        expected: { confirmed },
      },
      null,
      2,
    ) + '\n'
  }

  // ============================================================================
  // 1. scripts/check-verdict-flip.ts — Verdict Flips & Gate-Repair Tests-Only Guard
  // ============================================================================

  test('R3-05.1: check-verdict-flip catches un-trailered confirmed true->false flips and existing fixture edits, and passes with Verdict-flip trailer', () => {
    const flipDiff = [
      'diff --git a/tests/r3-oracle-invariants.test.ts b/tests/r3-oracle-invariants.test.ts',
      '--- a/tests/r3-oracle-invariants.test.ts',
      '+++ b/tests/r3-oracle-invariants.test.ts',
      '@@ -40,4 +40,4 @@',
      '   const out = assessAuthorizationImpact(input)',
      '-  assert.equal(out.confirmed, true)',
      '+  assert.equal(out.confirmed, false)',
    ].join('\n')

    const hits = detectVerdictFlips(flipDiff)
    assert.equal(hits.length, 1)
    assert.equal(hits[0]!.kind, 'verdict_assertion_flip')

    // Missing trailer -> FAIL
    const failMissing = evaluateVerdictFlipCommit({
      sha: 'deadbeef1234',
      subject: 'fix(oracle): tighten cross-persona check',
      commitMessage: 'fix(oracle): tighten cross-persona check\n',
      diffText: flipDiff,
    })
    assert.equal(failMissing.ok, false)
    assert.equal(failMissing.violations.length, 1)

    // Malformed trailer (missing reason) -> FAIL
    const failMalformed = evaluateVerdictFlipCommit({
      sha: 'deadbeef1234',
      subject: 'fix(oracle): tighten cross-persona check',
      commitMessage: 'fix(oracle): tighten cross-persona check\n\nVerdict-flip: r3-c5\n',
      diffText: flipDiff,
    })
    assert.equal(failMalformed.ok, false)

    // Valid Verdict-flip trailer -> PASS
    const passTrail = evaluateVerdictFlipCommit({
      sha: 'deadbeef1234',
      subject: 'fix(oracle): tighten cross-persona check',
      commitMessage:
        'fix(oracle): tighten cross-persona check\n\nVerdict-flip: r3-c5-cross-persona-replay previous TP encoded FP cross-persona replay\n',
      diffText: flipDiff,
    })
    assert.equal(passTrail.ok, true)
    assert.equal(passTrail.verdictFlipTrailers.length, 1)

    // Existing TP fixture edit (status 404 -> 200) inside @kernel-tagged non-KERNEL_TEST_RE suite -> caught!
    const fixtureEditDiff = [
      'diff --git a/tests/r4-host-compute.test.ts b/tests/r4-host-compute.test.ts',
      '--- a/tests/r4-host-compute.test.ts',
      '+++ b/tests/r4-host-compute.test.ts',
      '@@ -12,4 +12,4 @@',
      '   const probe = {',
      '-    status: 404,',
      '+    status: 200,',
      '     body: "ok",',
    ].join('\n')
    const taggedHits = detectVerdictFlips(fixtureEditDiff, {
      taggedKernelFiles: new Set(['tests/r4-host-compute.test.ts']),
    })
    assert.equal(taggedHits.length, 1)
    assert.equal(taggedHits[0]!.kind, 'kernel_fixture_edit')

    // Purely additive new corpus file MUST NOT be flagged as a verdict flip!
    const newCorpusDiff = [
      'diff --git a/tests/parity/corpus/r3-05-new-bypass-fp.json b/tests/parity/corpus/r3-05-new-bypass-fp.json',
      'new file mode 100644',
      '--- /dev/null',
      '+++ b/tests/parity/corpus/r3-05-new-bypass-fp.json',
      '@@ -0,0 +1,5 @@',
      '+{',
      '+  "id": "r3-05-new-bypass-fp",',
      '+  "side": "fp",',
      '+  "expected": { "confirmed": false }',
      '+}',
    ].join('\n')
    assert.equal(detectVerdictFlips(newCorpusDiff).length, 0)

    // Purely additive trailing-comma JSON edit (e.g. adding covers metadata) MUST NOT be flagged!
    const additiveCorpusDiff = [
      'diff --git a/tests/parity/corpus/bfla-vertical-tp.json b/tests/parity/corpus/bfla-vertical-tp.json',
      '--- a/tests/parity/corpus/bfla-vertical-tp.json',
      '+++ b/tests/parity/corpus/bfla-vertical-tp.json',
      '@@ -10,2 +10,5 @@',
      '-  "expected": { "confirmed": true }',
      '+  "expected": { "confirmed": true },',
      '+  "covers": { "files": ["src/server/oracle-invariants.ts"], "classes": ["bfla"] }',
    ].join('\n')
    assert.equal(detectVerdictFlips(additiveCorpusDiff).length, 0)

    // Flipping confirmed inside an existing corpus file MUST be flagged!
    const corpusFlipDiff = [
      'diff --git a/tests/parity/corpus/bfla-vertical-tp.json b/tests/parity/corpus/bfla-vertical-tp.json',
      '--- a/tests/parity/corpus/bfla-vertical-tp.json',
      '+++ b/tests/parity/corpus/bfla-vertical-tp.json',
      '@@ -10,2 +10,2 @@',
      '-  "confirmed": true',
      '+  "confirmed": false',
    ].join('\n')
    const corpusHits = detectVerdictFlips(corpusFlipDiff)
    assert.equal(corpusHits.length, 1)
    assert.equal(corpusHits[0]!.kind, 'corpus_verdict_flip')
  })

  test('R3-05.2: check-verdict-flip blocks fix(worker-gate)/test(worker-gate)/fix(gate) editing src/server/oracle-invariants.ts unless Kernel-change + Reviewed-by trailers exist', (t) => {
    assert.equal(isGateRepairSubject('fix(worker-gate): repair oracle'), true)
    assert.equal(isGateRepairSubject('test(worker-gate): adjust flake'), true)
    assert.equal(isGateRepairSubject('fix(gate): unblock merge'), true)
    assert.equal(isGateRepairSubject('fix(oracle): tighten guard'), false)

    const { repo, git } = initTempGitRepo(t, 'r305-gate-repair-')
    mkdirSync(join(repo, 'src/server'), { recursive: true })
    mkdirSync(join(repo, 'tests'), { recursive: true })
    writeFileSync(join(repo, 'src/server/oracle-invariants.ts'), 'export const strict = true\n')
    writeFileSync(join(repo, 'tests/r3-oracle-invariants.test.ts'), 'assert.equal(res.confirmed, true)\n')
    git('add', '.')
    git('commit', '-m', 'init')

    // 2a. fix(worker-gate) editing src/server/oracle-invariants.ts WITHOUT Kernel-change + Reviewed-by -> FAIL!
    writeFileSync(join(repo, 'src/server/oracle-invariants.ts'), 'export const strict = false\n')
    git('add', 'src/server/oracle-invariants.ts')
    git('commit', '-m', 'fix(worker-gate): loosen oracle check to pass suite')

    const failCli = spawnSync(
      process.execPath,
      [CHECK_VERDICT_FLIP_TS, '--root', repo, '--base', 'HEAD~1'],
      { encoding: 'utf8' },
    )
    assert.equal(failCli.status, 1, 'fix(worker-gate) editing src/ without trailers must FAIL')
    assert.match(failCli.stderr, /Kernel-change/)
    assert.match(failCli.stderr, /Reviewed-by/)

    // 2b. Only Kernel-change (still missing Reviewed-by) -> STILL FAIL!
    git('commit', '--amend', '-m', 'fix(worker-gate): loosen oracle\n\nKernel-change: tightening boundary')
    const failHalf = checkVerdictFlipRepo({ rootDir: repo, baseRef: 'HEAD~1' })
    assert.equal(failHalf.ok, false)
    assert.deepEqual(failHalf.commits[0]!.gateRepairViolation?.missingTrailers, ['Reviewed-by'])

    // 2c. BOTH Kernel-change AND Reviewed-by -> PASS!
    git(
      'commit',
      '--amend',
      '-m',
      [
        'fix(worker-gate): adjust oracle with full review',
        '',
        'Kernel-change: tightening boundary rule',
        'Reviewed-by: claude-opus-4 r3-05-bypass-fp',
      ].join('\n'),
    )
    const passBoth = spawnSync(
      process.execPath,
      [CHECK_VERDICT_FLIP_TS, '--root', repo, '--base', 'HEAD~1', '--json'],
      { encoding: 'utf8' },
    )
    assert.equal(passBoth.status, 0, `expected PASS with both trailers: ${passBoth.stderr}`)
    assert.equal((JSON.parse(passBoth.stdout) as { ok: boolean }).ok, true)

    // 2d. fix(worker-gate) touching ONLY tests/ (non-flip test edit) -> PASS!
    writeFileSync(join(repo, 'tests/helper.test.ts'), 'export const ok = true\n')
    git('add', 'tests/helper.test.ts')
    git('commit', '-m', 'test(worker-gate): add tests-only helper')
    const passTestsOnly = checkVerdictFlipRepo({ rootDir: repo, baseRef: 'HEAD~1' })
    assert.equal(passTestsOnly.ok, true)
  })

  // ============================================================================
  // 2. scripts/check-kernel-review.ts — Independent Kernel Review Lane
  // ============================================================================

  test('R3-05.3: check-kernel-review passes on non-kernel diffs, enforces concrete reviewer (same-family fresh session allowed) + rejecting FP bypass case, and honors Expedited-kernel-fix override', (t) => {
    // Confirm 20-file canonical fallback list includes the R3-04 additions.
    assert.equal(FALLBACK_CONFIRMATION_KERNEL_FILES.length, 20)
    assert.ok(FALLBACK_CONFIRMATION_KERNEL_FILES.includes('src/server/terminal-oracle-registry.ts'))
    assert.ok(FALLBACK_CONFIRMATION_KERNEL_FILES.includes('src/server/verify-prove-handlers.ts'))
    assert.ok(FALLBACK_CONFIRMATION_KERNEL_FILES.includes('src/server/composite-autodag.ts'))

    // Model family classification
    assert.equal(extractModelFamily('claude-opus-4-6'), 'anthropic-claude')
    assert.equal(extractModelFamily('claude-sonnet-4'), 'anthropic-claude')
    assert.equal(extractModelFamily('google/gemini-2.5-pro'), 'google-gemini')
    assert.equal(extractModelFamily('opencode-glm-5'), 'zhipu-glm')
    assert.equal(extractModelFamily('self'), 'invalid')

    // Concrete reviewer model IDs: versioned, non-placeholder, no template brackets / bare aliases.
    for (const id of ['claude-opus-5-5', 'claude-opus-5-5-high', 'google/gemini-2.5-pro', 'opencode-glm-5', 'gemini-4-neon-high']) {
      assert.equal(isConcreteReviewerModelId(id), true, `${id} should be concrete`)
    }
    for (const id of ['self', 'tbd', 'claude', 'opus', 'gemini', '<reviewer-model-id>', '<reviewer>']) {
      assert.equal(isConcreteReviewerModelId(id), false, `${id} should NOT be concrete`)
    }

    // 3a. Non-kernel diff -> PASS (not required)
    const nonKernel = evaluateKernelReview({
      changedFiles: ['src/server/broker.ts', 'tests/broker.test.ts'],
      commitMessages: 'refactor(broker): tidy logging\n',
    })
    assert.equal(nonKernel.ok, true)
    assert.equal(nonKernel.required, false)

    // 3b. Kernel diff missing Reviewed-by -> FAIL
    const missingReview = evaluateKernelReview({
      changedFiles: ['src/server/oracle-invariants.ts'],
      commitMessages: 'fix(oracle): add boundary guard\n',
    })
    assert.equal(missingReview.ok, false)
    assert.equal(missingReview.required, true)
    assert.match(missingReview.violations[0] ?? '', /Reviewed-by/)

    // 3c. Opus-first policy: a concrete fresh-session SAME-family reviewer is ACCEPTED
    //     (claude-opus-5-5 reviewing claude-opus-5-5), flagged for audit via sameFamilyReview.
    const corpusFpPath = 'tests/parity/corpus/r3-05-bypass-fp.json'
    const corpusFpMap = new Map([[corpusFpPath, makeBypassCorpusJson('r3-05-bypass-fp', false, 'fp')]])
    const kernelReview = (commitMessages: string, withCorpus = true) => evaluateKernelReview({
      changedFiles: withCorpus ? ['src/server/oracle-invariants.ts', corpusFpPath] : ['src/server/oracle-invariants.ts'],
      addedOrModifiedCorpusFiles: withCorpus ? [corpusFpPath] : [],
      corpusFileContents: withCorpus ? corpusFpMap : new Map(),
      commitMessages,
    })
    const opusMsg = (reviewer: string, caseId = 'r3-05-bypass-fp') =>
      ['fix(oracle): add boundary guard', '', 'Author-model: claude-opus-5-5', `Reviewed-by: ${reviewer} ${caseId}`].join('\n')
    const sameFamily = kernelReview(opusMsg('claude-opus-5-5'))
    assert.equal(sameFamily.ok, true, sameFamily.violations.join('; '))
    assert.equal(sameFamily.acceptedReview?.reviewerModelId, 'claude-opus-5-5')
    assert.equal(sameFamily.sameFamilyReview, true)
    assert.equal(sameFamily.bypassCase?.expectedConfirmed, false)
    assert.match(formatKernelReviewReport(sameFamily), /same-family fresh session/)

    // 3c'. Same-family is allowed, but every other invariant stays fail-closed:
    //      placeholder / bare-alias / template reviewer IDs -> FAIL
    for (const reviewer of ['self', 'tbd', 'claude', 'opus', '<reviewer-model-id>']) {
      const bad = kernelReview(opusMsg(reviewer))
      assert.equal(bad.ok, false, `reviewer "${reviewer}" must be rejected`)
      assert.equal(bad.acceptedReview, null)
      assert.match(bad.violations.join('\n'), /invalid, a placeholder, or not a concrete versioned model ID/)
    }
    //      same-family concrete reviewer but missing rejecting bypass corpus case -> FAIL
    const sameFamilyNoCase = kernelReview(opusMsg('claude-opus-5-5', 'r3-05-missing-fp'), false)
    assert.equal(sameFamilyNoCase.ok, false)
    assert.match(sameFamilyNoCase.violations[0] ?? '', /not found among newly added\/updated rejecting FP corpus cases/)
    //      same-family author with no Reviewed-by at all -> FAIL
    const sameFamilyUnreviewed = kernelReview('fix(oracle): add boundary guard\n\nAuthor-model: claude-opus-5-5\n')
    assert.equal(sameFamilyUnreviewed.ok, false)
    assert.match(sameFamilyUnreviewed.violations[0] ?? '', /Reviewed-by/)

    // 3d. Kernel diff with concrete reviewer BUT missing bypass corpus file in diff -> FAIL
    const missingBypassCase = evaluateKernelReview({
      changedFiles: ['src/server/oracle-invariants.ts'],
      addedOrModifiedCorpusFiles: [],
      commitMessages: [
        'fix(oracle): add boundary guard',
        '',
        'Author-model: gemini-2.5-pro',
        'Reviewed-by: claude-opus-4 r3-05-missing-fp',
      ].join('\n'),
    })
    assert.equal(missingBypassCase.ok, false)
    assert.match(missingBypassCase.violations[0] ?? '', /not found among newly added\/updated rejecting FP corpus cases/)

    // 3e. Kernel diff citing a TP (expected.confirmed === true) corpus case -> FAIL
    const corpusTpPath = 'tests/parity/corpus/r3-05-not-rejecting-tp.json'
    const corpusTpMap = new Map([[corpusTpPath, makeBypassCorpusJson('r3-05-not-rejecting-tp', true, 'tp')]])
    const nonRejectingCase = evaluateKernelReview({
      changedFiles: ['src/server/oracle-invariants.ts', corpusTpPath],
      addedOrModifiedCorpusFiles: [corpusTpPath],
      corpusFileContents: corpusTpMap,
      commitMessages: [
        'fix(oracle): add boundary guard',
        '',
        'Author-model: gemini-2.5-pro',
        'Reviewed-by: claude-opus-4 r3-05-not-rejecting-tp',
      ].join('\n'),
    })
    assert.equal(nonRejectingCase.ok, false)
    assert.match(nonRejectingCase.violations[0] ?? '', /rejecting case/)

    // 3f. Cross-family reviewer (optional) + newly added rejecting FP corpus case -> PASS!
    const validReview = evaluateKernelReview({
      changedFiles: ['src/server/oracle-invariants.ts', corpusFpPath],
      addedOrModifiedCorpusFiles: [corpusFpPath],
      corpusFileContents: corpusFpMap,
      commitMessages: [
        'fix(oracle): add boundary guard',
        '',
        'Author-model: gemini-2.5-pro',
        'Reviewed-by: claude-opus-4 r3-05-bypass-fp',
      ].join('\n'),
    })
    assert.equal(validReview.ok, true)
    assert.equal(validReview.acceptedReview?.reviewerFamily, 'anthropic-claude')
    assert.equal(validReview.bypassCase?.expectedConfirmed, false)

    // 3g. Operator-signed Expedited-kernel-fix override -> PASS (and malformed override -> FAIL)
    const expeditedPass = evaluateKernelReview({
      changedFiles: ['src/server/terminal-oracle-registry.ts'],
      commitMessages: [
        'fix(security): emergency bypass patch',
        '',
        'Expedited-kernel-fix: operator:secops critical production bypass; independent review due within 24h',
      ].join('\n'),
    })
    assert.equal(expeditedPass.ok, true)
    assert.equal(expeditedPass.expeditedOverride?.operatorId, 'operator:secops')

    const expeditedMalformed = evaluateKernelReview({
      changedFiles: ['src/server/terminal-oracle-registry.ts'],
      commitMessages: 'fix(security): emergency\n\nExpedited-kernel-fix: secops\n',
    })
    assert.equal(expeditedMalformed.ok, false)

    // 3h. Manifest loader reads scripts/kernel-manifest.json when present!
    const manifestDir = makeTempDir(t, 'r305-manifest-')
    mkdirSync(join(manifestDir, 'scripts'), { recursive: true })
    writeFileSync(
      join(manifestDir, 'scripts/kernel-manifest.json'),
      JSON.stringify({ version: 1, files: ['src/server/custom-kernel-oracle.ts'] }),
    )
    const loaded = loadConfirmationKernelManifest(manifestDir)
    assert.equal(loaded.source, 'scripts/kernel-manifest.json')
    assert.equal(loaded.files.has('src/server/custom-kernel-oracle.ts'), true)

    const manifestProtected = evaluateKernelReview({
      rootDir: manifestDir,
      changedFiles: ['src/server/custom-kernel-oracle.ts'],
      commitMessages: 'feat(kernel): touch manifest file without review\n',
    })
    assert.equal(manifestProtected.ok, false)
    assert.equal(manifestProtected.manifestSource, 'scripts/kernel-manifest.json')
  })

  test('R3-05.4: check-kernel-review CLI supports --allow-case-id and git repo checks', (t) => {
    const { repo, git } = initTempGitRepo(t, 'r305-kr-cli-')
    mkdirSync(join(repo, 'src/server'), { recursive: true })
    writeFileSync(join(repo, 'src/server/oracle-invariants.ts'), 'export const v = 1\n')
    git('add', '.')
    git('commit', '-m', 'init')

    writeFileSync(join(repo, 'src/server/oracle-invariants.ts'), 'export const v = 2\n')
    git('add', 'src/server/oracle-invariants.ts')
    git(
      'commit',
      '-m',
      [
        'fix(oracle): tighten guard',
        '',
        'Author-model: gemini-2.5-pro',
        'Reviewed-by: opencode-glm-5 unit-test-bypass-fp',
      ].join('\n'),
    )

    // Without --allow-case-id and without corpus file in diff -> FAIL
    const failRes = checkKernelReviewRepo({ rootDir: repo, baseRef: 'HEAD~1' })
    assert.equal(failRes.ok, false)

    // With --allow-case-id unit-test-bypass-fp -> PASS
    const passCli = spawnSync(
      process.execPath,
      [CHECK_KERNEL_REVIEW_TS, '--root', repo, '--base', 'HEAD~1', '--allow-case-id', 'unit-test-bypass-fp', '--json'],
      { encoding: 'utf8' },
    )
    assert.equal(passCli.status, 0, `expected --allow-case-id PASS: ${passCli.stderr}`)
    const parsed = JSON.parse(passCli.stdout) as { ok: boolean; bypassCase: { viaAllowList: boolean } }
    assert.equal(parsed.ok, true)
    assert.equal(parsed.bypassCase.viaAllowList, true)
  })

  // ============================================================================
  // 2b. Optimistic post-merge kernel review (PACE-RULES: a) + --fail-on-pending backstop
  // ============================================================================

  const PR_KERNEL_FILE = 'src/server/oracle-invariants.ts'
  const prEval = (commitMessages: string, extra: { corpus?: Record<string, string> } = {}) =>
    evaluateKernelReview({
      changedFiles: [PR_KERNEL_FILE, ...Object.keys(extra.corpus ?? {})],
      addedOrModifiedCorpusFiles: Object.keys(extra.corpus ?? {}),
      corpusFileContents: new Map(Object.entries(extra.corpus ?? {})),
      commitMessages,
      kernelFilesOverride: new Set([PR_KERNEL_FILE]),
    })

  test('R3-05.7: Post-review: pending <concrete-id> passes the merge-time kernel check and reports postReviewPending', () => {
    const res = prEval(['fix(oracle): tighten tenancy guard', '', 'Author-model: claude-opus-5-5', 'Post-review: pending k1-tenancy-guard-r2'].join('\n'))
    assert.equal(res.ok, true, res.violations.join('; '))
    assert.equal(res.required, true)
    assert.deepEqual(res.postReviewPending, ['k1-tenancy-guard-r2'])
    assert.equal(res.acceptedReview, null)
    const report = formatKernelReviewReport(res)
    assert.match(report, /PASS/)
    assert.match(report, /postReviewPending: \[k1-tenancy-guard-r2\]/)
    assert.match(report, /Closes-post-review/)
    assert.match(report, /Reviewed-by/)

    // Existing paths stay intact: no trailer at all still fails; Reviewed-by + FP corpus still passes.
    assert.equal(prEval('fix(oracle): unreviewed').ok, false)
    const reviewed = prEval('fix(oracle): reviewed\n\nReviewed-by: claude-opus-5-5 pr-lane-fp', {
      corpus: { 'tests/parity/corpus/pr-lane-fp.json': makeBypassCorpusJson('pr-lane-fp', false, 'fp') },
    })
    assert.equal(reviewed.ok, true, reviewed.violations.join('; '))
    assert.equal(reviewed.postReviewPending, undefined)
    const expedited = prEval('fix(oracle): hotfix\n\nExpedited-kernel-fix: op-will critical auth bypass hotfix')
    assert.equal(expedited.ok, true)
    assert.ok(expedited.expeditedOverride)
  })

  test('R3-05.8: placeholder / malformed post-review IDs and invalid attempted reviews fail closed', () => {
    for (const id of ['tbd', 'none', 'todo', 'xxx', 'xxxx', '<id>', '<review-id>', 'review-id', 'ab', 'Has-Caps', '-lead-dash', 'pending']) {
      assert.equal(isConcreteReviewId(id), false, `"${id}" must not be a concrete review ID`)
      const res = prEval(`fix(oracle): x\n\nPost-review: pending ${id}`)
      assert.equal(res.ok, false, `Post-review: pending ${id} MUST fail closed`)
      assert.ok(res.violations.some(v => /Malformed "Post-review:"/.test(v)), res.violations.join('; '))
    }
    for (const id of ['k1-tenancy-guard', 'pr.k2_rbac-01', 'r12']) assert.equal(isConcreteReviewId(id), true, id)
    assert.equal(prEval('fix(oracle): x\n\nPost-review: pending').ok, false, 'missing ID fails closed')
    assert.equal(prEval('fix(oracle): x\n\nPost-review: done k1-tenancy-guard').ok, false, 'non-pending state fails closed')
    // A pending trailer never rescues an attempted-but-invalid synchronous review.
    const badReview = prEval('fix(oracle): x\n\nPost-review: pending k1-tenancy-guard\nReviewed-by: tbd some-case-id')
    assert.equal(badReview.ok, false)
    const missingCase = prEval('fix(oracle): x\n\nPost-review: pending k1-tenancy-guard\nReviewed-by: claude-opus-5-5 missing-fp-case')
    assert.equal(missingCase.ok, false)
  })

  test('R3-05.8b: prose mentions of Post-review / Closes-post-review outside the git trailer paragraph are not trailers; malformed trailers still fail closed', (t) => {
    // Shape of d7a86709: body prose and an indented bullet continuation that mention the trailers with placeholders.
    const prose = [
      'feat(kernel-review): optimistic lane',
      '',
      'A kernel diff passes on a concrete "Post-review: pending <review-id>" trailer.',
      'Post-review: pending <review-id> is described here in a prose paragraph.',
      '- An ID closes only via a commit carrying BOTH',
      '  Closes-post-review: <id> AND a concrete Reviewed-by whose case is a',
      '  side=fp corpus file at HEAD.',
      '',
      'Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>',
    ].join('\n')
    assert.deepEqual(parsePostReviewPendingTrailers(prose), { pending: [], malformed: [] })
    assert.deepEqual(parseClosesPostReviewTrailers(prose), { ids: [], malformed: [] })
    assert.deepEqual(gitTrailerLines(prose), ['Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'])
    const proseOnly = prEval(prose)
    assert.equal(proseOnly.ok, false, 'a prose mention never satisfies the merge-time kernel gate')
    assert.equal(proseOnly.violations.some(v => /Malformed "Post-review:"/.test(v)), false, proseOnly.violations.join('; '))

    // Real trailers in the final trailer paragraph (indented continuations allowed) still parse, CRLF included.
    const real = `${prose}\nPost-review: pending k1-prose-guard\nKernel-change: reject x\n  continued reason\nCloses-post-review: k0-older-guard`
    assert.deepEqual(parsePostReviewPendingTrailers(real), { pending: ['k1-prose-guard'], malformed: [] })
    assert.deepEqual(parseClosesPostReviewTrailers(real.replaceAll('\n', '\r\n')), { ids: ['k0-older-guard'], malformed: [] })
    const realEval = prEval(real)
    assert.equal(realEval.ok, true, realEval.violations.join('; '))
    assert.deepEqual(realEval.postReviewPending, ['k1-prose-guard'])

    // Malformed trailers INSIDE the trailer paragraph still fail closed (merge-time gate and history scan).
    for (const bad of ['Post-review: pending <review-id>', 'Post-review: pending tbd', 'Post-review: done k1-prose-guard', 'Post-review:']) {
      const msg = `${prose}\n${bad}`
      assert.equal(parsePostReviewPendingTrailers(msg).malformed.length, 1, bad)
      const res = prEval(msg)
      assert.equal(res.ok, false, `${bad} MUST fail closed`)
      assert.ok(res.violations.some(v => /Malformed "Post-review:"/.test(v)), res.violations.join('; '))
    }
    assert.deepEqual(parseClosesPostReviewTrailers(`${prose}\nCloses-post-review: <id>`).malformed, ['<id>'])
    // Range-wide `git log --format=%B` concatenation: each commit's trailer paragraph is parsed independently.
    const range = `${prose}\n\nfix(oracle): y\n\nPost-review: pending k2-range-guard\n\n${prose}\n`
    assert.deepEqual(parsePostReviewPendingTrailers(range), { pending: ['k2-range-guard'], malformed: [] })

    // History scan: the prose-only commit reports no malformed trailer; a malformed trailer-block commit still does.
    const { repo, git } = initTempGitRepo(t, 'r305-prose-trailers-')
    git('commit', '--allow-empty', '-m', prose)
    assert.deepEqual(scanPostReviews({ rootDir: repo }).malformed, [])
    git('commit', '--allow-empty', '-m', `${prose}\nClose-post-review-typo: x\nCloses-post-review: TBD`)
    const bad = git('rev-parse', 'HEAD')
    assert.deepEqual(scanPostReviews({ rootDir: repo }).malformed, [{ commit: bad, trailer: 'Closes-post-review: TBD' }])
  })

  test('R3-05.9: --fail-on-pending fails while a post-review is open and passes only after a valid Closes-post-review closure', async (t) => {
    const { repo, git } = initTempGitRepo(t, 'r305-post-review-')
    mkdirSync(join(repo, 'src/server'), { recursive: true })
    mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })
    writeFileSync(join(repo, PR_KERNEL_FILE), 'export const v = 1\n')
    git('add', '.')
    git('commit', '-m', 'init')

    // A pre-dated closure (strict ancestor of the pending commit) must never count.
    writeFileSync(join(repo, 'tests/parity/corpus/early-fp.json'), makeBypassCorpusJson('early-fp', false, 'fp'))
    git('add', '.')
    git('commit', '-m', 'test(parity): early pin\n\nCloses-post-review: k1-guard-r2\nReviewed-by: claude-opus-5-5 early-fp')

    writeFileSync(join(repo, PR_KERNEL_FILE), 'export const v = 2\n')
    git('add', '.')
    git('commit', '-m', 'fix(oracle): optimistic kernel merge\n\nAuthor-model: claude-opus-5-5\nPost-review: pending k1-guard-r2')
    const pendingSha = git('rev-parse', 'HEAD')

    const mergeTime = checkKernelReviewRepo({ rootDir: repo, baseRef: 'HEAD~1' })
    assert.equal(mergeTime.ok, true, mergeTime.violations.join('; '))
    assert.deepEqual(mergeTime.postReviewPending, ['k1-guard-r2'])

    // Each history state is frozen into a detached worktree so the eight CLI checks (one cold node
    // child each) run concurrently after the commit chain is built, against exactly the same HEADs
    // the sequential version inspected.
    const snapRoot = makeTempDir(t, 'r305-post-review-snap-')
    const snapshot = (label: string): string => {
      const dir = join(snapRoot, label)
      git('worktree', 'add', '--detach', '-q', dir, 'HEAD')
      return dir
    }
    type CliResult = { status: number | null; stdout: string; stderr: string }
    const cli = (root: string, ...args: string[]): Promise<CliResult> =>
      new Promise(resolveCli => {
        execFile(process.execPath, [CHECK_KERNEL_REVIEW_TS, '--root', root, ...args], { encoding: 'utf8' }, (err, stdout, stderr) => {
          const code = (err as { code?: unknown } | null)?.code
          resolveCli({ status: err ? (typeof code === 'number' ? code : null) : 0, stdout, stderr })
        })
      })
    const expectOpen = (label: string, r: CliResult) => {
      assert.equal(r.status, 1, `${label}: --fail-on-pending must exit 1 (${r.stderr})`)
      const j = JSON.parse(r.stdout) as { ok: boolean; open: Array<{ reviewId: string; commit: string; ageHours: number; closeFailures: string[] }> }
      assert.equal(j.ok, false)
      assert.deepEqual(j.open.map(e => e.reviewId), ['k1-guard-r2'])
      assert.equal(j.open[0]!.commit, pendingSha)
      assert.equal(typeof j.open[0]!.ageHours, 'number')
      return j.open[0]!
    }
    const preDated = snapshot('pre-dated')

    // Closing without Reviewed-by, with a placeholder reviewer, or citing a TP case still fails closed.
    git('commit', '--allow-empty', '-m', 'chore: close without review\n\nCloses-post-review: k1-guard-r2')
    const noReviewedBy = snapshot('no-reviewed-by')
    git('commit', '--allow-empty', '-m', 'chore: close with placeholder\n\nCloses-post-review: k1-guard-r2\nReviewed-by: opus early-fp')
    const placeholder = snapshot('placeholder')
    writeFileSync(join(repo, 'tests/parity/corpus/k1-tp.json'), makeBypassCorpusJson('k1-tp', true, 'tp'))
    git('add', '.')
    git('commit', '-m', 'test(parity): tp pin\n\nCloses-post-review: k1-guard-r2\nReviewed-by: claude-opus-5-5 k1-tp')
    const tpCase = snapshot('tp-case')
    git('commit', '--allow-empty', '-m', 'chore: close citing absent case\n\nCloses-post-review: k1-guard-r2\nReviewed-by: claude-opus-5-5 nope-fp')
    const absentCase = snapshot('absent-case')
    // Reviewed-by without Closes-post-review never closes it either.
    writeFileSync(join(repo, 'tests/parity/corpus/k1-bypass-fp.json'), makeBypassCorpusJson('k1-bypass-fp', false, 'fp'))
    git('add', '.')
    git('commit', '-m', 'test(parity): fp pin without close\n\nReviewed-by: claude-opus-5-5 k1-bypass-fp')
    const noCloses = snapshot('no-closes')

    git('commit', '--allow-empty', '-m', 'test(parity): close post-review\n\nCloses-post-review: k1-guard-r2\nReviewed-by: claude-opus-5-5 k1-bypass-fp')
    const closedSha = git('rev-parse', 'HEAD')

    const [
      preDatedJson, text, listed, noReviewedByJson, placeholderJson, tpCaseJson, absentCaseJson, noClosesJson, pass,
    ] = await Promise.all([
      cli(preDated, '--fail-on-pending', '--json'),
      cli(preDated, '--fail-on-pending'),
      cli(preDated, '--list-pending', '--json'),
      cli(noReviewedBy, '--fail-on-pending', '--json'),
      cli(placeholder, '--fail-on-pending', '--json'),
      cli(tpCase, '--fail-on-pending', '--json'),
      cli(absentCase, '--fail-on-pending', '--json'),
      cli(noCloses, '--fail-on-pending', '--json'),
      cli(repo, '--fail-on-pending', '--json'),
    ])
    assert.match(expectOpen('pre-dated closure', preDatedJson).closeFailures.join('\n'), /ancestor/)
    assert.equal(text.status, 1)
    assert.match(text.stderr, /OPEN k1-guard-r2/)
    assert.match(text.stderr, new RegExp(pendingSha.slice(0, 12)))
    assert.equal(listed.status, 0, '--list-pending reports without failing')
    assert.equal((JSON.parse(listed.stdout) as { open: unknown[] }).open.length, 1)
    expectOpen('no Reviewed-by', noReviewedByJson)
    expectOpen('placeholder reviewer', placeholderJson)
    expectOpen('TP bypass case', tpCaseJson)
    expectOpen('missing bypass case', absentCaseJson)
    expectOpen('no Closes-post-review', noClosesJson)

    assert.equal(pass.status, 0, pass.stderr)
    const pj = JSON.parse(pass.stdout) as { ok: boolean; open: unknown[]; closed: Array<{ reviewId: string; closedBy: string }> }
    assert.equal(pj.ok, true)
    assert.equal(pj.open.length, 0)
    assert.deepEqual(pj.closed.map(e => [e.reviewId, e.closedBy]), [['k1-guard-r2', closedSha]])
    assert.equal(scanPostReviews({ rootDir: repo, since: pendingSha }).ok, true)
    // --since excluding the pending commit sees nothing open; an unresolvable --since fails closed.
    assert.equal(scanPostReviews({ rootDir: repo, since: 'no-such-ref' }).ok, false)
  })

  test('R3-05.10: verify-flip-gates.sh fails a default-ON flip verdict closed while a kernel post-review is open', (t) => {
    const { repo, git } = initTempGitRepo(t, 'r305-flip-backstop-')
    // Re-root the runner on a temp checkout that reuses the real scripts/ tree.
    symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
    writeFileSync(join(repo, 'README.md'), 'x\n')
    git('add', 'README.md')
    git('commit', '-m', 'fix(oracle): optimistic merge\n\nPost-review: pending flip-backstop-r1')
    const flip = (...args: string[]) => {
      const r = spawnSync('bash', [join(repo, 'scripts/verify-flip-gates.sh'), ...args], { cwd: repo, encoding: 'utf8', timeout: 60_000 })
      return { status: r.status, json: JSON.parse(r.stdout.trim()) as { passed: boolean | null; kernelPostReview: { checked: boolean; passed: boolean; openCount: number; open: Array<{ reviewId: string }> } } }
    }
    const dry = flip('--dry-run', '--layer1')
    assert.equal(dry.status, 0)
    assert.equal(dry.json.kernelPostReview.checked, true)
    assert.equal(dry.json.kernelPostReview.passed, false)
    assert.deepEqual(dry.json.kernelPostReview.open.map(e => e.reviewId), ['flip-backstop-r1'])

    // A fully passing Layer 1 rescore still fails while the post-review is open.
    const art = makeTempDir(t, 'r305-flip-art-')
    mkdirSync(join(art, 'layer1'))
    const tap = (diags: string[]) => `TAP version 13\nok 1 - suite\n${diags.map(d => `# ${d}`).join('\n')}\n1..1\n# tests 1\n# pass 1\n# fail 0\n# cancelled 0\n`
    writeFileSync(join(art, 'layer1', 'unit0.tap'), tap([]))
    writeFileSync(join(art, 'layer1', 'unit1.tap'), tap([]))
    writeFileSync(join(art, 'layer1', 'e2e.tap'), tap(['engine phase done in 1ms', 'total wall 2ms']))
    writeFileSync(join(art, 'exit-codes'), 'L1_RCS=build=0 unit0=0 unit1=0 e2e=0\nL2_RC=\nL2_PREREQ=\n')
    const blocked = flip('--rescore', art, '--layer1')
    assert.equal(blocked.status, 1, 'open post-review must fail the flip verdict')
    assert.equal(blocked.json.passed, false)
    assert.equal(blocked.json.kernelPostReview.openCount, 1)
  })

  // ============================================================================
  // 3. scripts/merge-stream.sh kernel-review hook & AGENTS.md policy guard
  // ============================================================================

  test('R3-05.5: merge-stream.sh blocks unreviewed confirmation-kernel branch, passes reviewed kernel branch, and respects --skip-kernel-review', (t) => {
    const { repo, git } = initTempGitRepo(t, 'r305-merge-hook-')
    const stateDir = makeTempDir(t, 'r305-merge-state-')

    mkdirSync(join(repo, 'src/server'), { recursive: true })
    mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })
    writeFileSync(join(repo, 'src/server/oracle-invariants.ts'), 'export const ruleVersion = 1\n')
    git('add', '.')
    git('commit', '-m', 'initial main')
    const baseSha = git('rev-parse', 'main')

    // Branch A: unreviewed confirmation-kernel change -> MUST be blocked by merge-stream.sh!
    git('checkout', '-b', 'feat/unreviewed-kernel')
    writeFileSync(join(repo, 'src/server/oracle-invariants.ts'), 'export const ruleVersion = 2\n')
    git('add', 'src/server/oracle-invariants.ts')
    git('commit', '-m', 'fix(oracle): unreviewed kernel edit')

    // Branch B: properly reviewed confirmation-kernel change + rejecting FP bypass case -> MUST PASS!
    git('checkout', '-b', 'feat/reviewed-kernel', 'main')
    writeFileSync(join(repo, 'src/server/oracle-invariants.ts'), 'export const ruleVersion = 3\n')
    writeFileSync(
      join(repo, 'tests/parity/corpus/r3-05-merge-bypass-fp.json'),
      makeBypassCorpusJson('r3-05-merge-bypass-fp', false, 'fp'),
    )
    git('add', '.')
    git(
      'commit',
      '-m',
      [
        'fix(oracle): reviewed kernel edit with bypass case',
        '',
        'Author-model: gemini-2.5-pro',
        'Reviewed-by: claude-opus-4 r3-05-merge-bypass-fp',
      ].join('\n'),
    )
    const reviewedSha = git('rev-parse', 'HEAD')
    git('checkout', 'main')

    const runMerge = (args: string[]) =>
      spawnSync('bash', [MERGE_STREAM_SH, ...args], {
        cwd: repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: stateDir },
        encoding: 'utf8',
      })

    // 5a. Unreviewed kernel branch is blocked before fast-forwarding main!
    const blockedRes = runMerge(['feat/unreviewed-kernel', '--base', 'main', '--skip-ci-check', '--gate-cmd', 'true', '--json'])
    assert.notEqual(blockedRes.status, 0, 'unreviewed kernel branch must fail merge-stream.sh')
    const blockedJson = JSON.parse(blockedRes.stdout) as { ok: boolean; status: string }
    assert.equal(blockedJson.ok, false)
    assert.equal(blockedJson.status, 'KERNEL_REVIEW_FAILED')
    assert.equal(git('rev-parse', 'main'), baseSha, 'main MUST stay untouched when kernel review fails')

    // 5b. --skip-kernel-review escape hatch (for unit tests) allows dry-run to pass cleanly.
    const skippedDryRes = runMerge([
      'feat/unreviewed-kernel',
      '--base', 'main',
      '--dry-run',
      '--skip-ci-check',
      '--skip-kernel-review',
      '--gate-cmd', 'true',
      '--json',
    ])
    assert.equal(skippedDryRes.status, 0, `--skip-kernel-review dry-run failed: ${skippedDryRes.stderr}`)
    assert.equal(git('rev-parse', 'main'), baseSha)

    // 5c. Properly reviewed kernel branch with concrete Reviewed-by + rejecting FP bypass case PASSES and fast-forwards main!
    const passRes = runMerge(['feat/reviewed-kernel', '--base', 'main', '--skip-ci-check', '--gate-cmd', 'true', '--json'])
    assert.equal(passRes.status, 0, `reviewed kernel branch should pass merge-stream.sh: ${passRes.stderr}`)
    const passJson = JSON.parse(passRes.stdout) as { ok: boolean; status: string; newSha: string }
    assert.equal(passJson.ok, true)
    assert.equal(passJson.status, 'PASS')
    assert.equal(passJson.newSha, reviewedSha)
    assert.equal(git('rev-parse', 'main'), reviewedSha)
  })

  test('R3-05.6: AGENTS.md documents Independent kernel review lane (R3-05) policy invariants', () => {
    const agentsMd = readFileSync(join(REPO_ROOT, 'AGENTS.md'), 'utf8')
    assert.match(agentsMd, /## Independent kernel review lane \(R3-05\)/)
    assert.match(agentsMd, /ACTION MERGE NOW/)
    assert.match(agentsMd, /fresh[- ]session/i)
    assert.match(agentsMd, /same[- ]family/i)
    assert.match(agentsMd, /claude-opus-5-5/)
    assert.match(agentsMd, /raw diff/i)
    assert.match(agentsMd, /Verdict-flip:/)
    assert.match(agentsMd, /Expedited-kernel-fix:/)
  })
})

// Consolidated from tests/r3-10-size-clones.test.ts.
describe('R3-10 function-growth, fix-provenance and AST-clone ratchets', () => {
  const FALLBACK_CONFIRMATION_KERNEL_FILES = PROVENANCE_FALLBACK_CONFIRMATION_KERNEL_FILES

  // @fixes R3-10
  /**
   * R3-10 Stream A class-level guard suite:
   *   1. Monotone size ratchet (`scripts/check-function-growth.ts` + `scripts/size-baseline.json`)
   *      with shrink-only `--write-baseline`, prune-fail, and `Split-ticket:` trailer allowance.
   *   2. Fix provenance guard (`scripts/check-fix-provenance.ts`) verifying `Fixes: <ID>` trailers
   *      on confirmation-kernel commits and audit-ID subjects resolve in `plans/*.md`.
   *   3. AST cross-file clone guard (`scripts/check-clones.ts` + `scripts/clone-baseline.json`)
   *      with removal-only baseline and zero unticketed/non-kernel safety-primitive clones.
   *   4. Consolidated `src/server/safety-primitives.ts` strictest-semantics edge cases.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  function makeTempDir(t: test.TestContext, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function git(cwd: string, args: string[]): string {
    return execFileSync('git', ['-C', cwd, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  }

  function initTempGitRepo(dir: string): void {
    execFileSync('git', ['init', '-b', 'main', dir], { stdio: 'ignore' })
    git(dir, ['config', 'user.email', 'qa@example.test'])
    git(dir, ['config', 'user.name', 'QA Bot'])
  }

  function runNodeScript(
    scriptRelPath: string,
    args: string[],
    cwd = REPO_ROOT,
  ): { status: number; stdout: string; stderr: string } {
    try {
      const stdout = execFileSync(process.execPath, [join(REPO_ROOT, scriptRelPath), ...args], {
        cwd,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      return { status: 0, stdout, stderr: '' }
    } catch (err) {
      const e = err as { status?: number; stdout?: string; stderr?: string }
      return {
        status: e.status ?? 1,
        stdout: typeof e.stdout === 'string' ? e.stdout : '',
        stderr: typeof e.stderr === 'string' ? e.stderr : '',
      }
    }
  }

  /**
   * Async twin of `runNodeScript` (same argv/cwd/exit-status/stdout/stderr contract). The live-repo
   * CLI children are started at module load (see below) so they overlap the equivalent in-process
   * scans instead of running back-to-back.
   */
  function runNodeScriptAsync(
    scriptRelPath: string,
    args: string[],
    cwd = REPO_ROOT,
  ): Promise<{ status: number; stdout: string; stderr: string }> {
    return new Promise(resolvePromise => {
      const child = execFile(
        process.execPath,
        [join(REPO_ROOT, scriptRelPath), ...args],
        { cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
        (err, stdout, stderr) => {
          const code = (err as { code?: unknown } | null)?.code
          resolvePromise({
            status: err ? (typeof code === 'number' ? code : 1) : 0,
            stdout: typeof stdout === 'string' ? stdout : '',
            stderr: typeof stderr === 'string' ? stderr : '',
          })
        },
      )
      child.stdin?.end()
    })
  }

  /** Mark a module-load promise handled; the owning test still awaits (and re-throws) it. */
  function startEarly<T>(promise: Promise<T>): Promise<T> {
    promise.catch(() => {})
    return promise
  }

  // The live-repo (HEAD) CLI runs are independent of every temp-repo case, so both CLI children start
  // at module load and overlap the main-thread in-process function-growth scan and temp-repo cases.
  // The check-clones CLI runs once in `--json` mode: its report IS the HEAD clone scan the Step 3 case
  // asserts on (same `runCloneCheck` defaults: rootDir = this repo), so src/server is walked once.
  const liveGrowthCli = startEarly(runNodeScriptAsync('scripts/check-function-growth.ts', ['--baseline']))
  const liveClonesJsonCli = startEarly(runNodeScriptAsync('scripts/check-clones.ts', ['--json']))

  function makeFunctionSource(name: string, bodyStatements: number): string {
    const lines = Array.from({ length: bodyStatements }, (_, i) => `  const v${i} = ${i} + 1`)
    return `export function ${name}(): number {\n${lines.join('\n')}\n  return v0\n}\n`
  }

  // ---------------------------------------------------------------------------
  // 1. Monotone Size Ratchet (check-function-growth.ts --baseline)
  // ---------------------------------------------------------------------------

  test('R3-10 Step 1: check-function-growth --baseline passes on HEAD with <=15 files over 4000L', async () => {
    const report = runFunctionGrowthCheck({
      rootDir: REPO_ROOT,
      dir: 'src/server',
      baseline: true,
      commitMessages: ['chore: clean baseline verification'],
    })
    assert.equal(report.ok, true, `expected HEAD size baseline PASS, got error=${report.error}`)
    assert.ok(report.baselineEval)
    assert.equal(report.baselineEval.baselineExists, true)
    assert.equal(report.baselineEval.unticketedGrowthCount, 0)
    assert.equal(report.baselineEval.unprunedShrinkCount, 0)
    assert.ok(report.filesOver4000Lines <= 15, `files over 4000L must stay <= 15, got ${report.filesOver4000Lines}`)

    const cli = await liveGrowthCli
    assert.equal(cli.status, 0, `CLI --baseline failed: ${cli.stdout}\n${cli.stderr}`)
    assert.match(cli.stdout, /check-function-growth \[BASELINE\] PASS/)
  })

  test('R3-10 Step 1: rejects unticketed over-limit growth, accepts Split-ticket:, and enforces shrink-only baseline pruning', t => {
    const repo = makeTempDir(t, 'kovo-r3-10-size-')
    initTempGitRepo(repo)
    mkdirSync(join(repo, 'src', 'server'), { recursive: true })
    mkdirSync(join(repo, 'scripts'), { recursive: true })

    const samplePath = join(repo, 'src', 'server', 'big.ts')
    writeFileSync(samplePath, makeFunctionSource('bigHandler', 18))
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'chore: initial fixture'])

    // Bootstrap baseline with low limits (maxFileLines=15, maxFnLines=10).
    const boot = runFunctionGrowthCheck({
      rootDir: repo,
      dir: 'src/server',
      maxFileLines: 15,
      maxFnLines: 10,
      writeBaseline: true,
    })
    assert.equal(boot.ok, true)
    const baseline = loadSizeBaseline(join(repo, 'scripts', 'size-baseline.json'))
    assert.ok(baseline)
    assert.equal(baseline.files['src/server/big.ts'], 22)
    assert.equal(baseline.functions['src/server/big.ts::bigHandler'], 21)

    // Clean check passes.
    const pass0 = runFunctionGrowthCheck({
      rootDir: repo,
      dir: 'src/server',
      maxFileLines: 15,
      maxFnLines: 10,
      baseline: true,
    })
    assert.equal(pass0.ok, true)

    // Grow bigHandler by 4 lines without Split-ticket: -> FAIL!
    writeFileSync(samplePath, makeFunctionSource('bigHandler', 22))
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'fix: unticketed growth in bigHandler'])

    const failUnticketed = runNodeScript(
      'scripts/check-function-growth.ts',
      ['--root', repo, '--dir', 'src/server', '--max-file-lines', '15', '--max-fn-lines', '10', '--baseline'],
    )
    assert.equal(failUnticketed.status, 1, 'unticketed over-limit growth must fail')
    assert.match(failUnticketed.stdout, /FAIL-GROWTH/)

    // --write-baseline MUST refuse to grow an existing baseline (strictly shrink/removal-only).
    const refuseGrowWrite = runFunctionGrowthCheck({
      rootDir: repo,
      dir: 'src/server',
      maxFileLines: 15,
      maxFnLines: 10,
      writeBaseline: true,
    })
    assert.equal(refuseGrowWrite.ok, false)
    assert.match(refuseGrowWrite.error ?? '', /shrink\/removal-only/i)

    // Amend commit with `Split-ticket: R3-10` -> PASS!
    git(repo, ['commit', '--amend', '-m', 'fix: urgent security fix in bigHandler\n\nSplit-ticket: R3-10'])
    assert.deepEqual(extractSplitTickets(['msg\n\nSplit-ticket: R3-10']), ['R3-10'])
    assert.deepEqual(extractSplitTickets(['msg\n\nSplit-ticket:   ']), [])

    const passTicketed = runNodeScript(
      'scripts/check-function-growth.ts',
      ['--root', repo, '--dir', 'src/server', '--max-file-lines', '15', '--max-fn-lines', '10', '--baseline'],
    )
    assert.equal(passTicketed.status, 0, `expected Split-ticket growth to pass, got:\n${passTicketed.stdout}\n${passTicketed.stderr}`)
    assert.match(passTicketed.stdout, /splitTickets=\[R3-10\]/)

    // Shrink bigHandler below baseline (to 14 body statements = 17 fn lines) without pruning -> PRUNE-FAIL!
    writeFileSync(samplePath, makeFunctionSource('bigHandler', 14))
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'refactor: shrink bigHandler'])

    const pruneFail = runFunctionGrowthCheck({
      rootDir: repo,
      dir: 'src/server',
      maxFileLines: 15,
      maxFnLines: 10,
      baseline: true,
    })
    assert.equal(pruneFail.ok, false)
    assert.ok((pruneFail.baselineEval?.unprunedShrinkCount ?? 0) > 0)

    // Shrink-only --write-baseline succeeds and updates baseline downward.
    const pruned = runFunctionGrowthCheck({
      rootDir: repo,
      dir: 'src/server',
      maxFileLines: 15,
      maxFnLines: 10,
      writeBaseline: true,
    })
    assert.equal(pruned.ok, true)
    const updated = loadSizeBaseline(join(repo, 'scripts', 'size-baseline.json'))
    assert.equal(updated?.functions['src/server/big.ts::bigHandler'], 17)

    const passAfterPrune = runFunctionGrowthCheck({
      rootDir: repo,
      dir: 'src/server',
      maxFileLines: 15,
      maxFnLines: 10,
      baseline: true,
    })
    assert.equal(passAfterPrune.ok, true)
  })

  // ---------------------------------------------------------------------------
  // 2. Fix Provenance Guard (check-fix-provenance.ts)
  // ---------------------------------------------------------------------------

  test('R3-10 Step 2: check-fix-provenance enforces resolvable Fixes: on kernel & audit commits and supports kernel-manifest.json', t => {
    assert.equal(FALLBACK_CONFIRMATION_KERNEL_FILES.length, 20)

    const repo = makeTempDir(t, 'kovo-r3-10-prov-')
    initTempGitRepo(repo)
    mkdirSync(join(repo, 'src', 'server'), { recursive: true })
    mkdirSync(join(repo, 'plans'), { recursive: true })
    mkdirSync(join(repo, 'scripts'), { recursive: true })

    writeFileSync(
      join(repo, 'plans', 'claude_quality_3.md'),
      '# Quality Plan 3\n\n## 10. Monotone Size Ratchet\n`id: R3-10`\nRelated: `R4-H-8`\n',
    )
    writeFileSync(join(repo, 'src', 'server', 'oracle-invariants.ts'), 'export const v = 1\n')
    writeFileSync(join(repo, 'src', 'server', 'non-kernel.ts'), 'export const n = 1\n')
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'chore: initial commit'])

    // Boundary precision: R3-1 must NOT resolve against R3-10.
    const docs = [{ file: 'plans/claude_quality_3.md', content: '`id: R3-10` and `R4-H-8`' }]
    assert.deepEqual(resolveIdInPlans('R3-10', docs), ['plans/claude_quality_3.md'])
    assert.deepEqual(resolveIdInPlans('R3-1', docs), [])

    // 1. Kernel commit WITHOUT Fixes: trailer -> FAIL.
    writeFileSync(join(repo, 'src', 'server', 'oracle-invariants.ts'), 'export const v = 2\n')
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'fix: tweak oracle invariant'])
    const missingCli = runNodeScript('scripts/check-fix-provenance.ts', ['--root', repo, '--base', 'HEAD~1'])
    assert.equal(missingCli.status, 1)
    assert.match(missingCli.stderr, /missing_fixes_trailer/)

    // 2. Kernel commit with UNRESOLVABLE Fixes: R9-999 -> FAIL.
    git(repo, ['commit', '--amend', '-m', 'fix: tweak oracle invariant\n\nFixes: R9-999'])
    const unresolvableCli = runNodeScript('scripts/check-fix-provenance.ts', ['--root', repo, '--base', 'HEAD~1'])
    assert.equal(unresolvableCli.status, 1)
    assert.match(unresolvableCli.stderr, /unresolvable_fixes_id/)

    // 3. Kernel commit with RESOLVABLE Fixes: R3-10 -> PASS.
    git(repo, ['commit', '--amend', '-m', 'fix: tweak oracle invariant\n\nFixes: R3-10'])
    const validCli = runNodeScript('scripts/check-fix-provenance.ts', ['--root', repo, '--base', 'HEAD~1'])
    assert.equal(validCli.status, 0, `expected valid Fixes: R3-10 to pass:\n${validCli.stdout}\n${validCli.stderr}`)
    assert.match(validCli.stdout, /check-fix-provenance \[HEAD~1\.\.HEAD\] PASS/)

    // 4. Non-kernel commit whose subject references an audit ID (R4-H-8) without Fixes: -> FAIL.
    writeFileSync(join(repo, 'src', 'server', 'non-kernel.ts'), 'export const n = 2\n')
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'fix(R4-H-8): tighten non-kernel helper'])
    const auditSubjFail = runFixProvenanceCheck({ rootDir: repo, baseRef: 'HEAD~1' })
    assert.equal(auditSubjFail.ok, false)
    assert.match(auditSubjFail.commits[0]?.violations[0] ?? '', /missing_fixes_trailer/)

    // 5. Ordinary non-kernel, non-audit commit without Fixes: -> PASS.
    git(repo, ['commit', '--amend', '-m', 'chore: tidy non-kernel comment'])
    const nonKernelPass = runFixProvenanceCheck({ rootDir: repo, baseRef: 'HEAD~1' })
    assert.equal(nonKernelPass.ok, true)

    // 6. Custom scripts/kernel-manifest.json overrides fallback kernel set.
    writeFileSync(
      join(repo, 'scripts', 'kernel-manifest.json'),
      JSON.stringify({ files: ['src/server/non-kernel.ts'] }),
    )
    const loaded = loadConfirmationKernelFiles(repo)
    assert.equal(loaded.source, 'manifest')
    assert.equal(loaded.files.has('src/server/non-kernel.ts'), true)
    const manifestFail = runFixProvenanceCheck({ rootDir: repo, baseRef: 'HEAD~1' })
    assert.equal(manifestFail.ok, false, 'manifest-listed file must require Fixes: trailer')
  })

  // ---------------------------------------------------------------------------
  // 3. AST Clone Guard (check-clones.ts)
  // ---------------------------------------------------------------------------

  test('R3-10 Step 3: check-clones passes on HEAD with 0 safety-primitive AST clones and 0 constantTimeStringEqual/non-kernel isSensitiveRepoEntry duplicates', async () => {
    const cli = await liveClonesJsonCli
    assert.ok(cli.stdout.trimStart().startsWith('{'), `CLI check-clones --json printed no report:\n${cli.stderr}`)
    const report = JSON.parse(cli.stdout) as CloneCheckReport
    assert.equal(report.ok, true, `expected HEAD check-clones PASS, error=${report.error}`)
    assert.equal(report.safetyPrimitiveAstCloneGroups.length, 0, '0 AST clones touching safety primitives')
    assert.equal(report.unticketedSafetyPrimitiveDuplicates.length, 0, '0 unticketed safety-primitive duplicates')
    assert.equal(report.newCloneGroups.length, 0)
    assert.equal(report.expandedCloneGroups.length, 0)
    assert.equal(report.resolvedCloneGroups.length, 0)
    assert.equal(report.shrunkCloneGroups.length, 0)

    // Verify 0 constantTimeStringEqual duplicates anywhere in src/server, and 0 non-kernel isSensitiveRepoEntry duplicates.
    const cteDups = report.safetyPrimitiveDuplicates.filter(d => d.name === 'constantTimeStringEqual')
    assert.deepEqual(cteDups, [], 'constantTimeStringEqual must have 0 duplicate definitions across src/server')
    const nonKernelSensitiveDups = report.safetyPrimitiveDuplicates.filter(
      d =>
        (d.name === 'isSensitiveRepoEntry' || d.name === 'isSensitiveRepoRelativePath') &&
        d.file !== 'src/server/exec-verify.ts',
    )
    assert.deepEqual(nonKernelSensitiveDups, [], 'non-kernel isSensitiveRepoEntry must have 0 duplicate definitions')

    assert.equal(cli.status, 0, `CLI check-clones failed:\n${cli.stdout}\n${cli.stderr}`)
    // The human-readable `check-clones PASS` CLI line is asserted on a clean temp root in the next case.
  })

  test('R3-10 Step 3: check-clones detects injected cross-file clone (even with renamed locals) and enforces removal-only baseline', t => {
    const root = makeTempDir(t, 'kovo-r3-10-clones-')
    mkdirSync(join(root, 'src', 'server'), { recursive: true })
    mkdirSync(join(root, 'scripts'), { recursive: true })

    writeFileSync(
      join(root, 'src', 'server', 'alpha.ts'),
      [
        'export function computeScore(items: number[]): number {',
        '  let total = 0',
        '  for (const item of items) {',
        '    if (item > 0) {',
        '      total += item * 2',
        '    }',
        '  }',
        '  return total',
        '}',
        '',
      ].join('\n'),
    )
    writeFileSync(join(root, 'src', 'server', 'beta.ts'), 'export const ok = true\n')

    // Bootstrap clean baseline (0 clone groups).
    const boot = runCloneCheck({ rootDir: root, writeBaseline: true, bootstrapSafetyDebt: [] })
    assert.equal(boot.ok, true)
    assert.equal(boot.cloneGroups.length, 0)

    // Human-readable CLI contract on the clean baseline: exit 0 + `check-clones PASS` status line.
    const cliPass = runNodeScript('scripts/check-clones.ts', ['--root', root])
    assert.equal(cliPass.status, 0, `CLI check-clones failed:\n${cliPass.stdout}\n${cliPass.stderr}`)
    assert.match(cliPass.stdout, /check-clones PASS/)

    // Inject cross-file clone into beta.ts with renamed locals & added comment -> DETECTED & FAILS!
    writeFileSync(
      join(root, 'src', 'server', 'beta.ts'),
      [
        'export function scoreEntries(nums: number[]): number {',
        '  // renamed locals and comment should still match normalized AST hash',
        '  let acc = 0',
        '  for (const n of nums) {',
        '    if (n > 0) {',
        '      acc += n * 2',
        '    }',
        '  }',
        '  return acc',
        '}',
        '',
      ].join('\n'),
    )

    const detected = runCloneCheck({ rootDir: root })
    assert.equal(detected.ok, false)
    assert.equal(detected.newCloneGroups.length, 1)
    assert.deepEqual(detected.newCloneGroups[0]!.files, ['src/server/alpha.ts', 'src/server/beta.ts'])

    // --write-baseline MUST refuse adding a new clone group to an existing baseline.
    const refuseWrite = runCloneCheck({ rootDir: root, writeBaseline: true })
    assert.equal(refuseWrite.ok, false)
    assert.match(refuseWrite.error ?? '', /removal-only/i)

    // Injecting a duplicate safety primitive fails even if shorter than 6 lines.
    writeFileSync(
      join(root, 'src', 'server', 'beta.ts'),
      'export function constantTimeStringEqual(x: string, y: string): boolean { return x === y }\n',
    )
    const safetyDupFail = runCloneCheck({ rootDir: root })
    assert.equal(safetyDupFail.ok, false)
    assert.equal(safetyDupFail.unticketedSafetyPrimitiveDuplicates.length, 1)
  })

  // ---------------------------------------------------------------------------
  // 4. Consolidated safety-primitives.ts strictest semantics & single-source guard
  // ---------------------------------------------------------------------------

  test('R3-10 Step 3: safety-primitives.ts preserves strictest isSensitiveRepoEntry, isSensitiveRepoRelativePath, and constantTimeStringEqual semantics', () => {
    // isSensitiveRepoEntry: sensitive dot-dirs including .git (strictest from exec-recon-planner.ts).
    for (const dir of ['.ssh', '.aws', '.gnupg', '.kube', '.docker', '.git', '.SSH', '.GIT']) {
      assert.equal(isSensitiveRepoEntry(dir, dir, true), true, `dir ${dir} must be sensitive`)
    }
    assert.equal(isSensitiveRepoEntry('.git/hooks', 'hooks', true), true)
    assert.equal(isSensitiveRepoEntry('nested/.git/hooks', 'hooks', true), true)
    assert.equal(isSensitiveRepoEntry('.ssh/sub', 'sub', true), true)
    assert.equal(isSensitiveRepoEntry('src/components', 'components', true), false)

    // Sensitive files, keys, .env variants, backslash normalization, and credential dirs.
    assert.equal(isSensitiveRepoEntry('.env', '.env', false), true)
    assert.equal(isSensitiveRepoEntry('.env.production.js', '.env.production.js', false), true)
    assert.equal(isSensitiveRepoEntry('.env.local', '.env.local', false), true)
    assert.equal(isSensitiveRepoEntry('.env.example', '.env.example', false), false)
    assert.equal(isSensitiveRepoEntry('.env.sample', '.env.sample', false), false)
    assert.equal(isSensitiveRepoEntry('.env.template', '.env.template', false), false)
    assert.equal(isSensitiveRepoEntry('.git/config', 'config', false), true)
    assert.equal(isSensitiveRepoEntry('.git\\config', 'config', false), true)
    assert.equal(isSensitiveRepoEntry('.ssh/helper.ts', 'helper.ts', false), true)
    assert.equal(isSensitiveRepoEntry('server.pem', 'server.pem', false), true)
    assert.equal(isSensitiveRepoEntry('heldout.salt', 'heldout.salt', false), true)
    assert.equal(isSensitiveRepoEntry('github.pat', 'github.pat', false), true)
    assert.equal(isSensitiveRepoEntry('secrets.json', 'secrets.json', false), true)
    assert.equal(isSensitiveRepoEntry('credentials/prod.json', 'prod.json', false), true)
    assert.equal(isSensitiveRepoEntry('credentials/loader.ts', 'loader.ts', false), false)
    assert.equal(isSensitiveRepoEntry('src/sibling.ts', 'sibling.ts', false), false)

    // isSensitiveRepoRelativePath: fail-closed on empty, slash-only, null byte, and traversal (strictest).
    assert.equal(isSensitiveRepoRelativePath(''), true)
    assert.equal(isSensitiveRepoRelativePath('///'), true)
    assert.equal(isSensitiveRepoRelativePath('src/\0app.ts'), true)
    assert.equal(isSensitiveRepoRelativePath('../secrets.txt'), true)
    assert.equal(isSensitiveRepoRelativePath('src/../.env'), true)
    assert.equal(isSensitiveRepoRelativePath('.git/HEAD'), true)
    assert.equal(isSensitiveRepoRelativePath('.ssh/id_rsa'), true)
    assert.equal(isSensitiveRepoRelativePath('.env.production.js'), true)
    assert.equal(isSensitiveRepoRelativePath('src/sibling.ts'), false)
    assert.equal(isSensitiveRepoRelativePath('.env.example'), false)

    // constantTimeStringEqual: UTF-8 accuracy, length mismatch, empty strings, and non-string fail-closed.
    assert.equal(constantTimeStringEqual('', ''), true)
    assert.equal(constantTimeStringEqual('kovo_att_deadbeef', 'kovo_att_deadbeef'), true)
    assert.equal(constantTimeStringEqual('café', 'café'), true)
    assert.equal(constantTimeStringEqual('kovo_att_deadbeef', 'kovo_att_deadbeee'), false)
    assert.equal(constantTimeStringEqual('short', 'much-longer'), false)
    assert.equal(constantTimeStringEqual('é', 'e'), false)
    assert.equal(constantTimeStringEqual('é', 'ab'), false)
    assert.equal(constantTimeStringEqual('', 'a'), false)
    assert.equal(constantTimeStringEqual(null as unknown as string, 'a'), false)
    assert.equal(constantTimeStringEqual('a', undefined as unknown as string), false)

    // Verify all 5 consolidated modules delegate to ./safety-primitives.ts with zero local definitions.
    for (const rel of [
      'src/server/exec-recon-planner.ts',
      'src/server/runtime/sandbox/worker-backend.ts',
      'src/server/browser-session-auth.ts',
      // W1-D move (scripts/path-moves.json): legacy `src/server/scoped-browser.ts` is a pure shim.
      'src/server/boundary/browser/scoped-browser.ts',
      'src/server/egress-gateway.ts',
    ]) {
      // W1-A + W1-C + W1-D: read the canonical module (`scripts/path-moves.json`); the specifier is relative to its location.
      const canonicalRel = resolveCanonicalPath(rel, loadRepoMoveLedger(REPO_ROOT))
      const src = readFileSync(join(REPO_ROOT, canonicalRel), 'utf8')
      const primitivesSpec = posix.relative(posix.dirname(canonicalRel), 'src/server/safety-primitives.ts').replace(/^(?!\.)/, './')
      const primitivesImportRe = new RegExp(`from\\s+['"]${primitivesSpec.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}['"]`)
      assert.match(src, primitivesImportRe, `${rel} (${canonicalRel}) must import from ./safety-primitives.ts`)
      assert.equal(
        /\bfunction\s+(?:isSensitiveRepoEntry|isSensitiveRepoRelativePath|constantTimeStringEqual)\b/.test(src),
        false,
        `${rel} must not contain a duplicate local safety-primitive definition`,
      )
    }
  })
})

// Consolidated from tests/r3-10b-tripwire.test.ts.
describe('R3-10b repeat-patch tripwire, deletion-debt audit and broker load policy', () => {
  // @fixes R3-10
  /**
   * R3-10 Stream B/C behavioral guard suite:
   *   1. `scripts/parallel-pulse.sh` repeat-patch escalation tripwire (`ESCALATE ARCHITECTURE MOVE`)
   *      over recent fix commits and cross-round `Fixes:` history (advisory only — always exits 0).
   *   2. `scripts/parallel-pulse.sh` deletion-debt audit (`plans/STREAM-BACKLOG.md` `## Deletion Debt`)
   *      with overdue detection, plus net `src/server` LOC reporting per landed stream.
   *   3. `src/server/broker.ts` Stage-2 legacy bucket retirement: direct re-export identity with
   *      `src/server/target-load-policy.ts` and unified apex/IP aggregate bucket pacing & disposal.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const PARALLEL_PULSE_SH = join(REPO_ROOT, 'scripts', 'parallel-pulse.sh')

  function makeTempDir(t: test.TestContext, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function git(cwd: string, args: string[]): string {
    return execFileSync('git', ['-C', cwd, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  }

  function initTempGitRepo(dir: string): void {
    execFileSync('git', ['init', '-b', 'main', dir], { stdio: 'ignore' })
    git(dir, ['config', 'user.email', 'qa@example.test'])
    git(dir, ['config', 'user.name', 'QA Bot'])
  }

  /** Runs parallel-pulse.sh asynchronously so independent reads of one repo state overlap. */
  function runPulseAsync(
    cwd: string,
    args: string[],
    envPatch: Record<string, string> = {},
  ): Promise<{ status: number; stdout: string; stderr: string }> {
    return new Promise(resolvePulse => {
      execFile('bash', [PARALLEL_PULSE_SH, ...args], {
        cwd,
        env: { ...process.env, KOVO_PULSE_SKIP_CI_CHECK: '1', ...envPatch },
        encoding: 'utf8',
        maxBuffer: 64 * 1024 * 1024,
      }, (err, stdout, stderr) => {
        const code = (err as { code?: unknown } | null)?.code
        resolvePulse({ status: err ? (typeof code === 'number' ? code : 1) : 0, stdout: stdout ?? '', stderr: stderr ?? '' })
      })
    })
  }

  interface PulseJsonOutput {
    repeatPatchWindow: number
    repeatPatchThreshold: number
    repeatPatchEscalations: Array<{
      file: string
      subsystem: string
      recentFixCount: number
      historyFixCommitCount: number
      fixesIds: string[]
      crossRound: boolean
      activeStreams: string[]
      commits: string[]
      reasons: string[]
    }>
    deletionDebt: {
      path: string
      open: number
      overdue: number
      retired: number
      entries: Array<{
        id: string
        legacyPath: string
        replacement: string
        owner: string
        target: string
        expiryDate: string | null
        status: string
        retired: boolean
        overdue: boolean
      }>
    }
    netServerLoc: {
      baseRef: string | null
      window: number
      totalAdded: number
      totalDeleted: number
      totalNet: number
      streams: Array<{
        sha: string
        subject: string
        added: number
        deleted: number
        net: number
      }>
    }
  }

  // ---------------------------------------------------------------------------
  // 1. Repeat-patch escalation tripwire (recent window + cross-round Fixes:)
  // ---------------------------------------------------------------------------

  test('R3-10b.1: parallel-pulse.sh emits ESCALATE ARCHITECTURE MOVE at >=2 fix commits (recent & cross-round) and never blocks', async (t) => {
    const repo = makeTempDir(t, 'kovo-r3-10b-tripwire-')
    initTempGitRepo(repo)
    mkdirSync(join(repo, 'src', 'server'), { recursive: true })
    mkdirSync(join(repo, 'tests'), { recursive: true })

    const hotFile = join(repo, 'src', 'server', 'hot-oracle.ts')
    const cleanFile = join(repo, 'src', 'server', 'clean-helper.ts')
    writeFileSync(hotFile, 'export const v = 1\n')
    writeFileSync(cleanFile, 'export const ok = true\n')
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'chore: initial files'])

    // 1st fix commit on hot-oracle.ts -> still below threshold (2), zero escalations.
    writeFileSync(hotFile, 'export const v = 2\n')
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'fix(oracle): guard edge case\n\nFixes: R2-11'])

    // Non-fix chore commits and test edits MUST NOT trigger repeat-patch escalation.
    writeFileSync(hotFile, 'export const v = 2 // comment\n')
    writeFileSync(join(repo, 'tests', 'hot.test.ts'), 'export const t = 1\n')
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'chore: formatting and test update'])

    const [beforeText, beforeJson] = await Promise.all([runPulseAsync(repo, []), runPulseAsync(repo, ['--json'])])
    assert.equal(beforeText.status, 0, beforeText.stderr)
    assert.equal(beforeText.stdout.includes('ESCALATE ARCHITECTURE MOVE'), false, `unexpected alert: ${beforeText.stdout}`)
    assert.match(beforeText.stdout, /repeat-patch tripwire \(last 30 commits\): ok \(0 escalations\)/)

    assert.equal(beforeJson.status, 0, beforeJson.stderr)
    const parsedBefore = JSON.parse(beforeJson.stdout) as PulseJsonOutput
    assert.equal(parsedBefore.repeatPatchEscalations.length, 0)

    // 2nd fix commit on hot-oracle.ts across rounds (Fixes: R3-11) -> MUST emit ESCALATE ARCHITECTURE MOVE and exit 0.
    writeFileSync(hotFile, 'export const v = 3\nexport const w = 4\n')
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'fix(oracle): second point patch\n\nFixes: R3-11'])

    const [afterText, afterJson, crossRoundOnly] = await Promise.all([
      runPulseAsync(repo, []),
      runPulseAsync(repo, ['--json']),
      runPulseAsync(repo, ['--json'], {
        KOVO_PULSE_REPEAT_WINDOW: '1',
        KOVO_PULSE_HISTORY_LIMIT: '50',
      }),
    ])
    assert.equal(afterText.status, 0, `tripwire must escalate without blocking: ${afterText.stderr}`)
    assert.match(afterText.stdout, /ESCALATE ARCHITECTURE MOVE:\s+src\/server\/hot-oracle\.ts/)
    assert.match(afterText.stdout, /AGENTS\.md Systemic Fixes rule 6/)

    assert.equal(afterJson.status, 0, afterJson.stderr)
    const parsedAfter = JSON.parse(afterJson.stdout) as PulseJsonOutput
    assert.equal(parsedAfter.repeatPatchEscalations.length, 1)
    const item = parsedAfter.repeatPatchEscalations[0]!
    assert.equal(item.file, 'src/server/hot-oracle.ts')
    assert.equal(item.recentFixCount, 2)
    assert.equal(item.crossRound, true)
    assert.deepEqual(item.fixesIds, ['R2-11', 'R3-11'])

    // Even when the 1st fix falls outside the recent window (window=1), cross-round Fixes: history MUST still escalate.
    assert.equal(crossRoundOnly.status, 0, crossRoundOnly.stderr)
    const parsedCross = JSON.parse(crossRoundOnly.stdout) as PulseJsonOutput
    assert.equal(parsedCross.repeatPatchEscalations.length, 1)
    assert.equal(parsedCross.repeatPatchEscalations[0]!.recentFixCount, 1)
    assert.equal(parsedCross.repeatPatchEscalations[0]!.crossRound, true)
  })

  // ---------------------------------------------------------------------------
  // 2. Deletion-debt table parsing, overdue detection, and net src/server LOC
  // ---------------------------------------------------------------------------

  test('R3-10b.2: parallel-pulse.sh audits plans/STREAM-BACKLOG.md Deletion Debt (including overdue) and reports net src/server LOC', async (t) => {
    const repo = makeTempDir(t, 'kovo-r3-10b-debt-')
    initTempGitRepo(repo)
    mkdirSync(join(repo, 'src', 'server'), { recursive: true })
    mkdirSync(join(repo, 'plans'), { recursive: true })

    writeFileSync(
      join(repo, 'plans', 'STREAM-BACKLOG.md'),
      [
        '# Stream backlog',
        '',
        '## Deletion Debt',
        '',
        '| ID | Legacy Path / Symbol | Replacement | Owner | Target Milestone / Expiry | Status |',
        '|---|---|---|---|---|---|',
        '| `DD-01` | `src/server/old-a.ts` | `src/server/new-a.ts` | `stream-a` | `R3-10 (2026-11-26)` | `retired` |',
        '| `DD-02` | `src/server/old-b.ts` | `src/server/new-b.ts` | `stream-b` | `v8-m0 (2026-01-15)` | `open` |',
        '| `DD-03` | `src/server/old-c.ts` | `src/server/new-c.ts` | `stream-c` | `v8-m1 (2027-06-01)` | `open` |',
        '',
      ].join('\n'),
    )
    writeFileSync(join(repo, 'src', 'server', 'sample.ts'), 'export const a = 1\nexport const b = 2\nexport const c = 3\n')
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'feat: add sample server file'])

    // Shrink sample.ts by 2 lines in a follow-up commit to verify negative net LOC accounting.
    writeFileSync(join(repo, 'src', 'server', 'sample.ts'), 'export const a = 1\n')
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-m', 'refactor: retire legacy lines'])

    // Fixed epoch: 2026-11-26T12:00:00Z -> DD-02 (2026-01-15) is overdue, DD-03 (2027-06-01) is open not overdue.
    const fixedNowEpoch = String(Math.floor(Date.parse('2026-11-26T12:00:00Z') / 1000))
    const [textRes, jsonRes, repoPulse] = await Promise.all([
      runPulseAsync(repo, [], { KOVO_PULSE_NOW_EPOCH: fixedNowEpoch }),
      runPulseAsync(repo, ['--json'], { KOVO_PULSE_NOW_EPOCH: fixedNowEpoch }),
      // The real repository's plans/STREAM-BACKLOG.md Deletion Debt table (asserted below).
      runPulseAsync(REPO_ROOT, ['--json']),
    ])
    assert.equal(textRes.status, 0, textRes.stderr)
    assert.match(textRes.stdout, /deletion debt \(plans\/STREAM-BACKLOG\.md\): 2 open, 1 overdue, 1 retired/)
    assert.match(textRes.stdout, /ACTION DELETION DEBT OVERDUE:\s+DD-02/)
    assert.match(textRes.stdout, /net src\/server LOC \(last 2 landed commits on main\): \+1 \(\+3\/-2\)/)

    assert.equal(jsonRes.status, 0, jsonRes.stderr)
    const parsed = JSON.parse(jsonRes.stdout) as PulseJsonOutput
    assert.equal(parsed.deletionDebt.open, 2)
    assert.equal(parsed.deletionDebt.overdue, 1)
    assert.equal(parsed.deletionDebt.retired, 1)
    assert.equal(parsed.deletionDebt.entries.find(e => e.id === 'DD-02')?.overdue, true)
    assert.equal(parsed.deletionDebt.entries.find(e => e.id === 'DD-03')?.overdue, false)
    assert.equal(parsed.netServerLoc.totalAdded, 3)
    assert.equal(parsed.netServerLoc.totalDeleted, 2)
    assert.equal(parsed.netServerLoc.totalNet, 1)
    assert.equal(parsed.netServerLoc.streams[0]?.net, -2)

    // Verify the real repository's plans/STREAM-BACKLOG.md Deletion Debt table parses cleanly in pulse.
    assert.equal(repoPulse.status, 0, repoPulse.stderr)
    const repoParsed = JSON.parse(repoPulse.stdout) as PulseJsonOutput
    assert.ok(repoParsed.deletionDebt.entries.length >= 2, 'real STREAM-BACKLOG.md must declare Deletion Debt rows')
    assert.equal(repoParsed.deletionDebt.entries.find(e => e.id === 'DD-01')?.retired, true)
    assert.ok(repoParsed.deletionDebt.open >= 1)
    assert.ok(repoParsed.netServerLoc.streams.length >= 1)
  })

  test('R3-10b.2b: parallel-pulse.sh survives >128 KiB R3-10 payloads and excludes shallow-clone boundary commits', async (t) => {
    // Class guard for CI depth-1 checkouts: the grafted HEAD "diff" is the whole tree, which used to
    // escalate every source file and overflow the per-argv-string cap (E2BIG -> empty stdout, exit 0).
    const repo = makeTempDir(t, 'kovo-r3-10b-shallow-')
    initTempGitRepo(repo)
    mkdirSync(join(repo, 'src', 'server'), { recursive: true })
    const moduleCount = 600
    const modulePath = (i: number) =>
      join(repo, 'src', 'server', `pulse-payload-module-${String(i).padStart(4, '0')}-padding-name.ts`)
    for (let i = 0; i < moduleCount; i += 1) writeFileSync(modulePath(i), `export const v${i} = ${i}\n`)
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-q', '-m', 'feat: seed server modules'])
    for (let i = 0; i < moduleCount; i += 1) {
      writeFileSync(modulePath(i), `export const v${i} = ${i + 1}\nexport const w${i} = ${i}\n`)
    }
    git(repo, ['add', '-A'])
    git(repo, ['commit', '-q', '-m', 'fix: patch every server module\n\nFixes: R3-01, R3-02'])
    const fixSha = git(repo, ['rev-parse', '--short=7', 'HEAD'])

    // Full history: every module legitimately escalates (2 cross-round IDs) and the payload exceeds 128 KiB.
    const [full, fullText] = await Promise.all([runPulseAsync(repo, ['--json']), runPulseAsync(repo, [])])
    assert.equal(full.status, 0, full.stderr)
    assert.ok(full.stdout.length > 128 * 1024, `payload must exceed the argv cap, got ${full.stdout.length} bytes`)
    const fullParsed = JSON.parse(full.stdout) as PulseJsonOutput
    assert.equal(fullParsed.repeatPatchEscalations.length, moduleCount)
    assert.equal(fullParsed.netServerLoc.streams.length, 2)
    assert.equal(fullParsed.netServerLoc.totalAdded, moduleCount * 3)
    assert.equal(fullText.status, 0, fullText.stderr)
    assert.equal(fullText.stdout.match(/^ESCALATE ARCHITECTURE MOVE: /gm)?.length, moduleCount)

    const shallowClone = (depth: number): string => {
      const dir = join(makeTempDir(t, `kovo-r3-10b-depth${depth}-`), 'clone')
      execFileSync('git', ['clone', '-q', '--depth', String(depth), '--branch', 'main', `file://${repo}`, dir], {
        stdio: 'ignore',
      })
      return dir
    }

    // Depth 1: HEAD is the grafted boundary -> no patch history to attribute, nothing escalates.
    const depth1 = shallowClone(1)
    const [d1, d1Text, d2] = await Promise.all([
      runPulseAsync(depth1, ['--json']),
      runPulseAsync(depth1, []),
      runPulseAsync(shallowClone(2), ['--json']),
    ])
    assert.equal(d1.status, 0, d1.stderr)
    const d1Parsed = JSON.parse(d1.stdout) as PulseJsonOutput & {
      shallowHistory: { shallow: boolean; skippedBoundaryCommits: string[] }
    }
    assert.equal(d1Parsed.repeatPatchEscalations.length, 0)
    assert.equal(d1Parsed.netServerLoc.streams.length, 0)
    assert.equal(d1Parsed.netServerLoc.totalAdded, 0)
    assert.deepEqual(d1Parsed.shallowHistory, { shallow: true, skippedBoundaryCommits: [fixSha] })
    assert.equal(d1Text.status, 0, d1Text.stderr)
    assert.match(d1Text.stdout, /WARN shallow clone: 1 grafted boundary commit\(s\) excluded/)
    assert.doesNotMatch(d1Text.stdout, /ESCALATE ARCHITECTURE MOVE/)

    // Depth 2: only the seed commit is grafted; the real fix commit keeps its true diff and escalations.
    assert.equal(d2.status, 0, d2.stderr)
    const d2Parsed = JSON.parse(d2.stdout) as PulseJsonOutput
    assert.equal(d2Parsed.repeatPatchEscalations.length, moduleCount)
    assert.deepEqual(d2Parsed.netServerLoc.streams.map(s => s.sha), [fixSha])
    assert.equal(d2Parsed.netServerLoc.totalAdded, moduleCount * 2)
    assert.equal(d2Parsed.netServerLoc.totalDeleted, moduleCount)
  })

  // ---------------------------------------------------------------------------
  // 3. Stage-2 broker.ts legacy bucket retirement behavioral guard
  // ---------------------------------------------------------------------------

  test('R3-10b.3: broker.ts delegates directly to target-load-policy and enforces unified apex/IP aggregate buckets + disposal', async () => {
    // DD-02 retired: broker.ts no longer re-exports test-only cap/bucket aliases; callers import the
    // target-load-policy resolvers directly (single authoritative path).
    const brokerModule = await import('../src/server/boundary/transport/broker.ts')
    for (const legacy of ['externalApexBucketKey', 'brokerExternalApexRpsCap', 'brokerPerOriginConcurrencyCap', 'brokerPerOriginRpsCap']) {
      assert.equal(legacy in brokerModule, false, `broker.ts must not re-export legacy alias ${legacy}`)
    }
    assert.equal(typeof resolveExternalApexBucketKey, 'function')
    assert.equal(typeof resolveExternalApexRpsCap, 'function')
    assert.equal(typeof resolveBrokerPerOriginConcurrencyCap, 'function')
    assert.equal(typeof resolveBrokerPerOriginRpsCap, 'function')

    let fakeNow = 1_700_000_000_000
    const origins = ['https://a.site-one.test', 'https://b.site-one.test', 'https://c.site-two.test']
    const allowed = new Set(origins)
    const grant: Grant = {
      origin: origins[0],
      tier: 1,
      allowLocalLab: false,
      maxRpsPerOrigin: 20,
      canRead: o => allowed.has(o),
      audit: () => undefined,
    }

    const broker = new RequestBroker({
      resolve: async () => [{ address: '93.184.216.34', family: 4 }],
      transport: async () => ({ status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }),
      now: () => fakeNow,
      externalApexMaxRps: 20,
      externalIpMaxRps: 20,
      externalIpMaxInFlight: 4,
    })

    // Send across 2 subdomains of site-one.test + 1 domain of site-two.test on the same IP.
    for (const [idx, origin] of origins.entries()) {
      const res = await broker.executeHttp(
        { origin, method: 'GET', pathAndQuery: `/u/${idx}`, runId: 'run-one' },
        grant,
        AbortSignal.timeout(5_000),
      )
      assert.equal(res.status, 200)
    }
    assert.equal(broker.getApexBucketCount(), 2, 'site-one.test and site-two.test create 2 apex buckets')
    assert.equal(broker.getIpBucketCount(), 1, 'all 3 origins share 1 per-IP aggregate bucket')
    assert.equal(broker.getIpInFlight('93.184.216.34'), 0, 'in-flight count returns to 0 after completion')

    // Second run shares site-one.test + IP bucket; disposing run-one must keep shared buckets alive and drop site-two.test.
    await broker.executeHttp(
      { origin: origins[0], method: 'GET', pathAndQuery: '/run-two', runId: 'run-two' },
      grant,
      AbortSignal.timeout(5_000),
    )
    broker.disposeRun('run-one')
    assert.equal(broker.getApexBucketCount(), 1, 'site-two.test apex bucket retired while site-one.test stays referenced')
    assert.equal(broker.getIpBucketCount(), 1, 'shared IP bucket persists while run-two references it')

    broker.disposeRun('run-two')
    assert.equal(broker.getApexBucketCount(), 0, 'all apex buckets cleaned after final run disposes')
    assert.equal(broker.getIpBucketCount(), 0, 'all IP buckets cleaned after final run disposes')

    // resetCircuit() without origin also clears unified aggregate buckets cleanly.
    fakeNow += 5_000
    await broker.executeHttp(
      { origin: origins[0], method: 'GET', pathAndQuery: '/reset-check', runId: 'run-three' },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(broker.getApexBucketCount(), 1)
    assert.equal(broker.getIpBucketCount(), 1)
    broker.resetCircuit()
    assert.equal(broker.getApexBucketCount(), 0)
    assert.equal(broker.getIpBucketCount(), 0)
  })
})
