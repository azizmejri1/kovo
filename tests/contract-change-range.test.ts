// @kernel
/**
 * Multi-commit range evaluation of the confirmation-kernel parity gate
 * (`scripts/check-contract-change.ts`).
 *
 * Each commit in `BASE..HEAD` is judged against the kernel membership in force when it was made
 * (manifest at its parent UNION manifest it commits), not the range-final manifest: an earlier
 * commit that creates a file which a LATER commit registers in `scripts/kernel-manifest.json` is
 * not a kernel edit at the time. Fail-closed counterpart: any file touched while outside the
 * kernel but present in the final manifest is re-judged over the whole range and must be covered
 * by the parity corpus / trailers of the commits that touch it, register it, or touch the corpus.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { checkGitRepo, evaluateSingleCommitParityGate } from '../scripts/check-contract-change.ts'

const EXISTING_KERNEL = 'src/server/kernel/oracle-core.ts'
const NEW_FILE = 'src/server/kernel/wire-envelope.ts'
const UNRELATED_KERNEL = 'src/server/kernel/unrelated-oracle.ts'
const MANIFEST = 'scripts/kernel-manifest.json'

type Repo = {
  repo: string
  git: (...args: string[]) => string
  write: (rel: string, content: string) => void
  commit: (message: string) => string
  writeManifest: (files: string[]) => void
  writeCorpus: (id: string, side: 'tp' | 'fp', covers: string[]) => void
}

function makeRepo(t: { after: (fn: () => void) => void }): Repo {
  const repo = mkdtempSync(join(tmpdir(), 'contract-range-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
  const write = (rel: string, content: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), content)
  }
  const commit = (message: string) => {
    git('add', '-A')
    git('commit', '-q', '-m', message)
    return git('rev-parse', 'HEAD')
  }
  const writeManifest = (files: string[]) =>
    write(MANIFEST, `${JSON.stringify({ version: 1, generator: 'scripts/gen-kernel-manifest.ts', files: [...files].sort() }, null, 2)}\n`)
  const writeCorpus = (id: string, side: 'tp' | 'fp', covers: string[]) =>
    write(
      `tests/parity/corpus/${id}.json`,
      `${JSON.stringify({ id, side, covers: { files: covers, classes: ['authorization'] }, expected: { confirmed: side === 'tp' } }, null, 2)}\n`,
    )

  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'contract-range@example.invalid')
  git('config', 'user.name', 'Contract Range Tester')
  git('config', 'commit.gpgsign', 'false')
  writeManifest([EXISTING_KERNEL, UNRELATED_KERNEL])
  write(EXISTING_KERNEL, "export const oracleCore = (x: number): boolean => x > 1\n")
  write(UNRELATED_KERNEL, "export const unrelatedOracle = (x: number): boolean => x < 9\n")
  writeCorpus('existing-oracle-tp', 'tp', [EXISTING_KERNEL])
  writeCorpus('unrelated-oracle-fp', 'fp', [UNRELATED_KERNEL])
  commit('base')
  return { repo, git, write, commit, writeManifest, writeCorpus }
}

function failureReason(res: ReturnType<typeof checkGitRepo>): string {
  return res.committed.parity?.reason ?? ''
}

test('range: commit 1 creates a non-kernel file, commit 2 registers it with Kernel-change + covering parity corpus → PASS', (t) => {
  const r = makeRepo(t)
  const base = r.git('rev-parse', 'HEAD')

  r.write(NEW_FILE, "export const wireEnvelope = (s: string): string => s.trim()\n")
  const c1 = r.commit('feat(kernel): add wire envelope helper')

  r.writeManifest([EXISTING_KERNEL, UNRELATED_KERNEL, NEW_FILE])
  r.writeCorpus('wire-envelope-fp', 'fp', [NEW_FILE])
  r.commit(
    'chore(kernel): register wire envelope in the confirmation kernel\n\n' +
      'Kernel-change: register wire-envelope as a kernel module\n' +
      'Parity-case: wire-envelope-fp\n' +
      'Reviewed-by: claude-opus-5-5-high wire-envelope-fp',
  )

  const res = checkGitRepo({ rootDir: r.repo, baseRef: base })
  assert.equal(res.committed.ok, true, failureReason(res))
  assert.equal(res.committed.parity?.ok, true)
  // Commit 1 is not a kernel edit at its own time...
  const c1Result = res.committed.parity?.commitResults?.find(c => c.sha === c1.slice(0, 7))
  assert.ok(c1Result, 'per-commit result for commit 1 must be present')
  assert.equal(c1Result.required, false, 'commit 1 predates the file\'s kernel registration')
  // ...but the file is still bound at range level, and the range coverage satisfies it.
  const rangeResult = res.committed.parity?.commitResults?.find(c => c.sha.startsWith('range('))
  assert.ok(rangeResult, 'range-level binding must evaluate the deferred kernel file')
  assert.equal(rangeResult.required, true)
  assert.equal(rangeResult.ok, true, rangeResult.reason ?? '')
  assert.deepEqual(rangeResult.kernelFilesTouched, [NEW_FILE])
  assert.deepEqual(res.committed.parity?.kernelFilesTouched, [NEW_FILE])

  // Replaying commit 1 alone (merge-gate history replay) is judged by the same range-level rule:
  // in isolation nothing covers the now-kernel file, so it stays fail-closed.
  const replay = evaluateSingleCommitParityGate(r.repo, c1)
  assert.equal(replay.ok, false, 'isolated replay of commit 1 against the final manifest has no coverage')
})

test('range: commit 1 creates a non-kernel file, commit 2 registers it WITHOUT covering coverage → FAIL (range-level fail-closed)', (t) => {
  for (const variant of ['no-corpus', 'unrelated-corpus'] as const) {
    const r = makeRepo(t)
    const base = r.git('rev-parse', 'HEAD')

    r.write(NEW_FILE, "export const wireEnvelope = (s: string): string => s.trim()\n")
    r.commit('feat(kernel): add wire envelope helper')

    r.writeManifest([EXISTING_KERNEL, UNRELATED_KERNEL, NEW_FILE])
    if (variant === 'unrelated-corpus') r.writeCorpus('decoy-fp', 'fp', [UNRELATED_KERNEL])
    r.commit(
      'chore(kernel): register wire envelope\n\nKernel-change: register wire-envelope' +
        (variant === 'unrelated-corpus' ? '\nParity-case: decoy-fp' : ''),
    )

    const res = checkGitRepo({ rootDir: r.repo, baseRef: base })
    assert.equal(res.committed.ok, false, `${variant}: deferred kernel file without coverage must FAIL`)
    assert.ok(failureReason(res).includes(NEW_FILE), `${variant}: reason must name ${NEW_FILE}: ${failureReason(res)}`)
    assert.deepEqual(res.committed.parity?.uncoveredKernelFiles, [NEW_FILE])
  }
})

test('range: commit 1 edits a manifest kernel file without parity, commit 2 tries to hide it → FAIL (fail-closed preserved)', (t) => {
  const hides = {
    // Commit 2 drops the file from the manifest so the final manifest no longer lists it.
    'demote-from-manifest': (r: Repo) => {
      r.writeManifest([UNRELATED_KERNEL])
      return 'chore(kernel): demote oracle core\n\nKernel-change: demote oracle-core'
    },
    // Commit 2 adds a corpus case + trailers that cover a DIFFERENT kernel file.
    'unrelated-coverage': (r: Repo) => {
      r.writeCorpus('decoy-fp', 'fp', [UNRELATED_KERNEL])
      return 'test(parity): add decoy case\n\nKernel-change: tighten unrelated oracle\nParity-case: decoy-fp\nReviewed-by: claude-opus-5-5-high decoy-fp'
    },
    // Commit 2 re-touches the file cosmetically with a Kernel-cosmetic trailer.
    'later-cosmetic-touch': (r: Repo) => {
      r.write(EXISTING_KERNEL, "// oracle core\nexport const oracleCore = (x: number): boolean => x >= 1\n")
      return 'docs(kernel): comment oracle core\n\nKernel-cosmetic: add a header comment only'
    },
  } satisfies Record<string, (r: Repo) => string>

  for (const [name, hide] of Object.entries(hides)) {
    const r = makeRepo(t)
    const base = r.git('rev-parse', 'HEAD')

    r.write(EXISTING_KERNEL, "export const oracleCore = (x: number): boolean => x >= 1\n")
    const c1 = r.commit('fix(kernel): relax oracle threshold')
    const msg = hide(r)
    r.commit(msg)

    const res = checkGitRepo({ rootDir: r.repo, baseRef: base })
    assert.equal(res.committed.ok, false, `${name}: uncovered kernel edit in commit 1 must FAIL`)
    const c1Result = res.committed.parity?.commitResults?.find(c => c.sha === c1.slice(0, 7))
    assert.ok(c1Result, `${name}: per-commit result for commit 1 must be present`)
    assert.equal(c1Result.required, true, `${name}: commit 1 touched a kernel file at its time`)
    assert.equal(c1Result.ok, false, `${name}: commit 1 itself fails`)
    assert.ok(c1Result.reason?.includes(EXISTING_KERNEL), `${name}: ${c1Result.reason}`)
  }
})

test('range: single-commit kernel edit without parity corpus or trailers → FAIL (unchanged)', (t) => {
  const r = makeRepo(t)
  const base = r.git('rev-parse', 'HEAD')

  r.write(EXISTING_KERNEL, "export const oracleCore = (x: number): boolean => x >= 0\n")
  const c1 = r.commit('fix(kernel): relax oracle threshold')

  const res = checkGitRepo({ rootDir: r.repo, baseRef: base })
  assert.equal(res.committed.ok, false)
  assert.equal(res.committed.parity?.required, true)
  assert.deepEqual(res.committed.parity?.kernelFilesTouched, [EXISTING_KERNEL])
  assert.deepEqual(res.committed.parity?.uncoveredKernelFiles, [EXISTING_KERNEL])
  assert.equal(res.committed.parity?.commitResults?.some(c => c.sha.startsWith('range(')), false, 'no deferred files → no range-level slice')

  const replay = evaluateSingleCommitParityGate(r.repo, c1)
  assert.equal(replay.ok, false)
  assert.deepEqual(replay.uncoveredKernelFiles, [EXISTING_KERNEL])
})

test('range: kernel edit AFTER in-range registration is judged per-commit (no laundering via the registering commit)', (t) => {
  const r = makeRepo(t)
  const base = r.git('rev-parse', 'HEAD')

  r.write(NEW_FILE, "export const wireEnvelope = (s: string): string => s.trim()\n")
  r.commit('feat(kernel): add wire envelope helper')
  r.writeManifest([EXISTING_KERNEL, UNRELATED_KERNEL, NEW_FILE])
  r.writeCorpus('wire-envelope-fp', 'fp', [NEW_FILE])
  r.commit('chore(kernel): register wire envelope\n\nKernel-change: register wire-envelope\nParity-case: wire-envelope-fp')
  r.write(NEW_FILE, "export const wireEnvelope = (s: string): string => s\n")
  const c3 = r.commit('fix(kernel): stop trimming envelopes')

  const res = checkGitRepo({ rootDir: r.repo, baseRef: base })
  assert.equal(res.committed.ok, false, 'post-registration kernel edit without its own parity must FAIL')
  const c3Result = res.committed.parity?.commitResults?.find(c => c.sha === c3.slice(0, 7))
  assert.equal(c3Result?.required, true)
  assert.equal(c3Result?.ok, false)
})
